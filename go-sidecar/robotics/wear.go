// Robot wear and degradation attestation with capability auto-attenuation, Go.
//
// Mirrors vouch/robotics/wear.py and the other SDKs. A robot does not stay as
// capable as it left the factory. Actuators wear, joints develop backlash,
// sensors drift out of calibration, and error rates creep up. This module lets a
// robot sign its own degradation state, bound to its identity and hash-linked
// over time so the history is tamper-evident, and it derives a narrowed physical
// capability scope from that state, so a worn robot operates inside a tighter,
// verifiable envelope instead of trusting the static limit it shipped with.
//
// A wear attestation carries a normalized wear level (0 for as-new, 1 for fully
// worn) and optional detailed metrics (actuator wear, calibration drift, cycle
// count, fault rate), signed by the robot. Linking each attestation to the
// previous one by its proof forms a chain a verifier walks to see how the robot
// degraded over its life. AttenuateForWear derives a physical scope whose numeric
// caps are scaled down by the wear level, and the result is a valid attenuation
// of the original scope, so the same attenuation rule the rest of Vouch uses
// carries the derating.
//
// This is the open layer: the robot signs its wear state and derives the narrowed
// scope credential in software. Firmware-level enforcement of the narrowed
// envelope and managed predictive-maintenance modeling are out of scope for the
// open layer.
package robotics

import (
	"errors"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// WearAttestationType is the wear-and-degradation attestation credential type.
const WearAttestationType = "RobotWearAttestation"

// deratedCaps are the numeric caps that scale down with wear. Zones and shift
// windows are preserved unchanged, so the derived scope stays a valid
// attenuation of the original.
var deratedCaps = []string{"maxForceN", "maxSpeedMps", "maxSpeedNearHumansMps"}

// BuildWearAttestationOptions configures BuildWearAttestation. A zero AttestedAt
// uses the issue time; a zero ValidFrom uses now; a zero ValidSeconds omits
// validUntil. Metrics and PrevProof are optional. When PrevProof is
// ProofReference of the previous attestation, the new attestation links to
// it, forming a tamper-evident wear history. Challenge echoes a verifier's challenge, so a
// reading made for one buyer can't be shown to another later.
type BuildWearAttestationOptions struct {
	RobotDID     string
	WearLevel    float64
	Metrics      map[string]any // nil omits the field
	PrevProof    string         // "" omits the field
	AttestedAt   time.Time
	ValidSeconds int
	ValidFrom    time.Time
	Challenge    string // "" omits the field
	// PostQuantum says whether the credential carries the ML-DSA proof beside
	// the Ed25519 one. nil, the default, means yes, so the signer needs its
	// ML-DSA key. signer.Bool(false) signs with the Ed25519 key alone.
	PostQuantum *bool
}

// BuildWearAttestation builds a signed RobotWearAttestation: the robot attests
// its own degradation as a normalized WearLevel in [0, 1], optionally with
// detailed Metrics. Signed by the robot. The issuer is RobotDID.
func BuildWearAttestation(robotSigner *signer.Signer, opts BuildWearAttestationOptions) (map[string]any, error) {
	if !(opts.WearLevel >= 0 && opts.WearLevel <= 1) {
		return nil, errors.New("robotics: wear_level must be between 0.0 and 1.0")
	}
	p := map[string]any{
		"robotDid": opts.RobotDID, "wearLevel": opts.WearLevel, "metrics": jsonOrEmpty(opts.Metrics),
		"prevProof": optStr(opts.PrevProof), "attestedAt": optTime(opts.AttestedAt),
		"challenge": optStr(opts.Challenge),
	}
	if _, err := windowArgs(p, opts.ValidFrom, opts.ValidSeconds, "validFrom"); err != nil {
		return nil, err
	}
	return build(robotSigner, "build_wear_attestation", withParams(p), opts.PostQuantum)
}

// VerifyWearAttestation verifies a RobotWearAttestation: the proof bound to the
// robot as issuer (who must also be credentialSubject.id), validFrom present
// and the window current at now (zero = host clock), and a finite wear level in
// [0, 1]. Returns (ok, credentialSubject).
func VerifyWearAttestation(cred map[string]any, keys Keys, now time.Time) (bool, map[string]any) {
	req, ok := singleKey(cred, keys, "publicKey")
	if !ok {
		return false, nil
	}
	return verifiedSubject("verify_wear_attestation", with(req, "credential", jsonOrEmpty(cred), "now", nowArg(now)), cred)
}

// VerifyWearChainOptions configures VerifyWearChain. A zero Now uses the host
// clock. A zero MaxAgeSeconds uses the core's default of one day. FromProof
// is ProofReference of the last reading already held; an empty FromProof
// requires the first reading to start the history. An empty Challenge asks
// for no challenge.
type VerifyWearChainOptions struct {
	Now           time.Time
	MaxAgeSeconds int
	FromProof     string
	Challenge     string
}

// VerifyWearChain verifies an ordered wear history, whole at both ends. Each
// attestation verifies under the same robot, each one after the first links to
// the previous by its ProofReference, and they are in time order. Each earlier
// attestation must still have been valid when the next was made, and the last
// at Now.
//
// The history can't be cut short. The first reading must start it (no
// prevProof), or link to FromProof when the earlier part is already held. The
// newest reading must be no older than MaxAgeSeconds (one day by default) and,
// when Challenge is given, carry it. Returns (ok, latestSubject).
func VerifyWearChain(attestations []map[string]any, keys Keys, opts VerifyWearChainOptions) (bool, map[string]any) {
	if len(attestations) == 0 {
		return false, nil
	}
	req, ok := singleKey(attestations[0], keys, "publicKey")
	if !ok {
		return false, nil
	}
	params := map[string]any{
		"attestations":  anyMaps(attestations),
		"maxAgeSeconds": optPositiveInt(opts.MaxAgeSeconds),
		"fromProof":     optStr(opts.FromProof),
		"challenge":     optStr(opts.Challenge),
	}
	if did, ok := req["issuerDid"]; ok {
		params["robotDid"] = did
	}
	res, err := rcallObject("verify_wear_chain", withRule(map[string]any{"params": params, "publicKey": req["publicKey"], "now": nowArg(opts.Now)}, keys))
	if err != nil || res["ok"] != true {
		return false, nil
	}
	if own, ok := attestations[len(attestations)-1]["credentialSubject"].(map[string]any); ok {
		return true, own
	}
	latest, _ := res["latest"].(map[string]any)
	return true, latest
}

// AttenuateForWear derives a physical scope narrowed for the given wear level:
// each numeric cap is scaled by (1 - wearLevel), and the allowed zones and shift
// windows are carried through unchanged. The result is a valid attenuation of
// scope (never broader on any dimension), so the same attenuation check the rest
// of Vouch uses accepts it. A wear level of 0 returns the caps unchanged.
func AttenuateForWear(scope map[string]any, wearLevel float64) (map[string]any, error) {
	// Written so NaN fails it (NaN has no JSON form to hand the core).
	if !(wearLevel >= 0.0 && wearLevel <= 1.0) {
		return nil, errors.New("robotics: wear_level must be between 0.0 and 1.0")
	}
	out, err := rcallObject("attenuate_for_wear", map[string]any{"params": map[string]any{
		"scope": jsonOrEmpty(scope), "wearLevel": wearLevel,
	}})
	if err != nil {
		return nil, errors.New("robotics: " + err.Error())
	}
	return out, nil
}
