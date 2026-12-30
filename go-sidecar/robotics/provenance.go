// Model-and-config provenance attestation for robots (Phase 5.2), Go.
//
// Mirrors vouch/robotics/provenance.py and the TypeScript SDK with byte-identical
// output. A ModelProvenanceAttestation is an eddsa-jcs-2022 VC recording the VLA
// model name, weights hash, safety policy, and a configHash computed over the
// JCS-canonical config so any verifier reproduces it. It is re-signable on an OTA
// update via supersedes, forming a tamper-evident chain.
package robotics

import (
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// ModelProvenanceType is the credential type for a provenance attestation.
const ModelProvenanceType = "ModelProvenanceAttestation"

// ConfigHash returns the multibase SHA-256 of the JCS-canonical config object.
// Python, TypeScript, and Go all canonicalize identically, so the digest is the
// same byte string in every language.
func ConfigHash(config map[string]any) (string, error) {
	return rcallString("config_hash", map[string]any{"config": config})
}

// BuildProvenanceOptions configures BuildProvenanceAttestation. RobotDID names
// the robot the attestation is about; the issuer is the signer (the robot itself
// or an authority attesting on its behalf).
type BuildProvenanceOptions struct {
	RobotDID     string
	ModelName    string
	WeightsHash  string
	SafetyPolicy string
	Config       map[string]any // optional; nil omits configHash
	Version      string         // optional; "" omits the field
	Supersedes   string         // optional; "" omits the field (prior attestation id)
	ValidSeconds int            // 0 omits validUntil
	ValidFrom    time.Time      // zero uses now
	// PostQuantum says whether the credential carries the ML-DSA proof beside
	// the Ed25519 one. nil, the default, means yes, so the signer needs its
	// ML-DSA key. signer.Bool(false) signs with the Ed25519 key alone.
	PostQuantum *bool
}

// BuildProvenanceAttestation builds a signed ModelProvenanceAttestation for the
// software running on a robot.
func BuildProvenanceAttestation(s *signer.Signer, opts BuildProvenanceOptions) (map[string]any, error) {
	p := map[string]any{
		"issuerDid": s.DID(), "robotDid": opts.RobotDID, "modelName": opts.ModelName,
		"weightsHash": opts.WeightsHash, "safetyPolicy": opts.SafetyPolicy, "config": jsonOrEmpty(opts.Config),
		"version": optStr(opts.Version), "supersedes": optStr(opts.Supersedes),
	}
	if _, err := windowArgs(p, opts.ValidFrom, opts.ValidSeconds, "validFrom"); err != nil {
		return nil, err
	}
	return build(s, "build_provenance_attestation", withParams(p), opts.PostQuantum)
}

// VerifyProvenanceAttestation verifies a ModelProvenanceAttestation bound to
// its issuer, with validFrom present and the window current at now (zero =
// host clock). When config is non-nil, it also checks that the recorded
// configHash reproduces from that config. Returns (ok, credentialSubject).
func VerifyProvenanceAttestation(att map[string]any, keys Keys, config map[string]any, now time.Time) (bool, map[string]any) {
	req, ok := singleKey(att, keys, "publicKey")
	if !ok {
		return false, nil
	}
	if config != nil {
		req["config"] = config
	}
	return verifiedSubject("verify_provenance_attestation", with(req, "attestation", att, "now", nowArg(now)), att)
}

// ProvenanceAttestationID is the reference a superseding attestation uses:
// multibase SHA-256 of the JCS form of the whole signed attestation (proof
// included).
func ProvenanceAttestationID(att map[string]any) (string, error) {
	return rcallString("provenance_attestation_id", map[string]any{"params": map[string]any{"attestation": att}})
}

// VerifyProvenanceChain verifies an ordered OTA history of provenance
// attestations for robotDID: every attestation verifies and is about robotDID;
// each one after the first names the previous by ProvenanceAttestationID as
// supersedes and is dated no earlier. Each earlier attestation must still have
// been valid when the next was made, and the last at now (zero = host clock).
// Returns (ok, latestSubject).
func VerifyProvenanceChain(atts []map[string]any, keys Keys, robotDID string, now time.Time) (bool, map[string]any) {
	if len(atts) == 0 || robotDID == "" {
		return false, nil
	}
	return verifiedSubject("verify_provenance_chain", withRule(map[string]any{"now": nowArg(now), "params": map[string]any{
		"attestations": anyMaps(atts), "publicKeys": keyMap(keys, atts...), "robotDid": robotDID,
	}}, keys), atts[len(atts)-1])
}
