// Fused-sensor provenance: signed provenance for a robot's fused world model, Go.
//
// Mirrors vouch/robotics/fusion.py and the other SDKs. Perception provenance
// signs individual sensor frames. A robot rarely acts on one frame, though: it
// fuses many frames, from cameras, lidar, radar, and other sensors, into a
// single world model, an object set, an occupancy grid, or a pose estimate, and
// acts on that. This module binds a fused output to the exact set of input
// frames that produced it and the fusion method that produced it, signed by the
// robot, so a manipulated fusion result or a silently dropped or substituted
// input is detectable at the provenance layer.
//
// A fused-perception attestation carries the hash of the fused output, an
// ordered list of the input frame hashes, a digest over those inputs, and a
// fusion method identifier, signed by the robot. A verifier reproduces the input
// digest from the listed inputs and, when it holds the raw fused output,
// reproduces its hash, so the attestation commits to exactly those inputs and
// that output. Checking each listed input against the robot's signed perception
// log confirms every fused input traces to a frame the robot actually recorded.
//
// The fused output and the frames themselves are not carried here, only their
// hashes, so the attestation stays small and the raw data can live wherever the
// deployment keeps it. This is the open layer: the robot signs the binding of a
// fused output to its inputs in software, reusing the perception frame hashes.
// Hardware sensor attestation and managed sensor-fusion orchestration are out of
// scope for the open layer.
package robotics

import (
	"errors"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// FusedPerceptionType is the fused-sensor provenance attestation credential type.
const FusedPerceptionType = "FusedPerceptionAttestation"

// HashFusedOutput returns the multibase (base64url) SHA-256 of a raw fused output.
func HashFusedOutput(output []byte) string {
	h, _ := rcallString("hash_fused_output", map[string]any{"output": b64(output)})
	return h
}

// Input-digest versions. Version 1 is SHA-256 over the hashes joined by "\n"
// (refuses a hash containing "\n"); version 2, the default for new
// attestations, is SHA-256 over the JCS JSON array of the hashes.
const (
	InputsDigestV1 = "1"
	InputsDigestV2 = "2"
)

// FusionInputsDigest returns the version 2 multibase digest over an ordered
// list of input frame hashes. It commits to the exact inputs and their order.
func FusionInputsDigest(inputFrameHashes []string) (string, error) {
	return FusionInputsDigestVersion(inputFrameHashes, InputsDigestV2)
}

// FusionInputsDigestVersion is FusionInputsDigest under a named version.
func FusionInputsDigestVersion(inputFrameHashes []string, version string) (string, error) {
	hashes := make([]any, len(inputFrameHashes))
	for i, h := range inputFrameHashes {
		hashes[i] = h
	}
	d, err := rcallString("fusion_inputs_digest", map[string]any{"params": map[string]any{
		"inputFrameHashes": hashes, "version": version,
	}})
	if err != nil {
		return "", errors.New("robotics: " + err.Error())
	}
	return d, nil
}

// BuildFusedAttestationOptions configures BuildFusedAttestation. Provide either
// FusedOutput (it is hashed) or a precomputed FusedOutputHash, not both. A zero
// CapturedAt uses the issue time; a zero ValidFrom uses now; a zero ValidSeconds
// omits validUntil.
type BuildFusedAttestationOptions struct {
	RobotDID         string
	FusionMethod     string
	InputFrameHashes []string
	FusedOutput      []byte // nil uses FusedOutputHash
	FusedOutputHash  string // ignored when FusedOutput is non-nil
	CapturedAt       time.Time
	ValidSeconds     int
	ValidFrom        time.Time
	// PostQuantum says whether the credential carries the ML-DSA proof beside
	// the Ed25519 one. nil, the default, means yes, so the signer needs its
	// ML-DSA key. signer.Bool(false) signs with the Ed25519 key alone.
	PostQuantum *bool
}

// BuildFusedAttestation builds a signed FusedPerceptionAttestation: the robot
// attests that a fused output was produced by FusionMethod from the frames named
// in InputFrameHashes. The attestation carries a digest over the ordered inputs,
// so the set of inputs is tamper-evident. Signed by the robot. The issuer is
// RobotDID.
func BuildFusedAttestation(robotSigner *signer.Signer, opts BuildFusedAttestationOptions) (map[string]any, error) {
	p := map[string]any{
		"robotDid": opts.RobotDID, "fusionMethod": opts.FusionMethod,
		"inputFrameHashes": strsToAny(opts.InputFrameHashes), "fusedOutputHash": optStr(opts.FusedOutputHash),
		"capturedAt": optTime(opts.CapturedAt),
	}
	if opts.FusedOutput != nil {
		p["fusedOutputMb"] = mb64(opts.FusedOutput)
	}
	if _, err := windowArgs(p, opts.ValidFrom, opts.ValidSeconds, "validFrom"); err != nil {
		return nil, err
	}
	return build(robotSigner, "build_fused_attestation", withParams(p), opts.PostQuantum)
}

// VerifyFusedAttestation verifies a FusedPerceptionAttestation: the proof
// bound to the robot as issuer (who must also be credentialSubject.id),
// validFrom present and the window current at now (zero = host clock), the
// digest over the listed inputs under the stated inputsDigestVersion (absent =
// "1") reproduces inputsDigest, and, when the raw fusedOutput is supplied, its
// hash reproduces fusedOutputHash. Returns (ok, credentialSubject).
func VerifyFusedAttestation(cred map[string]any, keys Keys, fusedOutput []byte, now time.Time) (bool, map[string]any) {
	req, ok := singleKey(cred, keys, "publicKey")
	if !ok {
		return false, nil
	}
	if fusedOutput != nil {
		req["fusedOutputMb"] = mb64(fusedOutput)
	}
	return verifiedSubject("verify_fused_attestation", with(req, "credential", jsonOrEmpty(cred), "now", nowArg(now)), cred)
}

// VerifyFusionInputs confirms every input frame the attestation names was
// actually recorded in the robot's perception log. Returns (ok, missing), where
// missing lists the input frame hashes that do not appear as a recorded frame,
// so a dropped or substituted fused input is named rather than hidden.
func VerifyFusionInputs(cred map[string]any, logEntries []map[string]any) (bool, []string) {
	if cred == nil {
		return false, []string{}
	}
	res, err := rcallObject("verify_fusion_inputs", map[string]any{"params": map[string]any{
		"credential": cred, "logEntries": anyMaps(logEntries),
	}})
	if err != nil {
		return false, []string{}
	}
	missing := toStrSlice(res["missing"])
	if missing == nil {
		missing = []string{}
	}
	return res["ok"] == true, missing
}

// stringSlice coerces a credential field to a []string, accepting either a
// native []string or the []any that survives a JSON round-trip.
func stringSlice(v any) []string {
	switch xs := v.(type) {
	case []string:
		return xs
	case []any:
		out := make([]string, 0, len(xs))
		for _, x := range xs {
			s, ok := x.(string)
			if !ok {
				return nil
			}
			out = append(out, s)
		}
		return out
	default:
		return nil
	}
}
