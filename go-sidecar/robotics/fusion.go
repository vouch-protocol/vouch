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
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// FusedPerceptionType is the fused-sensor provenance attestation credential type.
const FusedPerceptionType = "FusedPerceptionAttestation"

// HashFusedOutput returns the multibase (base64url) SHA-256 of a raw fused output.
func HashFusedOutput(output []byte) string {
	sum := sha256.Sum256(output)
	return mb64(sum[:])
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
	if len(inputFrameHashes) == 0 {
		return "", errors.New("robotics: input_frame_hashes must be a non-empty list")
	}
	for _, h := range inputFrameHashes {
		if h == "" {
			return "", errors.New("robotics: each input frame hash must be a non-empty string")
		}
	}
	switch version {
	case InputsDigestV2:
		arr := make([]any, len(inputFrameHashes))
		for i, h := range inputFrameHashes {
			arr[i] = h
		}
		c, err := signer.Canonicalize(arr)
		if err != nil {
			return "", err
		}
		sum := sha256.Sum256(c)
		return mb64(sum[:]), nil
	case InputsDigestV1:
		for _, h := range inputFrameHashes {
			if strings.Contains(h, "\n") {
				return "", errors.New("robotics: a version 1 input digest cannot carry a hash containing a newline")
			}
		}
		sum := sha256.Sum256([]byte(strings.Join(inputFrameHashes, "\n")))
		return mb64(sum[:]), nil
	}
	return "", errors.New("robotics: unknown inputs digest version")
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
}

// BuildFusedAttestation builds a signed FusedPerceptionAttestation: the robot
// attests that a fused output was produced by FusionMethod from the frames named
// in InputFrameHashes. The attestation carries a digest over the ordered inputs,
// so the set of inputs is tamper-evident. Signed by the robot. The issuer is
// RobotDID.
func BuildFusedAttestation(robotSigner *signer.Signer, opts BuildFusedAttestationOptions) (map[string]any, error) {
	if opts.RobotDID == "" {
		return nil, errors.New("robotics: robot_did is required")
	}
	if opts.FusionMethod == "" {
		return nil, errors.New("robotics: fusion_method is required")
	}
	if len(opts.InputFrameHashes) == 0 {
		return nil, errors.New("robotics: input_frame_hashes must be a non-empty list")
	}
	if opts.FusedOutput != nil && opts.FusedOutputHash != "" {
		return nil, errors.New("robotics: provide either fused_output or fused_output_hash, not both")
	}
	fusedOutputHash := opts.FusedOutputHash
	if opts.FusedOutput != nil {
		fusedOutputHash = HashFusedOutput(opts.FusedOutput)
	}
	if fusedOutputHash == "" {
		return nil, errors.New("robotics: fused_output or fused_output_hash is required")
	}

	inputsDigest, err := FusionInputsDigest(opts.InputFrameHashes)
	if err != nil {
		return nil, err
	}

	issued := opts.ValidFrom
	if issued.IsZero() {
		issued = time.Now().UTC()
	}
	captured := opts.CapturedAt
	if captured.IsZero() {
		captured = issued
	}

	inputHashes := make([]any, len(opts.InputFrameHashes))
	for i, h := range opts.InputFrameHashes {
		inputHashes[i] = h
	}
	subject := map[string]any{
		"id":                  opts.RobotDID,
		"fusionMethod":        opts.FusionMethod,
		"fusedOutputHash":     fusedOutputHash,
		"inputFrameHashes":    inputHashes,
		"inputsDigest":        inputsDigest,
		"inputsDigestVersion": InputsDigestV2,
		"capturedAt":          iso(captured),
	}

	cred := map[string]any{
		"@context":          []any{vcContextV2, vouchContextV1},
		"type":              []any{"VerifiableCredential", FusedPerceptionType},
		"issuer":            opts.RobotDID,
		"validFrom":         iso(issued),
		"credentialSubject": subject,
	}
	if err := signer.CheckLifetime(opts.ValidSeconds); err != nil {
		return nil, err
	}
	if opts.ValidSeconds > 0 {
		cred["validUntil"] = iso(issued.Add(time.Duration(opts.ValidSeconds) * time.Second))
	}
	return robotSigner.AttachProof(cred)
}

// VerifyFusedAttestation verifies a FusedPerceptionAttestation: the proof
// bound to the robot as issuer (who must also be credentialSubject.id),
// validFrom present and the window current at now (zero = host clock), the
// digest over the listed inputs under the stated inputsDigestVersion (absent =
// "1") reproduces inputsDigest, and, when the raw fusedOutput is supplied, its
// hash reproduces fusedOutputHash. Returns (ok, credentialSubject).
func VerifyFusedAttestation(cred map[string]any, keys Keys, fusedOutput []byte, now time.Time) (bool, map[string]any) {
	r := verifyBound(cred, keys, FusedPerceptionType, WindowFromRequired, now)
	if !selfAttested(r) {
		return false, nil
	}
	subject := r.Subject
	fusedOutputHash := nonEmptyStr(subject, "fusedOutputHash")
	inputs := stringSlice(subject["inputFrameHashes"])
	if fusedOutputHash == "" || len(inputs) == 0 {
		return false, nil
	}
	version := InputsDigestV1
	if v, present := subject["inputsDigestVersion"]; present {
		s, ok := v.(string)
		if !ok || (s != InputsDigestV1 && s != InputsDigestV2) {
			return false, nil
		}
		version = s
	}
	digest, err := FusionInputsDigestVersion(inputs, version)
	if err != nil || digest != subject["inputsDigest"] {
		return false, nil
	}
	if fusedOutput != nil && HashFusedOutput(fusedOutput) != fusedOutputHash {
		return false, nil
	}
	return true, subject
}

// VerifyFusionInputs confirms every input frame the attestation names was
// actually recorded in the robot's perception log. Returns (ok, missing), where
// missing lists the input frame hashes that do not appear as a recorded frame,
// so a dropped or substituted fused input is named rather than hidden.
func VerifyFusionInputs(cred map[string]any, logEntries []map[string]any) (bool, []string) {
	if cred == nil {
		return false, []string{}
	}
	recorded := make(map[string]struct{}, len(logEntries))
	for _, e := range logEntries {
		if h, ok := e["frameHash"].(string); ok && h != "" {
			recorded[h] = struct{}{}
		}
	}
	subject, _ := cred["credentialSubject"].(map[string]any)
	raw, _ := subject["inputFrameHashes"].([]any)
	if len(raw) == 0 {
		// A missing or empty input list is malformed: fail closed.
		if xs, ok := subject["inputFrameHashes"].([]string); ok && len(xs) > 0 {
			for _, x := range xs {
				raw = append(raw, x)
			}
		} else {
			return false, []string{}
		}
	}
	missing := []string{}
	for _, x := range raw {
		h, ok := x.(string)
		if !ok {
			missing = append(missing, fmt.Sprint(x))
			continue
		}
		if _, ok := recorded[h]; !ok {
			missing = append(missing, h)
		}
	}
	return len(missing) == 0, missing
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
