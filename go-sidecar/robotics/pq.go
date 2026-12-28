// Post-quantum signing for robot credentials, Go.
//
// Mirrors vouch/robotics/pq.py. A robot fielded today lives for ten to twenty
// years, longer than classical Ed25519 is expected to stay safe, so a robot
// identity signed now could be forged once a quantum computer arrives. This
// file makes the post-quantum proof set (an eddsa-jcs-2022 proof alongside an
// mldsa44-jcs-2024 proof, carried as a `proof` array) the recommended default
// for robot credentials, so they stay unforgeable across the robot's whole
// service life. The earlier composite proof (hybrid-eddsa-mldsa44-jcs-2026) is
// refused by every verifier as of 4.0; issue such credentials again as a
// proof set (MigrateToPq).
//
//   - SignPq: attach a hybrid proof to a robot credential.
//   - VerifyRobotCredential: verify a robot credential whether it carries a
//     classical or a hybrid proof, auto-detected from the proof, so a fleet can
//     move to PQ gradually without breaking the classical credentials already
//     in the field.
//   - MigrateToPq: re-sign a fielded robot's classical credential under PQ.
//
// This is the open layer: hybrid signing, backward-compatible verification, and
// a software re-signing migration path. Managed PQ key custody and fleet-wide
// PQ migration orchestration are out of scope for the open layer.
package robotics

import (
	"crypto/ed25519"
	"encoding/json"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// The cryptosuite identifiers a robot credential can carry.
const (
	// ClassicalCryptosuite is the Ed25519 proof, present on its own in a
	// classical credential and as one half of a post-quantum proof set.
	ClassicalCryptosuite = "eddsa-jcs-2022"

	// PostQuantumCryptosuite is the ML-DSA-44 proof emitted as the
	// post-quantum half of a proof set.
	PostQuantumCryptosuite = signer.CryptosuiteMLDSA44Jcs2024
)

// mldsaArg is an ML-DSA-44 public key as the core reads it (base64 of the raw
// key, of a Multikey string, or of a {did: multikey} JSON map), or false when
// the value is none of those.
func mldsaArg(publicKey any) (string, bool) {
	switch v := publicKey.(type) {
	case *mldsa44.PublicKey:
		raw, err := v.MarshalBinary()
		if err != nil {
			return "", false
		}
		return b64(raw), true
	case []byte:
		return b64(v), true
	case string:
		return b64([]byte(v)), true
	case map[string]string:
		m := make(map[string]any, len(v))
		for d, k := range v {
			m[d] = k
		}
		return mldsaArg(m)
	case map[string]any:
		text, err := json.Marshal(v)
		if err != nil {
			return "", false
		}
		return b64(text), true
	}
	return "", false
}

// SignPq attaches a post-quantum proof set (a classical Ed25519 proof plus an
// ML-DSA-44 proof) to a pre-built robot credential. Any existing proof is
// replaced.
func SignPq(credential map[string]any, s *signer.Signer) (map[string]any, error) {
	body := make(map[string]any, len(credential))
	for k, v := range credential {
		if k == "proof" {
			continue
		}
		body[k] = v
	}
	return s.AttachHybridProof(body)
}

// IsPq reports whether credential carries a post-quantum proof: a proof set
// (an array) holding an ML-DSA-44 proof. One proof object is never
// post-quantum: the earlier composite proof is refused by every verifier.
func IsPq(credential map[string]any) bool {
	if credential == nil {
		return false
	}
	ok, err := rcallBool("is_pq", map[string]any{"credential": credential})
	return err == nil && ok
}

// VerifyPq verifies a post-quantum robot credential: a proof set whose
// Ed25519 and ML-DSA-44 signatures both validate. One proof object is
// refused, the earlier composite proof included. mldsa44PublicKey is raw
// bytes or a Multikey string.
func VerifyPq(credential map[string]any, ed25519PublicKey ed25519.PublicKey, mldsa44PublicKey any) bool {
	ml, ok := mldsaArg(mldsa44PublicKey)
	if ed25519PublicKey == nil || credential == nil || !ok {
		return false
	}
	res, err := rcallBool("verify_pq", map[string]any{
		"credential": credential, "ed25519Public": b64(ed25519PublicKey), "mldsa44Public": ml,
	})
	return err == nil && res
}

// VerifyRobotCredentialOptions configures VerifyRobotCredential.
// Mldsa44PublicKey is required to verify a post-quantum credential (raw bytes, a
// Multikey string, or a {did: key} map whose issuer entry is used) and must be absent for a classical credential.
// ExpectedType, when not "", must be listed in type. A zero Now uses the host
// clock.
type VerifyRobotCredentialOptions struct {
	Mldsa44PublicKey any
	ExpectedType     string
	Now              time.Time
}

// VerifyRobotCredential verifies a robot credential whether it carries a
// classical or a post-quantum proof, auto-detected from the proof cryptosuite,
// with every proof bound to the issuer (assertionMethod, verificationMethod on
// the issuer DID, the Ed25519 key resolved for the issuer from edKeys) and any
// present window current. A post-quantum credential requires
// opts.Mldsa44PublicKey; supplying one for a classical credential refuses it,
// so a stripped proof set cannot pass as classical.
func VerifyRobotCredential(credential map[string]any, edKeys Keys, opts VerifyRobotCredentialOptions) bool {
	if credential == nil {
		return false
	}
	// The facade takes no expected type yet (see the gaps notes).
	if opts.ExpectedType != "" && !hasType(credential["type"], opts.ExpectedType) {
		return false
	}
	req, ok := singleKey(credential, edKeys, "ed25519Public")
	if !ok {
		return false
	}
	if opts.Mldsa44PublicKey != nil {
		ml, ok := mldsaArg(opts.Mldsa44PublicKey)
		if !ok {
			return false
		}
		req["mldsa44Public"] = ml
	}
	res, err := rcallBool("verify_robot_credential", with(req, "credential", credential, "now", nowArg(opts.Now)))
	return err == nil && res
}

// MigrateToPq re-signs a fielded robot's classical credential under the
// post-quantum proof set, preserving its body. The signer holds the robot's
// current key.
func MigrateToPq(credential map[string]any, s *signer.Signer) (map[string]any, error) {
	return SignPq(credential, s)
}

// The names every Vouch Protocol SDK shares for a robot credential's
// post-quantum signatures. Each calls the first name, so both give the same
// answer. SignRobotPostQuantum always makes two signatures (Ed25519 and
// ML-DSA-44) on a credential you already built.

// SignRobotPostQuantum is SignPq by its shared name.
func SignRobotPostQuantum(credential map[string]any, s *signer.Signer) (map[string]any, error) {
	return SignPq(credential, s)
}

// VerifyRobotPostQuantum is VerifyPq by its shared name.
func VerifyRobotPostQuantum(credential map[string]any, ed25519PublicKey ed25519.PublicKey, mldsa44PublicKey any) bool {
	return VerifyPq(credential, ed25519PublicKey, mldsa44PublicKey)
}

// IsPostQuantum is IsPq by its shared name.
func IsPostQuantum(credential map[string]any) bool {
	return IsPq(credential)
}

// MigrateToPostQuantum is MigrateToPq by its shared name.
func MigrateToPostQuantum(credential map[string]any, s *signer.Signer) (map[string]any, error) {
	return MigrateToPq(credential, s)
}
