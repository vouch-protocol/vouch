// Heartbeat session lineage: the equivocation proof (Specification §11.10).
//
// The rules run in the Rust core (vouch_core::lineage, through
// internal/core), the same code every SDK calls. An opening (the first
// heartbeat of a session) names the session it follows in its signed body:
// "predecessor": {"session": "<id>"} or "genesis". Two openings with the
// same subject, signed by the same key, that name the same predecessor but
// carry different session ids prove the key is held twice. Two heartbeats of
// one session never are one. Shared vector:
// test-vectors/heartbeat-equivocation/.

package signer

import (
	"crypto/ed25519"
	"encoding/base64"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
)

const (
	LineageGenesis            = "genesis"
	EquivocationType          = "VouchHeartbeatEquivocation"
	EquivocationProven        = "equivocation_proven"
	HeartbeatProtocolVersion  = "1.0"
	HeartbeatRequestType      = "heartbeat_request"
	HeartbeatMaxDIDLength     = 1024
	HeartbeatMaxSessionLength = 256
	HeartbeatMaxAudience      = 16
	HeartbeatMaxEarlier       = 16
	// MaxEquivocationProofsChecked is how many proofs ProofAppliesTo looks at.
	MaxEquivocationProofsChecked = 16
)

// HeartbeatSidecarFields ride beside a heartbeat's signed body.
var HeartbeatSidecarFields = []string{"authorityState", "lineage"}

// lineageRule runs one lineage rule in the core and decodes its value into
// out. A value with no JSON form reads as malformed (ok false).
func lineageRule(request map[string]any, out any) bool {
	if core.CheckExactJSON(request) != nil {
		return false
	}
	answer, err := core.LineageRules(request)
	if err != nil {
		return false
	}
	var wrapped struct {
		OK any `json:"ok"`
	}
	if err := core.IntoNumbers(answer, &wrapped); err != nil {
		return false
	}
	b, err := core.Marshal(wrapped.OK)
	if err != nil {
		return false
	}
	return core.IntoNumbers(b, out) == nil
}

// PredecessorProblem says why a predecessor value is not well formed, or "".
func PredecessorProblem(value any) string {
	var problem *string
	if !lineageRule(map[string]any{"fn": "predecessorProblem", "value": value}, &problem) {
		return `predecessor must be "genesis" or {"session": "<session id>"}`
	}
	if problem == nil {
		return ""
	}
	return *problem
}

// PredecessorKey is a stable text for a well-formed predecessor: "genesis" or
// "session:<id>".
func PredecessorKey(value any) string {
	var key string
	lineageRule(map[string]any{"fn": "predecessorKey", "value": value}, &key)
	return key
}

// StripHeartbeatSidecars returns the heartbeat without the fields that ride
// beside its signed body.
func StripHeartbeatSidecars(heartbeat map[string]any) map[string]any {
	out := make(map[string]any, len(heartbeat))
	for k, v := range heartbeat {
		if k != "authorityState" && k != "lineage" {
			out[k] = v
		}
	}
	return out
}

// IsDIDSyntax: "did:", a lowercase method name, ":", and a method-specific id
// of letters, digits, ".", "-", "_", "%XX" and ":" (not ending in ":").
func IsDIDSyntax(s string) bool {
	var ok bool
	return lineageRule(map[string]any{"fn": "isDidSyntax", "value": s}, &ok) && ok
}

// IsCanaryValue: "u" and 43 base64url characters in their one canonical
// form (a 32-byte value, the unused bits zero).
func IsCanaryValue(v any) bool {
	var ok bool
	return lineageRule(map[string]any{"fn": "isCanaryValue", "value": v}, &ok) && ok
}

// HeartbeatRequestProblem says why a heartbeat request (its signed body, the
// sidecar fields removed) is not well formed, or "".
func HeartbeatRequestProblem(v any) string {
	var problem *string
	if !lineageRule(map[string]any{"fn": "heartbeatRequestProblem", "value": v}, &problem) {
		return "heartbeat request must be a JSON object"
	}
	if problem == nil {
		return ""
	}
	return *problem
}

// VerifyEquivocationProof checks an equivocation proof against the agent's
// Ed25519 public key. It holds when both heartbeats are well-formed heartbeats
// of the agent, each signed by the key, both openings that name the same
// predecessor (not "genesis") with different session ids.
//
// It returns (true, "equivocation_proven") or (false, reason), the reasons
// shared with every language binding.
//
// Each heartbeat has two signatures, and this public check asks for both:
// checking, when given, names the agent's ML-DSA key (MLDSAPublicKey), or
// RequirePostQuantum: Bool(false) checks the Ed25519 signatures alone, for
// heartbeats made with 5.0.0 or older (new in 5.1.0).
func VerifyEquivocationProof(proof any, publicKey ed25519.PublicKey, checking ...RecordChecking) (bool, string) {
	var verdict struct {
		Valid  bool   `json:"valid"`
		Reason string `json:"reason"`
	}
	request := map[string]any{
		"fn":        "verifyEquivocationProof",
		"proof":     proof,
		"publicKey": base64.StdEncoding.EncodeToString(publicKey),
	}
	given(checking).members(request)
	if !lineageRule(request, &verdict) {
		return false, "proof_malformed:type"
	}
	return verdict.Valid, verdict.Reason
}

// EquivocationKeyFromText reads an agent key given as text: a did:key DID or
// the raw 32-byte Ed25519 key in base64. nil when it is neither.
func EquivocationKeyFromText(key string) ed25519.PublicKey {
	if IsDIDKey(key) {
		k, err := Ed25519FromDIDKey(key)
		if err != nil {
			return nil
		}
		return k
	}
	raw, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil
	}
	return ed25519.PublicKey(raw)
}

// ProofAppliesTo returns the first of proofs that holds for did under
// publicKey, or nil. Proofs for other DIDs are skipped first; at most
// MaxEquivocationProofsChecked proofs that name did are checked, wherever they
// sit in the list. A verifier that holds such a proof for a caller, or for a
// DID in its delegation chain, refuses the call (agent_equivocated).
func ProofAppliesTo(proofs []any, did string, publicKey ed25519.PublicKey) any {
	if proofs == nil {
		proofs = []any{}
	}
	var index int
	if !lineageRule(map[string]any{
		"fn":        "proofAppliesTo",
		"proofs":    proofs,
		"did":       did,
		"publicKey": base64.StdEncoding.EncodeToString(publicKey),
	}, &index) || index < 0 || index >= len(proofs) {
		return nil
	}
	return proofs[index]
}
