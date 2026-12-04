// Heartbeat session lineage: the equivocation proof (Specification §11.10).
//
// Mirrors vouch/lineage.py (the reference) and core/vouch-core/src/lineage.rs.
// An opening (the first heartbeat of a session) names the session it follows
// in its signed body: "predecessor": {"session": "<id>"} or "genesis". Two
// openings with the same subject, signed by the same key, that name the same
// predecessor but carry different session ids prove the key is held twice.
// Two heartbeats of one session never are one. Shared vector:
// test-vectors/heartbeat-equivocation/. The validator's lineage registry and
// the agent's lineage store live in the reference only.

package signer

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/timefmt"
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
	heartbeatMaxMerkleRoot    = 128
	// MaxEquivocationProofsChecked is how many proofs ProofAppliesTo looks at.
	MaxEquivocationProofsChecked = 16
	maxSafeInteger               = 1<<53 - 1
)

// HeartbeatSidecarFields ride beside a heartbeat's signed body.
var HeartbeatSidecarFields = []string{"authorityState", "lineage"}

// PredecessorProblem says why a predecessor value is not well formed, or "".
func PredecessorProblem(value any) string {
	if s, ok := value.(string); ok && s == LineageGenesis {
		return ""
	}
	obj, ok := value.(map[string]any)
	if !ok || len(obj) != 1 {
		return `predecessor must be "genesis" or {"session": "<session id>"}`
	}
	session, has := obj["session"]
	if !has {
		return `predecessor must be "genesis" or {"session": "<session id>"}`
	}
	s, ok := session.(string)
	if !ok || s == "" || utf8.RuneCountInString(s) > HeartbeatMaxSessionLength {
		return fmt.Sprintf("predecessor.session must be a session id of 1 to %d characters", HeartbeatMaxSessionLength)
	}
	return ""
}

// PredecessorKey is a stable text for a well-formed predecessor.
func PredecessorKey(value any) string {
	if s, ok := value.(string); ok && s == LineageGenesis {
		return LineageGenesis
	}
	obj, _ := value.(map[string]any)
	return "session:" + asString(obj["session"])
}

// StripHeartbeatSidecars returns the heartbeat without the fields that ride
// outside its signed body.
func StripHeartbeatSidecars(heartbeat map[string]any) map[string]any {
	out := make(map[string]any, len(heartbeat))
	for k, v := range heartbeat {
		if k != "authorityState" && k != "lineage" {
			out[k] = v
		}
	}
	return out
}

// isSafeUint: a JSON whole number from 0 to 2^53 - 1. A json.Number is read
// from its literal (5.0 and 1e2 are refused, -0 reads as 0); a float64 from a
// plain decode is accepted when whole and in range.
func isSafeUint(v any) bool {
	switch n := v.(type) {
	case json.Number:
		lit := n.String()
		digits := strings.TrimPrefix(lit, "-")
		if digits == "" || (len(digits) > 1 && digits[0] == '0') {
			return false
		}
		for _, c := range digits {
			if c < '0' || c > '9' {
				return false
			}
		}
		if strings.HasPrefix(lit, "-") {
			return digits == "0"
		}
		u, err := strconv.ParseUint(digits, 10, 64)
		return err == nil && u <= maxSafeInteger
	case float64:
		return !math.IsNaN(n) && n == math.Trunc(n) && n >= 0 && n <= maxSafeInteger
	case int:
		return n >= 0 && n <= maxSafeInteger
	case int64:
		return n >= 0 && n <= maxSafeInteger
	default:
		return false
	}
}

func isIDChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_'
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

// IsDIDSyntax: "did:", a lowercase method name, ":", and a method-specific id
// of letters, digits, ".", "-", "_", "%XX" and ":" (not ending in ":").
func IsDIDSyntax(s string) bool {
	rest, ok := strings.CutPrefix(s, "did:")
	if !ok {
		return false
	}
	method, id, ok := strings.Cut(rest, ":")
	if !ok || method == "" {
		return false
	}
	for i := 0; i < len(method); i++ {
		c := method[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	if id == "" || id[len(id)-1] == ':' {
		return false
	}
	for i := 0; i < len(id); {
		switch c := id[i]; {
		case c == ':':
			i++
		case c == '%':
			if i+2 >= len(id) || !isHex(id[i+1]) || !isHex(id[i+2]) {
				return false
			}
			i += 3
		case isIDChar(c):
			i++
		default:
			return false
		}
	}
	return true
}

// IsCanaryValue: "u" and 43 base64url characters in their one canonical
// spelling (32 bytes).
func IsCanaryValue(v any) bool {
	s, ok := v.(string)
	if !ok || len(s) != 44 || s[0] != 'u' {
		return false
	}
	body := s[1:]
	for i := 0; i < len(body); i++ {
		c := body[i]
		if !(isIDChar(c) && c != '.') {
			return false
		}
	}
	raw, err := base64.RawURLEncoding.DecodeString(body)
	return err == nil && len(raw) == 32 && base64.RawURLEncoding.EncodeToString(raw) == body
}

func audienceOK(v any) bool {
	var items []any
	switch a := v.(type) {
	case string:
		items = []any{a}
	case []any:
		items = a
	default:
		return false
	}
	if len(items) < 1 || len(items) > HeartbeatMaxAudience {
		return false
	}
	for _, it := range items {
		s, ok := it.(string)
		if !ok || s == "" || utf8.RuneCountInString(s) > HeartbeatMaxDIDLength {
			return false
		}
	}
	return true
}

func isAuthorityDigest(s string) bool {
	if len(s) != 47 || !strings.HasPrefix(s, "uEi") {
		return false
	}
	for i := 3; i < len(s); i++ {
		if c := s[i]; !(isIDChar(c) && c != '.') {
			return false
		}
	}
	return true
}

// HeartbeatRequestProblem says why a heartbeat request (its signed body,
// sidecars left out) is not well formed, or "": the reference's wire-format
// rules (§11.3), in its order.
func HeartbeatRequestProblem(v any) string {
	d, ok := v.(map[string]any)
	if !ok {
		return "heartbeat request must be a dict"
	}
	if s, _ := d["version"].(string); s != HeartbeatProtocolVersion {
		return "version must be '" + HeartbeatProtocolVersion + "'"
	}
	if s, _ := d["type"].(string); s != HeartbeatRequestType {
		return "type must be '" + HeartbeatRequestType + "'"
	}
	for _, required := range []string{"subject_did", "session_id", "interval_index", "issued_at", "actionMerkleRoot", "canaryCommitment", "behavioralDigest"} {
		if _, has := d[required]; !has {
			return required + " is required"
		}
	}
	for _, f := range []struct {
		name  string
		limit int
	}{{"subject_did", HeartbeatMaxDIDLength}, {"session_id", HeartbeatMaxSessionLength}} {
		s, ok := d[f.name].(string)
		if !ok || s == "" {
			return f.name + " must be a non-empty string"
		}
		if utf8.RuneCountInString(s) > f.limit {
			return fmt.Sprintf("%s is longer than %d characters", f.name, f.limit)
		}
	}
	if !IsDIDSyntax(d["subject_did"].(string)) {
		return "subject_did must be a DID"
	}
	if !isSafeUint(d["interval_index"]) {
		return "interval_index must be a whole number from 0 to 2^53 - 1"
	}
	if e, has := d["authorityEpoch"]; has && !isSafeUint(e) {
		return "authorityEpoch must be a whole number from 0 to 2^53 - 1"
	}
	if root, ok := d["actionMerkleRoot"].(string); !ok || utf8.RuneCountInString(root) > heartbeatMaxMerkleRoot {
		return "actionMerkleRoot must be a multibase string"
	}
	if !IsCanaryValue(d["canaryCommitment"]) {
		return "canaryCommitment must be a canary value"
	}
	if r, has := d["canaryReveal"]; has && !IsCanaryValue(r) {
		return "canaryReveal must be a canary value"
	}
	if earlier, has := d["canaryEarlierReveals"]; has {
		list, ok := earlier.([]any)
		if !ok || len(list) < 1 || len(list) > HeartbeatMaxEarlier {
			return fmt.Sprintf("canaryEarlierReveals must be a list of 1 to %d canary values", HeartbeatMaxEarlier)
		}
		for _, item := range list {
			if !IsCanaryValue(item) {
				return "canaryEarlierReveals item must be a canary value"
			}
		}
	}
	digest, ok := d["behavioralDigest"].(map[string]any)
	if !ok {
		return "behavioralDigest must be an object"
	}
	for _, counter := range []string{"apiCalls", "tokensConsumed"} {
		if c, has := digest[counter]; has && !isSafeUint(c) {
			return "behavioralDigest." + counter + " must be a whole number from 0 to 2^53 - 1"
		}
	}
	if _, isBool := digest["intentDriftScore"].(bool); isBool {
		return "behavioralDigest.intentDriftScore must be a number"
	}
	if a, has := d["audience"]; has && !audienceOK(a) {
		return fmt.Sprintf("audience must be a validator DID or a list of 1 to %d of them", HeartbeatMaxAudience)
	}
	if hashes, has := d["actionLeafHashes"]; has {
		list, ok := hashes.([]any)
		if !ok {
			return "actionLeafHashes must be a list of multibase strings"
		}
		for _, h := range list {
			if _, ok := h.(string); !ok {
				return "actionLeafHashes must be a list of multibase strings"
			}
		}
	}
	if p, has := d["proof"]; has {
		if _, ok := p.(map[string]any); !ok {
			return "proof must be an object"
		}
	}
	if v, has := d["authorityStateDigest"]; has {
		if s, ok := v.(string); !ok || !isAuthorityDigest(s) {
			return "authorityStateDigest must be a multibase SHA-256 digest"
		}
	}
	if p, has := d["predecessor"]; has {
		if problem := PredecessorProblem(p); problem != "" {
			return problem
		}
	}
	issued, _ := d["issued_at"].(string)
	if _, err := timefmt.Parse(issued); err != nil {
		return "issued_at must be an ISO-8601 UTC timestamp"
	}
	return ""
}

// VerifyEquivocationProof checks an equivocation proof against the agent's
// Ed25519 public key. It holds when both heartbeats are well-formed heartbeats
// of agent, both are signed by publicKey for assertionMethod (a verification
// method of the agent's DID), both are openings naming the same predecessor,
// and their session ids differ.
//
// It returns (true, "equivocation_proven") or (false, reason), the reasons
// being the reference's, in its order: proof_malformed:type,
// proof_malformed:agent, proof_malformed:two heartbeats are needed,
// proof_key_unusable, then per heartbeat proof_malformed:heartbeat,
// proof_subject_mismatch, proof_signature_invalid, proof_not_an_opening, then
// proof_predecessors_differ, proof_same_session and proof_genesis_openings (two
// openings that both name "genesis" are what an honest agent sends when it
// starts again without its lineage file).
func VerifyEquivocationProof(proof any, publicKey ed25519.PublicKey) (bool, string) {
	p, ok := proof.(map[string]any)
	if t, _ := p["type"].(string); !ok || t != EquivocationType {
		return false, "proof_malformed:type"
	}
	agent, _ := p["agent"].(string)
	if agent == "" {
		return false, "proof_malformed:agent"
	}
	beats, ok := p["heartbeats"].([]any)
	if !ok || len(beats) != 2 {
		return false, "proof_malformed:two heartbeats are needed"
	}
	if CheckEd25519PublicKey(publicKey) != nil {
		return false, "proof_key_unusable"
	}
	var preds, sessions [2]string
	for i, b := range beats {
		beat, ok := b.(map[string]any)
		if !ok {
			return false, "proof_malformed:heartbeat"
		}
		signed := StripHeartbeatSidecars(beat)
		if HeartbeatRequestProblem(signed) != "" {
			return false, "proof_malformed:heartbeat"
		}
		if signed["subject_did"] != agent {
			return false, "proof_subject_mismatch"
		}
		sig, _ := signed["proof"].(map[string]any)
		method, _ := sig["verificationMethod"].(string)
		purpose, _ := sig["proofPurpose"].(string)
		if sig == nil || method == "" || strings.SplitN(method, "#", 2)[0] != agent || purpose != "assertionMethod" {
			return false, "proof_signature_invalid"
		}
		if valid, err := VerifyDataIntegrityProof(signed, publicKey); err != nil || !valid {
			return false, "proof_signature_invalid"
		}
		pred, has := signed["predecessor"]
		if !has {
			return false, "proof_not_an_opening"
		}
		preds[i] = PredecessorKey(pred)
		sessions[i] = signed["session_id"].(string)
	}
	if preds[0] != preds[1] {
		return false, "proof_predecessors_differ"
	}
	if sessions[0] == sessions[1] {
		return false, "proof_same_session"
	}
	if preds[0] == LineageGenesis {
		return false, "proof_genesis_openings"
	}
	return true, EquivocationProven
}

// EquivocationKeyFromText reads an agent key given as text: a did:key DID or
// the raw 32-byte Ed25519 key in base64. Nil when it is neither.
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
	checked := 0
	for _, proof := range proofs {
		p, ok := proof.(map[string]any)
		if !ok || p["agent"] != did {
			continue
		}
		if checked >= MaxEquivocationProofsChecked {
			break
		}
		checked++
		if valid, _ := VerifyEquivocationProof(p, publicKey); valid {
			return proof
		}
	}
	return nil
}
