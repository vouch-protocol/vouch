// Reasoned Action Proofs: bind an agent's justification to the action it takes.
//
// A pure-Go port of core/vouch-core/src/reasoning.rs (and the Python reference
// vouch/reasoning.py). Before executing, an agent states a structured
// justification: an intent plus a set of evidence anchors, each a claim tied to a
// real artifact by that artifact's hash. The justification is committed by digest,
// optionally deposited with a neutral escrow that timestamps it, and the executed
// action credential carries the commitment. The digest algorithm and every stable
// reason string match the core byte for byte, so a seal built in one language
// verifies in another. Everything here is an ordinary eddsa-jcs-2022 Verifiable
// Credential, built on the package's existing JCS and Data Integrity primitives.
package signer

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// VCContextV2 and VouchContextV1 are declared in vc.go and reused here.
	ReasonedActionType = "ReasonedActionCredential"
	EscrowReceiptType  = "JustificationEscrowReceipt"

	JustificationAlgorithm = "sha-256-jcs"
)

// Structured verification reasons (stable strings, mirrored by every SDK).
const (
	ReasonInvalidProof                = "invalid_proof"
	ReasonNotReasonedAction           = "not_reasoned_action"
	ReasonMissingCommitment           = "missing_commitment"
	ReasonMissingEscrow               = "missing_escrow"
	ReasonEscrowInvalid               = "escrow_receipt_invalid"
	ReasonEscrowDigestMismatch        = "escrow_digest_mismatch"
	ReasonEscrowAfterExecution        = "escrow_after_execution"
	ReasonJustificationDigestMismatch = "justification_digest_mismatch"
	ReasonEvidenceUnresolved          = "evidence_unresolved"
	ReasonEvidenceHashMismatch        = "evidence_hash_mismatch"
	ReasonUnanchoredClaim             = "unanchored_claim"
	ReasonEscrowAgentMismatch         = "escrow_agent_mismatch"
	ReasonSealAfterDeposit            = "seal_after_deposit"
	ReasonSealAfterExecution          = "seal_after_execution"
	ReasonSealInFuture                = "seal_in_future"
	ReasonMalformedTime               = "malformed_time"
)

// mb64 is multibase base64url-no-pad, matching the Python "_mb64" helper.
func mb64(b []byte) string {
	return "u" + base64.RawURLEncoding.EncodeToString(b)
}

// artifactBytes returns the canonical bytes of an evidence artifact. A string is
// hashed as its UTF-8 bytes; a JSON object (map) is JCS-canonicalized.
func artifactBytes(artifact any) ([]byte, error) {
	switch v := artifact.(type) {
	case string:
		return []byte(v), nil
	case []byte:
		return v, nil
	case map[string]any:
		return Canonicalize(v)
	default:
		return nil, errors.New("evidence artifact must be a JSON object, string, or bytes")
	}
}

// ArtifactDigest returns the multibase SHA-256 of an evidence artifact.
func ArtifactDigest(artifact any) (string, error) {
	b, err := artifactBytes(artifact)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return mb64(sum[:]), nil
}

// EvidenceAnchor builds one evidence anchor: a claim tied to a verifiable
// artifact. Supply evidence (its hash is computed) OR a precomputed evidenceHash.
func EvidenceAnchor(claim, ref string, evidence any, evidenceHash, anchorType string) (map[string]any, error) {
	if claim == "" || ref == "" {
		return nil, errors.New("an evidence anchor needs a claim and a ref")
	}
	hash := evidenceHash
	if hash == "" {
		if evidence == nil {
			return nil, errors.New("supply evidence or evidenceHash for the anchor")
		}
		var err error
		if hash, err = ArtifactDigest(evidence); err != nil {
			return nil, err
		}
	}
	return map[string]any{
		"type":         anchorType,
		"claim":        claim,
		"ref":          ref,
		"evidenceHash": hash,
	}, nil
}

// BuildJustification assembles a justification: the intent plus its evidence
// anchors. intent must carry at least action and target; at least one anchor is
// required. Pass a non-nil commitmentLevel to record an impact level (0..4).
func BuildJustification(intent map[string]any, anchors []map[string]any, commitmentLevel *int) (map[string]any, error) {
	if !hasActionTarget(intent) {
		return nil, errors.New("intent must be an object with at least action and target")
	}
	if len(anchors) == 0 {
		return nil, errors.New("a justification needs at least one evidence anchor")
	}
	anchorList := make([]any, len(anchors))
	for i, a := range anchors {
		anchorList[i] = a
	}
	just := map[string]any{
		"intent":          intent,
		"evidenceAnchors": anchorList,
	}
	if commitmentLevel != nil {
		just["commitmentLevel"] = *commitmentLevel
	}
	return just, nil
}

// JustificationDigest returns the multibase SHA-256 over the JCS-canonical
// justification.
func JustificationDigest(justification map[string]any) (string, error) {
	canonical, err := Canonicalize(justification)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return mb64(sum[:]), nil
}

// BuildEscrowReceipt issues a signed JustificationEscrowReceipt fixing a
// commitment in time. The escrow sees only the digest, never the plaintext.
func BuildEscrowReceipt(escrowKey ed25519.PrivateKey, escrowDID, escrowVerificationMethod, agentDID, committedDigest, depositedAt, credentialID string) (map[string]any, error) {
	receipt := map[string]any{
		"@context":  []any{VCContextV2, VouchContextV1},
		"type":      []any{"VerifiableCredential", EscrowReceiptType},
		"id":        credentialID,
		"issuer":    escrowDID,
		"validFrom": depositedAt,
		"credentialSubject": map[string]any{
			"agent":           agentDID,
			"committedDigest": committedDigest,
			"depositedAt":     depositedAt,
		},
	}
	if err := attachProof(receipt, escrowKey, escrowVerificationMethod, depositedAt); err != nil {
		return nil, err
	}
	return receipt, nil
}

// VerifyEscrowReceipt verifies an escrow receipt's proof and structure. Returns
// (ok, subject). The proof must use proofPurpose assertionMethod with a key of
// the receipt issuer's DID and verify under escrowPublicKey. The subject must
// name the agent and carry the committedDigest and a depositedAt in the strict
// protocol time grammar. A proof that carries an @context is refused: an escrow
// never writes one, and with one the same signed receipt would have a second
// form with different bytes.
func VerifyEscrowReceipt(receipt map[string]any, escrowPublicKey ed25519.PublicKey) (bool, map[string]any) {
	if receipt == nil || !typeContains(receipt, EscrowReceiptType) {
		return false, nil
	}
	if proofCarriesContext(receipt["proof"]) {
		return false, nil
	}
	if escrowPublicKey == nil {
		return false, nil
	}
	if !proofBoundToIssuer(receipt) {
		return false, nil
	}
	ok, err := VerifyDataIntegrityProof(receipt, escrowPublicKey)
	if err != nil || !ok {
		return false, nil
	}
	subject, _ := receipt["credentialSubject"].(map[string]any)
	if subject == nil {
		return false, nil
	}
	if str(subject["committedDigest"]) == "" {
		return false, nil
	}
	if _, isString := subject["agent"].(string); !isString {
		return false, nil
	}
	if _, err := parseISO8601Any(subject["depositedAt"]); err != nil {
		return false, nil
	}
	return true, subject
}

// proofCarriesContext reports whether a proof, or any proof in a list of
// proofs, is an object with an @context member.
func proofCarriesContext(proofs any) bool {
	items, isList := proofs.([]any)
	if !isList {
		items = []any{proofs}
	}
	for _, item := range items {
		if proof, ok := item.(map[string]any); ok {
			if _, has := proof["@context"]; has {
				return true
			}
		}
	}
	return false
}

// proofBoundToIssuer reports whether the credential's single proof uses
// proofPurpose assertionMethod and a verification method of the issuer's DID.
func proofBoundToIssuer(credential map[string]any) bool {
	proof, ok := credential["proof"].(map[string]any)
	if !ok {
		return false
	}
	issuer := reasoningIssuer(credential["issuer"])
	if issuer == "" || proof["proofPurpose"] != "assertionMethod" {
		return false
	}
	vm, _ := proof["verificationMethod"].(string)
	return vm != "" && strings.SplitN(vm, "#", 2)[0] == issuer
}

// reasoningIssuer is the issuer DID as the reasoning checks read it: a
// non-empty string, or the id of an issuer object.
func reasoningIssuer(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case map[string]any:
		return str(t["id"])
	}
	return ""
}

// SignReasonedActionOptions configures SignReasonedAction.
type SignReasonedActionOptions struct {
	// IncludeReasoning publishes the evidence anchors in the credential. When
	// false, only the digest is published (private reasoning).
	IncludeReasoning bool
	// EscrowReceipt, if set, is attached as proof the commitment was fixed before
	// this action.
	EscrowReceipt map[string]any
	// SealedAt, if set, records the moment the intent was sealed, read by the
	// intent recheck. When escrow is used it SHOULD equal the receipt depositedAt.
	SealedAt string
}

// SignReasonedAction issues a ReasonedActionCredential: the action bound to its
// justification. validFrom is the execution time and the proof created time.
func SignReasonedAction(key ed25519.PrivateKey, issuerDID, verificationMethod string, intent, justification map[string]any, validFrom, credentialID string, opts SignReasonedActionOptions) (map[string]any, error) {
	if !hasActionTarget(intent) {
		return nil, errors.New("intent must be an object with at least action and target")
	}
	digest, err := JustificationDigest(justification)
	if err != nil {
		return nil, err
	}

	jblock := map[string]any{
		"commitment": map[string]any{"algorithm": JustificationAlgorithm, "digest": digest},
	}
	if opts.SealedAt != "" {
		jblock["sealedAt"] = opts.SealedAt
	}
	if lvl, ok := justification["commitmentLevel"]; ok {
		jblock["commitmentLevel"] = lvl
	}
	if opts.EscrowReceipt != nil {
		jblock["escrowReceipt"] = opts.EscrowReceipt
	}
	if opts.IncludeReasoning {
		if anchors, ok := justification["evidenceAnchors"]; ok {
			jblock["evidenceAnchors"] = anchors
		} else {
			jblock["evidenceAnchors"] = []any{}
		}
	}

	credential := map[string]any{
		"@context":  []any{VCContextV2, VouchContextV1},
		"type":      []any{"VerifiableCredential", ReasonedActionType},
		"id":        credentialID,
		"issuer":    issuerDID,
		"validFrom": validFrom,
		"credentialSubject": map[string]any{
			"intent":        intent,
			"justification": jblock,
		},
	}
	if err := attachProof(credential, key, verificationMethod, validFrom); err != nil {
		return nil, err
	}
	return credential, nil
}

// CheckReasonedAction verifies a reasoned-action credential at the current
// time with a 30-second clock skew. See CheckReasonedActionAt.
func CheckReasonedAction(credential map[string]any, publicKey, escrowPublicKey ed25519.PublicKey, requireEscrow bool) string {
	reason, err := CheckReasonedActionAt(credential, publicKey, escrowPublicKey, requireEscrow, "", 30)
	if err != nil {
		return ReasonMalformedTime
	}
	return reason
}

// CheckReasonedActionAt verifies a reasoned-action credential and returns ""
// on success or a stable reason string. nowISO is the verifier's time ("" for
// the current time) and clockSkewSeconds 0..120; a bad value is a caller error.
// The checks run in this order:
//
//  1. The type, and the agent's proof (assertionMethod, a key of the issuer's
//     DID, valid under publicKey) -> invalid_proof.
//  2. A commitment digest -> missing_commitment. validFrom and any sealedAt
//     follow the strict time grammar -> malformed_time.
//  3. sealedAt, when present, is no later than validFrom
//     (seal_after_execution) and no later than now + skew (seal_in_future).
//  4. With an escrow receipt: the receipt verifies under escrowPublicKey
//     (escrow_receipt_invalid), names this credential's issuer as its agent
//     (escrow_agent_mismatch) and its commitment (escrow_digest_mismatch);
//     sealedAt <= depositedAt (seal_after_deposit), depositedAt <= validFrom
//     (escrow_after_execution), and depositedAt no later than now + skew
//     (seal_in_future).
//
// requireEscrow rejects an action with no receipt (missing_escrow). Evidence
// anchors are not resolved here (VerifyJustification does that).
func CheckReasonedActionAt(
	credential map[string]any,
	publicKey, escrowPublicKey ed25519.PublicKey,
	requireEscrow bool,
	nowISO string,
	clockSkewSeconds int64,
) (string, error) {
	now, skew, err := reasoningClock(nowISO, clockSkewSeconds)
	if err != nil {
		return "", err
	}
	if credential == nil || !typeContains(credential, ReasonedActionType) {
		return ReasonNotReasonedAction, nil
	}
	if publicKey == nil || !proofBoundToIssuer(credential) {
		return ReasonInvalidProof, nil
	}
	ok, err := VerifyDataIntegrityProof(credential, publicKey)
	if err != nil || !ok {
		return ReasonInvalidProof, nil
	}

	jblock := justificationBlock(credential)
	commitment, _ := jblock["commitment"].(map[string]any)
	digest := str(commitment["digest"])
	if digest == "" {
		return ReasonMissingCommitment, nil
	}

	executed, err := parseISO8601Any(credential["validFrom"])
	if err != nil {
		return ReasonMalformedTime, nil
	}
	sealed, hasSeal, err := optionalSealedAt(jblock)
	if err != nil {
		return ReasonMalformedTime, nil
	}
	if hasSeal {
		if sealed.After(executed) {
			return ReasonSealAfterExecution, nil
		}
		if sealed.After(now.Add(skew)) {
			return ReasonSealInFuture, nil
		}
	}

	rawReceipt, hasReceipt := jblock["escrowReceipt"]
	if !hasReceipt {
		if requireEscrow {
			return ReasonMissingEscrow, nil
		}
		return "", nil
	}
	// A present escrowReceipt, null included, must be a valid receipt (D29).
	receipt, _ := rawReceipt.(map[string]any)
	ok, rsubject := VerifyEscrowReceipt(receipt, escrowPublicKey)
	if !ok {
		return ReasonEscrowInvalid, nil
	}
	if str(rsubject["agent"]) != reasoningIssuer(credential["issuer"]) || reasoningIssuer(credential["issuer"]) == "" {
		return ReasonEscrowAgentMismatch, nil
	}
	if str(rsubject["committedDigest"]) != digest {
		return ReasonEscrowDigestMismatch, nil
	}
	deposited, err := parseISO8601Any(rsubject["depositedAt"])
	if err != nil {
		return ReasonEscrowInvalid, nil
	}
	if hasSeal && sealed.After(deposited) {
		return ReasonSealAfterDeposit, nil
	}
	if deposited.After(executed) {
		return ReasonEscrowAfterExecution, nil
	}
	if deposited.After(now.Add(skew)) {
		return ReasonSealInFuture, nil
	}
	return "", nil
}

// VerifyReasonedAction is a convenience wrapper over CheckReasonedAction
// returning (ok, credentialSubject).
func VerifyReasonedAction(credential map[string]any, publicKey, escrowPublicKey ed25519.PublicKey, requireEscrow bool) (bool, map[string]any) {
	if CheckReasonedAction(credential, publicKey, escrowPublicKey, requireEscrow) != "" {
		return false, nil
	}
	subject, _ := credential["credentialSubject"].(map[string]any)
	return true, subject
}

// reasoningClock resolves the verifier's now and skew.
func reasoningClock(nowISO string, clockSkewSeconds int64) (time.Time, time.Duration, error) {
	if err := CheckClockSkew(clockSkewSeconds); err != nil {
		return time.Time{}, 0, err
	}
	now := time.Now().UTC()
	if nowISO != "" {
		parsed, err := parseISO8601(nowISO)
		if err != nil {
			return time.Time{}, 0, fmt.Errorf("now: %w", err)
		}
		now = parsed
	}
	return now, time.Duration(clockSkewSeconds) * time.Second, nil
}

// optionalSealedAt reads the justification's sealedAt when the key is present.
func optionalSealedAt(jblock map[string]any) (time.Time, bool, error) {
	raw, present := jblock["sealedAt"]
	if !present {
		return time.Time{}, false, nil
	}
	t, err := parseISO8601Any(raw)
	return t, true, err
}

// VerifyJustification checks a revealed justification against a verified
// credential's commitment: the justification must recompute to the committed
// digest, and every anchor must resolve (via resolver) to an artifact whose hash
// matches. resolver returns the artifact for a ref, or nil if unresolved. Returns
// "" on success, else a stable reason string.
func VerifyJustification(presentedJustification, credentialSubject map[string]any, resolver func(ref string) any) string {
	jblock, _ := credentialSubject["justification"].(map[string]any)
	commitment, _ := jblock["commitment"].(map[string]any)
	committed := str(commitment["digest"])
	if committed == "" {
		return ReasonMissingCommitment
	}
	digest, err := JustificationDigest(presentedJustification)
	if err != nil || digest != committed {
		return ReasonJustificationDigestMismatch
	}
	anchors, _ := presentedJustification["evidenceAnchors"].([]any)
	if len(anchors) == 0 {
		return ReasonUnanchoredClaim
	}
	for _, raw := range anchors {
		anchor, _ := raw.(map[string]any)
		ref := str(anchor["ref"])
		var artifact any
		if ref != "" {
			artifact = resolver(ref)
		}
		if artifact == nil {
			return ReasonEvidenceUnresolved
		}
		actual, err := ArtifactDigest(artifact)
		if err != nil || actual != str(anchor["evidenceHash"]) {
			return ReasonEvidenceHashMismatch
		}
	}
	return ""
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

func attachProof(credential map[string]any, key ed25519.PrivateKey, verificationMethod, created string) error {
	t, err := parseISO(created)
	if err != nil {
		return err
	}
	proof, err := BuildDataIntegrityProof(credential, BuildProofOptions{
		PrivateKey:         key,
		VerificationMethod: verificationMethod,
		Created:            t,
	})
	if err != nil {
		return err
	}
	credential["proof"] = proofToMap(proof)
	return nil
}

func hasActionTarget(intent map[string]any) bool {
	return intent != nil && str(intent["action"]) != "" && str(intent["target"]) != ""
}

func justificationBlock(credential map[string]any) map[string]any {
	subject, _ := credential["credentialSubject"].(map[string]any)
	jblock, _ := subject["justification"].(map[string]any)
	return jblock
}

func typeContains(credential map[string]any, want string) bool {
	switch t := credential["type"].(type) {
	case string:
		return t == want
	case []any:
		for _, v := range t {
			if s, ok := v.(string); ok && s == want {
				return true
			}
		}
	}
	return false
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

// parseISO parses a protocol time with the strict shared grammar.
func parseISO(s string) (time.Time, error) {
	t, err := parseISO8601(s)
	if err != nil {
		return time.Time{}, fmt.Errorf("malformed timestamp: %q", truncateText(s))
	}
	return t, nil
}

func truncateText(s string) string {
	if len(s) > 64 {
		return s[:64]
	}
	return s
}

func isoEpoch(s string) (int64, error) {
	t, err := parseISO(s)
	if err != nil {
		return 0, err
	}
	return t.Unix(), nil
}
