// Reasoned Action Proofs: bind an agent's justification to the action it takes.
//
// Before executing, an agent states a structured justification: an intent
// plus a set of evidence anchors, each a claim tied to a real artifact by that
// artifact's hash. The justification is committed by digest, optionally
// deposited with a neutral escrow that timestamps it, and the executed action
// credential carries the commitment. Everything here is an ordinary
// Verifiable Credential. By default it carries two separate proofs, Ed25519
// (eddsa-jcs-2022) and ML-DSA (mldsa44-jcs-2024), and every check requires
// both.
//
// The rules (digests, anchors, the escrow receipt, the reasoned-action
// credential and its checks) run in the Rust core (vouch_reasoning_rules),
// the code every Vouch Protocol SDK calls, so a seal built in one language
// verifies in another. Go keeps the keys (a seed is spliced into the request
// and wiped after the call) and the resolver callbacks.
package signer

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"time"

	"github.com/cloudflare/circl/sign"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/pqdefault"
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
	// The justification names another action than the one it is given for.
	ReasonJustificationIntentMismatch = "justification_intent_mismatch"
)

// reasoningRules runs one reasoned-action rule of the core and decodes its
// answer (numbers as json.Number). A seed, an escrow seed or an ML-DSA secret
// key goes in secrets.
func reasoningRules(request map[string]any, secrets map[string][]byte) (any, error) {
	if err := core.CheckExactJSON(request); err != nil {
		return nil, err
	}
	out, err := core.ReasoningRules(request, secrets)
	if err != nil {
		return nil, coreError(err)
	}
	var answer any
	if err := core.IntoNumbers(out, &answer); err != nil {
		return nil, err
	}
	return answer, nil
}

// reasoningObject runs a rule whose answer is a JSON object.
func reasoningObject(request map[string]any, secrets map[string][]byte) (map[string]any, error) {
	answer, err := reasoningRules(request, secrets)
	if err != nil {
		return nil, err
	}
	m, ok := answer.(map[string]any)
	if !ok {
		return nil, errors.New("the core answered no object")
	}
	return m, nil
}

func ArtifactDigest(artifact any) (string, error) {
	request := map[string]any{"fn": "artifactDigest"}
	switch v := artifact.(type) {
	case string, map[string]any:
		request["artifact"] = v
	case []byte:
		request["artifactBytes"] = b64std(v)
	default:
		return "", errors.New("evidence artifact must be a JSON object, string, or bytes")
	}
	answer, err := reasoningObject(request, nil)
	if err != nil {
		return "", err
	}
	return str(answer["digest"]), nil
}

func EvidenceAnchor(claim, ref string, evidence any, evidenceHash, anchorType string) (map[string]any, error) {
	if claim == "" || ref == "" {
		return nil, errors.New("an evidence anchor needs a claim and a ref")
	}
	if evidenceHash == "" {
		if evidence == nil {
			return nil, errors.New("supply evidence or evidenceHash for the anchor")
		}
		var err error
		if evidenceHash, err = ArtifactDigest(evidence); err != nil {
			return nil, err
		}
	}
	return reasoningObject(map[string]any{
		"fn": "evidenceAnchor", "claim": claim, "reference": ref,
		"evidenceHash": evidenceHash, "anchorType": anchorType,
	}, nil)
}

func BuildJustification(intent map[string]any, anchors []map[string]any, commitmentLevel *int) (map[string]any, error) {
	request := map[string]any{"fn": "buildJustification", "intent": intent, "anchors": anchors}
	if intent == nil {
		request["intent"] = map[string]any{}
	}
	if anchors == nil {
		request["anchors"] = []any{}
	}
	if commitmentLevel != nil {
		request["commitmentLevel"] = *commitmentLevel
	}
	return reasoningObject(request, nil)
}

func JustificationDigest(justification map[string]any) (string, error) {
	answer, err := reasoningObject(map[string]any{"fn": "justificationDigest", "justification": justification}, nil)
	if err != nil {
		return "", err
	}
	return str(answer["digest"]), nil
}

// RecordSignOptions says how an escrow receipt or a reseal is signed.
type RecordSignOptions struct {
	// MLDSAKey is the signer's ML-DSA private key, for the post-quantum proof.
	// Its public half is worked out from it.
	MLDSAKey sign.PrivateKey
	// PostQuantum says whether the record carries the post-quantum proof too.
	// nil, the default, means yes: the Ed25519 proof plus the ML-DSA proof, so
	// MLDSAKey is needed. Bool(false) signs with the Ed25519 key alone.
	PostQuantum *bool
}

// RecordCheckOptions says which post-quantum proofs a check asks for.
type RecordCheckOptions struct {
	// MLDSAKey is the agent's ML-DSA public key.
	MLDSAKey sign.PublicKey
	// EscrowMLDSAKey is the escrow's ML-DSA public key.
	EscrowMLDSAKey sign.PublicKey
	// RequirePostQuantum says whether a record must carry a post-quantum proof
	// too. nil, the default, means yes: a record with the Ed25519 proof alone
	// is refused. A key given here always requires its proof, even with
	// Bool(false).
	RequirePostQuantum *bool
}

// addSigner writes the signer's post-quantum members into a signing request.
func addSigner(request map[string]any, secrets map[string][]byte, opts RecordSignOptions) error {
	if !pqdefault.Resolve(opts.PostQuantum) {
		request["postQuantum"] = false
		return nil
	}
	request["postQuantum"] = true
	if isNilValue(opts.MLDSAKey) {
		return nil // the core refuses, and says the signer holds no post-quantum key
	}
	public := mldsaPublicBytes(mldsaPublicOf(opts.MLDSAKey))
	secret, err := opts.MLDSAKey.MarshalBinary()
	if public == nil || err != nil {
		return errNotMLDSASecret
	}
	request["mldsaPublicKey"] = b64std(public)
	secrets["mldsaSecretKey"] = secret
	return nil
}

// addKey writes an ML-DSA public key into a checking request. A key that
// cannot be written goes over as one the core refuses, so it never drops the
// requirement.
func addKey(request map[string]any, name string, key sign.PublicKey) {
	if isNilValue(key) {
		return
	}
	text := mldsaText(key)
	if text == "" {
		text = unusablePostQuantumKey
	}
	request[name] = text
}

// BuildEscrowReceipt signs an escrow's receipt for a committed digest, with
// the Ed25519 and ML-DSA proofs unless opts.PostQuantum is Bool(false).
func BuildEscrowReceipt(escrowKey ed25519.PrivateKey, escrowDID, escrowVerificationMethod, agentDID, committedDigest, depositedAt, credentialID string, opts RecordSignOptions) (map[string]any, error) {
	if len(escrowKey) != ed25519.PrivateKeySize {
		return nil, errors.New("the escrow key is not an Ed25519 private key")
	}
	request := map[string]any{
		"fn": "buildEscrowReceipt", "escrowDid": escrowDID,
		"escrowVerificationMethod": escrowVerificationMethod, "agentDid": agentDID,
		"committedDigest": committedDigest, "depositedAt": depositedAt, "credentialId": credentialID,
	}
	secrets := map[string][]byte{"escrowSeed": escrowKey.Seed()}
	if err := addSigner(request, secrets, opts); err != nil {
		return nil, err
	}
	defer clear(secrets["mldsaSecretKey"])
	return reasoningObject(request, secrets)
}

// VerifyEscrowReceipt checks a receipt under the escrow's keys (of opts, only
// EscrowMLDSAKey and RequirePostQuantum apply).
func VerifyEscrowReceipt(receipt map[string]any, escrowPublicKey ed25519.PublicKey, opts RecordCheckOptions) (bool, map[string]any) {
	if receipt == nil || escrowPublicKey == nil {
		return false, nil
	}
	request := map[string]any{
		"fn": "verifyEscrowReceipt", "receipt": receipt,
		"escrowPublicKey":    b64std(escrowPublicKey),
		"requirePostQuantum": pqdefault.Resolve(opts.RequirePostQuantum),
	}
	addKey(request, "escrowMldsaPublicKey", opts.EscrowMLDSAKey)
	answer, err := reasoningObject(request, nil)
	if err != nil || answer["valid"] != true {
		return false, nil
	}
	subject, _ := answer["subject"].(map[string]any)
	return subject != nil, subject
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
	// MLDSAKey is the agent's ML-DSA private key, for the post-quantum proof.
	MLDSAKey sign.PrivateKey
	// PostQuantum is as in RecordSignOptions: the credential carries both
	// proofs unless it is Bool(false).
	PostQuantum *bool
}

// SignReasonedAction issues a ReasonedActionCredential: the action bound to
// its justification. The justification's "intent" must be intent; a
// justification for another action gives an error that starts with
// ReasonJustificationIntentMismatch.
func SignReasonedAction(key ed25519.PrivateKey, issuerDID, verificationMethod string, intent, justification map[string]any, validFrom, credentialID string, opts SignReasonedActionOptions) (map[string]any, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("the key is not an Ed25519 private key")
	}
	request := map[string]any{
		"fn": "signReasonedAction", "issuerDid": issuerDID,
		"verificationMethod": verificationMethod, "intent": intent,
		"justification": justification, "validFrom": validFrom,
		"credentialId": credentialID, "includeReasoning": opts.IncludeReasoning,
	}
	if opts.SealedAt != "" {
		request["sealedAt"] = opts.SealedAt
	}
	if opts.EscrowReceipt != nil {
		request["escrowReceipt"] = opts.EscrowReceipt
	}
	secrets := map[string][]byte{"seed": key.Seed()}
	if err := addSigner(request, secrets, RecordSignOptions{MLDSAKey: opts.MLDSAKey, PostQuantum: opts.PostQuantum}); err != nil {
		return nil, err
	}
	defer clear(secrets["mldsaSecretKey"])
	return reasoningObject(request, secrets)
}

// CheckReasonedAction is "" for a reasoned action that holds up, else the
// reason. It needs both proofs unless opts says otherwise (see
// RecordCheckOptions).
func CheckReasonedAction(credential map[string]any, publicKey, escrowPublicKey ed25519.PublicKey, requireEscrow bool, opts RecordCheckOptions) string {
	reason, err := CheckReasonedActionAt(credential, publicKey, escrowPublicKey, requireEscrow, "", 30, opts)
	if err != nil {
		for _, key := range []sign.PublicKey{opts.MLDSAKey, opts.EscrowMLDSAKey} {
			if !isNilValue(key) && mldsaText(key) == "" {
				return ReasonInvalidProof
			}
		}
		return ReasonMalformedTime
	}
	return reason
}

// CheckReasonedActionAt is CheckReasonedAction at the verifier's own clock.
func CheckReasonedActionAt(
	credential map[string]any,
	publicKey, escrowPublicKey ed25519.PublicKey,
	requireEscrow bool,
	nowISO string,
	clockSkewSeconds int64,
	opts RecordCheckOptions,
) (string, error) {
	if nowISO == "" {
		nowISO = formatProtocolTime(time.Now())
	}
	request := map[string]any{
		"fn": "checkReasonedAction", "credential": credential,
		"publicKey": b64std(publicKey), "requireEscrow": requireEscrow,
		"now": nowISO, "clockSkewSeconds": clockSkewSeconds,
		"requirePostQuantum": pqdefault.Resolve(opts.RequirePostQuantum),
	}
	if credential == nil {
		request["credential"] = map[string]any{}
	}
	if escrowPublicKey != nil {
		request["escrowPublicKey"] = b64std(escrowPublicKey)
	}
	addKey(request, "mldsaPublicKey", opts.MLDSAKey)
	addKey(request, "escrowMldsaPublicKey", opts.EscrowMLDSAKey)
	answer, err := reasoningObject(request, nil)
	if err != nil {
		return "", err
	}
	return str(answer["reason"]), nil
}

// VerifyReasonedAction is CheckReasonedAction as a yes or no, with the
// credential's subject.
func VerifyReasonedAction(credential map[string]any, publicKey, escrowPublicKey ed25519.PublicKey, requireEscrow bool, opts RecordCheckOptions) (bool, map[string]any) {
	if CheckReasonedAction(credential, publicKey, escrowPublicKey, requireEscrow, opts) != "" {
		return false, nil
	}
	subject, _ := credential["credentialSubject"].(map[string]any)
	return true, subject
}

// VerifyJustification checks a revealed justification against the subject of a
// credential VerifyReasonedAction accepted. It gives "" when the justification
// recomputes to the committed digest, names the action in the credential (the
// same intent, down to the last member), and every anchor resolves to a record
// with the recorded hash. Otherwise it gives the reason, checked in that order.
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
	if !sameAction(credentialSubject["intent"], presentedJustification["intent"]) {
		return ReasonJustificationIntentMismatch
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

// sameAction reports whether both values are JSON objects with the same
// canonical JSON, the way the core's is_for_action compares them.
func sameAction(taken, named any) bool {
	a, okTaken := taken.(map[string]any)
	b, okNamed := named.(map[string]any)
	if !okTaken || !okNamed || a == nil || b == nil {
		return false
	}
	canonTaken, errTaken := Canonicalize(a)
	canonNamed, errNamed := Canonicalize(b)
	return errTaken == nil && errNamed == nil && bytes.Equal(canonTaken, canonNamed)
}

// attachProof signs credential in place with key (an eddsa-jcs-2022 proof
// created at created).
func attachProof(credential map[string]any, key ed25519.PrivateKey, verificationMethod, created string) error {
	t, err := parseISO8601(created)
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

func justificationBlock(credential map[string]any) map[string]any {
	subject, _ := credential["credentialSubject"].(map[string]any)
	jblock, _ := subject["justification"].(map[string]any)
	return jblock
}

func str(v any) string {
	s, _ := v.(string)
	return s
}
