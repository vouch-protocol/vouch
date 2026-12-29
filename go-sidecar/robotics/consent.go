// Bystander-consent evidence for robot capture, Go.
//
// Mirrors vouch/robotics/consent.py and the other SDKs. A robot working in a
// shared or public space captures people incidentally through its cameras and
// microphones. This lets the robot record, at capture time, the basis on which a
// capture was permitted, bound to the specific capture and to the robot's
// identity, and lets a bystander (or their device) sign a consent token bound to
// that one capture. Only hashes and a consent basis are stored, never an image or
// a bystander's identifying data, so the evidence is verifiable without retaining
// anyone's biometrics.
//
// A bystander consent token is signed by the bystander over the hash of the
// capture and the robot's DID, so it verifies only against the capture it was
// given for and cannot be replayed to a different recording. A bystander-consent
// evidence credential is signed by the robot, binding the capture hash to a
// consent basis (an explicit token, posted notice, a legitimate interest, or a
// redaction that was applied) and, when the basis is explicit consent, to the
// tokens that cover it.
//
// This is the open layer: the cryptographic binding of a consent basis to a
// capture, and its verification, holding only hashes. On-device biometric
// detection and redaction, and managed consent-registry orchestration, are out of
// scope for the open layer.
package robotics

import (
	"crypto/ed25519"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// ConsentEvidenceType is the bystander-consent evidence credential type.
const ConsentEvidenceType = "BystanderConsentEvidence"

// ConsentTokenType is the bystander consent token credential type.
const ConsentTokenType = "BystanderConsentToken"

// ConsentBases are the accepted consent bases. Implementers MAY use additional
// values, but these are the interoperable set a verifier can rely on.
var ConsentBases = []string{
	"explicit-consent",
	"posted-notice",
	"legitimate-interest",
	"redacted",
}

// HashCapture returns the multibase (base64url) SHA-256 of a raw capture.
func HashCapture(capture []byte) string {
	h, _ := rcallString("hash_capture", map[string]any{"capture": b64(capture)})
	return h
}

// ---------------------------------------------------------------------------
// Bystander consent token (signed by the bystander, bound to one capture)
// ---------------------------------------------------------------------------

// BuildConsentTokenOptions configures BuildConsentToken. An empty Scope omits the
// field; a zero GrantedAt uses now; a zero ValidSeconds omits validUntil.
type BuildConsentTokenOptions struct {
	BystanderDID string
	CaptureHash  string
	RobotDID     string
	Scope        string
	GrantedAt    time.Time
	ValidSeconds int
	// PostQuantum says whether the credential carries the ML-DSA proof beside
	// the Ed25519 one. nil, the default, means yes, so the signer needs its
	// ML-DSA key. signer.Bool(false) signs with the Ed25519 key alone.
	PostQuantum *bool
}

// BuildConsentToken builds a signed BystanderConsentToken: a bystander grants
// consent for a specific capture (named by CaptureHash) by a specific robot
// (RobotDID), signed by the bystander. Binding the token to the capture hash
// means it cannot be replayed to a different recording. Scope optionally records
// what the consent covers. The issuer is BystanderDID.
func BuildConsentToken(bystanderSigner *signer.Signer, opts BuildConsentTokenOptions) (map[string]any, error) {
	p := map[string]any{
		"bystanderDid": opts.BystanderDID, "captureHash": opts.CaptureHash, "robotDid": opts.RobotDID,
		"scope": optStr(opts.Scope),
	}
	if _, err := windowArgs(p, opts.GrantedAt, opts.ValidSeconds, "grantedAt"); err != nil {
		return nil, err
	}
	return build(bystanderSigner, "build_consent_token", withParams(p), opts.PostQuantum)
}

// VerifyConsentToken verifies a BystanderConsentToken: the proof bound to the
// bystander as issuer (who must also be credentialSubject.id), validFrom
// present and the window current at now (zero = host clock), and the token
// bound to this capture and this robot. Returns (ok, credentialSubject).
func VerifyConsentToken(token map[string]any, bystanderKeys Keys, captureHash, robotDID string, now time.Time) (bool, map[string]any) {
	req, ok := singleKey(token, bystanderKeys, "bystanderPublicKey")
	if !ok || token == nil {
		return false, nil
	}
	params := map[string]any{"token": token, "captureHash": captureHash, "robotDid": robotDID}
	if did, ok := req["issuerDid"]; ok {
		params["bystanderDid"] = did
	}
	return verifiedSubject("verify_consent_token", withRule(map[string]any{
		"params": params, "bystanderPublicKey": req["bystanderPublicKey"], "now": nowArg(now),
	}, bystanderKeys), token)
}

// ---------------------------------------------------------------------------
// Bystander-consent evidence (signed by the robot)
// ---------------------------------------------------------------------------

// BuildConsentEvidenceOptions configures BuildConsentEvidence. ConsentTokens and
// RedactionHash are optional; an empty RedactionHash omits the field. A zero
// AttestedAt and ValidFrom use now; a zero ValidSeconds omits validUntil.
type BuildConsentEvidenceOptions struct {
	RobotDID      string
	CaptureHash   string
	Basis         string
	ConsentTokens []map[string]any // nil omits the refs
	RedactionHash string           // "" omits the field
	AttestedAt    time.Time
	ValidSeconds  int
	ValidFrom     time.Time
	// PostQuantum says whether the credential carries the ML-DSA proof beside
	// the Ed25519 one. nil, the default, means yes, so the signer needs its
	// ML-DSA key. signer.Bool(false) signs with the Ed25519 key alone.
	PostQuantum *bool
}

// BuildConsentEvidence builds a signed BystanderConsentEvidence credential: the
// robot records that a capture (named by CaptureHash) was permitted on Basis, one
// of ConsentBases. When the basis is explicit consent, ConsentTokens are the
// bystander tokens that cover it, and the evidence commits to them by their
// ProofReference (never embedding a bystander's identifying data). RedactionHash
// optionally records that a redacted output was produced. Signed by the robot.
// The issuer is RobotDID.
func BuildConsentEvidence(robotSigner *signer.Signer, opts BuildConsentEvidenceOptions) (map[string]any, error) {
	issued := opts.ValidFrom
	if issued.IsZero() {
		issued = opts.AttestedAt
	}
	p := map[string]any{
		"robotDid": opts.RobotDID, "captureHash": opts.CaptureHash, "basis": opts.Basis,
		"consentTokens": anyMaps(opts.ConsentTokens), "redactionHash": optStr(opts.RedactionHash),
	}
	if _, err := windowArgs(p, issued, opts.ValidSeconds, "validFrom"); err != nil {
		return nil, err
	}
	return build(robotSigner, "build_consent_evidence", withParams(p), opts.PostQuantum)
}

// VerifyConsentEvidenceOptions configures VerifyConsentEvidence. When Capture is
// supplied, its hash must reproduce the attested capture hash. When ConsentTokens
// and BystanderKeys (a map of bystander DID to key) are supplied, every token
// must verify, be bound to this capture and this robot, and match a committed
// reference. A zero Now uses the current time. The post-quantum rule comes
// from the robot's Keys, for the evidence and every token: put the
// bystanders' ML-DSA keys in its MLDSAKeys too.
type VerifyConsentEvidenceOptions struct {
	Capture       []byte
	ConsentTokens []map[string]any
	BystanderKeys map[string]ed25519.PublicKey
	Now           time.Time
}

// VerifyConsentEvidence verifies a BystanderConsentEvidence credential: the
// proof bound to the robot as issuer (who must also be credentialSubject.id),
// validFrom present and the window current, and an accepted basis. When Capture
// is supplied, its hash must reproduce the attested capture hash. Explicit
// consent needs ConsentTokens and BystanderKeys: every token must verify bound
// to its bystander, be bound to this capture and this robot, match a committed
// reference, and together the tokens must cover every reference. Returns
// (ok, credentialSubject).
func VerifyConsentEvidence(evidence map[string]any, robotKeys Keys, opts VerifyConsentEvidenceOptions) (bool, map[string]any) {
	req, ok := singleKey(evidence, robotKeys, "robotPublicKey")
	if !ok || evidence == nil {
		return false, nil
	}
	params := map[string]any{"evidence": evidence}
	if did, ok := req["issuerDid"]; ok {
		params["robotDid"] = did
	}
	if opts.Capture != nil {
		params["captureMb"] = mb64(opts.Capture)
	}
	if opts.ConsentTokens != nil {
		params["consentTokens"] = anyMaps(opts.ConsentTokens)
	}
	if opts.BystanderKeys != nil {
		bk := map[string]any{}
		for d, k := range opts.BystanderKeys {
			bk[d] = mb64(k)
		}
		params["bystanderKeys"] = bk
	}
	return verifiedSubject("verify_consent_evidence", withRule(map[string]any{
		"params": params, "robotPublicKey": req["robotPublicKey"], "now": nowArg(opts.Now),
	}, robotKeys), evidence)
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------
