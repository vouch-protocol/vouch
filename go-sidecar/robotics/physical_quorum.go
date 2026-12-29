// Physical quorum (Phase 5.x), Go.
//
// Mirrors vouch/robotics/physical_quorum.py and the TypeScript SDK. A physical
// quorum is a cryptographic two-person rule for high-consequence robot acts. Some
// physical actions are serious enough that no single authority should be able to
// order them alone: applying large force near a person, entering a restricted
// area, an irreversible cut or weld. A physical quorum requires M approvals out of
// a set of N approvers before the action is authorized. Each approver signs an
// approval over the same action, and the action is authorized only when at least
// the threshold number of distinct, valid approvers from the set have approved it.
//
// This is the open layer: a plain M-of-N over distinct approvers.
package robotics

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"github.com/cloudflare/circl/sign"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// Physical-quorum constants.
const (
	ActionApprovalType = "PhysicalActionApprovalCredential"
	Approve            = "approve"
	Reject             = "reject"
	// DefaultApprovalSeconds is an approval's life when the builder is given
	// none: approvals are short-lived.
	DefaultApprovalSeconds = 300
	// MaxApprovalSeconds is the longest life a verifier accepts.
	MaxApprovalSeconds = 900
)

// BuildApprovalOptions configures BuildActionApproval. An empty Decision defaults
// to Approve; a zero ValidFrom uses now; a zero ValidSeconds uses
// DefaultApprovalSeconds (a verifier refuses an approval without validUntil).
type BuildApprovalOptions struct {
	ActionID     string
	RobotDID     string
	Decision     string
	ValidSeconds int
	ValidFrom    time.Time
	// PostQuantum says whether the credential carries the ML-DSA proof beside
	// the Ed25519 one. nil, the default, means yes, so the signer needs its
	// ML-DSA key. signer.Bool(false) signs with the Ed25519 key alone.
	PostQuantum *bool
}

// BuildActionApproval builds a signed approval (or rejection) by one approver for a
// specific physical action, identified by ActionID, that RobotDID would perform.
func BuildActionApproval(approver *signer.Signer, opts BuildApprovalOptions) (map[string]any, error) {
	if err := signer.CheckLifetime(opts.ValidSeconds); err != nil {
		return nil, err
	}
	life := opts.ValidSeconds
	if life <= 0 {
		life = DefaultApprovalSeconds
	}
	p := map[string]any{
		"approverDid": approver.DID(), "actionId": opts.ActionID, "robotDid": opts.RobotDID,
		"decision": optStr(opts.Decision),
	}
	if _, err := windowArgs(p, opts.ValidFrom, life, "validFrom"); err != nil {
		return nil, err
	}
	return build(approver, "build_action_approval", withParams(p), opts.PostQuantum)
}

// VerifyAuthorizationOptions configures VerifyActionAuthorization. ApproverKeys maps
// an approver DID to its Ed25519 public-key JWK (a map[string]any with an "x"
// field) or directly to an ed25519.PublicKey. A nil ApproverSet skips the
// set-membership check; a zero Now uses the current time.
type VerifyAuthorizationOptions struct {
	ActionID     string
	RobotDID     string
	ApproverKeys map[string]any
	Threshold    int
	ApproverSet  map[string]bool
	Now          time.Time
	// MLDSAKeys are the ML-DSA public keys you know, by DID. A credential
	// from one of these DIDs must carry a good ML-DSA proof under that key,
	// even with RequirePostQuantum false.
	MLDSAKeys map[string]sign.PublicKey
	// RequirePostQuantum: nil, the default, means true: a credential with the
	// Ed25519 proof alone is refused, and so is a proof set whose issuer has
	// no key in MLDSAKeys. signer.Bool(false) lets the Ed25519 proof decide
	// when the issuer's ML-DSA key is not known.
	RequirePostQuantum *bool
}

// VerifyActionAuthorization verifies that a high-consequence physical action is
// authorized by a quorum.
//
// Each approval must verify bound to its approver as issuer (who must also be
// credentialSubject.id) under the key in ApproverKeys, carry both window bounds
// with now inside and a life no longer than MaxApprovalSeconds, and match
// ActionID and RobotDID. When ApproverSet is supplied, the approver must be in
// it. Only each approver's latest decision counts, and any latest reject
// vetoes the action. Approvers are counted once per distinct key, so one key
// under several DIDs counts once. The action is authorized when at least
// Threshold distinct approvers approve. Returns (authorized, sorted list of the
// counted approving DIDs).
func VerifyActionAuthorization(approvals []map[string]any, opts VerifyAuthorizationOptions) (bool, []string, error) {
	keys := map[string]any{}
	for did, entry := range opts.ApproverKeys {
		if pub, ok := coerceEd25519(entry); ok {
			keys[did] = b64url(pub)
		}
	}
	res, err := rcallObject("verify_action_authorization", withRule(map[string]any{"now": nowArg(opts.Now), "params": map[string]any{
		"approvals": anyMaps(approvals), "actionId": opts.ActionID, "robotDid": opts.RobotDID,
		"approverKeys": keys, "threshold": opts.Threshold, "approverSet": setList(opts.ApproverSet),
	}}, optRule(opts.MLDSAKeys, opts.RequirePostQuantum)))
	if err != nil {
		return false, nil, errors.New("robotics: " + err.Error())
	}
	approvers := toStrSlice(res["approvers"])
	if approvers == nil {
		approvers = []string{}
	}
	return res["authorized"] == true, approvers, nil
}

// coerceEd25519 resolves an approver key entry, which may be an Ed25519
// public-key JWK (an object), a Multikey string or raw key bytes, to raw key
// bytes. Every form is read by the core's key rules (proof rules "keyFrom" and
// the strict Ed25519 check), as the reference reads an approver key: a JWK must
// name kty OKP and crv Ed25519 with a well-formed x, and a weak key is refused.
func coerceEd25519(entry any) (ed25519.PublicKey, bool) {
	var request map[string]any
	switch v := entry.(type) {
	case ed25519.PublicKey:
		request = map[string]any{"op": "ed25519KeyProblem", "publicKey": base64.StdEncoding.EncodeToString(v)}
	case []byte:
		request = map[string]any{"op": "ed25519KeyProblem", "publicKey": base64.StdEncoding.EncodeToString(v)}
	case map[string]any, string:
		request = map[string]any{"op": "keyFrom", "key": v}
	default:
		return nil, false
	}
	out, err := core.ProofRules(request, nil)
	if err != nil {
		return nil, false
	}
	var answer map[string]any
	if core.Into(out, &answer) != nil {
		return nil, false
	}
	if request["op"] == "ed25519KeyProblem" {
		if answer["problem"] != nil {
			return nil, false
		}
		raw, _ := base64.StdEncoding.DecodeString(request["publicKey"].(string))
		return ed25519.PublicKey(raw), true
	}
	text, _ := answer["publicKey"].(string)
	raw, err := base64.StdEncoding.DecodeString(text)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, false
	}
	return ed25519.PublicKey(raw), true
}
