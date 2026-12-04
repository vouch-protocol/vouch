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
	"sort"
	"strings"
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
}

// BuildActionApproval builds a signed approval (or rejection) by one approver for a
// specific physical action, identified by ActionID, that RobotDID would perform.
func BuildActionApproval(approver *signer.Signer, opts BuildApprovalOptions) (map[string]any, error) {
	decision := opts.Decision
	if decision == "" {
		decision = Approve
	}
	if decision != Approve && decision != Reject {
		return nil, errors.New("robotics: decision must be 'approve' or 'reject', got " + decision)
	}
	if opts.ActionID == "" {
		return nil, errors.New("robotics: action_id is required")
	}

	issued := opts.ValidFrom
	if issued.IsZero() {
		issued = time.Now().UTC()
	}

	subject := map[string]any{
		"id":       approver.DID(),
		"actionId": opts.ActionID,
		"robotDid": opts.RobotDID,
		"decision": decision,
	}
	cred := map[string]any{
		"@context":          []any{vcContextV2, vouchContextV1},
		"type":              []any{"VerifiableCredential", ActionApprovalType},
		"issuer":            approver.DID(),
		"validFrom":         iso(issued),
		"credentialSubject": subject,
	}
	if err := signer.CheckLifetime(opts.ValidSeconds); err != nil {
		return nil, err
	}
	life := opts.ValidSeconds
	if life <= 0 {
		life = DefaultApprovalSeconds
	}
	cred["validUntil"] = iso(issued.Add(time.Duration(life) * time.Second))
	return approver.AttachProof(cred)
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
	if opts.Threshold < 1 {
		return false, nil, errors.New("robotics: threshold must be at least 1")
	}
	moment := opts.Now
	if moment.IsZero() {
		moment = time.Now().UTC()
	}
	keyMap := map[string]ed25519.PublicKey{}
	for did, entry := range opts.ApproverKeys {
		if pub, ok := coerceEd25519(entry); ok {
			keyMap[did] = pub
		}
	}
	keys := KeyMap(keyMap)
	type decision struct {
		start  time.Time
		reject bool
	}
	latest := map[string]decision{}
	// The approvers must be known: a key map, or a non-empty ApproverSet whose
	// did:key members verify under the keys inside their DIDs.
	vopts := VerifyOptions{Window: WindowRequired, Now: moment, TrustedIssuers: opts.ApproverSet}
	for _, approval := range approvals {
		r := VerifyRoboticsCredential(approval, keys, ActionApprovalType, vopts)
		early := false
		if !r.OK && r.Reason == "credential window: not_yet_valid" {
			// Re-check everything else at the approval's own start. Only a
			// rejection is kept: clocks drift, and a lost veto is worse than a
			// delayed action. An early approval never counts.
			if at, ok := TimeOf(approval["validFrom"]); ok {
				o := vopts
				o.Now = at
				r = VerifyRoboticsCredential(approval, keys, ActionApprovalType, o)
				early = true
			}
		}
		if !selfAttested(r) {
			continue
		}
		if r.Subject["actionId"] != opts.ActionID || r.Subject["robotDid"] != opts.RobotDID {
			continue
		}
		var reject bool
		switch r.Subject["decision"] {
		case Approve:
			reject = false
		case Reject:
			reject = true
		default:
			continue
		}
		if early && !reject {
			continue
		}
		if opts.ApproverSet != nil && !opts.ApproverSet[r.Issuer] {
			continue
		}
		start, ok1 := TimeOf(approval["validFrom"])
		end, ok2 := TimeOf(approval["validUntil"])
		if !ok1 || !ok2 || end.Sub(start) > MaxApprovalSeconds*time.Second {
			continue
		}
		prev, seen := latest[r.Issuer]
		if !seen || start.After(prev.start) || (start.Equal(prev.start) && reject) {
			latest[r.Issuer] = decision{start, reject}
		}
	}
	for _, d := range latest {
		if d.reject {
			return false, []string{}, nil
		}
	}
	issuers := make([]string, 0, len(latest))
	for did := range latest {
		issuers = append(issuers, did)
	}
	sort.Strings(issuers)
	out := []string{}
	seenKeys := map[string]bool{}
	for _, did := range issuers {
		raw := keyMap[did]
		if len(raw) == 0 && strings.HasPrefix(did, "did:key:") {
			raw, _ = didKeyEd25519(did)
		}
		if len(raw) == 0 {
			continue
		}
		k := string(raw)
		if !seenKeys[k] {
			seenKeys[k] = true
			out = append(out, did)
		}
	}
	return len(out) >= opts.Threshold, out, nil
}

// coerceEd25519 resolves an approver key entry, which may be an Ed25519 public-key
// JWK (map with a base64url "x" field) or an ed25519.PublicKey, to raw key bytes.
func coerceEd25519(entry any) (ed25519.PublicKey, bool) {
	switch v := entry.(type) {
	case ed25519.PublicKey:
		if len(v) == ed25519.PublicKeySize {
			return v, true
		}
	case []byte:
		if len(v) == ed25519.PublicKeySize {
			return ed25519.PublicKey(v), true
		}
	case map[string]any:
		x, _ := v["x"].(string)
		if x == "" {
			return nil, false
		}
		raw, err := base64.RawURLEncoding.DecodeString(x)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, false
		}
		return ed25519.PublicKey(raw), true
	}
	return nil, false
}
