// Root of Trust for Machine Identity (Vouch Protocol).
//
// Lets Vouch Protocol act as the trust
// anchor for AI agent and robot identity. A verifier pins ONE Vouch Protocol
// root, then verifies any agent offline by walking:
//
//	action credential  ->  authority-issued identity credential
//	    ->  recognized-issuer credential  ->  Vouch Protocol root
//
// Three credential types compose this chain. By default each carries two
// Data Integrity proofs, as elsewhere in Vouch Protocol: the Ed25519 proof
// (eddsa-jcs-2022) and the ML-DSA proof (mldsa44-jcs-2024):
//
//  1. Root of Trust credential      self-issued by the root (issuer == subject)
//  2. Recognized-issuer credential  issued by the root, naming an issuer that
//     may attest agent or robot identity
//  3. Agent identity credential     issued by a recognized issuer, binding an
//     agent key to real attributes (issuer != subject)
//
// This adds the authority layer that turns a self-asserted DID into an
// identity anchored to a trust root, with no external certificate authority
// and no central per-agent lookup. Anyone can stand up their own root and
// recognize their own issuers, so the model stays self-sovereign.

package signer

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"time"
	"unicode/utf8"

	"github.com/cloudflare/circl/sign"

	"github.com/vouch-protocol/vouch/go-sidecar/help"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/pqdefault"
)

// Credential type identifiers (the second entry in each type array).
const (
	RootOfTrustType      = "VouchRootOfTrust"
	RecognizedIssuerType = "RecognizedIssuerCredential"
	AgentIdentityType    = "AgentIdentityCredential"
)

// Actions an issuer can be recognized to perform.
const (
	ActionIssueAgentIdentity = "issueAgentIdentity"
	ActionIssueRobotIdentity = "issueRobotIdentity"
)

// Default validity windows. Roots are long lived; issuer and identity
// credentials rotate more often. All are overridable per call.
const (
	rootValidSeconds     = 10 * 365 * 24 * 3600
	issuerValidSeconds   = 365 * 24 * 3600
	identityValidSeconds = 365 * 24 * 3600
)

// IdentityChainResult is the outcome of VerifyIdentityChain.
//
// Ok is true only if every link verified and anchored to the pinned root.
// Reason carries a structured failure reason when Ok is false, else "".
// AgentDID is the subject DID of the identity credential (the agent).
// IssuerDID is the recognized issuer that attested the agent identity.
// RootDID is the pinned Vouch Protocol root the chain anchored to.
// Attributes are the identity attributes bound to the agent.
// Action is the verified action passport when an action credential was
// supplied and bound to the agent, else nil.
// Code is the fixed code of the refusal, such as "nonce_replay" for an action
// credential that was already used; "" when Ok, or when the refusal has no
// code. It is for showing, logging and testing: read Ok to decide.
type IdentityChainResult struct {
	Ok         bool
	Reason     string
	AgentDID   string
	IssuerDID  string
	RootDID    string
	Attributes map[string]any
	Action     *CredentialPassport
	Code       string
}

// ---------------------------------------------------------------------------
// Credential builders
// ---------------------------------------------------------------------------

// RootOfTrustOptions configures BuildRootOfTrust.
type RootOfTrustOptions struct {
	// Name is the human-readable name of the root
	// (e.g. "Vouch Machine Identity Root"). Required.
	Name string
	// Scope is what the root anchors. Defaults to ["ai-agent", "robot"].
	Scope []string
	// ValidSeconds is the validity window. Defaults to ten years.
	ValidSeconds int
	// ValidFrom overrides the issued-at moment (default: now). Set together
	// with Created to produce reproducible vectors.
	ValidFrom time.Time
	// Created overrides the proof timestamp (default: now).
	Created time.Time
	// CredentialID overrides the auto-generated UUID URN.
	CredentialID string
	// PostQuantum says whether the credential carries the post-quantum
	// proof too. nil, the default, means yes: the Ed25519 proof plus the
	// ML-DSA proof, so the signer needs its ML-DSA key. Bool(false) signs
	// with the Ed25519 key alone.
	PostQuantum *bool
}

// BuildRootOfTrust self-issues the Vouch Protocol Root of Trust credential.
//
// Issuer and subject are both the root's own DID. Verifiers pin the root DID
// and MAY keep this credential to display what the root anchors. It is not
// required for verification (the pinned DID is the anchor), but it makes the
// root self-describing.
func BuildRootOfTrust(rootSigner *Signer, opts RootOfTrustOptions) (map[string]any, error) {
	if opts.Name == "" {
		return nil, fmt.Errorf("vouch: root of trust name is required")
	}
	request := map[string]any{"kind": "root", "name": opts.Name}
	if opts.Scope != nil {
		request["scope"] = toAnySlice(opts.Scope)
	}
	withPostQuantum(request, opts.PostQuantum)
	return BuildTrustCredential(rootSigner, request, opts.ValidSeconds, rootValidSeconds, opts.ValidFrom, opts.Created, opts.CredentialID)
}

// RecognizedIssuerOptions configures BuildRecognizedIssuer.
type RecognizedIssuerOptions struct {
	// IssuerDID is the DID being recognized as an issuer. Required.
	IssuerDID string
	// RecognizedActions are the actions the issuer may perform. Defaults to
	// [ActionIssueAgentIdentity].
	RecognizedActions []string
	// ValidSeconds is the validity window. Defaults to one year.
	ValidSeconds int
	// ValidFrom overrides the issued-at moment (default: now).
	ValidFrom time.Time
	// Created overrides the proof timestamp (default: now).
	Created time.Time
	// CredentialStatus is an optional W3C credentialStatus entry for revocation.
	CredentialStatus map[string]any
	// CredentialID overrides the auto-generated UUID URN.
	CredentialID string
	// PostQuantum says whether the credential carries the post-quantum
	// proof too. nil, the default, means yes: the Ed25519 proof plus the
	// ML-DSA proof, so the signer needs its ML-DSA key. Bool(false) signs
	// with the Ed25519 key alone.
	PostQuantum *bool
}

// BuildRecognizedIssuer issues a recognized-issuer credential from the root.
//
// The root attests that IssuerDID may issue the given identity actions.
// recognizedIn chains back to the root DID so a verifier can trace the
// recognition to the anchor it pinned. The holder staples this credential to
// what it presents, so the verifier needs no central lookup.
func BuildRecognizedIssuer(rootSigner *Signer, opts RecognizedIssuerOptions) (map[string]any, error) {
	if opts.IssuerDID == "" {
		return nil, fmt.Errorf("vouch: issuer DID is required")
	}
	request := map[string]any{"kind": "recognizedIssuer", "subjectDid": opts.IssuerDID}
	if opts.RecognizedActions != nil {
		request["recognizedActions"] = toAnySlice(opts.RecognizedActions)
	}
	if opts.CredentialStatus != nil {
		request["credentialStatus"] = opts.CredentialStatus
	}
	withPostQuantum(request, opts.PostQuantum)
	return BuildTrustCredential(rootSigner, request, opts.ValidSeconds, issuerValidSeconds, opts.ValidFrom, opts.Created, opts.CredentialID)
}

// BuildAgentIdentityCredentialOptions configures
// BuildAgentIdentityCredential.
type BuildAgentIdentityCredentialOptions struct {
	// SubjectDID is the agent's DID (the subject of this credential). Required.
	SubjectDID string
	// Attributes are the identity attributes to bind (owner, model,
	// capabilityClass, and so on). Required and non-empty.
	Attributes map[string]any
	// ValidSeconds is the validity window. Defaults to one year.
	ValidSeconds int
	// ValidFrom overrides the issued-at moment (default: now).
	ValidFrom time.Time
	// Created overrides the proof timestamp (default: now).
	Created time.Time
	// CredentialStatus is an optional W3C credentialStatus entry for revocation.
	CredentialStatus map[string]any
	// CredentialID overrides the auto-generated UUID URN.
	CredentialID string
	// PostQuantum says whether the credential carries the post-quantum
	// proof too. nil, the default, means yes: the Ed25519 proof plus the
	// ML-DSA proof, so the signer needs its ML-DSA key. Bool(false) signs
	// with the Ed25519 key alone.
	PostQuantum *bool
}

// BuildAgentIdentityCredential issues a credential that says who an agent
// is. A recognized issuer signs it about someone else's agent: it ties the
// agent's DID to real attributes (owner, model, capability class, creation
// time). This is what turns a self-asserted agent DID into an identity a
// third party stands behind. Every Vouch Protocol SDK uses this name
// (buildAgentIdentityCredential, build_agent_identity_credential).
//
// The credential has the type AgentIdentityCredential and lasts one year
// unless opts.ValidSeconds says otherwise. By default it carries two proofs,
// Ed25519 and ML-DSA, made with issuerSigner's keys; with PostQuantum:
// Bool(false), the Ed25519 proof alone. It never makes an SLH-DSA proof.
func BuildAgentIdentityCredential(issuerSigner *Signer, opts BuildAgentIdentityCredentialOptions) (map[string]any, error) {
	if opts.SubjectDID == "" {
		return nil, fmt.Errorf("vouch: subject DID is required")
	}
	if len(opts.Attributes) == 0 {
		return nil, fmt.Errorf("vouch: attributes must be a non-empty map")
	}
	request := map[string]any{"kind": "agentIdentity", "subjectDid": opts.SubjectDID, "attributes": copyMap(opts.Attributes)}
	if opts.CredentialStatus != nil {
		request["credentialStatus"] = opts.CredentialStatus
	}
	withPostQuantum(request, opts.PostQuantum)
	return BuildTrustCredential(issuerSigner, request, opts.ValidSeconds, identityValidSeconds, opts.ValidFrom, opts.Created, opts.CredentialID)
}

// BuildTrustCredential builds a trust-layer credential with the core
// (vouch_root_of_trust_rules "build": the kind and its members in request,
// for example {"kind": "robotIdentity", "robotDid", "hardwareKeyMultibase",
// "attributes"}) issued by s's DID, whatever its method, and signs it with
// s's key (in process or through its sign callback). validSeconds 0 takes
// def; validFrom and created default to now; an empty credentialID gets a
// fresh UUID URN.
//
// By default the credential carries two proofs, Ed25519 and ML-DSA, so s
// needs its ML-DSA key. A request member "postQuantum": false signs with the
// Ed25519 key alone; it is the only way to sign with a key held elsewhere.
func BuildTrustCredential(s *Signer, request map[string]any, validSeconds, def int, validFrom, created time.Time, credentialID string) (map[string]any, error) {
	postQuantum := pqdefault.On()
	if choice, given := request["postQuantum"]; given {
		b, ok := choice.(bool)
		if !ok {
			return nil, errors.New("postQuantum must be true or false")
		}
		postQuantum = b
	}
	seconds, err := lifetimeOrDefault(validSeconds, def)
	if err != nil {
		return nil, err
	}
	if validFrom.IsZero() {
		validFrom = time.Now()
	}
	if credentialID == "" {
		if credentialID, err = newUUIDURN(); err != nil {
			return nil, err
		}
	}
	build := copyMap(request)
	delete(build, "postQuantum")
	build["op"] = "build"
	build["issuerDid"] = s.did
	build["validFrom"] = formatISO8601(validFrom)
	build["validSeconds"] = seconds
	build["credentialId"] = credentialID
	if err := core.CheckExactJSON(build); err != nil {
		return nil, err
	}
	out, err := core.RootOfTrustRules(build)
	if err != nil {
		return nil, coreError(err)
	}
	var answer struct {
		Credential map[string]any `json:"credential"`
	}
	if err := core.IntoNumbers(out, &answer); err != nil || answer.Credential == nil {
		return nil, errors.New("the core answered no credential")
	}
	return signTrustCredential(s, answer.Credential, created, postQuantum)
}

// withPostQuantum puts the caller's post-quantum choice in a build request.
func withPostQuantum(request map[string]any, choice *bool) {
	if choice != nil {
		request["postQuantum"] = *choice
	}
}

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

// DefaultIdentityChainClockSkew is the clock skew VerifyIdentityChain allows
// when VerifyIdentityChainOptions.ClockSkewSeconds is nil.
const DefaultIdentityChainClockSkew = 30

// ClockSkew returns a pointer to seconds, for the ClockSkewSeconds options
// where nil means "the default" and 0 means exactly zero.
func ClockSkew(seconds int64) *int64 {
	return &seconds
}

// VerifyIdentityChainOptions configures VerifyIdentityChain.
type VerifyIdentityChainOptions struct {
	// IdentityCredential is the authority-issued identity for the agent.
	IdentityCredential map[string]any
	// RecognizedIssuerCredential is the root's recognition of the issuer.
	RecognizedIssuerCredential map[string]any
	// TrustedRoot is the Vouch Protocol root DID the verifier pins.
	TrustedRoot string
	// ActionCredential is an optional agent action credential to bind to the
	// identity (the agent's own signed action).
	ActionCredential map[string]any
	// RootCredential is an optional Root of Trust credential to check for
	// self-consistency against TrustedRoot.
	RootCredential map[string]any
	// RequiredAction is the action the issuer must be recognized for, for
	// example ActionIssueAgentIdentity. It is required: an empty action is
	// refused (issuer_not_recognized_for_action), as in Python.
	RequiredAction string
	// ClockSkewSeconds is the allowed clock drift for temporal checks, 0 to
	// 120. nil means the default of 30 seconds; a pointer to 0 means exactly
	// zero (use ClockSkew(0)).
	ClockSkewSeconds *int64
	// ReplayStore remembers the action credential once every binding check
	// passes, so the same action cannot be presented twice ("this credential
	// was already used"). nil means DefaultReplayStore. Actions valid for
	// longer than 12 hours are not tracked.
	ReplayStore ReplayStore
	// WithoutReplay turns replay protection off for this call.
	WithoutReplay bool
	// PinnedKeys gives keys you already hold: a map from a DID to its
	// Ed25519 public key, so nothing has to be fetched for that DID. It is
	// optional. Use it for an issuer whose DID is not a did:key. Every Vouch
	// Protocol SDK uses this name (pinnedKeys, pinned_keys).
	//
	// A pinned key only says which key checks a DID's Ed25519 signature. It
	// does not make that DID trusted: TrustedRoot is still the one root
	// everything must lead to, and a pinned DID does not become a starting
	// point for the action credential's own chain of grants. The keys are
	// used for the action too, so a did:web agent whose key is pinned is
	// found, and a chain the action carries must start at TrustedRoot.
	PinnedKeys map[string]ed25519.PublicKey
	// MLDSAKeys pins the ML-DSA public keys (of any level) of the root, the
	// recognized issuer and the agent, by DID. A did:key names only the
	// Ed25519 key, so each post-quantum proof is checked with the key pinned
	// here. A pinned key always requires its proof, even with
	// RequirePostQuantum false.
	MLDSAKeys map[string]sign.PublicKey
	// RequirePostQuantum says whether every credential of the chain, and
	// the action credential, must carry a post-quantum proof too. nil, the
	// default, means true. Set it to Bool(false) to accept Ed25519-only
	// credentials.
	RequirePostQuantum *bool
}

// VerifyIdentityChain verifies an agent identity against a pinned Vouch
// Protocol root.
//
// It walks the chain: the recognized-issuer credential must be signed by the
// pinned root and grant the required action; the identity credential must be
// signed by that recognized issuer; the optional action credential must be
// signed by the agent the identity describes. Everything anchors at
// TrustedRoot, which is the ONE DID the verifier trusts up front.
//
// With did:key identities this runs fully offline.
func VerifyIdentityChain(opts VerifyIdentityChainOptions) IdentityChainResult {
	out := verifyIdentityChain(opts)
	if !out.Ok {
		out.Code, _ = help.CodeFor(out.Reason, "")
	}
	return out
}

func verifyIdentityChain(opts VerifyIdentityChainOptions) IdentityChainResult {
	if opts.TrustedRoot == "" {
		return IdentityChainResult{Ok: false, Reason: "no_trusted_root"}
	}
	clockSkew := int64(DefaultIdentityChainClockSkew)
	if opts.ClockSkewSeconds != nil {
		clockSkew = *opts.ClockSkewSeconds
	}
	if err := CheckClockSkew(clockSkew); err != nil {
		return IdentityChainResult{Ok: false, Reason: "invalid_clock_skew"}
	}
	requirePQ := pqdefault.Resolve(opts.RequirePostQuantum)
	request := map[string]any{
		"op":                 "verifyChain",
		"identity":           opts.IdentityCredential,
		"recognized":         opts.RecognizedIssuerCredential,
		"trustedRoot":        opts.TrustedRoot,
		"requiredAction":     opts.RequiredAction,
		"clockSkewSeconds":   clockSkew,
		"hasAction":          opts.ActionCredential != nil,
		"requirePostQuantum": requirePQ,
		"mldsaKeys":          MLDSAKeysText(opts.MLDSAKeys),
	}
	if opts.RootCredential != nil {
		request["root"] = opts.RootCredential
	}
	// The action credential's verdict, asked for only after every link of
	// the chain verified: the Go verifier (the core's decision), the binding
	// to the agent is the core's.
	var actionPassport *CredentialPassport
	action := func() (bool, string, string) {
		// The pinned keys only find keys. A chain of grants the action
		// carries must start at TrustedRoot, never at a DID that is only
		// pinned; an action with no chain is the agent's own and needs none.
		cfg := verifyConfig{skew: clockSkew, noDidKeyPin: true, requirePQ: requirePQ, chainOutsideRoots: true}
		cfg.nameRoots([]string{opts.TrustedRoot})
		WithChainKeys(opts.PinnedKeys)(&cfg)
		// The agent's pinned ML-DSA key, and those of the issuers of any
		// grant its action carries.
		cfg.mldsaResolver = func(did string) (sign.PublicKey, error) {
			if key := opts.MLDSAKeys[did]; !isNilValue(key) {
				return key, nil
			}
			return nil, nil
		}
		ok, passport, reason, err := verifyCredentialCfg(opts.ActionCredential, cfg)
		if err != nil || !ok || passport == nil {
			return false, "", reason
		}
		actionPassport = passport
		return true, passport.Issuer, ""
	}
	result, err := walkRootOfTrust(request, opts.PinnedKeys, action)
	if err != nil {
		return IdentityChainResult{Ok: false, Reason: "malformed_request"}
	}
	out := IdentityChainResult{
		Ok:        result["ok"] == true,
		Reason:    asString(result["reason"]),
		AgentDID:  asString(result["agentDid"]),
		IssuerDID: asString(result["issuerDid"]),
		RootDID:   asString(result["rootDid"]),
	}
	out.Attributes, _ = result["attributes"].(map[string]any)
	if !out.Ok {
		return IdentityChainResult{Ok: false, Reason: out.Reason}
	}
	// The walk answers one question at a time, and each answer takes time: a
	// credential of the chain that ended meanwhile no longer counts, and
	// neither does one that ends while the store answers below.
	held := []trustHeld{
		{"recognized_issuer_", opts.RecognizedIssuerCredential},
		{"identity_", opts.IdentityCredential},
		{"root_", opts.RootCredential},
	}
	if reason := trustEnded(held, clockSkew, wallClock()); reason != "" {
		return IdentityChainResult{Ok: false, Reason: reason}
	}
	if opts.ActionCredential != nil {
		if !opts.WithoutReplay {
			if reason := rememberOnce(actionPassport, opts.ReplayStore, clockSkew, wallClock); reason != "" {
				return IdentityChainResult{Ok: false, Reason: reason}
			}
			if reason := trustEnded(held, clockSkew, wallClock()); reason != "" {
				return IdentityChainResult{Ok: false, Reason: reason}
			}
		}
		out.Action = actionPassport
	}
	return out
}

// trustHeld is one credential of an identity chain and the prefix the core
// puts before its refusals.
type trustHeld struct {
	prefix     string
	credential map[string]any
}

// trustEnded returns the core's refusal (<prefix>expired) for the first
// credential of held whose validUntil, plus the clock skew, is past now, else
// "". The walk has read every one of them, so an unreadable time counts as
// ended.
func trustEnded(held []trustHeld, skew int64, now time.Time) string {
	for _, h := range held {
		if h.credential == nil {
			continue
		}
		if pastEnd(h.credential["validUntil"], skew, now) {
			return h.prefix + "expired"
		}
	}
	return ""
}

// WalkRootOfTrust runs a root of trust chain walk of the core
// (vouch_root_of_trust_rules "verifyChain" or "verifyRobotChain", at the host
// clock unless request names "now") and answers the core's questions until it
// answers: an issuer's key from pinnedKeys, else from a did:key DID (none
// for any other DID), and the action credential's verdict from action (nil
// when the request has no action). It returns the core's result object.
func WalkRootOfTrust(request map[string]any, pinnedKeys map[string]ed25519.PublicKey, action func() (valid bool, issuer string)) (map[string]any, error) {
	var verdict func() (bool, string, string)
	if action != nil {
		verdict = func() (bool, string, string) {
			valid, issuer := action()
			return valid, issuer, ""
		}
	}
	return walkRootOfTrust(request, pinnedKeys, verdict)
}

// walkRootOfTrust is WalkRootOfTrust with the verifier's refusal of the
// action, so the core can tell a chain that does not start at the trusted
// root (action_chain_untrusted_root) from a bad signature.
func walkRootOfTrust(request map[string]any, pinnedKeys map[string]ed25519.PublicKey, action func() (valid bool, issuer, reason string)) (map[string]any, error) {
	request = copyMap(request)
	_, fixed := request["now"]
	// A credential with no canonical form (an infinity, text that is not
	// UTF-8, nesting deeper than 500) goes over as a copy with those values
	// as null, and its slot is named unreadable: its proof is malformed, as
	// the reference finds when it cannot canonicalize it.
	var unreadable []any
	for _, slot := range credentialSlots {
		value, given := request[slot[0]]
		if !given || value == nil || hasCanonicalForm(value) {
			continue
		}
		request[slot[0]] = readableCopy(value, 1)
		unreadable = append(unreadable, slot[1])
	}
	if len(unreadable) > 0 {
		request["unreadable"] = unreadable
	}
	keys := []any{}
	request["keys"] = keys
	if err := core.CheckExactJSON(request); err != nil {
		return nil, err
	}
	// Each question is asked once: at most one per credential's key and one
	// for the action.
	for step := 0; step < 8; step++ {
		if !fixed {
			// Answering a question takes time, so the dates are read at the
			// time now.
			request["now"] = formatISO8601(wallClock())
		}
		out, err := core.RootOfTrustRules(request)
		if err != nil {
			return nil, coreError(err)
		}
		var answer struct {
			Ask    map[string]any `json:"ask"`
			Result map[string]any `json:"result"`
		}
		if err := core.IntoNumbers(out, &answer); err != nil {
			return nil, err
		}
		if answer.Result != nil {
			return answer.Result, nil
		}
		switch asString(answer.Ask["kind"]) {
		case "key":
			did := asString(answer.Ask["did"])
			var key any
			if k := resolveTrustKey(did, pinnedKeys); k != nil {
				key = b64std(k)
			}
			keys = append(keys, map[string]any{"did": did, "vm": answer.Ask["vm"], "publicKey": key})
			request["keys"] = keys
		case "action":
			if action == nil {
				return nil, errors.New("the walk asked for an action verdict")
			}
			valid, issuer, reason := action()
			verdict := map[string]any{"valid": valid, "issuer": issuer}
			if reason != "" {
				verdict["reason"] = reason
			}
			request["action"] = verdict
		default:
			return nil, fmt.Errorf("the walk asked %v", answer.Ask)
		}
	}
	return nil, errors.New("the root of trust walk did not finish")
}

// credentialSlots are the request members that carry a credential, and the
// slot the core names.
var credentialSlots = [][2]string{
	{"identity", "identity"},
	{"authorityIdentity", "identity"},
	{"recognized", "recognized"},
	{"root", "root"},
	{"hardwareCredential", "hardwareCredential"},
}

const (
	// maxCanonicalDepth is the deepest nesting the reference canonicalizes.
	maxCanonicalDepth = 500
	// unreadableCopyDepth is how deep the null copy of an unreadable
	// credential keeps its values (the checks before its proof read only
	// the top levels).
	unreadableCopyDepth = 64
)

// hasCanonicalForm reports whether value goes over to the core exactly as
// it is: every text is UTF-8, every number is finite, and it nests at most
// maxCanonicalDepth levels. A whole float outside the 64-bit range passes
// here: the check on the whole request refuses it with the core's message.
func hasCanonicalForm(value any) bool {
	if core.CheckUTF8Only(value) != nil || nestingOf(value) > maxCanonicalDepth {
		return false
	}
	_, err := json.Marshal(value)
	return err == nil
}

// nestingOf is how many levels of objects and arrays value has.
func nestingOf(value any) int {
	deepest := 0
	switch v := value.(type) {
	case map[string]any:
		for _, item := range v {
			if d := nestingOf(item); d > deepest {
				deepest = d
			}
		}
	case []any:
		for _, item := range v {
			if d := nestingOf(item); d > deepest {
				deepest = d
			}
		}
	case []map[string]any:
		for _, item := range v {
			if d := nestingOf(item); d > deepest {
				deepest = d
			}
		}
	default:
		return 0
	}
	return deepest + 1
}

// readableCopy is value with every part that has no JSON form (text that
// is not UTF-8, a number that is not finite, a type JSON cannot write) and
// every level past unreadableCopyDepth as null.
func readableCopy(value any, depth int) any {
	if depth > unreadableCopyDepth {
		return nil
	}
	switch v := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, item := range v {
			if utf8.ValidString(k) {
				out[k] = readableCopy(item, depth+1)
			}
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = readableCopy(item, depth+1)
		}
		return out
	case []map[string]any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = readableCopy(item, depth+1)
		}
		return out
	case string:
		if utf8.ValidString(v) {
			return v
		}
		return nil
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return nil
		}
		return v
	case float32:
		if math.IsNaN(float64(v)) || math.IsInf(float64(v), 0) {
			return nil
		}
		return v
	case bool, json.Number, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		return v
	default:
		return nil
	}
}

// MLDSAKeysText writes ML-DSA public keys by DID as the core reads them:
// each a base64url ("u") Multikey. A key that cannot be written goes over as
// one the core refuses, so it never drops the requirement.
func MLDSAKeysText(keys map[string]sign.PublicKey) map[string]any {
	out := make(map[string]any, len(keys))
	for did, key := range keys {
		if isNilValue(key) {
			continue
		}
		text := mldsaText(key)
		if text == "" {
			text = unusablePostQuantumKey
		}
		out[did] = text
	}
	return out
}

// signTrustCredential signs cred with s's keys. With postQuantum it is the
// core's "sign" (an Ed25519 proof and an ML-DSA proof, as every SDK makes
// them); without, one eddsa-jcs-2022 proof made with s's key.
func signTrustCredential(s *Signer, cred map[string]any, created time.Time, postQuantum bool) (map[string]any, error) {
	if postQuantum {
		return signTrustCredentialBoth(s, cred, created)
	}
	proofOpts := BuildProofOptions{
		VerificationMethod: s.VerificationMethodID(),
		Created:            created,
	}
	if s.signFunc != nil {
		proofOpts.Sign = s.signFunc
	} else {
		proofOpts.PrivateKey = s.ed25519Private
	}
	proof, err := BuildDataIntegrityProof(cred, proofOpts)
	if err != nil {
		return nil, fmt.Errorf("build proof: %w", err)
	}
	cred["proof"] = proofToMap(proof)
	return cred, nil
}

// signTrustCredentialBoth signs cred with s's Ed25519 and ML-DSA keys, in the
// core (vouch_root_of_trust_rules "sign").
func signTrustCredentialBoth(s *Signer, cred map[string]any, created time.Time) (map[string]any, error) {
	if s.signFunc != nil {
		return nil, s.heldElsewhere()
	}
	if isNilValue(s.mldsaPrivate) {
		return nil, s.noMLDSA()
	}
	secret, err := s.mldsaPrivate.MarshalBinary()
	if err != nil {
		return nil, err
	}
	public := mldsaPublicBytes(s.mldsaPublic)
	if public == nil {
		return nil, s.noMLDSA()
	}
	seed := s.ed25519Private.Seed()
	defer func() {
		clear(secret)
		clear(seed)
	}()
	if created.IsZero() {
		created = time.Now()
	}
	out, err := core.RootOfTrustRules(map[string]any{
		"op":         "sign",
		"credential": cred,
		"created":    formatISO8601(created),
		"keys": map[string]any{
			"did":              s.did,
			"ed25519Seed":      b64std(seed),
			"ed25519PublicKey": b64std(s.PublicKeyEd25519()),
			"mldsaSecretKey":   b64std(secret),
			"mldsaPublicKey":   b64std(public),
		},
	})
	if err != nil {
		return nil, coreError(err)
	}
	var answer struct {
		Credential map[string]any `json:"credential"`
	}
	if err := core.IntoNumbers(out, &answer); err != nil || answer.Credential == nil {
		return nil, errors.New("the core answered no signed credential")
	}
	return answer.Credential, nil
}

// resolveTrustKey finds an issuer's Ed25519 key: a pinned key first, else
// the key a did:key DID carries.
func resolveTrustKey(did string, pinnedKeys map[string]ed25519.PublicKey) ed25519.PublicKey {
	if pinnedKeys != nil {
		if key, ok := pinnedKeys[did]; ok {
			return key
		}
	}
	if IsDIDKey(did) {
		if key, err := Ed25519FromDIDKey(did); err == nil {
			return key
		}
	}
	return nil
}

// toAnySlice converts a []string to a []any for the JSON/JCS shape.
func toAnySlice(items []string) []any {
	out := make([]any, len(items))
	for i, s := range items {
		out[i] = s
	}
	return out
}
