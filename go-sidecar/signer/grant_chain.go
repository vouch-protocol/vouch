// Flat delegation chains: grant digests, grant chains, and the rule that
// binds every grant to the grant above it.
//
// Mirrors vouch/grant_chain.py (Python is the reference). A grant made by a
// delegatee (a sub-grant) does not copy the chain above it. It names its
// direct parent grant by digest instead, in credentialSubject.parentGrantDigest.
// The delegatee of a sub-grant is handed a grant chain: a list of grants, root
// first. A credential signed under a grant chain carries one delegation link
// per grant (delegationChain), so its size grows by one grant per hop and its
// JSON nesting depth stays the same.
//
// The rules, the same in every language:
//
//   - GrantDigest(g) is "u" followed by the base64url (no padding) encoding of
//     the bytes 0x12 0x20 and the SHA-256 of the JCS form of the whole grant,
//     proof included. That is a multibase, multihash SHA-256 value, the shape
//     of VC 2.0 digestMultibase. Digests compare as exact strings.
//   - Binding fields: a parentGrantDigest that is present must be a string, a
//     delegationChain that is present must be a list, and one credential never
//     carries a digest together with a non-empty delegationChain. Anything else
//     is malformed_delegation. This holds for every grant in a chain, for every
//     credential in a fleet chain, and for the credential being verified itself.
//   - Binding (checked by verifiers for every embedded chain, and by signers
//     before they sign): the first link's grant is a root grant (no digest, no
//     embedded chain). Every later link's grant either carries the digest of
//     the grant before it, or (the older nested form) embeds a chain that is
//     JCS-equal to the links before it in the credential.
//   - Fleet chains (credentials presented one by one, root first): credential
//     0 names no parent. A later credential with a digest carries the digest of
//     the credential before it; one with a non-empty delegationChain ends that
//     chain with a link whose grant is JCS-equal to the credential before it.
//   - Signing: before a signer signs under a grant chain it checks the chain
//     from its link fields: every grant signed and issued by a DID, each
//     delegatee the next grant's issuer, every grant bound to the one before
//     it, no grant broader than the one before it (time included), and every
//     link copied from an older nested grant naming that grant's issuer and
//     delegatee.
//
// Every rule runs in the Rust core (vouch_core::grant_chain, through
// internal/core), the same code the Python, TypeScript and other SDKs call,
// so they agree by construction. This file is the Go API over it.

package signer

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
)

const (
	// ReasonParentMismatch is the reason a grant in a chain is not bound to
	// the grant before it.
	ReasonParentMismatch = "delegation_parent_mismatch"
	// ReasonMalformedDelegation is the reason a delegation chain, or a binding
	// field in it, is present but malformed, or a grant cannot be hashed.
	ReasonMalformedDelegation = "malformed_delegation"
	// ReasonReplicaChainTooLong is the reason a chain goes on past a replica
	// grant: a replica cannot hand its authority on.
	ReasonReplicaChainTooLong = "replica_chain_too_long"
	// ReplicaOf is the intent field that marks a replica grant.
	ReplicaOf = "replicaOf"

	// ParentGrantDigestField is the credentialSubject field where a sub-grant
	// names its direct parent grant.
	ParentGrantDigestField = "parentGrantDigest"

	// SubGrantNote is the line a verify command or tool adds for a credential
	// that carries a parentGrantDigest (CredentialPassport.ParentGrantDigest):
	// it verifies alone, and its chain is checked apart.
	SubGrantNote = "This is a sub-grant: verify it with its grant chain."
)

// ErrGrantDigest reports a grant that has no digest: it is not a JSON object,
// or it cannot be put in JCS form (a NaN or infinite number, a string that is
// not UTF-8, or a type JSON cannot carry). Verifiers report it as
// malformed_delegation. Test with errors.Is.
//
// The message names the kind of error only, the way the Python reference
// names its exception (for example "not plain JSON (ValueError)"), never any
// part of the value.
var ErrGrantDigest = errors.New("vouch: the grant has no digest")

// grantRule runs one grant chain rule in the core. It returns the rule's
// value, or the rule's refusal as an error.
func grantRule(request map[string]any) (any, error) {
	if err := plainJSON(request); err != nil {
		return nil, err
	}
	answer, err := core.GrantChainRules(request)
	if err != nil {
		return nil, err
	}
	var out struct {
		OK    any    `json:"ok"`
		Error string `json:"error"`
		Kind  string `json:"kind"`
	}
	if err := core.Into(answer, &out); err != nil {
		return nil, err
	}
	if out.Error != "" {
		return nil, errors.New(out.Error)
	}
	return out.OK, nil
}

// plainJSON returns an error naming the kind of problem (the Python
// reference's exception names) when value has no JSON form. A whole float
// outside the 64-bit range is refused with the core's message
// (core.CheckExactJSON).
func plainJSON(value any) error {
	return plainJSONWith(value, core.CheckExactJSON)
}

// plainJSONWith is plainJSON with the walk given: core.CheckExactJSON, or
// core.CheckUTF8Only to leave out the whole-number rule.
func plainJSONWith(value any, check func(any) error) error {
	if _, err := core.Marshal(value); err != nil {
		var unsupportedType *json.UnsupportedTypeError
		if errors.As(err, &unsupportedType) {
			return errNotPlainJSON("TypeError")
		}
		// A non-finite number, a number that cannot be read.
		return errNotPlainJSON("ValueError")
	}
	if err := check(value); err != nil {
		var wide *core.WholeNumberError
		if errors.As(err, &wide) {
			return err
		}
		return errNotPlainJSON("UnicodeEncodeError")
	}
	return nil
}

type notPlainJSON struct{ kind string }

func (e *notPlainJSON) Error() string { return "not plain JSON (" + e.kind + ")" }

func errNotPlainJSON(kind string) error { return &notPlainJSON{kind: kind} }

// GrantDigest returns the digest of a grant, the value a sub-grant puts in
// credentialSubject.parentGrantDigest:
// "u" + base64url_nopad(0x12 0x20 || SHA-256(JCS(grant))), over the whole
// grant object, its proof (or proof set) included. For example
// "uEiCJcGBDXiN3XLgg5yQXBbX0UV019vMoX1n9_Ttuka1VAQ" ("u" and 46 base64url
// characters).
//
// A revoked list holds another digest, of the grant without its proof: write
// it with "vouch revoke grant.json".
//
// It returns an error wrapping ErrGrantDigest when the grant is nil (not a
// JSON object) or has no JCS form.
func GrantDigest(grant map[string]any) (string, error) {
	if grant == nil {
		return "", fmt.Errorf("%w: a grant must be a JSON object", ErrGrantDigest)
	}
	// The digest is over the bytes Go writes, so a float64 such as 1e+21
	// has one, as the shared vector says.
	if err := plainJSONWith(grant, core.CheckUTF8Only); err != nil {
		return "", fmt.Errorf("%w: %s", ErrGrantDigest, err.Error())
	}
	answer, err := core.GrantChainRules(map[string]any{"fn": "grantDigest", "grant": grant})
	if err != nil {
		return "", fmt.Errorf("%w: %s", ErrGrantDigest, err.Error())
	}
	var out struct {
		OK    string `json:"ok"`
		Error string `json:"error"`
	}
	if err := core.Into(answer, &out); err != nil {
		return "", err
	}
	if out.Error != "" {
		return "", fmt.Errorf("%w: %s", ErrGrantDigest, out.Error)
	}
	return out.OK, nil
}

// subjectOf returns a credential's credentialSubject when it is an object,
// otherwise nil (which reads as an empty object).
func subjectOf(credential map[string]any) map[string]any {
	subject, _ := credential["credentialSubject"].(map[string]any)
	return subject
}

// jsonList returns value as a list when it is one ([]any or
// []map[string]any).
func jsonList(value any) ([]any, bool) {
	switch v := value.(type) {
	case []any:
		return v, true
	case []map[string]any:
		out := make([]any, len(v))
		for i, m := range v {
			out[i] = m
		}
		return out, true
	}
	return nil, false
}

// maps reads a list of JSON objects (a non-object item becomes nil).
func maps(value any) []map[string]any {
	list, _ := jsonList(value)
	out := make([]map[string]any, len(list))
	for i, item := range list {
		out[i], _ = item.(map[string]any)
	}
	return out
}

// bindingFieldsProblem returns ReasonMalformedDelegation when a
// credentialSubject's own binding fields are malformed (a present
// parentGrantDigest that is not a string, a present delegationChain that is
// not a list, or both a digest and a non-empty chain), else "".
func bindingFieldsProblem(subject any) string {
	ok, err := grantRule(map[string]any{"fn": "bindingFieldsProblem", "subject": subject})
	if err != nil {
		return ReasonMalformedDelegation
	}
	s, _ := ok.(string)
	return s
}

// chainBindingProblem returns the reason an embedded chain's grants are not
// bound to one another (ReasonParentMismatch, ReasonMalformedDelegation or
// ReasonReplicaChainTooLong), or "".
func chainBindingProblem(chain []map[string]any) string {
	ok, err := grantRule(map[string]any{"fn": "chainBindingProblem", "chain": chain})
	if err != nil {
		return ReasonMalformedDelegation
	}
	s, _ := ok.(string)
	return s
}

// IsReplicaGrant reports whether a grant's intent marks it as a replica
// grant (replicaOf).
func IsReplicaGrant(grant map[string]any) bool {
	ok, err := grantRule(map[string]any{"fn": "isReplicaGrant", "grant": grant})
	b, _ := ok.(bool)
	return err == nil && b
}

// presentedChainProblem checks a fleet chain (credentials presented one by
// one, root first): the index of the first credential that is not bound to
// the one before it and the reason, or (-1, "").
func presentedChainProblem(credentials []map[string]any) (int, string) {
	ok, err := grantRule(map[string]any{"fn": "presentedChainProblem", "credentials": credentials})
	if err != nil {
		if len(credentials) > 1 {
			return 1, ReasonMalformedDelegation
		}
		return 0, ReasonMalformedDelegation
	}
	pair, _ := ok.([]any)
	if len(pair) != 2 {
		return -1, ""
	}
	i, _ := pair[0].(float64)
	reason, _ := pair[1].(string)
	return int(i), reason
}

// grantResourceProblem says why a grant for resource would cover less than
// its maker means, with the fix, or "". In a grant * and ** are ordinary
// characters, so a grant for reports/** covers only that text and never
// reports/q3. Wildcards belong in policy rules. A grant already covers
// everything under its resource, so the fix is what stands before the first *.
func grantResourceProblem(resource string) (string, error) {
	if !strings.Contains(resource, "*") {
		return "", nil
	}
	ok, err := grantRule(map[string]any{"fn": "grantResourceProblem", "resource": resource})
	if err != nil {
		return "", err
	}
	s, _ := ok.(string)
	return s, nil
}

// isGrantIntent reports whether an intent names a delegatee (a grant).
func isGrantIntent(intent map[string]any) bool {
	ok, err := grantRule(map[string]any{"fn": "isGrantIntent", "intent": intent})
	b, _ := ok.(bool)
	return err == nil && b
}

// ParentGrants reads a parent the way it arrives as JSON: a single grant (an
// object) or a grant chain (a list of grants, root first). It returns the
// grants root first, with the same checks and texts Sign applies to
// SignOptions.ParentCredential and SignOptions.ParentChain.
func ParentGrants(parent any) ([]map[string]any, error) {
	if m, isMap := parent.(map[string]any); isMap && m == nil {
		parent = nil
	}
	ok, err := grantRule(map[string]any{"fn": "parentGrants", "parent": parent})
	if err != nil {
		return nil, err
	}
	return maps(ok), nil
}

// chainLinks builds the delegation links for grants (root first) and the
// intent signed under them, from the grants alone.
func chainLinks(grants []map[string]any, intent map[string]any) ([]map[string]any, error) {
	ok, err := grantRule(map[string]any{"fn": "chainLinks", "grants": grants, "intent": intent})
	if err != nil {
		return nil, err
	}
	return maps(ok), nil
}

// checkGrantChain runs the signer's check of a grant chain (root first)
// under intent and returns its delegation links.
func checkGrantChain(grants []map[string]any, intent map[string]any) ([]map[string]any, error) {
	ok, err := grantRule(map[string]any{"fn": "checkGrantChain", "grants": grants, "intent": intent})
	if err != nil {
		return nil, err
	}
	return maps(ok), nil
}

// chainCapability returns the effective capability of a grant chain.
func chainCapability(grants []map[string]any, includeTime bool) (map[string]any, error) {
	ok, err := grantRule(map[string]any{"fn": "chainCapability", "grants": grants, "includeTime": includeTime})
	if err != nil {
		return nil, err
	}
	m, _ := ok.(map[string]any)
	return m, nil
}

// GrantChain returns the grant chain to hand the delegatee of grant: the
// grants above it, root first, then grant itself.
//
// parent is the grant chain grant was signed under (SignOptions.ParentChain),
// root first; a sub-grant signed under a single root grant
// (SignOptions.ParentCredential) is handed on with []map[string]any{root}. The
// delegatee passes the result as SignOptions.ParentChain when it signs:
//
//	sub, _ := s.Sign(signer.SignOptions{Intent: intentFor(helperDID), ParentChain: myGrants})
//	handoff, err := signer.GrantChain(myGrants, sub)
//
// The result is a deep copy: it shares no map or slice with parent or grant,
// so changing one never changes the other.
//
// It refuses a grant that names no delegatee, is not issued by the delegatee
// of the last parent grant, or is not bound to it, and a chain that breaks a
// rule of the binding check.
func GrantChain(parent []map[string]any, grant map[string]any) ([]map[string]any, error) {
	var g any = grant
	if grant == nil {
		g = nil
	}
	var p any = parent
	if parent == nil {
		p = []any{}
	}
	ok, err := grantRule(map[string]any{"fn": "grantChain", "parent": p, "grant": g})
	if err != nil {
		return nil, err
	}
	return maps(ok), nil
}

// proofBinding is the parentProofValue a delegation link carries for grant:
// the first 64 code points of its proof binding value (the eddsa-jcs-2022
// proofValue of a proof set, else the first, else the single proof's).
func proofBinding(grant map[string]any) string {
	var value string
	switch proof := grant["proof"].(type) {
	case map[string]any:
		value, _ = proof["proofValue"].(string)
	case []any:
		for _, entry := range proof {
			pm, _ := entry.(map[string]any)
			pv, _ := pm["proofValue"].(string)
			if value == "" {
				value = pv
			}
			if cs, _ := pm["cryptosuite"].(string); cs == CryptosuiteEddsaJcs2022 {
				value = pv
				break
			}
		}
	}
	runes := []rune(value)
	if len(runes) > 64 {
		runes = runes[:64]
	}
	return string(runes)
}
