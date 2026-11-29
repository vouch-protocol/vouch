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
//   - Binding (checked by verifiers for every embedded chain, and by signers
//     before they sign): the first link's grant is a root grant (no digest, no
//     embedded chain). Every later link's grant either carries the digest of
//     the grant before it, or (the older nested form) embeds a chain that is
//     JCS-equal to the links before it in the credential.
//
// Every rule lives here, and the signer, the verifiers and the fleet check call
// into this file, so they agree by construction.

package signer

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/vouch-protocol/vouch/go-sidecar/attenuation"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/jcs"
)

const (
	// ReasonParentMismatch is the reason a grant in a chain is not bound to
	// the grant before it.
	ReasonParentMismatch = "delegation_parent_mismatch"
	// ReasonMalformedDelegation is the reason a delegation chain, or a binding
	// field in it, is present but malformed, or a grant cannot be hashed.
	ReasonMalformedDelegation = "malformed_delegation"

	// ParentGrantDigestField is the credentialSubject field where a sub-grant
	// names its direct parent grant.
	ParentGrantDigestField = "parentGrantDigest"

	// namesParentGrant is the refusal when a single grant that names a parent
	// grant is passed alone.
	namesParentGrant = "this grant names a parent grant; pass the whole grant chain (a list, root first)"
)

// ErrGrantDigest reports a grant that has no digest: it is not a JSON object,
// or it cannot be put in JCS form (a NaN or infinite number, a string that is
// not UTF-8, or a type JSON cannot carry). Verifiers report it as
// malformed_delegation. Test with errors.Is.
var ErrGrantDigest = errors.New("vouch: the grant has no digest")

// The multihash prefix of a SHA-256 digest: code 0x12, length 0x20 (32 bytes).
var multihashSHA256 = []byte{0x12, 0x20}

func grantDigestError(detail string) error {
	return fmt.Errorf("%w: %s", ErrGrantDigest, detail)
}

// grantJCS returns the JCS bytes of value, or an ErrGrantDigest error when it
// has none.
func grantJCS(value any) ([]byte, error) {
	b, err := jcs.Canonicalize(value)
	if err != nil {
		detail := err.Error()
		if len(detail) > 120 {
			detail = detail[:120]
		}
		return nil, grantDigestError("not plain JSON: " + detail)
	}
	return b, nil
}

// GrantDigest returns the digest of a grant, the value a sub-grant puts in
// credentialSubject.parentGrantDigest:
// "u" + base64url_nopad(0x12 0x20 || SHA-256(JCS(grant))), over the whole
// grant object, its proof (or proof set) included. For example
// "uEiCJcGBDXiN3XLgg5yQXBbX0UV019vMoX1n9_Ttuka1VAQ" ("u" and 46 base64url
// characters).
//
// It returns an error wrapping ErrGrantDigest when the grant is nil (not a
// JSON object) or has no JCS form.
func GrantDigest(grant map[string]any) (string, error) {
	if grant == nil {
		return "", grantDigestError("a grant must be a JSON object")
	}
	canonical, err := grantJCS(grant)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	multihash := append(append([]byte{}, multihashSHA256...), sum[:]...)
	return "u" + base64.RawURLEncoding.EncodeToString(multihash), nil
}

// subjectOf returns a credential's credentialSubject when it is an object,
// otherwise nil (which reads as an empty object).
func subjectOf(credential map[string]any) map[string]any {
	subject, _ := credential["credentialSubject"].(map[string]any)
	return subject
}

// jsonList returns a decoded JSON list as []any, and whether the value is a
// list at all. A Go-built []map[string]any counts as a list.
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

// linkList returns links as a JSON list ([]any), for JCS.
func linkList(links []map[string]any) []any {
	out := make([]any, len(links))
	for i, l := range links {
		out[i] = l
	}
	return out
}

// bindingFailure returns the index of the first link whose grant is not
// bound to the grant before it, and the reason; (-1, "") when every link is
// bound. Links are checked in order; for each one: the binding fields'
// types, then both bindings at once, then the binding.
func bindingFailure(chain []map[string]any) (int, string) {
	for i, link := range chain {
		grant, _ := link["parentCredential"].(map[string]any)
		if grant == nil {
			return i, ReasonMalformedDelegation
		}
		subject := subjectOf(grant)
		// A present null, number or object is malformed, never absent (D29).
		rawDigest, hasDigest := subject[ParentGrantDigestField]
		digest, digestIsString := rawDigest.(string)
		if hasDigest && !digestIsString {
			return i, ReasonMalformedDelegation
		}
		rawChain, hasChain := subject["delegationChain"]
		embedded, chainIsList := jsonList(rawChain)
		if hasChain && !chainIsList {
			return i, ReasonMalformedDelegation
		}
		if hasDigest && len(embedded) > 0 {
			return i, ReasonMalformedDelegation
		}
		if i == 0 {
			// The first grant is a root grant: it names no grant above it.
			if hasDigest || len(embedded) > 0 {
				return i, ReasonParentMismatch
			}
			continue
		}
		bound := false
		switch {
		case hasDigest:
			previous, _ := chain[i-1]["parentCredential"].(map[string]any)
			want, err := GrantDigest(previous)
			if err != nil {
				return i, ReasonMalformedDelegation
			}
			bound = digest == want
		case len(embedded) > 0:
			// The older nested form: the grant's own copy of the chain above
			// it must be exactly the links before it.
			own, err := grantJCS(embedded)
			if err != nil {
				return i, ReasonMalformedDelegation
			}
			before, err := grantJCS(linkList(chain[:i]))
			if err != nil {
				return i, ReasonMalformedDelegation
			}
			bound = bytes.Equal(own, before)
		}
		if !bound {
			return i, ReasonParentMismatch
		}
	}
	return -1, ""
}

// chainBindingProblem is the binding rule for an embedded delegation chain:
// "" when every link's grant is bound to the grant before it, otherwise the
// reason. For each link, in order (first failure wins):
//
//   - parentGrantDigest present but not a string, or delegationChain present
//     but not a list: malformed_delegation
//   - the grant carries a digest and a non-empty embedded chain:
//     malformed_delegation
//   - first link: the grant carries a digest or a non-empty embedded chain
//     (not a root grant): delegation_parent_mismatch
//   - later links: the digest is the digest of the previous link's grant, or
//     the embedded chain is JCS-equal to the links before this one; neither:
//     delegation_parent_mismatch
//   - a grant or the chain has no JCS form: malformed_delegation
//
// Verifiers run it at the end of the pre-filter, before any key is resolved,
// and only when every link's parentCredential is an object. A link without
// one is malformed here.
func chainBindingProblem(chain []map[string]any) string {
	_, reason := bindingFailure(chain)
	return reason
}

// presentedChainProblem is the binding rule for credentials presented one by
// one, root first (a fleet chain): the index of the first credential that
// breaks it and the reason, or (-1, "").
//
//   - credential 0 carries a parentGrantDigest: delegation_parent_mismatch
//   - credential i >= 1 carries one that is not the digest of credential i-1:
//     delegation_parent_mismatch
//   - a parentGrantDigest that is not a string, or a credential with no JCS
//     form: malformed_delegation
//
// A credential without a digest is read as before (its place in the chain is
// checked by the issuer and delegatee walk).
func presentedChainProblem(credentials []map[string]any) (int, string) {
	for i, cred := range credentials {
		if cred == nil {
			continue
		}
		raw, has := subjectOf(cred)[ParentGrantDigestField]
		if !has {
			continue
		}
		digest, isString := raw.(string)
		if !isString {
			return i, ReasonMalformedDelegation
		}
		if i == 0 {
			return i, ReasonParentMismatch
		}
		previous := credentials[i-1]
		if previous == nil {
			return i, ReasonParentMismatch
		}
		want, err := GrantDigest(previous)
		if err != nil {
			return i, ReasonMalformedDelegation
		}
		if digest != want {
			return i, ReasonParentMismatch
		}
	}
	return -1, ""
}

// ---------------------------------------------------------------------------
// Grant chains (the signing side)
// ---------------------------------------------------------------------------

func embeddedChain(grant map[string]any) []any {
	chain, _ := jsonList(subjectOf(grant)["delegationChain"])
	return chain
}

// isGrantIntent reports whether an intent names a delegatee (a non-empty
// string), so what is signed with it is a grant.
func isGrantIntent(intent map[string]any) bool {
	delegatee, _ := intent["delegatee"].(string)
	return delegatee != ""
}

// parentGrantsOfGrant returns the grants a single parent grant stands for,
// root first: a root grant, or an older grant that embeds the chain above it,
// whose embedded grants come first. A single grant that names a parent grant
// by digest is refused, because the grants above it are missing.
func parentGrantsOfGrant(parent map[string]any) ([]map[string]any, error) {
	subject := subjectOf(parent)
	if _, has := subject[ParentGrantDigestField]; has {
		return nil, errors.New(namesParentGrant)
	}
	raw, has := subject["delegationChain"]
	links, isList := jsonList(raw)
	if has && !isList {
		return nil, errors.New("Delegation refused: the parent grant's delegationChain is not a list")
	}
	grants := make([]map[string]any, 0, len(links)+1)
	for _, item := range links {
		link, _ := item.(map[string]any)
		grant, _ := link["parentCredential"].(map[string]any)
		if grant == nil {
			return nil, errors.New(
				"Delegation refused: a link in the parent grant's delegationChain carries no signed grant",
			)
		}
		grants = append(grants, grant)
	}
	return append(grants, parent), nil
}

// parentGrantsOfChain returns a grant chain's grants as they are, root first.
func parentGrantsOfChain(chain []map[string]any) ([]map[string]any, error) {
	if len(chain) == 0 {
		return nil, errors.New("Delegation refused: the grant chain is empty")
	}
	for _, grant := range chain {
		if grant == nil {
			return nil, errors.New("Delegation refused: every grant in the grant chain must be an object")
		}
	}
	return append([]map[string]any{}, chain...), nil
}

// intentOf returns a grant's intent object.
func intentOf(grant map[string]any) (map[string]any, error) {
	intent, _ := subjectOf(grant)["intent"].(map[string]any)
	if intent == nil {
		return nil, errors.New("Delegation refused: the parent grant carries no intent object")
	}
	return intent, nil
}

// delegationLink returns the delegation link for one grant (Specification
// 9.2), in the shape every verifier reads: the intent is the one signed at the
// next step.
func delegationLink(grant map[string]any, intent map[string]any) (map[string]any, error) {
	grantIntent, err := intentOf(grant)
	if err != nil {
		return nil, err
	}
	issuer, has := grant["issuer"]
	if !has {
		issuer = ""
	}
	binding := parentProofBindingValue(grant)
	if len(binding) > 64 {
		binding = binding[:64]
	}
	return map[string]any{
		"issuer":           issuer,
		"subject":          grantIntent["delegatee"],
		"intent":           intent,
		"validFrom":        grant["validFrom"],
		"validUntil":       grant["validUntil"],
		"parentProofValue": binding,
		"parentCredential": grant,
	}, nil
}

// chainLinks returns the delegation links for a credential signed under
// grants (root first) with intent: one link per grant. Link j's intent is the
// intent of grant j+1, and the last link's is intent.
//
// When a grant embeds the chain above it (the older nested form), the links
// before it are copied from it verbatim, so they stay JCS-equal to what that
// grant signed.
func chainLinks(grants []map[string]any, intent map[string]any) ([]map[string]any, error) {
	var links []map[string]any
	start := 0
	for j := len(grants) - 1; j >= 0; j-- {
		embedded := embeddedChain(grants[j])
		if len(embedded) == 0 {
			continue
		}
		same := len(embedded) == j
		copied := make([]map[string]any, 0, len(embedded))
		for i := 0; same && i < len(embedded); i++ {
			link, _ := embedded[i].(map[string]any)
			grant, _ := link["parentCredential"].(map[string]any)
			if link == nil || grant == nil {
				same = false
				break
			}
			own, err := grantJCS(grant)
			if err != nil {
				return nil, err
			}
			given, err := grantJCS(grants[i])
			if err != nil {
				return nil, err
			}
			if !bytes.Equal(own, given) {
				same = false
				break
			}
			copied = append(copied, link)
		}
		if !same {
			return nil, fmt.Errorf(
				"Delegation refused: grant %d of the grant chain embeds a chain that is not the grants before it",
				j+1,
			)
		}
		links = copied
		start = j
		break
	}
	for j := start; j < len(grants); j++ {
		stepIntent := intent
		if j+1 < len(grants) {
			next, err := intentOf(grants[j+1])
			if err != nil {
				return nil, err
			}
			stepIntent = next
		}
		link, err := delegationLink(grants[j], stepIntent)
		if err != nil {
			return nil, err
		}
		links = append(links, link)
	}
	return links, nil
}

// chainIssuer returns a grant's issuer as the Python reference reads it: the
// issuer value, or the id of an issuer object.
func chainIssuer(grant map[string]any) any {
	issuer := grant["issuer"]
	if obj, ok := issuer.(map[string]any); ok {
		return obj["id"]
	}
	return issuer
}

// checkGrantChain checks a grant chain from its link fields and builds the
// links for intent signed under it (see chainLinks).
//
// Each grant is a signed credential with an intent, each grant's delegatee is
// the next grant's issuer, and every grant is bound to the grant before it
// (chainBindingProblem). Who the last delegatee is, and whether intent stays
// inside the chain, are the signer's checks.
func checkGrantChain(grants []map[string]any, intent map[string]any) ([]map[string]any, error) {
	for _, grant := range grants {
		if _, err := intentOf(grant); err != nil {
			return nil, err
		}
		if !pyTruthy(grant["issuer"]) || !isProofContainer(grant["proof"]) {
			return nil, errors.New("Delegation refused: the parent grant is not a signed credential")
		}
	}
	for j := 0; j < len(grants)-1; j++ {
		grantIntent, _ := intentOf(grants[j])
		delegatee, _ := grantIntent["delegatee"].(string)
		if delegatee == "" {
			return nil, fmt.Errorf("Delegation refused: grant %d of the grant chain names no delegatee", j+1)
		}
		next := chainIssuer(grants[j+1])
		if s, ok := next.(string); !ok || s != delegatee {
			return nil, fmt.Errorf(
				"Delegation refused: grant %d of the grant chain names delegatee %s, but grant %d is issued by %s",
				j+1, pyRepr(delegatee), j+2, pyRepr(next),
			)
		}
	}
	links, err := chainLinks(grants, intent)
	if err != nil {
		return nil, err
	}
	if index, reason := bindingFailure(links); index >= 0 {
		return nil, fmt.Errorf(
			"Delegation refused: grant %d of the grant chain is not bound to the grant before it (%s)",
			index+1, reason,
		)
	}
	return links, nil
}

// chainCapability returns the effective capability at the end of a grant
// chain: the last grant's view, with every dimension it omits inherited from
// the grants above it (the same fold attenuation.EffectiveCapability does over
// an embedded chain).
func chainCapability(grants []map[string]any, includeTime bool) (map[string]any, error) {
	if len(grants) == 0 {
		return nil, errors.New("Delegation refused: the grant chain is empty")
	}
	effective := attenuation.CapabilityView(grants[0], includeTime)
	for _, grant := range grants[1:] {
		effective = attenuation.Inherit(effective, attenuation.CapabilityView(grant, includeTime))
	}
	return effective, nil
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
// It refuses a grant that names no delegatee, is not issued by the delegatee
// of the last parent grant, or is not bound to it, and a chain that breaks a
// rule of the binding check.
func GrantChain(parent []map[string]any, grant map[string]any) ([]map[string]any, error) {
	grants, err := parentGrantsOfChain(parent)
	if err != nil {
		return nil, err
	}
	if grant == nil {
		return nil, errors.New("grant must be a signed grant (a dict)")
	}
	grantIntent, err := intentOf(grant)
	if err != nil {
		return nil, err
	}
	if !isGrantIntent(grantIntent) {
		return nil, errors.New("this credential names no delegatee, so nobody can sign under it")
	}
	full := append(grants, grant)
	if _, err := checkGrantChain(full, grantIntent); err != nil {
		return nil, err
	}
	return full, nil
}

// isProofContainer reports whether a proof value is an object or a list (a
// proof set), the shapes a signed credential carries.
func isProofContainer(proof any) bool {
	switch proof.(type) {
	case map[string]any, []any, []map[string]any:
		return true
	}
	return false
}

// pyTruthy reports whether a decoded JSON value is true in Python's sense:
// not null, false, zero, an empty string, an empty list or an empty object.
func pyTruthy(value any) bool {
	switch v := value.(type) {
	case nil:
		return false
	case bool:
		return v
	case string:
		return v != ""
	case float64:
		return v != 0
	case float32:
		return v != 0
	case int:
		return v != 0
	case int64:
		return v != 0
	case []any:
		return len(v) > 0
	case []map[string]any:
		return len(v) > 0
	case map[string]any:
		return len(v) > 0
	case json.Number:
		f, err := v.Float64()
		return err != nil || f != 0
	}
	return true
}

// pyRepr renders a value the way Python's repr() does in the reference's
// refusal texts: a string in quotes, None for null.
func pyRepr(value any) string {
	switch v := value.(type) {
	case nil:
		return "None"
	case bool:
		if v {
			return "True"
		}
		return "False"
	case string:
		quote := "'"
		if strings.Contains(v, "'") && !strings.Contains(v, `"`) {
			quote = `"`
		}
		var b strings.Builder
		b.WriteString(quote)
		for _, r := range v {
			switch {
			case r == '\\':
				b.WriteString(`\\`)
			case string(r) == quote:
				b.WriteString(`\` + quote)
			case r == '\n':
				b.WriteString(`\n`)
			case r == '\r':
				b.WriteString(`\r`)
			case r == '\t':
				b.WriteString(`\t`)
			case r < 0x20 || r == 0x7f:
				fmt.Fprintf(&b, `\x%02x`, r)
			default:
				b.WriteRune(r)
			}
		}
		b.WriteString(quote)
		return b.String()
	}
	return fmt.Sprintf("%v", value)
}
