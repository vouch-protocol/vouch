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
	"math"
	"math/big"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"unicode"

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
	// ReasonReplicaChainTooLong is the reason a chain goes on past a replica
	// grant: a replica cannot hand its authority on.
	ReasonReplicaChainTooLong = "replica_chain_too_long"
	// ReplicaOf is the intent field that marks a replica grant.
	ReplicaOf = "replicaOf"

	// ParentGrantDigestField is the credentialSubject field where a sub-grant
	// names its direct parent grant.
	ParentGrantDigestField = "parentGrantDigest"

	// namesParentGrant is the refusal when a single grant that names a parent
	// grant is passed alone.
	namesParentGrant = "this grant names a parent grant; pass the whole grant chain (a list, root first)"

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
		return nil, grantDigestError("not plain JSON (" + jcsErrorKind(err) + ")")
	}
	return b, nil
}

// jcsErrorKind names the kind of a JCS error with the Python reference's
// exception names: UnicodeEncodeError for text that is not UTF-8 (or a lone
// surrogate), TypeError for a type JSON cannot carry, ValueError for anything
// else (a NaN or infinite number, a number that cannot be read).
func jcsErrorKind(err error) string {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "UTF-8"), strings.Contains(msg, "surrogate"):
		return "UnicodeEncodeError"
	case strings.Contains(msg, "cannot serialize value of type"), strings.Contains(msg, "round-trip failed"):
		return "TypeError"
	}
	return "ValueError"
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

// bindingFieldsProblem is the shape of a credential's own binding fields, read
// from its credentialSubject: "" when they are well formed, otherwise
// malformed_delegation.
//
//   - parentGrantDigest present and not a string: malformed_delegation
//   - delegationChain present and not a list: malformed_delegation
//   - a digest together with a non-empty delegationChain: malformed_delegation
//
// A present null, number or object is malformed, never absent (D29). An empty
// delegationChain is no chain. The verifiers apply this to the credential they
// verify (its shape check), to every grant in an embedded chain and to every
// credential in a fleet chain. A subject that is not an object carries no
// binding fields.
func bindingFieldsProblem(value any) string {
	subject, ok := value.(map[string]any)
	if !ok {
		return ""
	}
	rawDigest, hasDigest := subject[ParentGrantDigestField]
	if _, isString := rawDigest.(string); hasDigest && !isString {
		return ReasonMalformedDelegation
	}
	rawChain, hasChain := subject["delegationChain"]
	embedded, isList := jsonList(rawChain)
	if hasChain && !isList {
		return ReasonMalformedDelegation
	}
	if hasDigest && len(embedded) > 0 {
		return ReasonMalformedDelegation
	}
	return ""
}

// bindingFailure returns the index of the first link whose grant is not
// bound to the grant before it, and the reason; (-1, "") when every link is
// bound. Links are checked in order; for each one: the binding fields' shape
// (bindingFieldsProblem), then the binding.
func bindingFailure(chain []map[string]any) (int, string) {
	for i, link := range chain {
		grant, _ := link["parentCredential"].(map[string]any)
		if grant == nil {
			return i, ReasonMalformedDelegation
		}
		subject := subjectOf(grant)
		if reason := bindingFieldsProblem(subject); reason != "" {
			return i, reason
		}
		rawDigest, hasDigest := subject[ParentGrantDigestField]
		digest, _ := rawDigest.(string)
		embedded, _ := jsonList(subject["delegationChain"])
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
//   - the link carries no grant object: malformed_delegation
//   - parentGrantDigest present but not a string, or delegationChain present
//     but not a list: malformed_delegation
//   - the grant carries a digest and a non-empty embedded chain
//     (bindingFieldsProblem): malformed_delegation
//   - first link: the grant carries a digest or a non-empty embedded chain
//     (not a root grant): delegation_parent_mismatch
//   - later links: the digest is the digest of the previous link's grant, or
//     the embedded chain is JCS-equal to the links before this one; neither:
//     delegation_parent_mismatch
//   - a grant or the chain has no JCS form: malformed_delegation
//
// Then, once every link is bound: a replica grant (its intent carries
// replicaOf) anywhere but in the last link is replica_chain_too_long (a
// replica cannot hand its authority on).
//
// Verifiers run it at the end of the pre-filter, before any key is resolved,
// and only when every link's parentCredential is an object. A link without
// one is malformed here.
func chainBindingProblem(chain []map[string]any) string {
	if _, reason := bindingFailure(chain); reason != "" {
		return reason
	}
	if replicaFailure(chain) >= 0 {
		return ReasonReplicaChainTooLong
	}
	return ""
}

// IsReplicaGrant reports whether a grant's intent marks it as a replica
// grant (replicaOf).
func IsReplicaGrant(grant map[string]any) bool {
	intent, _ := subjectOf(grant)["intent"].(map[string]any)
	_, ok := intent[ReplicaOf]
	return intent != nil && ok
}

// replicaFailure returns the index of the first link before the last whose
// grant is a replica grant, or -1.
func replicaFailure(chain []map[string]any) int {
	for i := 0; i+1 < len(chain); i++ {
		grant, _ := chain[i]["parentCredential"].(map[string]any)
		if grant != nil && IsReplicaGrant(grant) {
			return i
		}
	}
	return -1
}

// presentedChainProblem is the binding rule for credentials presented one by
// one, root first (a fleet chain): the index of the first credential that
// breaks it and the reason, or (-1, "").
//
// For each credential, in order (first failure wins):
//
//   - the credential is not an object (nil): malformed_delegation (the fleet
//     verifier refuses it before this runs: "credential {i} is not a JSON
//     object")
//   - parentGrantDigest present and not a string, delegationChain present and
//     not a list, or a digest together with a non-empty delegationChain:
//     malformed_delegation
//   - credential 0 carries a digest or a non-empty delegationChain (it is not
//     a root grant): delegation_parent_mismatch
//   - credential i >= 1 carries a digest that is not the digest of credential
//     i-1: delegation_parent_mismatch
//   - credential i >= 1 carries a non-empty delegationChain (an older nested
//     sub-grant, or a credential that embeds its chain) whose last link's
//     parentCredential is not an object JCS-equal to credential i-1:
//     delegation_parent_mismatch
//   - a credential, or that last link's grant, has no JCS form:
//     malformed_delegation
//
// A credential with neither binding is read as before (its place in the chain
// is checked by the issuer and delegatee walk).
func presentedChainProblem(credentials []map[string]any) (int, string) {
	for i, cred := range credentials {
		if cred == nil {
			return i, ReasonMalformedDelegation
		}
		subject := subjectOf(cred)
		if reason := bindingFieldsProblem(subject); reason != "" {
			return i, reason
		}
		rawDigest, hasDigest := subject[ParentGrantDigestField]
		embedded, _ := jsonList(subject["delegationChain"])
		if i == 0 {
			// The first credential is a root grant: it names nothing above it.
			if hasDigest || len(embedded) > 0 {
				return i, ReasonParentMismatch
			}
			continue
		}
		if !hasDigest && len(embedded) == 0 {
			continue
		}
		previous := credentials[i-1]
		bound := false
		if hasDigest {
			want, err := GrantDigest(previous)
			if err != nil {
				return i, ReasonMalformedDelegation
			}
			bound = rawDigest.(string) == want
		} else {
			// The older nested form, or a credential that embeds its chain: the
			// chain it carries ends at the credential before it.
			last, _ := embedded[len(embedded)-1].(map[string]any)
			lastGrant, _ := last["parentCredential"].(map[string]any)
			if lastGrant != nil {
				own, err := grantJCS(lastGrant)
				if err != nil {
					return i, ReasonMalformedDelegation
				}
				before, err := grantJCS(previous)
				if err != nil {
					return i, ReasonMalformedDelegation
				}
				bound = bytes.Equal(own, before)
			}
		}
		if !bound {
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

// firstCodePoints returns the first n code points of s (Python's s[:n]), never
// cutting a character in two.
func firstCodePoints(s string, n int) string {
	count := 0
	for i := range s {
		if count == n {
			return s[:i]
		}
		count++
	}
	return s
}

// proofBinding is the parentProofValue a delegation link carries for grant:
// the first 64 code points of its proof binding value.
func proofBinding(grant map[string]any) string {
	return firstCodePoints(parentProofBindingValue(grant), 64)
}

// deepCopyJSON returns a copy of a JSON value that shares no map or slice
// with it (Python's copy.deepcopy). Decoded JSON (map[string]any, []any) and
// Go-built values (any map, slice or pointer) are copied all the way down;
// strings, numbers, booleans and null are values already.
func deepCopyJSON(value any) any {
	switch v := value.(type) {
	case nil, bool, string, float64, json.Number:
		return v
	case map[string]any:
		if v == nil {
			return v
		}
		out := make(map[string]any, len(v))
		for k, item := range v {
			out[k] = deepCopyJSON(item)
		}
		return out
	case []any:
		if v == nil {
			return v
		}
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = deepCopyJSON(item)
		}
		return out
	case []map[string]any:
		if v == nil {
			return v
		}
		out := make([]map[string]any, len(v))
		for i, item := range v {
			out[i], _ = deepCopyJSON(item).(map[string]any)
		}
		return out
	}
	return deepCopyValue(reflect.ValueOf(value)).Interface()
}

// deepCopyValue is deepCopyJSON for any other Go value, by reflection.
func deepCopyValue(v reflect.Value) reflect.Value {
	switch v.Kind() {
	case reflect.Interface:
		if v.IsNil() {
			return v
		}
		out := reflect.New(v.Type()).Elem()
		out.Set(deepCopyValue(v.Elem()))
		return out
	case reflect.Map:
		if v.IsNil() {
			return v
		}
		out := reflect.MakeMapWithSize(v.Type(), v.Len())
		for iter := v.MapRange(); iter.Next(); {
			out.SetMapIndex(iter.Key(), deepCopyValue(iter.Value()))
		}
		return out
	case reflect.Slice:
		if v.IsNil() {
			return v
		}
		out := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
		for i := 0; i < v.Len(); i++ {
			out.Index(i).Set(deepCopyValue(v.Index(i)))
		}
		return out
	case reflect.Array:
		out := reflect.New(v.Type()).Elem()
		for i := 0; i < v.Len(); i++ {
			out.Index(i).Set(deepCopyValue(v.Index(i)))
		}
		return out
	case reflect.Ptr:
		if v.IsNil() {
			return v
		}
		out := reflect.New(v.Elem().Type())
		out.Elem().Set(deepCopyValue(v.Elem()))
		return out
	}
	return v
}

// copyLink is a deep copy of a delegation link.
func copyLink(link map[string]any) map[string]any {
	out, _ := deepCopyJSON(link).(map[string]any)
	return out
}

// delegationLink returns the delegation link for one grant (Specification
// 9.2), in the shape every verifier reads: the intent is the one signed at the
// next step.
//
// The link's issuer is the grant's issuer as a string (the id of an issuer
// object; "" when it is neither). The intent and the grant are deep copies,
// so the link shares nothing with the caller's objects.
func delegationLink(grant map[string]any, intent map[string]any) (map[string]any, error) {
	grantIntent, err := intentOf(grant)
	if err != nil {
		return nil, err
	}
	issuer, _ := chainIssuer(grant).(string)
	return map[string]any{
		"issuer":           issuer,
		"subject":          deepCopyJSON(grantIntent["delegatee"]),
		"intent":           deepCopyJSON(intent),
		"validFrom":        deepCopyJSON(grant["validFrom"]),
		"validUntil":       deepCopyJSON(grant["validUntil"]),
		"parentProofValue": proofBinding(grant),
		"parentCredential": deepCopyJSON(grant),
	}, nil
}

// chainLinks returns the delegation links for a credential signed under
// grants (root first) with intent: one link per grant. Link j's intent is the
// intent of grant j+1, and the last link's is intent.
//
// When a grant embeds the chain above it (the older nested form), the links
// before it are copied from it verbatim, so they stay JCS-equal to what that
// grant signed. Each copied link must carry grant i of the chain, name grant
// i's issuer as its issuer, and name grant i's delegatee as its subject.
//
// Every link is a deep copy: the result shares no object with grants, intent
// or the links a nested grant embeds.
//
// Every grant is checked first: a grant that is not an object (nil) or whose
// subject carries no intent object is refused with "Delegation refused: the
// parent grant carries no intent object".
func chainLinks(grants []map[string]any, intent map[string]any) ([]map[string]any, error) {
	for _, grant := range grants {
		if _, err := intentOf(grant); err != nil {
			return nil, err
		}
	}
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
		for i, link := range copied {
			if !pyEqual(link["issuer"], chainIssuer(grants[i])) {
				return nil, fmt.Errorf(
					"Delegation refused: grant %d of the grant chain embeds a link whose issuer is not the issuer of grant %d",
					j+1, i+1,
				)
			}
			grantIntent, err := intentOf(grants[i])
			if err != nil {
				return nil, err
			}
			if !pyEqual(link["subject"], grantIntent["delegatee"]) {
				return nil, fmt.Errorf(
					"Delegation refused: grant %d of the grant chain embeds a link whose subject is not the delegatee of grant %d",
					j+1, i+1,
				)
			}
		}
		links = make([]map[string]any, len(copied))
		for i, link := range copied {
			links[i] = copyLink(link)
		}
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
// The rules, in order (first failure wins):
//
//   - each grant is an object (not nil) whose subject carries an intent
//     object ("Delegation refused: the parent grant carries no intent
//     object"), is signed, and is issued by a DID string (an issuer object's
//     string id counts, and the link carries the string);
//   - each grant's delegatee is the next grant's issuer;
//   - a link copied from an older nested grant names that grant's issuer and
//     delegatee (chainLinks);
//   - every grant is bound to the grant before it (chainBindingProblem);
//   - with two grants or more: the first grant writes down every dimension in
//     a form that can be compared, time included ("Delegation refused: grant
//     1 of the grant chain has a malformed '{dimension}'",
//     attenuation.MalformedDimension), and no grant is broader than the
//     grants before it on any dimension, time included
//     (attenuation.FirstBroaderStep over the grants), so a window clamped to
//     the last grant sits inside every grant above it.
//
// Who the last delegatee is, and whether intent stays inside the chain, are
// the signer's checks. No signature is checked here: the verifier checks
// every grant's proof.
func checkGrantChain(grants []map[string]any, intent map[string]any) ([]map[string]any, error) {
	for j, grant := range grants {
		if _, err := intentOf(grant); err != nil {
			return nil, err
		}
		if !pyTruthy(grant["issuer"]) || !isProofContainer(grant["proof"]) {
			return nil, errors.New("Delegation refused: the parent grant is not a signed credential")
		}
		if _, isString := chainIssuer(grant).(string); !isString {
			return nil, fmt.Errorf(
				"Delegation refused: grant %d of the grant chain has an issuer that is not a string or an object with a string id",
				j+1,
			)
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
	replica := replicaFailure(links)
	if replica < 0 && len(grants) > 0 && IsReplicaGrant(grants[len(grants)-1]) && isGrantIntent(intent) {
		replica = len(grants) - 1
	}
	if replica >= 0 {
		return nil, fmt.Errorf(
			"Delegation refused: grant %d of the grant chain is a replica grant, and a replica cannot hand its authority on (replica_chain_too_long)",
			replica+1,
		)
	}
	// A single grant has no grant before it; the signer checks the new intent
	// against it.
	if len(grants) > 1 {
		views := make([]map[string]any, len(grants))
		for i, grant := range grants {
			views[i] = attenuation.CapabilityView(grant, true)
		}
		// A malformed bound on the first grant is named as such: nothing in
		// the chain can be shown to sit inside it.
		if dimension := attenuation.MalformedDimension(views[0]); dimension != "" {
			return nil, fmt.Errorf(
				"Delegation refused: grant 1 of the grant chain has a malformed %s", pyRepr(dimension),
			)
		}
		if dimension := attenuation.FirstBroaderStep(views); dimension != "" {
			return nil, fmt.Errorf(
				"Delegation refused: a grant in the grant chain is broader than the grant before it on %s",
				pyRepr(dimension),
			)
		}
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
// The result is a deep copy: it shares no map or slice with parent or grant,
// so changing one never changes the other.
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
	out := make([]map[string]any, len(full))
	for i, g := range full {
		out[i], _ = deepCopyJSON(g).(map[string]any)
	}
	return out, nil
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

// pyNumber reads a JSON number the way Python's json module does: an integer
// literal is an int (exact, any size), anything else a float. ok is false for
// a value that is not a number. A Go float64 that holds a whole number below
// 2^53 is read as the int it was decoded from.
func pyNumber(value any) (integer *big.Int, float float64, isInt bool, ok bool) {
	switch v := value.(type) {
	case bool:
		// Python's bool is an int: True == 1.
		if v {
			return big.NewInt(1), 0, true, true
		}
		return big.NewInt(0), 0, true, true
	case int:
		return big.NewInt(int64(v)), 0, true, true
	case int8:
		return big.NewInt(int64(v)), 0, true, true
	case int16:
		return big.NewInt(int64(v)), 0, true, true
	case int32:
		return big.NewInt(int64(v)), 0, true, true
	case int64:
		return big.NewInt(v), 0, true, true
	case uint:
		return new(big.Int).SetUint64(uint64(v)), 0, true, true
	case uint8:
		return big.NewInt(int64(v)), 0, true, true
	case uint16:
		return big.NewInt(int64(v)), 0, true, true
	case uint32:
		return big.NewInt(int64(v)), 0, true, true
	case uint64:
		return new(big.Int).SetUint64(v), 0, true, true
	case float32:
		return pyNumber(float64(v))
	case float64:
		if v == math.Trunc(v) && math.Abs(v) < 1<<53 {
			return big.NewInt(int64(v)), 0, true, true
		}
		return nil, v, false, true
	case json.Number:
		s := string(v)
		if !strings.ContainsAny(s, ".eE") {
			if n, good := new(big.Int).SetString(s, 10); good {
				return n, 0, true, true
			}
		}
		f, err := strconv.ParseFloat(s, 64)
		if err != nil && !errors.Is(err, strconv.ErrRange) {
			return nil, 0, false, false
		}
		return nil, f, false, true
	}
	return nil, 0, false, false
}

// pyEqual reports whether two JSON values are equal the way Python's == says:
// numbers by value (True == 1, 1 == 1.0), strings exactly, lists item by item
// and objects key by key. Values of different kinds are not equal.
func pyEqual(a, b any) bool {
	if ai, af, aInt, aNum := pyNumber(a); aNum {
		bi, bf, bInt, bNum := pyNumber(b)
		if !bNum {
			return false
		}
		switch {
		case aInt && bInt:
			return ai.Cmp(bi) == 0
		case aInt:
			return !math.IsNaN(bf) && !math.IsInf(bf, 0) && new(big.Float).SetInt(ai).Cmp(big.NewFloat(bf)) == 0
		case bInt:
			return !math.IsNaN(af) && !math.IsInf(af, 0) && new(big.Float).SetInt(bi).Cmp(big.NewFloat(af)) == 0
		}
		return af == bf
	}
	switch x := a.(type) {
	case nil:
		return b == nil
	case string:
		y, ok := b.(string)
		return ok && x == y
	case map[string]any:
		y, ok := b.(map[string]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for k, v := range x {
			w, has := y[k]
			if !has || !pyEqual(v, w) {
				return false
			}
		}
		return true
	}
	if xs, ok := jsonList(a); ok {
		ys, ok := jsonList(b)
		if !ok || len(xs) != len(ys) {
			return false
		}
		for i := range xs {
			if !pyEqual(xs[i], ys[i]) {
				return false
			}
		}
		return true
	}
	return reflect.DeepEqual(a, b)
}

// pyRepr renders a value the way Python's repr() does in the reference's
// refusal texts: None, True and False; a number as Python prints the int or
// float json.loads makes of it; a string in quotes with what
// str.isprintable() rejects escaped; a list or an object rendered item by
// item. Object keys come in sorted order (a Go map keeps no document order;
// Python follows the order the object was written in).
func pyRepr(value any) string {
	var b strings.Builder
	writePyRepr(&b, value)
	return b.String()
}

func writePyRepr(b *strings.Builder, value any) {
	switch v := value.(type) {
	case nil:
		b.WriteString("None")
		return
	case bool:
		if v {
			b.WriteString("True")
		} else {
			b.WriteString("False")
		}
		return
	case string:
		writePyString(b, v)
		return
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteString(", ")
			}
			writePyString(b, k)
			b.WriteString(": ")
			writePyRepr(b, v[k])
		}
		b.WriteByte('}')
		return
	}
	if items, ok := jsonList(value); ok {
		b.WriteByte('[')
		for i, item := range items {
			if i > 0 {
				b.WriteString(", ")
			}
			writePyRepr(b, item)
		}
		b.WriteByte(']')
		return
	}
	if integer, float, isInt, ok := pyNumber(value); ok {
		if isInt {
			b.WriteString(integer.String())
		} else {
			b.WriteString(pyFloatRepr(float))
		}
		return
	}
	fmt.Fprintf(b, "%v", value)
}

// writePyString writes a string the way Python's repr() does: in single
// quotes, or double quotes when it holds a single quote and no double quote;
// a backslash, the quote, \t, \n and \r escaped; and every other character
// str.isprintable() rejects (categories Cc, Cf, Cs, Co, Cn, Zl, Zp and every
// Zs but the space) as \xhh, \uhhhh or \Uhhhhhhhh.
func writePyString(b *strings.Builder, s string) {
	quote := byte('\'')
	if strings.Contains(s, "'") && !strings.Contains(s, `"`) {
		quote = '"'
	}
	b.WriteByte(quote)
	for _, r := range s {
		switch {
		case r == '\\':
			b.WriteString(`\\`)
		case r == rune(quote):
			b.WriteByte('\\')
			b.WriteByte(quote)
		case r == '\t':
			b.WriteString(`\t`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case pyPrintable(r):
			b.WriteRune(r)
		case r < 0x100:
			fmt.Fprintf(b, `\x%02x`, r)
		case r < 0x10000:
			fmt.Fprintf(b, `\u%04x`, r)
		default:
			fmt.Fprintf(b, `\U%08x`, r)
		}
	}
	b.WriteByte(quote)
}

// pyPrintable is Python's str.isprintable() for one character: a letter,
// mark, number, punctuation or symbol, or the ASCII space (every character
// outside the Other and Separator categories, and the space). Go's
// unicode.IsPrint is the same set. A byte that is not UTF-8 decodes as U+FFFD
// and prints as it.
func pyPrintable(r rune) bool {
	return unicode.IsPrint(r)
}

// pyFloatRepr formats a float the way Python's repr() does: the shortest
// digits that read back as the same float, in fixed notation when the decimal
// point sits between 16 places to the left and 4 to the right of the first
// digit (1e-04 is 0.0001, 1e16 is 1e+16), always with a ".0" or a fraction,
// otherwise in scientific notation with a signed two-digit exponent.
func pyFloatRepr(f float64) string {
	switch {
	case math.IsNaN(f):
		return "nan"
	case math.IsInf(f, 1):
		return "inf"
	case math.IsInf(f, -1):
		return "-inf"
	}
	sign := ""
	if math.Signbit(f) {
		sign = "-"
		f = -f
	}
	if f == 0 {
		return sign + "0.0"
	}
	// The shortest digits, and the exponent of the first digit.
	e := strconv.FormatFloat(f, 'e', -1, 64)
	mantissa, expText, _ := strings.Cut(e, "e")
	digits := strings.Replace(mantissa, ".", "", 1)
	exp, _ := strconv.Atoi(expText)
	decpt := exp + 1 // the value is 0.digits * 10^decpt
	if decpt <= -4 || decpt > 16 {
		out := digits[:1]
		if len(digits) > 1 {
			out += "." + digits[1:]
		}
		expSign := "+"
		if exp < 0 {
			expSign = "-"
			exp = -exp
		}
		return fmt.Sprintf("%s%se%s%02d", sign, out, expSign, exp)
	}
	var out string
	switch {
	case decpt <= 0:
		out = "0." + strings.Repeat("0", -decpt) + digits
	case decpt >= len(digits):
		out = digits + strings.Repeat("0", decpt-len(digits)) + ".0"
	default:
		out = digits[:decpt] + "." + digits[decpt:]
	}
	return sign + out
}
