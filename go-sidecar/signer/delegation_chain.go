package signer

import (
	"crypto/ed25519"
	"strings"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"

	"github.com/vouch-protocol/vouch/go-sidecar/attenuation"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/timefmt"
)

// VerifyDelegationChain verifies a credential's embedded delegationChain
// (Specification 9.3). It returns "" when the chain is valid (or absent),
// otherwise a reason code. It is a faithful port of
// vouch.verifier.verify_delegation_chain (Python is the reference); the shared
// vectors in test-vectors/delegation-chain are the contract.
//
// rootDIDs names the trusted roots the chain must start from (a bare domain
// means its did:web; a root that is neither a DID nor a domain refuses); with
// none (nil or empty) a present chain is refused with "untrusted_principal".
// rootKeys supplies keys for non-did:key grant issuers; did:key issuers
// resolve offline, and a supplied key for a did:key must be the key the DID
// encodes.
//
// Before any key is resolved or signature checked: first the credential's own
// binding fields (a present delegationChain is a list, a present
// parentGrantDigest is a string, and the credential does not carry a digest
// together with a non-empty delegationChain, else "malformed_delegation");
// then a chain whose JCS encoding is larger than MaxEncodedChainBytes is
// refused with
// "verifier_budget_exceeded" (there is no fixed depth limit), then the
// trusted roots must be known, then the link fields alone must show a
// continuous chain (each link's issuer is the previous link's subject, the last
// link's subject is the credential's issuer) that starts at a trusted root,
// and, when every link carries its grant as an object, every grant must be
// bound to the grant before it: the first grant is a root grant, and every
// later grant carries the digest of the grant before it (parentGrantDigest) or
// embeds a chain equal to the links before it ("delegation_parent_mismatch";
// a binding field of the wrong type, both bindings on one grant, or a grant
// with no JCS form is "malformed_delegation").
func VerifyDelegationChain(
	credential map[string]any,
	nowISO string,
	clockSkewSeconds int64,
	rootKeys map[string]ed25519.PublicKey,
	rootDIDs []string,
) string {
	if timefmt.CheckSkew(clockSkewSeconds) != nil {
		return "malformed_delegation"
	}
	now, err := parseISO8601(nowISO)
	if err != nil {
		return "malformed_delegation"
	}
	// Roots are read the way every verifier reads them: a bare domain means
	// its did:web, and a root that is neither a DID nor a domain refuses.
	normalizedDIDs := make([]string, 0, len(rootDIDs))
	for _, r := range rootDIDs {
		did, err := NormalizeTrustedRoot(r)
		if err != nil {
			return reasonUntrustedPrincipal
		}
		normalizedDIDs = append(normalizedDIDs, did)
	}
	var normalizedKeys map[string]ed25519.PublicKey
	if rootKeys != nil {
		normalizedKeys = make(map[string]ed25519.PublicKey, len(rootKeys))
		for r, k := range rootKeys {
			did, err := NormalizeTrustedRoot(r)
			if err != nil {
				return reasonUntrustedPrincipal
			}
			normalizedKeys[did] = k
		}
	}
	reason, _ := verifyDelegationChainCfg(credential, chainConfig{
		now:      now,
		skew:     clockSkewSeconds,
		rootKeys: normalizedKeys,
		rootDIDs: normalizedDIDs,
	})
	return reason
}

// chainConfig carries everything the chain check needs.
type chainConfig struct {
	now           time.Time
	skew          int64
	rootKeys      map[string]ed25519.PublicKey
	rootDIDs      []string
	keyResolver   KeyResolver
	mldsaResolver MLDSA44KeyResolver
	// requirePQ: every grant must carry a post-quantum proof (a proof set, or
	// the earlier composite proof) and its ML-DSA-44 key must be known.
	requirePQ bool
	// documents resolves did:webvh grant issuers through the caller's DID log
	// fetcher (nil: no DID documents are read).
	documents *didDocumentSource
}

const (
	reasonMalformedDelegation = ReasonMalformedDelegation
	reasonUntrustedPrincipal  = "untrusted_principal"
	reasonSubjectIssuer       = "delegation_subject_issuer_mismatch"
	reasonSignatureInvalid    = "delegation_signature_invalid"
	reasonKeyUnresolved       = "delegation_issuer_key_unresolved"
)

// verifyDelegationChainCfg returns the reason code ("" when valid) and, when
// valid, the signed grants in chain order.
//
// First the credential's own binding fields (bindingFieldsProblem), then, for
// a non-empty chain, the size guard, the trusted roots and the link-field
// pre-filter (chainPrefilter), all before any key is resolved; then the
// per-link checks against the signed grants (checkChainGrants).
func verifyDelegationChainCfg(credential map[string]any, cfg chainConfig) (string, []map[string]any) {
	subject, _ := credential["credentialSubject"].(map[string]any)
	if subject == nil {
		return "", nil
	}
	// The credential's own binding fields, the same rule as the full
	// verifier's shape check: a present delegationChain must be a list and a
	// present parentGrantDigest a string (null, {}, "", 0 or false is
	// malformed, never absent, D29), never both a digest and a chain.
	if reason := bindingFieldsProblem(subject); reason != "" {
		return reason, nil
	}
	raw := subject["delegationChain"]
	// An absent or empty delegationChain is no chain.
	if items, _ := jsonList(raw); len(items) == 0 {
		return "", nil
	}
	if reason := chainBudgetProblem(raw); reason != "" {
		return reason, nil
	}
	if len(cfg.rootDIDs) == 0 {
		return reasonUntrustedPrincipal, nil
	}
	chain, reason := chainPrefilter(credential, raw, cfg.rootDIDs)
	if reason != "" {
		return reason, nil
	}
	return checkChainGrants(credential, chain, cfg)
}

// chainBudgetProblem is the size guard on a delegation chain (D20): "" when
// the chain's JCS encoding is no larger than MaxEncodedChainBytes,
// verifier_budget_exceeded when it is, and malformed_delegation when it
// cannot be measured (not plain JSON).
func chainBudgetProblem(raw any) string {
	over, err := attenuation.ChainBudgetExceeded(raw, -1)
	if err != nil {
		return reasonMalformedDelegation
	}
	if over != "" {
		return ReasonBudgetExceeded
	}
	return ""
}

// chainPrefilter is what the link fields alone say about a non-empty chain,
// before any key or DID document is fetched (D30). It returns the links, or
// the reason the chain is refused:
//
//   - every link is an object naming an issuer and a subject (strings):
//     malformed_delegation
//   - each link's issuer is the previous link's subject, and the last link's
//     subject is the credential's issuer: delegation_subject_issuer_mismatch
//   - the first link's issuer is a trusted root: untrusted_principal
//   - when every link carries its grant as an object, every grant is bound to
//     the grant before it (chainBindingProblem)
//
// A link without its grant is left to the per-link checks, which report it as
// delegation_link_unsigned. The full checks, against the signed grants, still
// run afterwards (checkChainGrants).
func chainPrefilter(credential map[string]any, raw any, rootDIDs []string) ([]map[string]any, string) {
	items, isList := jsonList(raw)
	if !isList {
		// null, {}, "", 0 and false are malformed, never "no chain" (D29).
		return nil, reasonMalformedDelegation
	}
	chain := make([]map[string]any, 0, len(items))
	for _, item := range items {
		link, _ := item.(map[string]any)
		if link == nil {
			return nil, reasonMalformedDelegation
		}
		_, ok1 := link["issuer"].(string)
		_, ok2 := link["subject"].(string)
		if !ok1 || !ok2 {
			return nil, reasonMalformedDelegation
		}
		chain = append(chain, link)
	}
	if len(chain) == 0 {
		return chain, ""
	}
	for i := 1; i < len(chain); i++ {
		if chain[i-1]["subject"].(string) != chain[i]["issuer"].(string) {
			return nil, reasonSubjectIssuer
		}
	}
	if chain[len(chain)-1]["subject"].(string) != credentialIssuerDID(credential) {
		return nil, reasonSubjectIssuer
	}
	if !containsDID(rootDIDs, chain[0]["issuer"].(string)) {
		return nil, reasonUntrustedPrincipal
	}
	if everyLinkCarriesAGrant(chain) {
		if reason := chainBindingProblem(chain); reason != "" {
			return nil, reason
		}
	}
	return chain, ""
}

// checkChainGrants runs the per-link checks on a chain that passed
// chainPrefilter: each link's grant is signed by the link's issuer (keys are
// resolved here), bound to its parentProofValue, names the link's subject as
// its delegatee and is valid now; then no step is broader than the one before
// it. It returns the reason code ("" when valid) and, when valid, the signed
// grants in chain order.
func checkChainGrants(credential map[string]any, chain []map[string]any, cfg chainConfig) (string, []map[string]any) {
	grants := make([]map[string]any, 0, len(chain))
	for _, link := range chain {
		linkIssuer := link["issuer"].(string)
		linkSubject := link["subject"].(string)
		grant, _ := link["parentCredential"].(map[string]any)
		if grant == nil {
			return "delegation_link_unsigned", nil
		}
		switch grant["proof"].(type) {
		case map[string]any, []any, []map[string]any:
		default:
			return "delegation_link_unsigned", nil
		}
		grantIssuer := credentialIssuerDID(grant)
		if grantIssuer == "" || grantIssuer != linkIssuer {
			return "delegation_link_issuer_mismatch", nil
		}
		if reason := verifyGrant(grant, grantIssuer, cfg); reason != "" {
			return reason, nil
		}
		if bound, ok := link["parentProofValue"]; ok {
			// A present null is malformed, never "absent" (D29); any other
			// value must bind to the grant's proof.
			s, isString := bound.(string)
			if !isString {
				// null or any other non-string value is malformed (D29).
				return reasonMalformedDelegation, nil
			}
			if s != proofBinding(grant) {
				return "delegation_link_tampered", nil
			}
		}
		grantSubject, _ := grant["credentialSubject"].(map[string]any)
		grantIntent, _ := grantSubject["intent"].(map[string]any)
		delegatee, _ := grantIntent["delegatee"].(string)
		if delegatee == "" {
			return "delegation_no_delegatee", nil
		}
		if delegatee != linkSubject {
			return "delegation_subject_mismatch", nil
		}
		if grant["validFrom"] == nil || grant["validUntil"] == nil {
			return reasonMalformedDelegation, nil
		}
		from, fErr := parseISO8601Any(grant["validFrom"])
		until, uErr := parseISO8601Any(grant["validUntil"])
		if fErr != nil || uErr != nil {
			return reasonMalformedDelegation, nil
		}
		switch timefmt.WindowState(cfg.now, &from, &until, cfg.skew) {
		case timefmt.WindowExpired:
			return "delegation_expired", nil
		case timefmt.WindowNotYetValid:
			return "delegation_not_yet_valid", nil
		case timefmt.WindowInverted:
			return reasonMalformedDelegation, nil
		}
		grants = append(grants, grant)
	}

	views := make([]map[string]any, 0, len(grants)+1)
	for _, g := range grants {
		views = append(views, attenuation.CapabilityView(g, true))
	}
	views = append(views, attenuation.CapabilityView(credential, true))
	if dim := attenuation.FirstBroaderStep(views); dim != "" {
		return "scope_exceeds_parent:" + dim, nil
	}
	return "", grants
}

// everyLinkCarriesAGrant reports whether every link's parentCredential is an
// object.
func everyLinkCarriesAGrant(chain []map[string]any) bool {
	for _, link := range chain {
		if grant, _ := link["parentCredential"].(map[string]any); grant == nil {
			return false
		}
	}
	return true
}

func containsDID(dids []string, did string) bool {
	for _, d := range dids {
		if d == did {
			return true
		}
	}
	return false
}

// verifyGrant checks a grant's proofs with the top-level proof rules (D32):
// every member an object made for assertionMethod by a verification method
// of the grant issuer; a single eddsa-jcs-2022 proof, the earlier composite
// proof, or a set of exactly one eddsa-jcs-2022 and one ML-DSA-44 proof; each
// with an exact type and cryptosuite, a proofValue, a valid created and an
// expires that has not passed. The Ed25519 proof always verifies. The ML-DSA-44
// proof is checked whenever the issuer's ML-DSA-44 key is known, and required
// when the post-quantum profile is. The composite proof needs the ML-DSA-44
// key.
func verifyGrant(grant map[string]any, issuer string, cfg chainConfig) string {
	var members []any
	switch p := grant["proof"].(type) {
	case map[string]any:
		members = []any{p}
	case []any:
		members = p
	case []map[string]any:
		for _, m := range p {
			members = append(members, m)
		}
	}
	for _, item := range members {
		m, ok := item.(map[string]any)
		if !ok || !grantProofBound(m, issuer) {
			return reasonSignatureInvalid
		}
	}
	if !proofsWellFormed(grant, issuer, cfg.now, cfg.skew) {
		return reasonSignatureInvalid
	}
	key, mlKey, publishesMLDSA44 := grantIssuerKeys(grant, issuer, cfg)
	if key == nil {
		return reasonKeyUnresolved
	}
	// An issuer whose DID document publishes an ML-DSA-44 assertion key
	// requires the post-quantum proof on its grants, as the profile does.
	requirePQ := cfg.requirePQ || publishesMLDSA44

	switch p := grant["proof"].(type) {
	case map[string]any:
		if cs, _ := p["cryptosuite"].(string); cs == CryptosuiteHybridEddsaMldsa44 {
			if mlKey == nil {
				return reasonSignatureInvalid
			}
			ok, err := VerifyHybridDataIntegrityProof(grant, key, mlKey)
			if err != nil || !ok {
				return reasonSignatureInvalid
			}
			return ""
		}
		if requirePQ {
			return reasonSignatureInvalid
		}
		ok, err := VerifyDataIntegrityProof(grant, key)
		if err != nil || !ok {
			return reasonSignatureInvalid
		}
		return ""
	default:
		if !requirePQ && mlKey == nil {
			// A classical verifier checks the classical member of the set.
			if !verifyGrantProof(grant, issuer, key) {
				return reasonSignatureInvalid
			}
			return ""
		}
		if mlKey == nil {
			return reasonSignatureInvalid
		}
		ok, err := VerifyDualProof(grant, key, mlKey)
		if err != nil || !ok {
			return reasonSignatureInvalid
		}
		return ""
	}
}

// resolveChainKey resolves a grant issuer's Ed25519 key: supplied keys first,
// then the resolver, then did:key offline. A key that fails the strict
// Ed25519 checks counts as unresolved, and a supplied key is never replaced by
// another source (D31). For a did:key issuer, the DID must decode and any
// supplied key must be the key it encodes.
func resolveChainKey(did string, rootKeys map[string]ed25519.PublicKey, resolver KeyResolver) ed25519.PublicKey {
	k, _ := resolveChainKeyAnswered(did, rootKeys, resolver)
	return k
}

// resolveChainKeyAnswered is resolveChainKey that also reports whether the
// answer is final: a caller's source answered for did (rootKeys, or the
// resolver returning a key), or did is a did:key. A DID with a final answer is
// never looked up in its DID document, even when the answer is unusable.
func resolveChainKeyAnswered(did string, rootKeys map[string]ed25519.PublicKey, resolver KeyResolver) (ed25519.PublicKey, bool) {
	var didKey ed25519.PublicKey
	if IsDIDKey(did) {
		k, err := Ed25519FromDIDKey(did)
		if err != nil {
			return nil, true
		}
		didKey = k
	}
	usable := func(k ed25519.PublicKey) ed25519.PublicKey {
		if CheckEd25519PublicKey(k) != nil {
			return nil
		}
		if didKey != nil && !didKey.Equal(k) {
			return nil
		}
		return k
	}
	if k, ok := rootKeys[did]; ok {
		return usable(k), true
	}
	if resolver != nil {
		if k, err := resolver(did); err == nil && k != nil {
			return usable(k), true
		}
	}
	return didKey, didKey != nil
}

// grantIssuerKeys returns a grant issuer's keys for the grant's proofs, and
// whether the post-quantum proof is required of it: the caller's sources
// first (supplied keys, the key resolver, the did:key itself, and the
// ML-DSA-44 resolver), then, for a did:webvh issuer no caller source answered
// for, the latest state of its verified DID log. From that document come the
// assertionMethod keys the grant's proofs name, and the rule that an issuer
// publishing an ML-DSA-44 assertion key needs the post-quantum proof.
func grantIssuerKeys(grant map[string]any, issuer string, cfg chainConfig) (ed25519.PublicKey, *mldsa44.PublicKey, bool) {
	key, final := resolveChainKeyAnswered(issuer, cfg.rootKeys, cfg.keyResolver)
	mlKey := resolveChainMLDSA44Key(issuer, cfg.mldsaResolver)
	if key != nil || final || !cfg.documents.resolves(issuer) {
		return key, mlKey, false
	}
	edVM, mlVM := proofMethods(grant)
	found := cfg.documents.keys(issuer, edVM, mlVM, mlKey == nil)
	if mlKey == nil {
		mlKey = found.mldsa44
	}
	return found.ed25519, mlKey, found.publishesMLDSA44
}

func resolveChainMLDSA44Key(did string, resolver MLDSA44KeyResolver) *mldsa44.PublicKey {
	if resolver == nil {
		return nil
	}
	k, err := resolver(did)
	if err != nil {
		return nil
	}
	return k
}

// grantProofBound reports whether a grant proof was made by the issuer for
// assertionMethod.
func grantProofBound(proof map[string]any, issuer string) bool {
	if proof["proofPurpose"] != "assertionMethod" {
		return false
	}
	vm, _ := proof["verificationMethod"].(string)
	return vm != "" && strings.SplitN(vm, "#", 2)[0] == issuer
}

// verifyGrantProof checks the eddsa-jcs-2022 proof of a grant (the proof, or
// the classical member of its proof set), made by the issuer for
// assertionMethod.
func verifyGrantProof(grant map[string]any, issuer string, key ed25519.PublicKey) bool {
	var proofs []map[string]any
	switch p := grant["proof"].(type) {
	case map[string]any:
		proofs = []map[string]any{p}
	case []any, []map[string]any:
		set, ok := proofSet(p)
		if !ok {
			return false
		}
		proofs = set
	}
	verified := false
	for _, proof := range proofs {
		if cs, _ := proof["cryptosuite"].(string); cs != CryptosuiteEddsaJcs2022 {
			continue
		}
		if !grantProofBound(proof, issuer) {
			return false
		}
		candidate := make(map[string]any, len(grant))
		for k, v := range grant {
			if k != "proof" {
				candidate[k] = v
			}
		}
		candidate["proof"] = proof
		ok, err := VerifyDataIntegrityProof(candidate, key)
		if err != nil || !ok {
			// Every Ed25519 member must verify.
			return false
		}
		verified = true
	}
	return verified
}
