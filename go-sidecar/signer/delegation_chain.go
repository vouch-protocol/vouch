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
// rootKeys supplies keys for non-did:key grant issuers. rootDIDs, when non-nil,
// is the set of trusted root DIDs the chain must start from. did:key issuers
// always resolve offline. A chain whose JSON encoding is larger than
// MaxEncodedChainBytes is refused with "verifier_budget_exceeded" before any
// signature is checked; there is no fixed depth limit.
//
// This function checks the chain alone. The full verifier (VerifyWith) also
// requires the caller to name trusted roots whenever a chain is present.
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
	reason, _ := verifyDelegationChainCfg(credential, chainConfig{
		now:      now,
		skew:     clockSkewSeconds,
		rootKeys: rootKeys,
		rootDIDs: rootDIDs,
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
	// requirePQ: every grant must carry a valid dual proof (an eddsa-jcs-2022
	// and an ML-DSA-44 proof, both made by the grant's issuer).
	requirePQ bool
}

// verifyDelegationChainCfg returns the reason code ("" when valid) and, when
// valid, the signed grants in chain order.
func verifyDelegationChainCfg(credential map[string]any, cfg chainConfig) (string, []map[string]any) {
	subject, _ := credential["credentialSubject"].(map[string]any)
	if subject == nil {
		return "", nil
	}
	raw, present := subject["delegationChain"]
	if !present || raw == nil {
		return "", nil
	}
	var chain []map[string]any
	switch v := raw.(type) {
	case []any:
		for _, item := range v {
			m, ok := item.(map[string]any)
			if !ok {
				return "malformed_delegation", nil
			}
			chain = append(chain, m)
		}
	case []map[string]any:
		chain = v
	default:
		return "malformed_delegation", nil
	}
	if len(chain) == 0 {
		return "", nil
	}
	if over, err := attenuation.ChainBudgetExceeded(raw, -1); err != nil {
		return "malformed_delegation", nil
	} else if over != "" {
		return ReasonBudgetExceeded, nil
	}
	skew := cfg.skew

	grants := make([]map[string]any, 0, len(chain))
	for _, link := range chain {
		linkIssuer, ok1 := link["issuer"].(string)
		linkSubject, ok2 := link["subject"].(string)
		if !ok1 || !ok2 {
			return "malformed_delegation", nil
		}
		grant, _ := link["parentCredential"].(map[string]any)
		if grant == nil {
			return "delegation_link_unsigned", nil
		}
		switch grant["proof"].(type) {
		case map[string]any, []any, []map[string]any:
		default:
			return "delegation_link_unsigned", nil
		}
		if issuerOf(grant) != linkIssuer {
			return "delegation_link_issuer_mismatch", nil
		}
		key := resolveChainKey(linkIssuer, cfg.rootKeys, cfg.keyResolver)
		if key == nil {
			return "delegation_issuer_key_unresolved", nil
		}
		if cfg.requirePQ {
			mlKey := resolveChainMLDSA44Key(linkIssuer, cfg.mldsaResolver)
			if mlKey == nil {
				return "delegation_issuer_key_unresolved", nil
			}
			if !verifyGrantDualProof(grant, linkIssuer, key, mlKey) {
				return "delegation_signature_invalid", nil
			}
		} else if !verifyGrantProof(grant, linkIssuer, key) {
			return "delegation_signature_invalid", nil
		}
		if bound, ok := link["parentProofValue"]; ok && bound != nil {
			binding := parentProofBindingValue(grant)
			if len(binding) > 64 {
				binding = binding[:64]
			}
			if s, _ := bound.(string); s != binding {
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
		from, fErr := parseISO8601Any(grant["validFrom"])
		until, uErr := parseISO8601Any(grant["validUntil"])
		if fErr != nil || uErr != nil || from.After(until) {
			return "malformed_delegation", nil
		}
		switch timefmt.WindowState(cfg.now, &from, &until, skew) {
		case timefmt.WindowExpired:
			return "delegation_expired", nil
		case timefmt.WindowNotYetValid:
			return "delegation_not_yet_valid", nil
		}
		grants = append(grants, grant)
	}

	for i := 1; i < len(chain); i++ {
		if asString(chain[i-1]["subject"]) != asString(chain[i]["issuer"]) {
			return "delegation_subject_issuer_mismatch", nil
		}
	}
	if asString(chain[len(chain)-1]["subject"]) != issuerOf(credential) {
		return "delegation_subject_issuer_mismatch", nil
	}

	if cfg.rootDIDs != nil {
		root := asString(chain[0]["issuer"])
		trusted := false
		for _, d := range cfg.rootDIDs {
			if d == root {
				trusted = true
				break
			}
		}
		if !trusted {
			return "untrusted_principal", nil
		}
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

// resolveChainKey resolves a grant issuer's Ed25519 key: supplied keys first,
// then the resolver, then did:key offline. A key that fails the strict
// Ed25519 checks counts as unresolved.
func resolveChainKey(did string, rootKeys map[string]ed25519.PublicKey, resolver KeyResolver) ed25519.PublicKey {
	if k, ok := rootKeys[did]; ok {
		if CheckEd25519PublicKey(k) != nil {
			return nil
		}
		return k
	}
	if resolver != nil {
		if k, err := resolver(did); err == nil && k != nil {
			if CheckEd25519PublicKey(k) != nil {
				return nil
			}
			return k
		}
	}
	if IsDIDKey(did) {
		if k, err := Ed25519FromDIDKey(did); err == nil {
			return k
		}
	}
	return nil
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

// verifyGrantProof checks a grant's eddsa-jcs-2022 proof (the classical member
// of a proof set), made by the issuer for assertionMethod.
func verifyGrantProof(grant map[string]any, issuer string, key ed25519.PublicKey) bool {
	var proofs []map[string]any
	switch p := grant["proof"].(type) {
	case map[string]any:
		proofs = []map[string]any{p}
	case []any:
		for _, item := range p {
			if m, ok := item.(map[string]any); ok {
				proofs = append(proofs, m)
			}
		}
	case []map[string]any:
		proofs = p
	}
	for _, proof := range proofs {
		if cs, present := proof["cryptosuite"]; present && cs != nil && cs != CryptosuiteEddsaJcs2022 {
			continue
		}
		if !grantProofBound(proof, issuer) {
			continue
		}
		candidate := make(map[string]any, len(grant))
		for k, v := range grant {
			if k != "proof" {
				candidate[k] = v
			}
		}
		candidate["proof"] = proof
		if ok, err := VerifyDataIntegrityProof(candidate, key); err == nil && ok {
			return true
		}
	}
	return false
}

// verifyGrantDualProof checks a grant under the post-quantum profile: the
// grant carries a proof set, every member is bound to the issuer for
// assertionMethod, and both the Ed25519 and the ML-DSA-44 proofs verify.
func verifyGrantDualProof(grant map[string]any, issuer string, key ed25519.PublicKey, mlKey *mldsa44.PublicKey) bool {
	proofs, ok := proofSet(grant["proof"])
	if !ok || len(proofs) == 0 {
		return false
	}
	for _, p := range proofs {
		if !grantProofBound(p, issuer) {
			return false
		}
	}
	verified, err := VerifyDualProof(grant, key, mlKey)
	return err == nil && verified
}
