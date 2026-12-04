package signer

import (
	"crypto/ed25519"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
)

// Test helpers over the core, for tests written against the earlier Go
// internals.

const namesParentGrant = "this grant names a parent grant; pass the whole grant chain (a list, root first)"

// chainConfig is what the chain check needs in a test.
type chainConfig struct {
	now           time.Time
	skew          int64
	rootKeys      map[string]ed25519.PublicKey
	rootDIDs      []string
	keyResolver   KeyResolver
	mldsaResolver MLDSA44KeyResolver
	requirePQ     bool
}

// verifyDelegationChainCfg runs the core's chain check the way VerifyWith
// does: the link fields first, with no key asked for, then the grant issuers'
// keys from the caller's sources. It returns the reason ("" when valid) and
// the signed grants.
func verifyDelegationChainCfg(credential map[string]any, cfg chainConfig) (string, []map[string]any) {
	request := map[string]any{
		"credential":         credential,
		"now":                formatProtocolTime(cfg.now),
		"clockSkewSeconds":   cfg.skew,
		"trustedRoots":       append([]string{}, cfg.rootDIDs...),
		"requirePostQuantum": cfg.requirePQ,
	}
	run := func() string {
		answer, err := core.VerifyDelegationChainRequest(request)
		if err != nil {
			return ReasonMalformedDelegation
		}
		var out struct {
			Reason *string `json:"reason"`
		}
		if core.Into(answer, &out) != nil || out.Reason == nil {
			return ""
		}
		return *out.Reason
	}
	request["linksOnly"] = true
	if reason := run(); reason != "" {
		return reason, nil
	}
	delete(request, "linksOnly")
	resolved := map[string]any{}
	mldsa := map[string]any{}
	for _, did := range chainSigners(credential) {
		if key, _ := resolveChainKeyAnswered(did, cfg.rootKeys, cfg.keyResolver); key != nil {
			resolved[did] = keyText(key)
		}
		if cfg.mldsaResolver != nil {
			if key, err := cfg.mldsaResolver(did); err == nil && key != nil {
				mldsa[did] = mldsaText(key)
			}
		}
	}
	request["resolvedKeys"] = resolved
	request["mldsa44Keys"] = mldsa
	if reason := run(); reason != "" {
		return reason, nil
	}
	links, _ := jsonList(subjectOf(credential)["delegationChain"])
	grants := make([]map[string]any, 0, len(links))
	for _, item := range links {
		link, _ := item.(map[string]any)
		if g, _ := link["parentCredential"].(map[string]any); g != nil {
			grants = append(grants, g)
		}
	}
	return "", grants
}

// linkList is links as a JSON list.
func linkList(links []map[string]any) []any {
	out := make([]any, len(links))
	for i, l := range links {
		out[i] = l
	}
	return out
}

// parentProofBindingValue is the proof value a delegation link binds to (not
// cut to 64 code points).
func parentProofBindingValue(parentCredential map[string]any) string {
	switch proof := parentCredential["proof"].(type) {
	case map[string]any:
		v, _ := proof["proofValue"].(string)
		return v
	case []any:
		var first string
		for _, entry := range proof {
			pm, _ := entry.(map[string]any)
			pv, _ := pm["proofValue"].(string)
			if first == "" {
				first = pv
			}
			if cs, _ := pm["cryptosuite"].(string); cs == CryptosuiteEddsaJcs2022 {
				return pv
			}
		}
		return first
	}
	return ""
}

// chainIsPresent reports whether the subject carries a non-empty
// delegationChain, or one of a shape the chain check refuses.
func chainIsPresent(subject map[string]any) bool {
	raw, ok := subject["delegationChain"]
	if !ok || raw == nil {
		return false
	}
	if list, isList := jsonList(raw); isList {
		return len(list) > 0
	}
	return true
}

// signUnderAt signs intent under grants at a fixed time through the core
// (the signer's own checks and output).
func (s *Signer) signUnderAt(grants []map[string]any, intent map[string]any, at time.Time, validSeconds int, id string) (map[string]any, error) {
	return s.Sign(SignOptions{Intent: intent, ParentChain: grants, ValidFrom: at, ValidSeconds: validSeconds, CredentialID: id})
}

// Chain reasons, the same text in every SDK.
const (
	reasonSubjectIssuer    = "delegation_subject_issuer_mismatch"
	reasonSignatureInvalid = "delegation_signature_invalid"
	reasonKeyUnresolved    = "delegation_issuer_key_unresolved"
)
