package signer

import (
	"crypto/ed25519"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/timefmt"
)

// VerifyDelegationChain verifies a credential's embedded delegationChain
// (Specification 9.3) in the Rust core, the same check every SDK runs. It
// returns "" when the chain is valid (or absent), otherwise a reason code.
// The shared vectors in test-vectors/delegation-chain are the contract.
//
// rootDIDs names the trusted roots the chain must start from (a bare domain
// means its did:web; a root that is neither a DID nor a domain refuses); with
// none (nil or empty) a present chain is refused with "untrusted_principal".
// rootKeys supplies keys for non-did:key grant issuers; did:key issuers
// resolve offline, and a supplied key for a did:key must be the key the DID
// encodes.
//
// Before any key is used or signature checked: the credential's own binding
// fields, the 1 MiB size guard ("verifier_budget_exceeded"), the trusted
// roots, and the link fields alone (a continuous chain from a trusted root,
// every grant bound to the grant before it).
func VerifyDelegationChain(
	credential map[string]any,
	nowISO string,
	clockSkewSeconds int64,
	rootKeys map[string]ed25519.PublicKey,
	rootDIDs []string,
) string {
	if timefmt.CheckSkew(clockSkewSeconds) != nil {
		return ReasonMalformedDelegation
	}
	if _, err := parseISO8601(nowISO); err != nil {
		return ReasonMalformedDelegation
	}
	if credential == nil || plainJSON(credential) != nil {
		return ReasonMalformedDelegation
	}
	roots := make([]string, 0, len(rootDIDs))
	for _, r := range rootDIDs {
		did, err := NormalizeTrustedRoot(r)
		if err != nil {
			return reasonUntrustedPrincipal
		}
		roots = append(roots, did)
	}
	keys := make(map[string]any, len(rootKeys))
	for r, k := range rootKeys {
		did, err := NormalizeTrustedRoot(r)
		if err != nil {
			return reasonUntrustedPrincipal
		}
		keys[did] = keyText(k)
	}
	answer, err := core.VerifyDelegationChainRequest(map[string]any{
		"credential":       credential,
		"now":              nowISO,
		"clockSkewSeconds": clockSkewSeconds,
		"trustedRoots":     roots,
		"resolvedKeys":     keys,
	})
	if err != nil {
		return ReasonMalformedDelegation
	}
	var out struct {
		Reason *string `json:"reason"`
	}
	if err := core.Into(answer, &out); err != nil || out.Reason == nil {
		return ""
	}
	return *out.Reason
}

const (
	reasonMalformedDelegation = ReasonMalformedDelegation
	reasonUntrustedPrincipal  = "untrusted_principal"
)
