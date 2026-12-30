package signer

import (
	"math"
	"testing"
)

// A credential with no canonical form (nesting deeper than the reference
// canonicalizes, text that is not UTF-8, a number that is not finite, a
// value JSON cannot write) has a malformed proof, as in Python, never a
// malformed request.
func TestAnUnreadableCredentialHasAMalformedProof(t *testing.T) {
	root, issuer, agent := fixedSigner(t, 0x51), fixedSigner(t, 0x52), fixedSigner(t, 0x53)
	rec, err := BuildRecognizedIssuer(root, RecognizedIssuerOptions{IssuerDID: issuer.DID()})
	if err != nil {
		t.Fatal(err)
	}
	ident, err := BuildAgentIdentityCredential(issuer, BuildAgentIdentityCredentialOptions{SubjectDID: agent.DID(), Attributes: map[string]any{"owner": "Acme"}})
	if err != nil {
		t.Fatal(err)
	}
	rootc, err := BuildRootOfTrust(root, RootOfTrustOptions{Name: "r"})
	if err != nil {
		t.Fatal(err)
	}
	nest := func(n int) any {
		var v any = 1
		for i := 0; i < n; i++ {
			v = []any{v}
		}
		return v
	}
	with := func(m map[string]any, v any) map[string]any {
		out := map[string]any{"extra": v}
		for k, x := range m {
			out[k] = x
		}
		return out
	}
	chain := func(i, r, rc map[string]any) string {
		return VerifyIdentityChain(VerifyIdentityChainOptions{
			RequiredAction: ActionIssueAgentIdentity, IdentityCredential: i,
			RecognizedIssuerCredential: r, RootCredential: rc,
			TrustedRoot: root.DID(), WithoutReplay: true,
		}).Reason
	}
	for name, extra := range map[string]any{
		"nested 501": nest(500), "nested 5000": nest(5000), "not UTF-8": "\xff\xfe",
		"NaN": math.NaN(), "infinity": math.Inf(1), "channel": make(chan int),
		// Typed containers built in Go code: encoding/json would write U+FFFD.
		"not UTF-8 in a []string":          []string{"VerifiableCredential", "x\xff"},
		"not UTF-8 in a map[string]string": map[string]string{"k": "\xff"},
		"not UTF-8 in a typed map key":     map[string]string{"\xff": "v"},
		"not UTF-8 nested in typed values": map[string][]map[string]string{"a": {{"b": "\xfe"}}},
		"not UTF-8 in a struct field":      struct{ Name string }{"\xff"},
		"not UTF-8 behind a pointer":       &[]string{"\xff"},
	} {
		if got := chain(with(ident, extra), rec, nil); got != "identity_proof_malformed" {
			t.Errorf("identity %s: %s", name, got)
		}
		if got := chain(ident, with(rec, extra), nil); got != "recognized_issuer_proof_malformed" {
			t.Errorf("recognized %s: %s", name, got)
		}
		if got := chain(ident, rec, with(rootc, extra)); got != "root_proof_malformed" {
			t.Errorf("root %s: %s", name, got)
		}
	}
	// Nested 500 levels has a canonical form: its proof is checked (and fails).
	if got := chain(with(ident, nest(499)), rec, nil); got != "identity_proof_invalid" {
		t.Errorf("identity nested 500: %s", got)
	}
}
