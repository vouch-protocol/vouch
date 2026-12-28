package signer

import (
	"strings"
	"testing"
)

// twoHopLeaf is root -> a -> b, then b's action under both grants.
func twoHopLeaf(t *testing.T, p flatParties) (g1, g2, leaf map[string]any) {
	t.Helper()
	g1 = mustSign(t, p.root, SignOptions{Intent: grantTo(p.a.DID(), nil), ValidSeconds: 3600})
	g2 = mustSign(t, p.a, SignOptions{Intent: grantTo(p.b.DID(), nil), ParentCredential: g1, ValidSeconds: 1800})
	leaf = mustSign(t, p.b, SignOptions{Intent: readIntent(nil), ParentChain: []map[string]any{g1, g2}, ValidSeconds: 300})
	return g1, g2, leaf
}

// A chain deeper than the caller's depth budget is refused with the budget
// reason and names the depth limit; one inside it verifies.
func TestVerifyNamesTheDepthLimitItReached(t *testing.T) {
	p := newFlatParties(t)
	_, _, leaf := twoHopLeaf(t, p)
	out, err := VerifyWithOutcome(leaf, WithTrustedRoots(p.root.DID()), WithMaxDepth(1), WithoutReplayStore())
	if err != nil {
		t.Fatal(err)
	}
	if out.Valid || out.Reason != ReasonBudgetExceeded || out.Limit != LimitDepth {
		t.Fatalf("depth 1: %+v", out)
	}
	out, err = VerifyWithOutcome(leaf, WithTrustedRoots(p.root.DID()), WithMaxDepth(2), WithoutReplayStore())
	if err != nil || !out.Valid || out.Limit != "" || out.Passport == nil {
		t.Fatalf("depth 2: %+v %v", out, err)
	}
	if _, err := VerifyWithOutcome(leaf, WithMaxDepth(-1)); err == nil {
		t.Fatal("a negative depth budget was taken")
	}
}

// A chain whose encoding is over the size budget names the size limit.
func TestVerifyNamesTheSizeLimitItReached(t *testing.T) {
	p := newFlatParties(t)
	g1 := mustSign(t, p.root, SignOptions{Intent: grantTo(p.a.DID(), map[string]any{"note": strings.Repeat("a", MaxEncodedChainBytes)}), ValidSeconds: 3600})
	leaf := mustSign(t, p.a, SignOptions{Intent: readIntent(nil), ParentCredential: g1, ValidSeconds: 300})
	out, err := VerifyWithOutcome(leaf, WithTrustedRoots(p.root.DID()), WithoutReplayStore())
	if err != nil {
		t.Fatal(err)
	}
	if out.Valid || out.Reason != ReasonBudgetExceeded || out.Limit != LimitSize {
		t.Fatalf("%+v", out)
	}
}

// A fleet chain over the size budget is refused before anything is asked
// of the revocation callback or the status fetcher.
func TestFleetRefusesAChainOverTheSizeBudget(t *testing.T) {
	p := newFlatParties(t)
	grant := mustSign(t, p.root, SignOptions{Intent: grantTo(p.a.DID(), map[string]any{"note": strings.Repeat("a", MaxEncodedChainBytes)}), ValidSeconds: 3600})
	leaf := mustSign(t, p.a, SignOptions{Intent: readIntent(nil), ParentCredential: grant, ValidSeconds: 300})
	asked := 0
	r := VerifyDelegatedChain([]map[string]any{grant, leaf}, VerifyDelegatedChainOptions{
		TrustedRoots:  map[string][]byte{p.root.DID(): p.root.PublicKeyEd25519()},
		Revoked:       func(string) bool { asked++; return false },
		StatusFetcher: func(string) (map[string]any, error) { asked++; return nil, nil },
		WithoutReplay: true,
	})
	if r.OK || r.Reason != ReasonBudgetExceeded || r.Limit != LimitSize || asked != 0 {
		t.Fatalf("%+v, asked %d", r, asked)
	}
}

// A fleet chain with more grants than the depth budget is refused; one
// within it verifies.
func TestFleetRefusesAChainOverTheDepthBudget(t *testing.T) {
	p := newFlatParties(t)
	g1, g2, leaf := twoHopLeaf(t, p)
	chain := []map[string]any{g1, g2, leaf}
	opts := func(depth int) VerifyDelegatedChainOptions {
		return VerifyDelegatedChainOptions{
			TrustedRoots:  map[string][]byte{p.root.DID(): p.root.PublicKeyEd25519()},
			MaxDepth:      &depth,
			WithoutReplay: true,
		}
	}
	if r := VerifyDelegatedChain(chain, opts(1)); r.OK || r.Reason != ReasonBudgetExceeded || r.Limit != LimitDepth {
		t.Fatalf("depth 1: %+v", r)
	}
	if r := VerifyDelegatedChain(chain, opts(2)); !r.OK || r.Limit != "" {
		t.Fatalf("depth 2: %+v", r)
	}
	if r := VerifyDelegatedChain(chain, opts(-1)); r.OK {
		t.Fatalf("a negative depth budget: %+v", r)
	}
}
