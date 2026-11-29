package signer

import (
	"encoding/json"
	"testing"
)

// test-vectors/trusted-roots: each spelling normalizes to the DID given (or
// is refused), and a chain starts at a trusted root exactly for the listed
// (root, issuer) pairs: exact string match, no case folding.
func TestTrustedRootsVector(t *testing.T) {
	var v struct {
		Roots []struct {
			Input      string  `json:"input"`
			Normalized *string `json:"normalized"`
		} `json:"roots"`
		Issuers []string `json:"issuers"`
		Trusted [][2]int `json:"trusted"`
	}
	if err := json.Unmarshal(readVector(t, "trusted-roots", "vector.json"), &v); err != nil {
		t.Fatalf("parse vector: %v", err)
	}
	if len(v.Roots) == 0 || len(v.Issuers) == 0 {
		t.Fatal("vector has empty sections")
	}
	normalized := make([]string, len(v.Roots))
	for i, r := range v.Roots {
		got, err := NormalizeTrustedRoot(r.Input)
		switch {
		case r.Normalized == nil && err == nil:
			t.Errorf("%q accepted as %q, want refused", r.Input, got)
		case r.Normalized != nil && (err != nil || got != *r.Normalized):
			t.Errorf("%q -> %q (%v), want %q", r.Input, got, err, *r.Normalized)
		}
		normalized[i] = got
	}
	want := map[[2]int]bool{}
	for _, p := range v.Trusted {
		want[p] = true
	}
	for i, root := range normalized {
		if v.Roots[i].Normalized == nil {
			continue
		}
		for j, issuer := range v.Issuers {
			if got := containsDID([]string{root}, issuer); got != want[[2]int{i, j}] {
				t.Errorf("root %q, issuer %q: trusted=%v, want %v", v.Roots[i].Input, issuer, got, want[[2]int{i, j}])
			}
		}
	}
	if containsDID([]string{}, v.Issuers[0]) {
		t.Fatal("an empty root list trusted an issuer")
	}
}
