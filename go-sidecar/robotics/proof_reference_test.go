package robotics

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Every case of the shared proof reference vector gives the same reference
// in Go: one proof gives its proofValue, the Ed25519 + ML-DSA proof set its
// "u" digest, and anything else none.
func TestProofReferenceVector(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "robotics", "proof_reference_vector.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Cases []struct {
			Name   string         `json:"name"`
			Record map[string]any `json:"record"`
			Expect *string        `json:"expect"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Cases) < 10 {
		t.Fatalf("only %d cases", len(doc.Cases))
	}
	for _, c := range doc.Cases {
		want := ""
		if c.Expect != nil {
			want = *c.Expect
		}
		if got := ProofReference(c.Record); got != want {
			t.Errorf("%s: got %q, want %q", c.Name, got, want)
		}
	}
}
