package robotics

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// The handshake trust-policy vector: a did:web or did:webvh peer is trusted
// when its domain plus path is a trusted name, the same verdict as the Python
// reference. A bare-domain entry never covers a path under it.
func TestTrustPolicyVector(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "robotics", "trust_policy_vector.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Cases []struct {
			Name           string   `json:"name"`
			DID            string   `json:"did"`
			TrustedDomains []string `json:"trustedDomains"`
			Trusted        bool     `json:"trusted"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Cases) < 15 {
		t.Fatalf("only %d cases", len(doc.Cases))
	}
	for _, c := range doc.Cases {
		if got := NewTrustPolicy(c.TrustedDomains, false).IsTrusted(c.DID); got != c.Trusted {
			t.Errorf("%s: got %v, want %v", c.Name, got, c.Trusted)
		}
	}
}
