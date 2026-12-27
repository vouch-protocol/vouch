package signer

// Delegate refuses a * in a grant's resource, with the words of the shared
// vector (test-vectors/grant-star). In a grant * and ** are ordinary
// characters: wildcards belong in policy rules.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestDelegateGrantStarVector(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "grant-star", "vector.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Cases []struct {
			Resource string `json:"resource"`
			Expect   struct {
				Error   *string `json:"error"`
				Granted bool    `json:"granted"`
			} `json:"expect"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	boss, err := NewAgentIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	helper, err := NewAgentIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	refused, granted := 0, 0
	for _, c := range v.Cases {
		chain, err := boss.Delegate(DelegateOptions{Action: "read", Target: "files", Resource: c.Resource, To: helper.DID()})
		switch {
		case c.Expect.Error != nil:
			refused++
			if err == nil || err.Error() != *c.Expect.Error {
				t.Errorf("%s: want %q, got %v", c.Resource, *c.Expect.Error, err)
			}
		case c.Expect.Granted:
			granted++
			if err != nil || len(chain) != 1 {
				t.Errorf("%s: want a grant, got %v", c.Resource, err)
				continue
			}
			intent := chain[0]["credentialSubject"].(map[string]any)["intent"].(map[string]any)
			if intent["resource"] != c.Resource {
				t.Errorf("%s: the grant is for %v", c.Resource, intent["resource"])
			}
		default:
			t.Fatalf("%s: the case expects nothing", c.Resource)
		}
	}
	if refused == 0 || granted == 0 {
		t.Fatalf("want cases that refuse and cases that grant, got %d and %d", refused, granted)
	}
}
