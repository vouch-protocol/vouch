// The identity-chain pinned-keys vector (test-vectors/identity-chain-pins).
//
// A pinned key finds a DID's key. It never makes that DID a starting point
// for the action's chain of grants: the chain must start at TrustedRoot.
// Every SDK runs these same cases and must give the same answer.

package signer

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type identityChainPinsVector struct {
	TrustedRoot string            `json:"trustedRoot"`
	PinnedKeys  map[string]string `json:"pinnedKeysBase64"`
	Recognized  map[string]any    `json:"recognized"`
	Cases       []struct {
		Name        string         `json:"name"`
		TrustedRoot string         `json:"trustedRoot"`
		Recognized  map[string]any `json:"recognized"`
		Identity    map[string]any `json:"identity"`
		Action      map[string]any `json:"action"`
		Expected    struct {
			Ok     bool    `json:"ok"`
			Reason *string `json:"reason"`
		} `json:"expected"`
	} `json:"cases"`
}

func loadIdentityChainPins(t *testing.T) (identityChainPinsVector, map[string]ed25519.PublicKey) {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(wd, "..", "..", "test-vectors", "identity-chain-pins", "vector.json"))
	if err != nil {
		t.Fatalf("read vector: %v", err)
	}
	var v identityChainPinsVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("decode vector: %v", err)
	}
	pins := map[string]ed25519.PublicKey{}
	for did, x := range v.PinnedKeys {
		key, err := base64.StdEncoding.DecodeString(x)
		if err != nil || len(key) != ed25519.PublicKeySize {
			t.Fatalf("pinned key for %s: %v", did, err)
		}
		pins[did] = ed25519.PublicKey(key)
	}
	return v, pins
}

func checkPinsCase(v identityChainPinsVector, identity, action map[string]any, pins map[string]ed25519.PublicKey) IdentityChainResult {
	return checkPinsCaseAt(v.TrustedRoot, v.Recognized, identity, action, pins)
}

func checkPinsCaseAt(root string, recognized, identity, action map[string]any, pins map[string]ed25519.PublicKey) IdentityChainResult {
	return VerifyIdentityChain(VerifyIdentityChainOptions{
		IdentityCredential:         identity,
		RecognizedIssuerCredential: recognized,
		TrustedRoot:                root,
		ActionCredential:           action,
		RequiredAction:             ActionIssueAgentIdentity,
		PinnedKeys:                 pins,
		RequirePostQuantum:         Bool(false),
		WithoutReplay:              true,
	})
}

func TestIdentityChainPinsVector(t *testing.T) {
	v, pins := loadIdentityChainPins(t)
	if len(v.Cases) != 5 {
		t.Fatalf("want 5 cases, got %d", len(v.Cases))
	}
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			got := checkPinsCaseAt(c.TrustedRoot, c.Recognized, c.Identity, c.Action, pins)
			if got.Ok != c.Expected.Ok {
				t.Fatalf("ok = %v (reason %q), want %v", got.Ok, got.Reason, c.Expected.Ok)
			}
			want := ""
			if c.Expected.Reason != nil {
				want = *c.Expected.Reason
			}
			if got.Reason != want {
				t.Fatalf("reason = %q, want %q", got.Reason, want)
			}
		})
	}
}

func TestIdentityChainPinsDidWebAgentNeedsItsPin(t *testing.T) {
	v, pins := loadIdentityChainPins(t)
	for _, c := range v.Cases {
		if c.Name != "did_web_agent_pinned_key_no_chain_passes" {
			continue
		}
		without := map[string]ed25519.PublicKey{}
		wrong := map[string]ed25519.PublicKey{}
		for did, key := range pins {
			wrong[did] = key
			if did != "did:web:agent.example" {
				without[did] = key
			}
		}
		wrong["did:web:agent.example"] = pins["did:web:pinned.example"]
		if got := checkPinsCase(v, c.Identity, c.Action, without); got.Ok {
			t.Fatal("a did:web agent with no pinned key was accepted")
		}
		if got := checkPinsCase(v, c.Identity, c.Action, wrong); got.Ok {
			t.Fatal("a did:web agent with the wrong pinned key was accepted")
		}
		return
	}
	t.Fatal("case missing")
}

func TestIdentityChainPinsRootGrantNeedsNoPins(t *testing.T) {
	v, _ := loadIdentityChainPins(t)
	for _, c := range v.Cases {
		if c.Name == "grant_from_trusted_root_passes" {
			if got := checkPinsCase(v, c.Identity, c.Action, nil); !got.Ok {
				t.Fatalf("refused: %s", got.Reason)
			}
			return
		}
	}
	t.Fatal("case missing")
}

func TestIdentityChainPinsDidWebRootNeedsItsPin(t *testing.T) {
	v, pins := loadIdentityChainPins(t)
	for _, c := range v.Cases {
		if c.Name != "pinned_did_web_root_named_as_trusted_root_passes" {
			continue
		}
		without := map[string]ed25519.PublicKey{}
		for did, key := range pins {
			if did != "did:web:root.example" {
				without[did] = key
			}
		}
		if got := checkPinsCaseAt(c.TrustedRoot, c.Recognized, c.Identity, c.Action, without); got.Ok {
			t.Fatal("a did:web root with no pinned key was accepted")
		}
		return
	}
	t.Fatal("case missing")
}
