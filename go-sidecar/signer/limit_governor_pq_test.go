package signer_test

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/pqdefault"
	"github.com/vouch-protocol/vouch/go-sidecar/policy"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// A tool guard that pins the vector's keys takes a governed call with both
// proofs under the real defaults. Without the pins nobody knows the did:key
// ML-DSA keys, so the default rule refuses the call, and a call whose ML-DSA
// proof was cut off is refused under the pins.
func TestAPinnedToolGuardTakesACallWithBothProofs(t *testing.T) {
	before := pqdefault.Classical
	pqdefault.Classical = false
	t.Cleanup(func() { pqdefault.Classical = before })
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile("../../test-vectors/governor/vector.json")
	check(err)
	var v struct {
		People map[string]struct {
			DID, Seed, MldsaSecretKey string
		}
		Pins    map[string]any
		Signing struct {
			Call struct {
				Grant, Anchors       any
				Tool, Arguments, Now string
				Target               string
			}
		}
	}
	check(json.Unmarshal(raw, &v))
	worker := v.People["worker"]
	seed, err := hex.DecodeString(worker.Seed)
	check(err)
	secret, err := base64.StdEncoding.DecodeString(worker.MldsaSecretKey)
	check(err)
	ml := new(mldsa44.PrivateKey)
	check(ml.UnmarshalBinary(secret))
	s, err := signer.New(signer.Config{DID: worker.DID, Ed25519Seed: seed, MLDSAPrivateKey: ml})
	check(err)
	c := v.Signing.Call
	now, err := time.Parse(time.RFC3339, c.Now)
	check(err)
	call, err := signer.SignGovernedCall(s, c.Grant, c.Tool, c.Arguments, signer.GovernedCallOptions{
		Target: c.Target, Anchors: c.Anchors, Now: now,
	})
	check(err)
	guardOf := func(keys map[string]any) *signer.TaskGrantGuard {
		t.Helper()
		params := map[string]any{
			"owner": v.People["owner"].DID, "target": c.Target,
			"tools": map[string]any{"send_email": "routine", "transfer": "routine"},
		}
		if keys != nil {
			params["keys"] = keys
		}
		text, err := signer.ToolPolicy(params)
		check(err)
		parsed, err := policy.Parse(text, "governor", func(string) string { return "" })
		check(err)
		guard, err := signer.NewGuard(parsed.GuardPolicy(), signer.WithAudit(signer.Audit{Off: true}),
			signer.WithGuardLog(func(string, signer.GuardDecision) {}),
			signer.WithGuardClock(func() time.Time { return now }),
			// Its clock is not today's, so it keeps a store of its own: the one
			// the process shares may have dropped an entry that ended after now.
			signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)))
		check(err)
		return signer.NewTaskGrantGuard(guard, signer.TaskGrantGuardOptions{GovernorDID: v.People["governor"].DID})
	}
	if got := guardOf(v.Pins).Check(call.Credential, c.Tool, c.Arguments); !got.Allowed {
		t.Fatalf("pinned: %+v", got)
	}
	if got := guardOf(nil).Check(call.Credential, c.Tool, c.Arguments); got.Allowed {
		t.Fatal("a guard with no pins took the call")
	}
	cut := map[string]any{}
	for name, value := range call.Credential {
		cut[name] = value
	}
	cut["proof"] = call.Credential["proof"].([]any)[0]
	if got := guardOf(v.Pins).Check(cut, c.Tool, c.Arguments); got.Allowed {
		t.Fatal("a call without its ML-DSA proof was taken")
	}
}
