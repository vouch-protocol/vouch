package signer_test

// Guards and verifiers that share one replay store, each with its own clock
// skew. A credential used at one of them stays used at every other one, for
// as long as any of them could still accept it: the store keeps it until
// validUntil plus the largest clock skew a verifier may allow (120 seconds),
// whatever skew the one that marked it uses.
// (tests/test_shared_store_skew.py is the reference.)

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

func skewGuard(t *testing.T, did string, skew int, store signer.ReplayStore, at time.Time) *signer.Guard {
	t.Helper()
	doc := map[string]any{
		"target":     guardTarget,
		"trust":      map[string]any{"issuers": []any{did}},
		"checks":     map[string]any{"revocation": false},
		"credential": map[string]any{"clockSkew": fmt.Sprintf("%ds", skew)},
		"rules":      allowAll,
	}
	g, err := loadPolicy(t, doc).Guard(
		signer.WithGuardReplayStore(store),
		signer.WithGuardClock(func() time.Time { return at }),
		signer.WithGuardLog(nil),
	)
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	return g
}

// skewCredential is a credential valid for 60 seconds from a fixed moment.
func skewCredential(t *testing.T, p party, from time.Time) (map[string]any, time.Time) {
	t.Helper()
	cred, err := p.sign.Sign(signer.SignOptions{
		Intent:       map[string]any{"action": "read", "target": guardTarget, "resource": "reports/q3"},
		ValidFrom:    from,
		ValidSeconds: 60,
	})
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return cred, from.Add(60 * time.Second)
}

var skewFrom = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

func TestSharedStoreUsedAtStrictGuardStaysUsedAtLenientOne(t *testing.T) {
	for _, late := range []int{1, 30, 119, 120} {
		agent := newParty(t)
		cred, until := skewCredential(t, agent, skewFrom)
		store := signer.NewMemoryReplayStore(0)
		if d := skewGuard(t, agent.did, 0, store, skewFrom.Add(time.Second)).Check(cred, call("read", "reports/q3")); !d.Allowed {
			t.Fatalf("strict guard refused: %+v", d)
		}
		lenient := skewGuard(t, agent.did, 120, store, until.Add(time.Duration(late)*time.Second))
		if d := lenient.Check(cred, call("read", "reports/q3")); d.Allowed || d.Reason != signer.GuardReasonAlreadyUsed {
			t.Fatalf("%d s after the end, the lenient guard: %+v", late, d)
		}
	}
}

func TestSharedStoreOrderOfGuardsDoesNotMatter(t *testing.T) {
	agent := newParty(t)
	cred, until := skewCredential(t, agent, skewFrom)
	store := signer.NewMemoryReplayStore(0)
	if d := skewGuard(t, agent.did, 120, store, until.Add(90*time.Second)).Check(cred, call("read", "reports/q3")); !d.Allowed {
		t.Fatalf("lenient guard refused: %+v", d)
	}
	for _, skew := range []int{0, 30, 120} {
		d := skewGuard(t, agent.did, skew, store, skewFrom.Add(time.Second)).Check(cred, call("read", "reports/q3"))
		if d.Allowed || d.Reason != signer.GuardReasonAlreadyUsed {
			t.Fatalf("skew %d: %+v", skew, d)
		}
	}
}

func TestSharedStorePastTheLargestSkewIsExpired(t *testing.T) {
	agent := newParty(t)
	cred, until := skewCredential(t, agent, skewFrom)
	store := signer.NewMemoryReplayStore(0)
	if d := skewGuard(t, agent.did, 0, store, skewFrom).Check(cred, call("read", "reports/q3")); !d.Allowed {
		t.Fatalf("strict guard refused: %+v", d)
	}
	d := skewGuard(t, agent.did, 120, store, until.Add(121*time.Second)).Check(cred, call("read", "reports/q3"))
	if d.Allowed || d.Reason == signer.GuardReasonAlreadyUsed {
		t.Fatalf("past the largest skew: %+v", d)
	}
}

func TestSharedStoreVerifiersAgreeAcrossSkews(t *testing.T) {
	agent := newParty(t)
	cred, until := skewCredential(t, agent, skewFrom)
	store := signer.NewMemoryReplayStore(0)
	at := func(when time.Time, skew int64) (bool, error) {
		ok, _, err := signer.VerifyWith(cred,
			signer.WithoutPinnedDidKey(),
			signer.WithNow(when.Format(time.RFC3339Nano)),
			signer.WithClockSkew(skew),
			signer.WithReplayStore(store))
		return ok, err
	}
	if ok, err := at(skewFrom, 0); !ok || err != nil {
		t.Fatalf("first, no skew: %v %v", ok, err)
	}
	if ok, err := at(until.Add(60*time.Second), 120); ok || !errors.Is(err, signer.ErrCredentialAlreadyUsed) {
		t.Fatalf("again, 120 s skew, 60 s after the end: ok=%v err=%v", ok, err)
	}
}

func TestSharedStoreKeepUntilIsTheSameForEverySkew(t *testing.T) {
	agent := newParty(t)
	cred, until := skewCredential(t, agent, skewFrom)
	want := float64(until.Unix() + 120)
	var first string
	for _, skew := range []int64{0, 1, 30, 119, 120} {
		raw, err := core.ReplayIdentity(map[string]any{
			"credential":       cred,
			"now":              skewFrom.Format(time.RFC3339),
			"clockSkewSeconds": skew,
		})
		if err != nil {
			t.Fatalf("skew %d: %v", skew, err)
		}
		var got struct {
			Key       string  `json:"key"`
			ExpiresAt float64 `json:"expiresAt"`
		}
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		if got.ExpiresAt != want {
			t.Fatalf("skew %d: expiresAt %v, want %v", skew, got.ExpiresAt, want)
		}
		if first == "" {
			first = got.Key
		} else if got.Key != first {
			t.Fatalf("skew %d changed the key", skew)
		}
	}
	for _, bad := range []any{-1, 121, 1.5, true, "30"} {
		if _, err := core.ReplayIdentity(map[string]any{
			"credential":       cred,
			"now":              skewFrom.Format(time.RFC3339),
			"clockSkewSeconds": bad,
		}); err == nil {
			t.Fatalf("skew %v was accepted", bad)
		}
	}
}

func TestSharedStoreTamperedOrStrangerStillRefused(t *testing.T) {
	agent := newParty(t)
	cred, _ := skewCredential(t, agent, skewFrom)
	store := signer.NewMemoryReplayStore(0)
	strict := skewGuard(t, agent.did, 0, store, skewFrom)
	lenient := skewGuard(t, agent.did, 120, store, skewFrom)
	raw, _ := json.Marshal(cred)
	var tampered map[string]any
	_ = json.Unmarshal(raw, &tampered)
	tampered["credentialSubject"].(map[string]any)["intent"].(map[string]any)["resource"] = "reports/q4"
	if d := strict.Check(tampered, call("read", "reports/q4")); d.Allowed {
		t.Fatal("tampered credential allowed")
	}
	if d := strict.Check(cred, call("read", "reports/q3")); !d.Allowed {
		t.Fatalf("refused: %+v", d)
	}
	if d := lenient.Check(cred, call("read", "reports/q3")); d.Allowed || d.Reason != signer.GuardReasonAlreadyUsed {
		t.Fatalf("lenient: %+v", d)
	}
	stranger := newParty(t)
	other, _ := skewCredential(t, stranger, skewFrom)
	if d := lenient.Check(other, call("read", "reports/q3")); d.Allowed {
		t.Fatal("a stranger's credential was allowed")
	}
}
