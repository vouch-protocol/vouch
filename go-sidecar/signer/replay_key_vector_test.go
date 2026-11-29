package signer

import (
	"encoding/json"
	"testing"
	"time"
)

// test-vectors/replay-key: the replay store key every implementation derives.
func TestReplayKeyVector(t *testing.T) {
	var v struct {
		Cases []struct {
			Name       string `json:"name"`
			Issuer     string `json:"issuer"`
			ProofValue string `json:"proofValue"`
			Key        string `json:"key"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(readVector(t, "replay-key", "vector.json"), &v); err != nil {
		t.Fatalf("parse vector: %v", err)
	}
	if len(v.Cases) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range v.Cases {
		if got := ReplayKey(c.Issuer, c.ProofValue); got != c.Key {
			t.Errorf("%s: key %s, want %s", c.Name, got, c.Key)
		}
	}
}

func TestDefaultReplayStoreCapacity(t *testing.T) {
	if DefaultReplayStore().capacity != 1_000_000 || NewMemoryReplayStore(0).capacity != DefaultReplayCapacity {
		t.Fatal("the default store does not hold 1,000,000 live entries")
	}
}

// At capacity the store purges expired entries in expiry order, then refuses;
// a re-marked key's old heap entry does not drop its newer mark.
func TestReplayStorePurgesInExpiryOrder(t *testing.T) {
	base := time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)
	clock := base
	store := NewMemoryReplayStore(3)
	store.now = func() time.Time { return clock }
	mark := func(key string, exp time.Time) (bool, error) { return store.CheckAndMark(key, exp) }
	for i, k := range []string{"a", "b", "c"} {
		if ok, err := mark(k, base.Add(time.Duration(i+1)*time.Minute)); !ok || err != nil {
			t.Fatalf("mark %s: %v %v", k, ok, err)
		}
	}
	if _, err := mark("d", base.Add(time.Hour)); err != ErrReplayStoreFull {
		t.Fatalf("full of live entries: %v", err)
	}
	clock = base.Add(90 * time.Second) // "a" has expired, "b" and "c" are live
	if ok, err := mark("d", base.Add(time.Hour)); !ok || err != nil {
		t.Fatalf("after one expiry: %v %v", ok, err)
	}
	if ok, _ := mark("b", base.Add(time.Hour)); ok {
		t.Fatal("a live entry was forgotten")
	}
	clock = base.Add(150 * time.Second) // "b" expired at 2 min
	if ok, _ := mark("b", base.Add(time.Hour)); !ok {
		t.Fatal("an expired key could not be marked again")
	}
	clock = base.Add(10 * time.Minute)
	if ok, err := mark("e", base.Add(2*time.Hour)); !ok || err != nil {
		t.Fatalf("after more expiries: %v %v", ok, err)
	}
	if ok, _ := mark("b", base.Add(time.Hour)); ok {
		t.Fatal("the re-marked key was dropped by its old heap entry")
	}
}
