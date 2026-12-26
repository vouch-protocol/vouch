package signer

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func saysTheClockWentBack(t *testing.T, store *MemoryReplayStore, key string, end, now time.Time) {
	t.Helper()
	if fresh, err := store.CheckAndMarkAt(key, end, now); fresh || err == nil || !strings.Contains(err.Error(), "clock") {
		t.Errorf("%s at %s: %v, %v", key, now.Format(time.TimeOnly), fresh, err)
	}
}

// The clock jumps ahead, entries are dropped, and it is set back. The store
// cannot say what was used before, so it does not guess.
func TestAfterTheClockIsSetBackTheStoreDoesNotGuess(t *testing.T) {
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	for _, capacity := range []int{1, 100} { // it drops entries when it is full, and with time
		store := NewMemoryReplayStore(capacity)
		end, ahead := now.Add(5*time.Minute), now.Add(2*time.Hour)
		if fresh, err := store.CheckAndMarkAt("used", end, now); !fresh || err != nil {
			t.Fatal(fresh, err)
		}
		if fresh, err := store.CheckAndMarkAt("ahead", ahead.Add(time.Minute), ahead); !fresh || err != nil {
			t.Fatal(fresh, err)
		}
		for _, moment := range []time.Time{now, now.Add(10 * time.Second), end} {
			saysTheClockWentBack(t, store, "used", end, moment)
			saysTheClockWentBack(t, store, "new", end.Add(5*time.Minute), moment)
		}
		// What it still holds, it knows.
		if fresh, err := store.CheckAndMarkAt("ahead", ahead.Add(time.Minute), now); fresh || err != nil {
			t.Errorf("an entry that is held: %v, %v", fresh, err)
		}
		if capacity == 1 {
			continue
		}
		// Once every entry it dropped has ended, it can say again.
		if fresh, err := store.CheckAndMarkAt("new", end.Add(5*time.Minute), end.Add(time.Second)); !fresh || err != nil {
			t.Errorf("after the end of what it dropped: %v, %v", fresh, err)
		}
	}
}

// A clock that is set back a little changes nothing, and neither does a check
// that began a moment before another one ended.
func TestAClockThatIsSetBackALittleChangesNothing(t *testing.T) {
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	store := NewMemoryReplayStore(100)
	end := now.Add(30 * time.Second)
	_, _ = store.CheckAndMarkAt("used", end, now)
	if fresh, err := store.CheckAndMarkAt("other", now.Add(time.Hour), now.Add(time.Minute)); !fresh || err != nil {
		t.Fatal(fresh, err)
	}
	if fresh, err := store.CheckAndMarkAt("used", end, end); fresh || err != nil {
		t.Errorf("a used one: %v, %v", fresh, err)
	}
	if fresh, err := store.CheckAndMarkAt("third", now.Add(time.Hour), end); !fresh || err != nil {
		t.Errorf("a new one: %v, %v", fresh, err)
	}
}

// Shown again after its end, an entry is kept until the later of the two.
func TestAnEntryShownAfterItsEndIsNotNewWhenTheClockIsSetBack(t *testing.T) {
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	store := NewMemoryReplayStore(100)
	end := now.Add(time.Minute)
	_, _ = store.CheckAndMarkAt("used", end, now)
	_, _ = store.CheckAndMarkAt("used", end.Add(-30*time.Second), end.Add(time.Second))
	if fresh, err := store.CheckAndMarkAt("used", end, end); fresh || err != nil {
		t.Errorf("%v, %v", fresh, err)
	}
	_, _ = store.CheckAndMarkAt("much later", now.Add(3*time.Hour), now.Add(2*time.Hour))
	saysTheClockWentBack(t, store, "used", end, end)
}

func TestAUsedCredentialIsRefusedWhenTheClockIsSetBack(t *testing.T) {
	s := didKeySigner(t)
	store := NewMemoryReplayStore(100)
	real := time.Now().UTC().Truncate(time.Second)
	// The computer's clock jumps ahead with the verifier's, and is set back.
	store.now = func() time.Time { return real.Add(2 * time.Hour) }
	sign := func(from time.Time) map[string]any {
		cred, err := s.Sign(SignOptions{ValidSeconds: 300, ValidFrom: from,
			Intent: map[string]any{"action": "read", "target": "files", "resource": "r"}})
		if err != nil {
			t.Fatal(err)
		}
		return cred
	}
	check := func(cred map[string]any, now time.Time) (bool, error) {
		ok, _, err := VerifyWith(cred, WithoutPinnedDidKey(), WithReplayStore(store), WithNow(now.Format(time.RFC3339)))
		return ok, err
	}
	used, ahead := sign(real), sign(real.Add(2*time.Hour))
	if ok, err := check(used, real); !ok {
		t.Fatal(err)
	}
	if ok, err := check(ahead, real.Add(2*time.Hour)); !ok {
		t.Fatal(err)
	}
	if ok, err := check(used, real.Add(5*time.Second)); ok || !errors.Is(err, ErrReplayStore) {
		t.Fatalf("%v, %v", ok, err)
	}
}

// One shown just after its end is kept like any other, so setting the clock
// back by a second changes nothing (the same as in every language).
func TestAnEndedCredentialDoesNotStopTheNextOne(t *testing.T) {
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	store := NewMemoryReplayStore(100)
	if fresh, err := store.CheckAndMarkAt("a", now.Add(-time.Second), now); !fresh || err != nil {
		t.Fatal(fresh, err)
	}
	if fresh, err := store.CheckAndMarkAt("b", now.Add(5*time.Minute), now.Add(-2*time.Second)); !fresh || err != nil {
		t.Errorf("a fresh one, the clock set back 2 s: %v, %v", fresh, err)
	}
	if fresh, err := store.CheckAndMarkAt("a", now.Add(-time.Second), now.Add(-2*time.Second)); fresh || err != nil {
		t.Errorf("the ended one again: %v, %v", fresh, err)
	}
}

// A check at a moment far ahead drops nothing the store's own clock still
// holds, so the live checks after it go on.
func TestACheckAtAnotherTimeDoesNotStopLiveOnes(t *testing.T) {
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	for _, capacity := range []int{1, 100} {
		store := NewMemoryReplayStore(capacity)
		store.now = func() time.Time { return now }
		if fresh, err := store.CheckAndMarkAt("live", now.Add(time.Hour), now); !fresh || err != nil {
			t.Fatal(fresh, err)
		}
		tomorrow := now.Add(24 * time.Hour)
		fresh, err := store.CheckAndMarkAt("future", tomorrow.Add(time.Hour), tomorrow)
		if capacity == 1 {
			if fresh || !errors.Is(err, ErrReplayStoreFull) {
				t.Errorf("a full store drops nothing for a later moment: %v, %v", fresh, err)
			}
		} else if !fresh || err != nil {
			t.Fatal(fresh, err)
		}
		if capacity > 1 {
			if fresh, err := store.CheckAndMarkAt("live2", now.Add(5*time.Minute), now); !fresh || err != nil {
				t.Errorf("a live check after it: %v, %v", fresh, err)
			}
		}
		if fresh, err := store.CheckAndMarkAt("live", now.Add(time.Hour), now.Add(time.Second)); fresh || err != nil {
			t.Errorf("the live one again: %v, %v", fresh, err)
		}
	}
}
