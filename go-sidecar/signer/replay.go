// Replay protection for the verifier, on by default in VerifyWith.
//
// Vouch Protocol remembers every short-lived credential it accepts until it
// expires, so it can never be used twice; long-lived ones such as badges are
// meant to be shown many times. If you run more than one server, give them one
// shared store (WithReplayStore). VerifyWith keeps one in-memory store per
// process by default; WithoutReplayStore turns it off. The key is
// ReplayKey(issuer, proofValue of the eddsa-jcs-2022 or composite proof), kept
// until validUntil plus the clock skew. A credential whose validity window is
// longer than the replay window (12 hours by default) is neither refused nor
// tracked, so retention never exceeds it.

package signer

import (
	"container/heap"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sync"
	"time"
)

// ReplayKey is the replay key for a credential, the same in every
// implementation: hex(SHA-256(issuer UTF-8 || 0x00 || SHA-256(proofValue
// UTF-8))). A DID never contains a NUL, so the two parts cannot run together.
// It returns "" when either part is empty.
func ReplayKey(issuer, proofValue string) string {
	if issuer == "" || proofValue == "" {
		return ""
	}
	inner := sha256.Sum256([]byte(proofValue))
	h := sha256.New()
	h.Write([]byte(issuer))
	h.Write([]byte{0})
	h.Write(inner[:])
	return hex.EncodeToString(h.Sum(nil))
}

// replayKey derives the replay key for a credential from its issuer and the
// eddsa-jcs-2022 (or earlier composite) proofValue. ok is false when the
// credential has no such proofValue.
func replayKey(credential map[string]any, issuer string) (string, bool) {
	var pv string
	switch p := credential["proof"].(type) {
	case map[string]any:
		pv, _ = p["proofValue"].(string)
	case []any, []map[string]any:
		proofs, ok := proofSet(p)
		if !ok {
			return "", false
		}
		for _, m := range proofs {
			if cs, _ := m["cryptosuite"].(string); cs == CryptosuiteEddsaJcs2022 {
				pv, _ = m["proofValue"].(string)
				break
			}
		}
	}
	key := ReplayKey(issuer, pv)
	return key, key != ""
}

// TimedReplayStore is a ReplayStore that takes the verification time, so a
// verification at a fixed time (WithNow) checks and marks at that time.
// MemoryReplayStore implements it.
type TimedReplayStore interface {
	ReplayStore
	CheckAndMarkAt(key string, expiresAt, now time.Time) (fresh bool, err error)
}

// checkAndMarkAt uses the store's timed form when it has one.
func checkAndMarkAt(store ReplayStore, key string, expiresAt, now time.Time) (bool, error) {
	if timed, ok := store.(TimedReplayStore); ok {
		return timed.CheckAndMarkAt(key, expiresAt, now)
	}
	return store.CheckAndMark(key, expiresAt)
}

// rememberOnce marks a credential that has passed every other check as used,
// for flows that verify it in several steps (a fleet chain, an identity
// chain). A nil store means DefaultReplayStore. A credential valid for longer
// than DefaultMaxReplayWindow is not tracked. It returns "" when the
// credential may be accepted, otherwise the refusal.
func rememberOnce(passport *CredentialPassport, store ReplayStore, skew int64, now time.Time) string {
	if isNilStore(store) {
		store = DefaultReplayStore()
	}
	from, err1 := parseISO8601(passport.ValidFrom)
	until, err2 := parseISO8601(passport.ValidUntil)
	if err1 != nil || err2 != nil {
		return "validity window is malformed"
	}
	if until.Sub(from) > DefaultMaxReplayWindow {
		return ""
	}
	key, ok := replayKey(passport.RawCredential, passport.Issuer)
	if !ok {
		return "no proof value to track"
	}
	fresh, err := checkAndMarkAt(store, key, until.Add(time.Duration(skew)*time.Second), now)
	if err != nil {
		return ErrReplayStore.Error()
	}
	if !fresh {
		return ErrCredentialAlreadyUsed.Error()
	}
	return ""
}

// DefaultMaxReplayWindow is the longest validity window that is single use:
// a credential valid for longer is not tracked, so a store never remembers a
// credential for longer than this.
const DefaultMaxReplayWindow = 12 * time.Hour

var (
	defaultReplayOnce  sync.Once
	defaultReplayStore *MemoryReplayStore
)

// DefaultReplayStore is the process-wide in-memory store VerifyWith uses
// unless the caller passes WithReplayStore or WithoutReplayStore.
func DefaultReplayStore() *MemoryReplayStore {
	defaultReplayOnce.Do(func() { defaultReplayStore = NewMemoryReplayStore(0) })
	return defaultReplayStore
}

// ErrReplayStoreFull is returned by MemoryReplayStore when it holds its
// capacity of live entries: it refuses rather than forget a live one.
var ErrReplayStoreFull = errors.New("vouch: replay store is full of live entries")

// DefaultReplayCapacity is how many live entries the default in-memory store
// holds, matching the Python reference.
const DefaultReplayCapacity = 1_000_000

// MemoryReplayStore is an in-process ReplayStore guarded by one lock. It is
// safe for concurrent use. When it reaches capacity it first drops expired
// entries (in expiry order, so the purge stays cheap), then refuses new ones
// rather than evicting live entries (evicting would let a credential replay).
type MemoryReplayStore struct {
	mu       sync.Mutex
	entries  map[string]time.Time
	byExpiry expiryHeap
	capacity int
	now      func() time.Time
}

// NewMemoryReplayStore returns a store for at most capacity live entries
// (capacity <= 0 means DefaultReplayCapacity, 1,000,000).
func NewMemoryReplayStore(capacity int) *MemoryReplayStore {
	if capacity <= 0 {
		capacity = DefaultReplayCapacity
	}
	return &MemoryReplayStore{entries: make(map[string]time.Time), capacity: capacity, now: time.Now}
}

// CheckAndMark implements ReplayStore at the store's clock.
func (s *MemoryReplayStore) CheckAndMark(key string, expiresAt time.Time) (bool, error) {
	if s == nil {
		return false, errors.New("vouch: nil replay store")
	}
	return s.CheckAndMarkAt(key, expiresAt, s.now())
}

// CheckAndMarkAt implements TimedReplayStore: an entry counts as live while
// now is not after its expiry.
func (s *MemoryReplayStore) CheckAndMarkAt(key string, expiresAt, now time.Time) (bool, error) {
	if s == nil {
		return false, errors.New("vouch: nil replay store")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if exp, seen := s.entries[key]; seen {
		if !now.After(exp) {
			return false, nil
		}
		delete(s.entries, key)
	}
	// Expired entries go first, earliest expiry first; each is popped once,
	// so this costs O(log n) per entry overall.
	s.purgeExpired(now)
	if len(s.entries) >= s.capacity {
		return false, ErrReplayStoreFull
	}
	s.entries[key] = expiresAt
	heap.Push(&s.byExpiry, expiryItem{key: key, expires: expiresAt})
	return true, nil
}

// purgeExpired drops every entry whose expiry has passed, earliest first. A
// heap item whose key was re-marked with a later expiry is skipped.
func (s *MemoryReplayStore) purgeExpired(now time.Time) {
	for s.byExpiry.Len() > 0 {
		top := s.byExpiry[0]
		if !now.After(top.expires) {
			return
		}
		heap.Pop(&s.byExpiry)
		if exp, ok := s.entries[top.key]; ok && exp.Equal(top.expires) {
			delete(s.entries, top.key)
		}
	}
}

// Len returns the number of entries held (live or not yet purged).
func (s *MemoryReplayStore) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.entries)
}

type expiryItem struct {
	key     string
	expires time.Time
}

// expiryHeap is a min-heap of entries by expiry (container/heap).
type expiryHeap []expiryItem

func (h expiryHeap) Len() int           { return len(h) }
func (h expiryHeap) Less(i, j int) bool { return h[i].expires.Before(h[j].expires) }
func (h expiryHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *expiryHeap) Push(x any)        { *h = append(*h, x.(expiryItem)) }
func (h *expiryHeap) Pop() any {
	old := *h
	item := old[len(old)-1]
	*h = old[:len(old)-1]
	return item
}
