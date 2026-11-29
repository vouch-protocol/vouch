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

// MemoryReplayStore is an in-process ReplayStore guarded by one lock. It is
// safe for concurrent use. When it reaches capacity it first drops expired
// entries, then refuses new ones rather than evicting live entries (evicting
// would let a credential replay).
type MemoryReplayStore struct {
	mu       sync.Mutex
	entries  map[string]time.Time
	capacity int
	now      func() time.Time
}

// NewMemoryReplayStore returns a store for at most capacity live entries
// (capacity <= 0 means 100,000).
func NewMemoryReplayStore(capacity int) *MemoryReplayStore {
	if capacity <= 0 {
		capacity = 100_000
	}
	return &MemoryReplayStore{entries: make(map[string]time.Time), capacity: capacity, now: time.Now}
}

// CheckAndMark implements ReplayStore.
func (s *MemoryReplayStore) CheckAndMark(key string, expiresAt time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if exp, seen := s.entries[key]; seen {
		if now.Before(exp) || now.Equal(exp) {
			return false, nil
		}
		delete(s.entries, key)
	}
	if len(s.entries) >= s.capacity {
		for k, exp := range s.entries {
			if now.After(exp) {
				delete(s.entries, k)
			}
		}
		if len(s.entries) >= s.capacity {
			return false, ErrReplayStoreFull
		}
	}
	s.entries[key] = expiresAt
	return true, nil
}

// Len returns the number of entries held (live or not yet purged).
func (s *MemoryReplayStore) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.entries)
}
