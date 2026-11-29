// Replay tracking for the verifier (WithReplayStore).
//
// A verifier with a replay store refuses a credential it has already
// accepted. The key is the issuer plus SHA-256 of the proofValue (the
// eddsa-jcs-2022 member of a proof set), both hashed so every key has the same
// size, and it is kept until the credential's validUntil plus the clock skew.
// Without a store there is no replay tracking.

package signer

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sync"
	"time"
)

// replayKey derives the replay key for a credential: SHA-256(issuer) and
// SHA-256(proofValue), hex, joined by ':'. ok is false when the credential has
// no proofValue to key on.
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
	if issuer == "" || pv == "" {
		return "", false
	}
	ih := sha256.Sum256([]byte(issuer))
	ph := sha256.Sum256([]byte(pv))
	return hex.EncodeToString(ih[:]) + ":" + hex.EncodeToString(ph[:]), true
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
