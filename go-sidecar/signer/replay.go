// Replay protection for the verifier, on by default in VerifyWith.
//
// Vouch Protocol remembers every short-lived credential it accepts until it
// expires, so it can never be used twice; long-lived ones such as badges are
// meant to be shown many times. If you run more than one server, give them one
// shared store (WithReplayStore). VerifyWith keeps one in-memory store per
// process by default; WithoutReplayStore turns it off. The key is
// ReplayKey(issuer, proofValue of the eddsa-jcs-2022 proof), kept until
// validUntil plus the largest clock skew any verifier may allow (120
// seconds), whatever skew this verifier uses, so verifiers that share a store
// agree. A credential whose validity window is longer than the replay window
// (12 hours by default) is neither refused nor tracked, so retention never
// exceeds it.

package signer

import (
	"container/heap"
	"errors"
	"math"
	"sync"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/timefmt"
)

// ReplayKey is the replay key for a credential, the same in every
// implementation (computed by the core): hex(SHA-256(issuer UTF-8 || 0x00 ||
// SHA-256(proofValue UTF-8))). It returns "" when either part is empty.
func ReplayKey(issuer, proofValue string) string {
	if issuer == "" || proofValue == "" {
		return ""
	}
	key, err := core.ReplayKey(issuer, proofValue)
	if err != nil {
		return ""
	}
	return string(key)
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

// keepUntil turns the core's keep-until (seconds since the epoch, a float)
// into a time, rounded up by one millisecond as TypeScript does. A float
// this size holds only about a quarter of a microsecond, and the core reads
// validUntil to the microsecond, so the extra millisecond keeps the entry
// until the validity window refuses the credential, never shorter.
func keepUntil(expiresAt float64) time.Time {
	sec, frac := math.Modf(expiresAt)
	return time.Unix(int64(sec), int64(math.Round(frac*1e9))).Add(time.Millisecond).UTC()
}

// rememberOnce marks a credential that has passed every other check as used,
// for flows that verify it in several steps (a fleet chain, an identity
// chain). A nil store means DefaultReplayStore. A credential valid for longer
// than DefaultMaxReplayWindow is not tracked. It returns "" when the
// credential may be accepted, otherwise the refusal. The steps before this one
// take time, so the clock is read again, before and after the store answers: a
// credential that has ended meanwhile is refused. Its own end, the end of every
// grant above it, and the end of every proof count.
func rememberOnce(passport *CredentialPassport, store ReplayStore, skew int64, clock func() time.Time) string {
	now := clock().UTC()
	if isNilStore(store) {
		store = DefaultReplayStore()
	}
	if _, err := parseISO8601(passport.ValidFrom); err != nil {
		return "validity window is malformed"
	}
	if _, err := parseISO8601(passport.ValidUntil); err != nil {
		return "validity window is malformed"
	}
	if hasEnded(passport.RawCredential, skew, now) {
		return reasonExpired
	}
	answer, err := core.ReplayIdentity(map[string]any{
		"credential":       passport.RawCredential,
		"now":              formatProtocolTime(now),
		"clockSkewSeconds": skew,
	})
	if err != nil {
		return "no proof value to track"
	}
	var identity struct {
		Key       string  `json:"key"`
		ExpiresAt float64 `json:"expiresAt"`
		SingleUse bool    `json:"singleUse"`
	}
	if err := core.Into(answer, &identity); err != nil || identity.Key == "" {
		return "no proof value to track"
	}
	if !identity.SingleUse {
		return endedAt(passport, skew, clock)
	}
	fresh, err := checkAndMarkAt(store, identity.Key, keepUntil(identity.ExpiresAt), now)
	if err != nil {
		return ErrReplayStore.Error()
	}
	if !fresh {
		return ErrCredentialAlreadyUsed.Error()
	}
	return endedAt(passport, skew, clock)
}

// reasonExpired is the refusal for a credential past its end (the core's
// words).
const reasonExpired = "the credential expired"

// endedAt returns reasonExpired when the credential has ended by the time
// clock gives now, else "".
func endedAt(passport *CredentialPassport, skew int64, clock func() time.Time) string {
	if hasEnded(passport.RawCredential, skew, clock()) {
		return reasonExpired
	}
	return ""
}

// pastEnd reports whether the protocol time until plus the clock skew is past.
// One that cannot be read counts as past.
func pastEnd(until any, skew int64, now time.Time) bool {
	end, err := timefmt.ParseAny(until)
	return err != nil || now.Sub(end) > time.Duration(skew)*time.Second
}

// hasEnded reports whether a credential that has verified has ended by now:
// its own validUntil, that of any grant in its delegation chain, or the
// expires of a proof on one of them, plus the clock skew, is past. credential
// is decoded JSON.
func hasEnded(credential map[string]any, skew int64, now time.Time) bool {
	held := []any{credential}
	links, _ := jsonList(subjectOf(credential)["delegationChain"])
	for _, l := range links {
		link, _ := l.(map[string]any)
		held = append(held, link["parentCredential"])
	}
	for _, h := range held {
		one, _ := h.(map[string]any)
		end, found, err := earliestEnd(one, true)
		if err != nil || !found || now.Sub(end) > time.Duration(skew)*time.Second {
			return true
		}
	}
	return false
}

// earliestEnd returns the earliest of a document's validUntil and every
// proof's expires. found is false when it has neither, which only a document
// that may leave validUntil out can have (needValidUntil false). err is set
// when a time cannot be read, or when validUntil is needed and missing.
func earliestEnd(held map[string]any, needValidUntil bool) (end time.Time, found bool, err error) {
	var times []any
	if until, there := held["validUntil"]; there || needValidUntil {
		times = append(times, until)
	}
	proofs, isList := jsonList(held["proof"])
	if !isList {
		proofs = []any{held["proof"]}
	}
	for _, p := range proofs {
		proof, _ := p.(map[string]any)
		if expires, there := proof["expires"]; there {
			times = append(times, expires)
		}
	}
	for i, t := range times {
		one, err := timefmt.ParseAny(t)
		if err != nil {
			return time.Time{}, true, err
		}
		if i == 0 || one.Before(end) {
			end = one
		}
	}
	return end, len(times) > 0, nil
}

// statusEnds gives, for each status list a decision used (url -> list), the
// last moment it still counts: its validUntil or the expires of a proof on it,
// the earliest, plus the clock skew (the core's rule). A list with neither is
// left out. One whose time cannot be read counts as ended already (the zero
// time).
func statusEnds(lists map[string]any, skew int64) map[string]time.Time {
	ends := map[string]time.Time{}
	for url, l := range lists {
		list, _ := l.(map[string]any)
		first, found, err := earliestEnd(list, false)
		switch {
		case !found:
			continue
		case err != nil:
			ends[url] = time.Time{}
		default:
			ends[url] = first.Add(time.Duration(skew) * time.Second)
		}
	}
	return ends
}

// statusRefusal is the core's refusal once a status list in ends (url -> last
// moment it counts) no longer counts at now: "status_unavailable" for one of
// the credential's own lists, otherwise "delegation_status_unavailable" (a
// grant's list). "" while every one still counts.
func statusRefusal(credential map[string]any, ends map[string]time.Time, now time.Time) string {
	own := map[string]bool{}
	entries, isList := jsonList(credential["credentialStatus"])
	if !isList {
		entries = []any{credential["credentialStatus"]}
	}
	for _, e := range entries {
		entry, _ := e.(map[string]any)
		if url, ok := entry["statusListCredential"].(string); ok {
			own[url] = true
		}
	}
	reason := ""
	for url, end := range ends {
		if !now.After(end) {
			continue
		}
		if own[url] {
			return "status_unavailable"
		}
		reason = "delegation_status_unavailable"
	}
	return reason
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

// errClockSetBack: an entry the store dropped may still count at this moment.
var errClockSetBack = errors.New("vouch: the clock was set back, so the replay store cannot say what was used before")

// keepEnded is how long MemoryReplayStore keeps an entry after its end (the same
// in every language). A check that began a moment ago, or a clock that is set
// back a little, still gets an answer.
const keepEnded = 2 * time.Minute

// DefaultReplayCapacity is how many live entries the default in-memory store
// holds, matching the Python reference.
const DefaultReplayCapacity = 1_000_000

// MemoryReplayStore is an in-process ReplayStore guarded by one lock. It is
// safe for concurrent use. When it reaches capacity it first drops expired
// entries (in expiry order, so the purge stays cheap), then refuses new ones
// rather than evicting live entries (evicting would let a credential replay).
//
// The verifier keeps each entry until its credential's validUntil plus 120
// seconds, so size the capacity for the credentials used in that time.
//
// Set the clock back to before the end of an entry that was dropped, and the
// store cannot say what was used before: it returns an error until the clock is
// past that end.
type MemoryReplayStore struct {
	mu       sync.Mutex
	entries  map[string]time.Time
	byExpiry expiryHeap
	dropped  time.Time // the latest end of any entry that is no longer held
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
	exp, seen := s.entries[key]
	if seen && !now.After(exp) {
		return false, nil
	}
	if !s.dropped.IsZero() && !now.After(s.dropped) {
		return false, errClockSetBack
	}
	// Expired entries go first, earliest expiry first; each is popped once,
	// so this costs O(log n) per entry overall. They go by the store's own
	// clock, never by a later moment a caller passes in, so a check at another
	// time cannot drop what the live clock still holds.
	at := now
	if clock := s.now(); clock.Before(at) {
		at = clock
	}
	s.purgeExpired(at.Add(-keepEnded))
	if len(s.entries) >= s.capacity {
		s.purgeExpired(at)
	}
	if len(s.entries) >= s.capacity {
		return false, ErrReplayStoreFull
	}
	if seen && exp.After(expiresAt) {
		expiresAt = exp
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
			if exp.After(s.dropped) {
				s.dropped = exp
			}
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
