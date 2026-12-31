package signer

import (
	"encoding/json"
	"errors"
	"math/rand/v2"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
)

// Where the running totals behind a limit are kept, and the loop every limit
// runs (new in sidecar 1.0.0). A limit that adds up over time is one small
// text record in a LimitStore. The store never adds numbers and never looks
// inside the text: the Rust core does that. The rules are in
// core/vouch-core/src/limit_record.rs.

// LimitStore is where a limit keeps its records.
//
//  1. Swap writes newText only when the stored text is exactly oldText
//     (oldText nil: no record may exist). One step for every process that
//     shares the store.
//  2. It says true only once the write would survive a restart (the memory
//     store cannot promise this).
//  3. It returns an error when it cannot tell. It never guesses.
//  4. It keeps a record until keepUntil, or for good (the zero time). When
//     full it returns an error. It never drops a live record.
//  5. It never reads or changes the text.
type LimitStore interface {
	// Read gives the text stored under key, or nil when there is none.
	Read(key string) (*string, error)
	// Swap writes newText under key if the stored text is still oldText.
	Swap(key string, oldText *string, newText string, keepUntil time.Time) (bool, error)
}

const (
	maxLimitRecords = 100_000
	maxLimitChars   = 256 * 1024 * 1024
	maxLimitSwaps   = 20
)

type heldRecord struct {
	text      string
	keepUntil time.Time
	at        time.Time // a wall time no later than when it was written
	ran       time.Time // time.Now() then, with its monotonic reading
}

// clock is the time now as far as the record can tell: the clock, but never
// later than at plus the time run since. A clock set ahead never ends it.
func (r heldRecord) clock() time.Time {
	now := r.at.Add(max(0, time.Since(r.ran)))
	if wall := time.Now().Round(0); wall.Before(now) {
		now = wall
	}
	return now
}

// MemoryLimitStore keeps the records in this process, for one process only.
// The records end with the process. When it is full, records past their
// keepUntil go first, and then a new one is refused. Whether a record is past
// its time is judged by how long this process has run since it was written,
// so a clock set ahead never ends a record early.
type MemoryLimitStore struct {
	mu      sync.Mutex
	records map[string]heldRecord
	chars   int
	max     int
}

// NewMemoryLimitStore makes a store that keeps at most maxRecords records
// (100000 when maxRecords is zero or less).
func NewMemoryLimitStore(maxRecords int) *MemoryLimitStore {
	if maxRecords <= 0 {
		maxRecords = maxLimitRecords
	}
	return &MemoryLimitStore{records: map[string]heldRecord{}, max: maxRecords}
}

var defaultLimitStore = sync.OnceValue(func() *MemoryLimitStore { return NewMemoryLimitStore(0) })

// DefaultLimitStore is the memory store everything in this process shares when
// given no store of its own.
func DefaultLimitStore() *MemoryLimitStore { return defaultLimitStore() }

func limitStoreOrDefault(store LimitStore) LimitStore {
	if store == nil {
		return DefaultLimitStore()
	}
	return store
}

// Read implements LimitStore.
func (s *MemoryLimitStore) Read(key string) (*string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	held, ok := s.records[key]
	if !ok {
		return nil, nil
	}
	return &held.text, nil
}

// Swap implements LimitStore.
func (s *MemoryLimitStore) Swap(key string, oldText *string, newText string, keepUntil time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	held, ok := s.records[key]
	if ok != (oldText != nil) || (ok && held.text != *oldText) {
		return false, nil
	}
	growth := len(key) + len(newText)
	if ok {
		growth -= len(key) + len(held.text)
	}
	full := func() bool {
		return (!ok && len(s.records) >= s.max) || (growth > 0 && s.chars+growth > maxLimitChars)
	}
	if full() {
		for k, r := range s.records {
			if k == key || r.keepUntil.IsZero() {
				continue
			}
			if r.keepUntil.Before(r.clock()) {
				delete(s.records, k)
				s.chars -= len(k) + len(r.text)
			}
		}
		if full() {
			return false, errors.New("vouch: the limit store is full")
		}
	}
	// A rewrite carries the time on, so a clock set ahead since never ends it
	// early.
	now := time.Now()
	at := now.Round(0)
	if ok {
		at = held.clock()
	}
	s.records[key] = heldRecord{text: newText, keepUntil: keepUntil, at: at, ran: now}
	s.chars += growth
	return true, nil
}

// FileLimitStore keeps the records in one file, so they survive a restart.
// Several programs on one computer can share the file, in every language,
// Python too. The reading, the locking and the
// writing are the core's. A file that cannot be read is an error, which a
// limit answers with a refusal.
// A program keeps to the file it used: one that went away, another file or
// folder put in its place, or one in which a count is missing or went back,
// is refused. On Windows the owner and
// access list are checked, and a new file is for your user alone.
// A change waits up to ten seconds for another program that is changing the
// file (see WithWaitSeconds), and then fails, writing nothing, which a limit
// answers with a refusal.
type FileLimitStore struct {
	path string
	wait *float64
}

// NewFileLimitStore keeps the records in the file at path. Give the full path:
// a short name would start at zero in another folder.
func NewFileLimitStore(path string) (*FileLimitStore, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("vouch: give the limit file's full path: a short name would start at zero in another folder")
	}
	return &FileLimitStore{path: path}, nil
}

// Path is the file.
func (s *FileLimitStore) Path() string { return s.path }

// WithWaitSeconds gives a store on the same file whose changes wait up to
// seconds (from 0 to 86400) for another program. New in 5.1.0.
func (s *FileLimitStore) WithWaitSeconds(seconds float64) (*FileLimitStore, error) {
	if !(seconds >= 0 && seconds <= 86400) {
		return nil, errors.New(`vouch: "waitSeconds" must be a number of seconds, from 0 to 86400`)
	}
	return &FileLimitStore{path: s.path, wait: &seconds}, nil
}

// Read implements LimitStore.
func (s *FileLimitStore) Read(key string) (*string, error) {
	var out struct {
		Stored *string `json:"stored"`
	}
	err := limitsCall(map[string]any{"fn": "limits.fileRead", "path": s.path, "key": key}, &out)
	return out.Stored, err
}

// Swap implements LimitStore.
func (s *FileLimitStore) Swap(key string, oldText *string, newText string, _ time.Time) (bool, error) {
	var out struct {
		Swapped bool `json:"swapped"`
	}
	request := map[string]any{"fn": "limits.fileSwap", "path": s.path, "key": key, "old": oldText, "new": newText}
	if s.wait != nil {
		// As a number written out, since a request holds no fractions otherwise.
		request["waitSeconds"] = json.Number(strconv.FormatFloat(*s.wait, 'g', -1, 64))
	}
	err := limitsCall(request, &out)
	return out.Swapped && err == nil, err
}

// limitsCall runs one rule of a limit in the core. An error means no.
func limitsCall(request map[string]any, out any) error {
	if err := core.CheckExactJSON(request); err != nil {
		return err
	}
	answer, err := core.LimitsRules(request)
	if err != nil {
		return coreError(err)
	}
	return core.IntoNumbers(answer, out)
}

// limitAnswer is a finished answer of a limit rule. numbers hold decimal text
// and json.Number; a rule may add members of its own.
type limitAnswer map[string]any

func (a limitAnswer) allowed() bool { allowed, _ := a["allowed"].(bool); return allowed }

func (a limitAnswer) reasons() []string {
	list, _ := a["reasons"].([]any)
	out := make([]string, 0, len(list))
	for _, item := range list {
		reason, _ := item.(string)
		out = append(out, reason)
	}
	return out
}

func (a limitAnswer) numbers() map[string]any { n, _ := a["numbers"].(map[string]any); return n }

// LimitRefusedError is a change a limit refused. Reasons are the codes.
type LimitRefusedError struct{ Reasons []string }

func (e *LimitRefusedError) Error() string {
	if len(e.Reasons) == 0 {
		return "vouch: refused"
	}
	return "vouch: " + strings.Join(e.Reasons, ", ")
}

func (a limitAnswer) err() error {
	if a.allowed() {
		return nil
	}
	return &LimitRefusedError{Reasons: a.reasons()}
}

type limitStep struct {
	Next      string      `json:"next"`
	Key       string      `json:"key"`
	Old       *string     `json:"old"`
	New       string      `json:"new"`
	KeepUntil *string     `json:"keepUntil"`
	Answer    limitAnswer `json:"answer"`
	IfFailed  limitAnswer `json:"ifFailed"`
	IfSwapped limitAnswer `json:"ifSwapped"`
	IfBusy    limitAnswer `json:"ifBusy"`
}

// keepTime reads a swap's keepUntil. Zero is "for good".
func keepTime(until *string) (time.Time, error) {
	if until == nil {
		return time.Time{}, nil
	}
	return time.Parse(time.RFC3339Nano, *until)
}

// stepAside waits a moment after another writer got there first.
func stepAside(turn int) {
	wait := min(100*time.Millisecond, time.Millisecond<<min(turn, 10))
	time.Sleep(rand.N(wait))
}

// runLimit is the store loop of a limit rule: ask the core, read or swap as it
// says, and give back the answer it finished. The request holds its own "now",
// so every round sees the same time.
func runLimit(store LimitStore, request map[string]any) (limitAnswer, error) {
	delete(request, "stored")
	read := false
	for swaps := 0; ; {
		var step limitStep
		if err := limitsCall(request, &step); err != nil {
			return nil, err
		}
		switch step.Next {
		case "done":
			return step.Answer, nil
		case "read":
			if read {
				return nil, errors.New("vouch: the core asked for a record it was given")
			}
			text, err := store.Read(step.Key)
			if err != nil {
				return step.IfFailed, nil
			}
			request["stored"], read = map[string]any{step.Key: text}, true
		case "swap":
			until, err := keepTime(step.KeepUntil)
			wrote := false
			if err == nil {
				wrote, err = store.Swap(step.Key, step.Old, step.New, until)
			}
			if err != nil {
				return step.IfFailed, nil
			}
			if wrote {
				return step.IfSwapped, nil
			}
			if swaps++; swaps >= maxLimitSwaps {
				return step.IfBusy, nil
			}
			delete(request, "stored")
			read = false
			stepAside(swaps)
		default:
			return nil, errors.New("vouch: the core asked for a step this SDK does not know")
		}
	}
}

// limitText is a value as JSON text for the core, or nil when it has none. A
// string or bytes are taken as JSON text already. It is taken once, so a later
// change to the value does nothing.
func limitText(value any) any {
	switch v := value.(type) {
	case nil:
		return nil
	case string:
		return v
	case []byte:
		return string(v)
	case json.RawMessage:
		return string(v)
	}
	if core.CheckExactJSON(value) != nil {
		return nil // the core refuses it
	}
	text, err := core.Marshal(value)
	if err != nil {
		return nil
	}
	return string(text)
}

// decodeExact reads JSON with numbers kept as written (json.Number) where the
// target holds them as they come.
func decodeExact(raw []byte, out any) error { return core.IntoNumbers(raw, out) }
