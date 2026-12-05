package robotics

// Segmented verification of long robotics logs and embodiment histories.
//
// A black-box, safety or perception log, or an embodiment history, can be
// longer than one call should hold in memory. These helpers hand it to the
// core one segment at a time. After each segment the core returns a small
// state (for a log: the next entry number and the hash the next entry must
// link to; for a fork check: the open windows on one body and the first
// fork), and the next segment carries it. Memory stays bounded by one
// segment, and the verdict after the last segment is the one the whole-log
// check gives.
//
// The state is plain JSON and can be saved and resumed later. Pass a 32-byte
// state key when it is kept outside this process: the core then refuses a
// state that was changed while it was stored.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"time"
)

// DefaultSegmentSize is how many items each segment holds by default.
const DefaultSegmentSize = 10000

// SegmentOptions configures the segment checkers. All fields are optional.
type SegmentOptions struct {
	// State is a state from an earlier run, to resume.
	State map[string]any
	// StateKey is 32 bytes that seal the state, for a state kept outside
	// this process.
	StateKey []byte
	// Limits sets the largest segment (nil keeps the default).
	Limits *Limits
	// GenesisPrevHash is the prevHash of entry 0 of a new log ("" uses
	// GenesisPrevHash).
	GenesisPrevHash string
}

func stateKeyArg(key []byte) any {
	if key == nil {
		return nil
	}
	return b64(key)
}

// LogSegmentVerifier checks a hash-linked log (black box, safety ledger,
// perception log) one segment at a time. Feed the entries in order, then
// finish against the signed head.
type LogSegmentVerifier struct {
	state   map[string]any
	genesis string
	key     any
	limits  *Limits
	verdict ChainResult
}

// NewLogSegmentVerifier starts (or, with opts.State, resumes) a log check.
func NewLogSegmentVerifier(opts SegmentOptions) *LogSegmentVerifier {
	return &LogSegmentVerifier{
		state:   opts.State,
		genesis: opts.GenesisPrevHash,
		key:     stateKeyArg(opts.StateKey),
		limits:  opts.Limits,
		verdict: ChainResult{OK: true},
	}
}

// State is the state to save and pass to a later run.
func (v *LogSegmentVerifier) State() map[string]any { return v.state }

// Verdict is the verdict over every entry fed so far.
func (v *LogSegmentVerifier) Verdict() ChainResult { return v.verdict }

// Feed checks the next entries and returns the verdict over everything so far.
func (v *LogSegmentVerifier) Feed(entries []map[string]any) ChainResult {
	if !v.verdict.OK {
		return v.verdict
	}
	req := map[string]any{"entries": anyMaps(entries), "stateKey": v.key}
	if v.state != nil {
		req["state"] = v.state
	} else {
		req["genesisPrevHash"] = optStr(v.genesis)
	}
	res, err := rcallObjectLimited("verify_log_segment", req, v.limits)
	if err != nil {
		v.verdict = ChainResult{false, err.Error()}
		return v.verdict
	}
	v.state, _ = res["state"].(map[string]any)
	reason, _ := res["reason"].(string)
	v.verdict = ChainResult{OK: res["ok"] == true, Reason: reason}
	return v.verdict
}

func (v *LogSegmentVerifier) startState() map[string]any {
	if v.state == nil {
		v.Feed(nil)
	}
	return v.state
}

// Finish checks that the log ends at a signed head and count (from a head
// credential, a safety-record summary, a perception attestation).
func (v *LogSegmentVerifier) Finish(head, count any) ChainResult {
	if !v.verdict.OK {
		return v.verdict
	}
	return chainResult("finish_log_segments", map[string]any{
		"state": v.startState(), "head": head, "count": count, "stateKey": v.key,
	})
}

// FinishHead checks that a black-box log ends at the robot's signed head
// credential. A zero now uses the host clock.
func (v *LogSegmentVerifier) FinishHead(cred map[string]any, robotKeys Keys, now time.Time) ChainResult {
	if !v.verdict.OK {
		return v.verdict
	}
	req, ok := singleKey(cred, robotKeys, "robotPub")
	if !ok {
		return ChainResult{false, "no key for the robot"}
	}
	return chainResult("finish_log_segments_head", with(req,
		"state", v.startState(), "head", jsonOrEmpty(cred), "stateKey", v.key, "now", nowArg(now)))
}

// ForkSegmentChecker checks an embodiment history for forks one segment at a
// time. The history must be in validFrom order (the order it is recorded
// in); a segment that starts earlier than the one before it is refused.
type ForkSegmentChecker struct {
	state    map[string]any
	key      any
	limits   *Limits
	ok       bool
	conflict *ForkConflict
	reason   string
	stopped  bool
}

// NewForkSegmentChecker starts (or, with opts.State, resumes) a fork check.
func NewForkSegmentChecker(opts SegmentOptions) *ForkSegmentChecker {
	return &ForkSegmentChecker{state: opts.State, key: stateKeyArg(opts.StateKey), limits: opts.Limits, ok: true}
}

// State is the state to save and pass to a later run.
func (c *ForkSegmentChecker) State() map[string]any { return c.state }

// Verdict is (ok, conflict) over everything so far, as CheckNoFork answers.
func (c *ForkSegmentChecker) Verdict() (bool, *ForkConflict) { return c.ok, c.conflict }

// Reason says why the check failed, or "".
func (c *ForkSegmentChecker) Reason() string { return c.reason }

// Count is how many embodiments were checked.
func (c *ForkSegmentChecker) Count() int {
	n, _ := c.state["count"].(int)
	return n
}

// Digest is a running hash of every embodiment checked, the same wherever
// the history was cut.
func (c *ForkSegmentChecker) Digest() string {
	d, _ := c.state["digest"].(string)
	return d
}

// Feed checks the next embodiments and returns (ok, conflict) over
// everything so far.
func (c *ForkSegmentChecker) Feed(embodiments []map[string]any) (bool, *ForkConflict) {
	if c.stopped {
		return c.Verdict()
	}
	req := map[string]any{"embodiments": anyMaps(embodiments), "stateKey": c.key}
	if c.state != nil {
		req["state"] = c.state
	}
	res, err := rcallObjectLimited("check_no_fork_segment", req, c.limits)
	if err != nil {
		c.ok, c.conflict, c.reason, c.stopped = false, nil, err.Error(), true
		return c.Verdict()
	}
	c.state, _ = res["state"].(map[string]any)
	c.ok = res["ok"] == true
	c.conflict = nil
	if m, ok := res["conflict"].(map[string]any); ok {
		a, _ := m["bodyA"].(string)
		b, _ := m["bodyB"].(string)
		c.conflict = &ForkConflict{BodyA: a, BodyB: b}
	}
	c.reason, _ = res["reason"].(string)
	if c.state == nil {
		c.stopped = true
	}
	return c.Verdict()
}

// ReadItems yields the JSON objects of r, one per line (JSON Lines; blank
// lines are skipped), without reading r whole. A value that is not a JSON
// object ends the sequence with an error.
func ReadItems(r io.Reader) iter.Seq2[map[string]any, error] {
	return func(yield func(map[string]any, error) bool) {
		dec := json.NewDecoder(r)
		dec.UseNumber()
		for n := 1; ; n++ {
			var v any
			if err := dec.Decode(&v); err != nil {
				if !errors.Is(err, io.EOF) {
					yield(nil, fmt.Errorf("item %d is not JSON: %w", n, err))
				}
				return
			}
			m, ok := numbers(v).(map[string]any)
			if !ok {
				yield(nil, fmt.Errorf("item %d is not a JSON object", n))
				return
			}
			if !yield(m, nil) {
				return
			}
		}
	}
}

// Items turns a slice or any sequence of items into a source for the stream
// helpers.
func Items(items iter.Seq[map[string]any]) iter.Seq2[map[string]any, error] {
	return func(yield func(map[string]any, error) bool) {
		for m := range items {
			if !yield(m, nil) {
				return
			}
		}
	}
}

func segmentsOf(source iter.Seq2[map[string]any, error], size int, feed func([]map[string]any) bool) error {
	if size < 1 {
		size = DefaultSegmentSize
	}
	batch := make([]map[string]any, 0, size)
	for item, err := range source {
		if err != nil {
			return err
		}
		batch = append(batch, item)
		if len(batch) >= size {
			if !feed(batch) {
				return nil
			}
			batch = make([]map[string]any, 0, size)
		}
	}
	if len(batch) > 0 {
		feed(batch)
	}
	return nil
}

// LogStreamOptions configures VerifyLogStream. Set Head and Count, or
// HeadCredential and RobotKeys for a black-box head, to check the end of
// the log too.
type LogStreamOptions struct {
	SegmentOptions
	SegmentSize    int
	Head           any
	Count          any
	HeadCredential map[string]any
	RobotKeys      Keys
	Now            time.Time
}

// VerifyLogStream verifies a long log, one segment at a time, from a source
// (ReadItems over a JSON Lines file, or Items over any sequence). The
// verdict is the one the whole-log check gives.
func VerifyLogStream(source iter.Seq2[map[string]any, error], opts LogStreamOptions) ChainResult {
	v := NewLogSegmentVerifier(opts.SegmentOptions)
	err := segmentsOf(source, opts.SegmentSize, func(seg []map[string]any) bool {
		return v.Feed(seg).OK
	})
	if err != nil {
		return ChainResult{false, err.Error()}
	}
	if !v.Verdict().OK {
		return v.Verdict()
	}
	if opts.HeadCredential != nil {
		return v.FinishHead(opts.HeadCredential, opts.RobotKeys, opts.Now)
	}
	if opts.Head != nil || opts.Count != nil {
		return v.Finish(opts.Head, opts.Count)
	}
	return v.Verdict()
}

// CheckNoForkStream checks a long embodiment history (in validFrom order)
// for forks, one segment at a time, from a source (ReadItems over a JSON
// Lines file, or Items over any sequence). Returns (ok, conflict) as
// CheckNoFork answers for the whole list, and the reason when not ok.
func CheckNoForkStream(source iter.Seq2[map[string]any, error], opts SegmentOptions, segmentSize int) (bool, *ForkConflict, string) {
	c := NewForkSegmentChecker(opts)
	err := segmentsOf(source, segmentSize, func(seg []map[string]any) bool {
		c.Feed(seg)
		return !c.stopped
	})
	if err != nil {
		return false, nil, err.Error()
	}
	if c.state == nil && !c.stopped {
		c.Feed(nil)
	}
	ok, conflict := c.Verdict()
	return ok, conflict, c.reason
}
