package robotics

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"
)

const segTS = "2026-01-01T00:00:00Z"

// jsonValue decodes v the way the core's answers are decoded here, so
// expected and actual values compare with reflect.DeepEqual.
func jsonValue(t *testing.T, v any) any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSegmentVector(t *testing.T) {
	classicalFor(t)
	raw, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "robotics", "segment_vector.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vec struct {
		Cases []map[string]any `json:"cases"`
	}
	if err := json.Unmarshal(raw, &vec); err != nil {
		t.Fatal(err)
	}
	if len(vec.Cases) < 15 {
		t.Fatalf("only %d cases", len(vec.Cases))
	}
	for _, c := range vec.Cases {
		name := c["name"].(string)
		t.Run(name, func(t *testing.T) {
			log := c["kind"] == "log"
			var state map[string]any
			var all []any
			tamper, _ := c["tamper"].(map[string]any)
			drop, hasDrop := c["dropKeyBefore"].(float64)
			for k, segAny := range c["segments"].([]any) {
				seg := segAny.([]any)
				all = append(all, seg...)
				if tamper != nil && int(tamper["before"].(float64)) == k && state != nil {
					for f, x := range tamper["set"].(map[string]any) {
						state[f] = x
					}
				}
				req := map[string]any{}
				fn := "check_no_fork_segment"
				if log {
					req["entries"] = seg
					fn = "verify_log_segment"
				} else {
					req["embodiments"] = seg
				}
				if state != nil {
					req["state"] = state
				}
				if key, ok := c["stateKey"].(string); ok && (!hasDrop || k < int(drop)) {
					req["stateKey"] = key
				}
				out, err := rcall(fn, req)
				if err != nil {
					t.Fatalf("segment %d: %v", k, err)
				}
				var got map[string]any
				if err := json.Unmarshal(out, &got); err != nil {
					t.Fatal(err)
				}
				exp := c["expected"].([]any)[k].(map[string]any)
				for _, f := range []string{"ok", "reason"} {
					if !reflect.DeepEqual(got[f], exp[f]) {
						t.Fatalf("segment %d %s: got %v want %v", k, f, got[f], exp[f])
					}
				}
				if !log && !reflect.DeepEqual(got["conflict"], exp["conflict"]) {
					t.Fatalf("segment %d conflict: got %v want %v", k, got["conflict"], exp["conflict"])
				}
				if _, refused := exp["state"]; refused {
					if got["state"] != nil {
						t.Fatalf("segment %d: a state came back", k)
					}
					state = nil
					continue
				}
				st := got["state"].(map[string]any)
				fields := []string{"count", "digest", "check"}
				if log {
					fields = []string{"nextSeq", "lastHash", "check"}
				}
				for _, f := range fields {
					if !reflect.DeepEqual(st[f], exp[f]) {
						t.Fatalf("segment %d state %s: got %v want %v", k, f, st[f], exp[f])
					}
				}
				state = st
			}
			if fin, ok := c["finish"].(map[string]any); ok {
				req := map[string]any{"state": state, "head": fin["head"], "count": fin["count"]}
				if key, ok := c["stateKey"].(string); ok {
					req["stateKey"] = key
				}
				out, err := rcall("finish_log_segments", req)
				if err != nil {
					t.Fatal(err)
				}
				var got any
				_ = json.Unmarshal(out, &got)
				if !reflect.DeepEqual(got, fin["expected"]) {
					t.Fatalf("finish: got %v want %v", got, fin["expected"])
				}
			}
			if whole, ok := c["whole"].(map[string]any); ok {
				items := make([]map[string]any, len(all))
				for i, x := range all {
					items[i] = x.(map[string]any)
				}
				if log {
					r := VerifySafetyLog(items, "")
					if r.OK != (whole["ok"] == true) {
						t.Fatalf("whole: %v", r)
					}
				} else {
					ok, conflict := CheckNoFork(items)
					if ok != (whole["ok"] == true) {
						t.Fatalf("whole fork: %v %v", ok, conflict)
					}
				}
			}
		})
	}
}

func segSafetyLog(t *testing.T, n int, rng *rand.Rand) *SafetyEventLog {
	t.Helper()
	l := NewSafetyEventLog("")
	kinds := []string{"incident", "near_miss", "manual_override", "kill_switch", "maintenance"}
	for i := 0; i < n; i++ {
		if _, err := l.Append(kinds[rng.Intn(len(kinds))], AppendSafetyOptions{Severity: "low", Details: map[string]any{"i": i}, Timestamp: segTS}); err != nil {
			t.Fatal(err)
		}
	}
	return l
}

func segCuts(n int, rng *rand.Rand) [][2]int {
	pts := []int{0, n}
	for i := rng.Intn(5); i > 0; i-- {
		pts = append(pts, rng.Intn(n+1))
	}
	sort.Ints(pts)
	pts = slices.Compact(pts)
	var out [][2]int
	for i := 0; i+1 < len(pts); i++ {
		out = append(out, [2]int{pts[i], pts[i+1]})
	}
	if len(out) == 0 {
		out = [][2]int{{0, 0}}
	}
	return out
}

func TestSegmentsEqualWholeLog(t *testing.T) {
	rng := rand.New(rand.NewSource(20261204))
	for round := 0; round < 80; round++ {
		l := segSafetyLog(t, rng.Intn(25), rng)
		entries := l.Entries()
		if len(entries) > 0 {
			i := rng.Intn(len(entries))
			switch rng.Intn(5) {
			case 1:
				entries[i]["timestamp"] = "2030-01-01T00:00:00Z"
			case 2:
				entries = append(entries[:i], entries[i+1:]...)
			case 3:
				entries[i]["prevHash"] = "zbroken"
			}
		}
		whole := VerifySafetyLog(entries, "")
		v := NewLogSegmentVerifier(SegmentOptions{})
		for _, c := range segCuts(len(entries), rng) {
			v.Feed(entries[c[0]:c[1]])
		}
		if v.Verdict() != whole {
			t.Fatalf("round %d: segmented %v, whole %v", round, v.Verdict(), whole)
		}
		n := len(l.Entries())
		if got, want := v.Finish(l.Head(), n), VerifyChainAgainstHead(entries, l.Head(), n, ""); got != want {
			t.Fatalf("round %d finish: %v vs %v", round, got, want)
		}
	}
}

func TestSegmentsEqualWholeFork(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	at := func(s int) string {
		return time.Date(2026, 1, 1, 0, 0, s, 0, time.UTC).Format("2006-01-02T15:04:05Z")
	}
	forks := 0
	for round := 0; round < 200; round++ {
		starts := make([]int, rng.Intn(12))
		for i := range starts {
			starts[i] = rng.Intn(60)
		}
		sort.Ints(starts)
		h := make([]map[string]any, len(starts))
		for i, s := range starts {
			e := map[string]any{"credentialSubject": map[string]any{"body": string("abc"[rng.Intn(3)])}, "validFrom": at(s)}
			switch k := rng.Intn(8); {
			case k == 1:
				e["validUntil"] = at(s)
			case k == 2:
				e["validUntil"] = at(s - 1 - rng.Intn(5))
			case k > 2:
				e["validUntil"] = at(s + 1 + rng.Intn(20))
			}
			h[i] = e
		}
		wantOK, wantConflict := CheckNoFork(h)
		c := NewForkSegmentChecker(SegmentOptions{})
		for _, cut := range segCuts(len(h), rng) {
			c.Feed(h[cut[0]:cut[1]])
		}
		ok, conflict := c.Verdict()
		if ok != wantOK || !reflect.DeepEqual(conflict, wantConflict) {
			t.Fatalf("round %d: segmented %v %v, whole %v %v", round, ok, conflict, wantOK, wantConflict)
		}
		if wantConflict != nil {
			forks++
		}
	}
	if forks < 20 {
		t.Fatalf("only %d forks", forks)
	}
}

func TestSegmentsAdversarial(t *testing.T) {
	l := segSafetyLog(t, 30, rand.New(rand.NewSource(1)))
	entries := l.Entries()

	v := NewLogSegmentVerifier(SegmentOptions{})
	v.Feed(entries[:10])
	if r := v.Feed(entries[20:]); r.OK || r.Reason != "entry 10 seq mismatch" {
		t.Fatalf("reordered: %v", r)
	}
	short := NewLogSegmentVerifier(SegmentOptions{})
	short.Feed(entries[:20])
	if r := short.Finish(l.Head(), 30); r.OK {
		t.Fatal("a dropped tail passed")
	}

	first := NewLogSegmentVerifier(SegmentOptions{})
	first.Feed(entries[:5])
	forged := map[string]any{}
	for k, x := range first.State() {
		forged[k] = x
	}
	forged["nextSeq"] = 15
	forged["lastHash"] = entries[14]["entryHash"]
	r := NewLogSegmentVerifier(SegmentOptions{State: forged}).Feed(entries[15:])
	if r.OK || !strings.Contains(r.Reason, "segment state was changed") {
		t.Fatalf("forged state: %v", r)
	}

	key := make([]byte, 32)
	keyed := NewLogSegmentVerifier(SegmentOptions{StateKey: key})
	keyed.Feed(entries[:5])
	if NewLogSegmentVerifier(SegmentOptions{State: keyed.State()}).Feed(entries[5:]).OK {
		t.Fatal("a keyed state passed without its key")
	}
	if r := NewLogSegmentVerifier(SegmentOptions{State: keyed.State(), StateKey: key}).Feed(entries[5:]); !r.OK {
		t.Fatalf("keyed resume: %v", r)
	}

	e := func(body string, s, u int) map[string]any {
		m := map[string]any{"credentialSubject": map[string]any{"body": body}, "validFrom": fmt.Sprintf("2026-01-01T00:00:%02dZ", s)}
		if u >= 0 {
			m["validUntil"] = fmt.Sprintf("2026-01-01T00:00:%02dZ", u)
		}
		return m
	}
	h := []map[string]any{e("a", 0, 50), e("a", 5, 10), e("b", 30, 40), e("c", 55, -1)}
	c := NewForkSegmentChecker(SegmentOptions{})
	c.Feed(h[:2])
	ok, conflict := c.Feed(h[2:])
	if ok || conflict == nil || *conflict != (ForkConflict{"a", "b"}) {
		t.Fatalf("fork across a boundary: %v %v", ok, conflict)
	}
	hidden := map[string]any{}
	for k, x := range c.State() {
		hidden[k] = x
	}
	hidden["conflict"] = nil
	hc := NewForkSegmentChecker(SegmentOptions{State: hidden})
	if ok, _ := hc.Feed(nil); ok || !strings.Contains(hc.Reason(), "changed") {
		t.Fatalf("hidden fork passed: %s", hc.Reason())
	}
}

func TestSegmentStreams(t *testing.T) {
	l := NewPerceptionLog("")
	for i := 0; i < 33; i++ {
		if _, err := l.Record(RecordOptions{SensorID: "cam0", Modality: "camera", Frame: []byte(fmt.Sprintf("f%d", i)), Timestamp: segTS}); err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "perception.jsonl")
	var b strings.Builder
	for _, x := range l.Entries() {
		j, _ := json.Marshal(x)
		b.Write(j)
		b.WriteString("\n")
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r := VerifyLogStream(ReadItems(f), LogStreamOptions{SegmentSize: 5, Head: l.Head(), Count: 33})
	if !r.OK {
		t.Fatalf("file stream: %v", r)
	}
	if r := VerifyLogStream(Items(slices.Values(l.Entries()[:30])), LogStreamOptions{SegmentSize: 7, Head: l.Head(), Count: 33}); r.OK {
		t.Fatal("a short stream passed")
	}
	if r := VerifyLogStream(ReadItems(strings.NewReader("{nope")), LogStreamOptions{}); r.OK {
		t.Fatal("a bad line passed")
	}
	hist := []map[string]any{
		{"credentialSubject": map[string]any{"body": "a"}, "validFrom": "2026-01-01T00:00:00Z", "validUntil": "2026-01-01T00:01:00Z"},
		{"credentialSubject": map[string]any{"body": "b"}, "validFrom": "2026-01-01T00:00:30Z"},
	}
	ok, conflict, _ := CheckNoForkStream(Items(slices.Values(hist)), SegmentOptions{}, 1)
	wantOK, wantConflict := CheckNoFork(hist)
	if ok != wantOK || !reflect.DeepEqual(conflict, wantConflict) {
		t.Fatalf("fork stream: %v %v", ok, conflict)
	}
	if ok, _, reason := CheckNoForkStream(Items(slices.Values([]map[string]any{})), SegmentOptions{}, 0); !ok {
		t.Fatalf("empty history: %s", reason)
	}
}

func TestSegmentBlackboxHead(t *testing.T) {
	robot := newRobot(t, "did:web:robot.example.com")
	log, err := NewBlackBoxLog(filled(9), "")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		if _, err := log.Append("tick", map[string]any{"i": i}, segTS); err != nil {
			t.Fatal(err)
		}
	}
	head, err := BuildBlackboxHead(robot, log.Head(), log.Count(), time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), 0)
	if err != nil {
		t.Fatal(err)
	}
	keys := KeyFor(robot.DID(), robot.PublicKeyEd25519())
	if r := VerifyLogStream(Items(slices.Values(log.Entries())), LogStreamOptions{SegmentSize: 6, HeadCredential: head, RobotKeys: keys}); !r.OK {
		t.Fatalf("head: %v", r)
	}
	if r := VerifyLogStream(Items(slices.Values(log.Entries()[:15])), LogStreamOptions{SegmentSize: 6, HeadCredential: head, RobotKeys: keys}); r.OK {
		t.Fatal("a short log passed its head")
	}
}

func TestLogLimits(t *testing.T) {
	many := make([]map[string]any, 1000001)
	if r := VerifySafetyLog(many, ""); r.OK || !strings.Contains(r.Reason, "more than 1000000 items") {
		t.Fatalf("default: %v", r)
	}
	raised := Limits{MaxInputBytes: 64 << 20, MaxItems: 2000000}
	if r := VerifySafetyLog(many, "", raised); r.Reason != "entry 0 is not an object" {
		t.Fatalf("raised: %v", r)
	}
	if r := VerifySafetyLog(nil, "", Limits{MaxInputBytes: 1<<30 + 1}); r.OK || !strings.Contains(r.Reason, "hard ceiling of 1073741824 bytes") {
		t.Fatalf("above the ceiling: %v", r)
	}
	if ok, _ := CheckNoFork(nil, raised); !ok {
		t.Fatal("empty history under raised limits")
	}
}
