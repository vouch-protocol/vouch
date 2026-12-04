package robotics

// CheckNoFork gives the same answers as the pairwise scan, at any size, and
// matches the shared fork vector every language checks.

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

var forkBase = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

type forkCase struct {
	body  string
	start int
	end   *int
}

func forkEmb(w forkCase) map[string]any {
	e := map[string]any{
		"credentialSubject": map[string]any{"body": w.body},
		"validFrom":         forkBase.Add(time.Duration(w.start) * time.Second).Format("2006-01-02T15:04:05Z"),
	}
	if w.end != nil {
		e["validUntil"] = forkBase.Add(time.Duration(*w.end) * time.Second).Format("2006-01-02T15:04:05Z")
	}
	return e
}

func forkPairwise(ws []forkCase) (bool, *ForkConflict) {
	for i, a := range ws {
		for _, b := range ws[i+1:] {
			if a.body == b.body {
				continue
			}
			aBeforeB := a.end != nil && *a.end <= b.start
			bBeforeA := b.end != nil && *b.end <= a.start
			if !(aBeforeB || bBeforeA) {
				return false, &ForkConflict{BodyA: a.body, BodyB: b.body}
			}
		}
	}
	return true, nil
}

func forkList(ws []forkCase) []map[string]any {
	out := make([]map[string]any, len(ws))
	for i, w := range ws {
		out[i] = forkEmb(w)
	}
	return out
}

func TestCheckNoForkSharedVector(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "robotics", "fork_vector.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Cases []struct {
			Name        string           `json:"name"`
			Embodiments []map[string]any `json:"embodiments"`
			Expected    struct {
				OK       bool               `json:"ok"`
				Conflict *map[string]string `json:"conflict"`
			} `json:"expected"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Cases) <= 40 {
		t.Fatalf("only %d cases", len(v.Cases))
	}
	for _, c := range v.Cases {
		ok, conflict := CheckNoFork(c.Embodiments)
		if ok != c.Expected.OK {
			t.Fatalf("%s: ok=%v", c.Name, ok)
		}
		var want *ForkConflict
		if c.Expected.Conflict != nil {
			m := *c.Expected.Conflict
			want = &ForkConflict{BodyA: m["bodyA"], BodyB: m["bodyB"]}
		}
		if !reflect.DeepEqual(conflict, want) {
			t.Fatalf("%s: conflict %+v, want %+v", c.Name, conflict, want)
		}
	}
}

func TestCheckNoForkMatchesPairwiseScan(t *testing.T) {
	rng := rand.New(rand.NewSource(20261204))
	for round := 0; round < 3000; round++ {
		bodies := 1 + rng.Intn(5)
		ws := make([]forkCase, rng.Intn(15))
		for i := range ws {
			start := rng.Intn(41)
			var end *int
			if rng.Intn(100) >= 15 {
				e := start + rng.Intn(25) - 4
				end = &e
			}
			ws[i] = forkCase{body: string(rune('a' + rng.Intn(bodies))), start: start, end: end}
		}
		gotOK, got := CheckNoFork(forkList(ws))
		wantOK, want := forkPairwise(ws)
		if gotOK != wantOK || !reflect.DeepEqual(got, want) {
			t.Fatalf("round %d: got %v %+v, want %v %+v", round, gotOK, got, wantOK, want)
		}
	}
}

func TestCheckNoForkLargeLists(t *testing.T) {
	const n = 20000
	end := n + 5
	ws := make([]forkCase, 0, n+1)
	for i := 0; i < n; i++ {
		ws = append(ws, forkCase{body: "body-a", start: i, end: &end})
	}
	late := n + 6
	ws = append(ws, forkCase{body: "body-b", start: n + 4, end: &late})
	began := time.Now()
	ok, conflict := CheckNoFork(forkList(ws))
	if ok || conflict == nil || *conflict != (ForkConflict{BodyA: "body-a", BodyB: "body-b"}) {
		t.Fatalf("late fork: %v %+v", ok, conflict)
	}
	clean := make([]forkCase, n)
	for i := range clean {
		var e *int
		if i+1 < n {
			v := i + 1
			e = &v
		}
		clean[i] = forkCase{body: fmt.Sprintf("body-%d", i), start: i, end: e}
	}
	if ok, conflict := CheckNoFork(forkList(clean)); !ok || conflict != nil {
		t.Fatalf("clean chain: %v %+v", ok, conflict)
	}
	if time.Since(began) > 10*time.Second {
		t.Fatalf("took %v", time.Since(began))
	}
}

func TestCheckNoForkRefusesMalformedEntries(t *testing.T) {
	good := forkEmb(forkCase{body: "a", start: 0})
	if ok, _ := CheckNoFork([]map[string]any{good, {"validFrom": "2026-01-01T00:00:00Z"}}); ok {
		t.Fatal("missing body accepted")
	}
	if ok, _ := CheckNoFork([]map[string]any{good, {"credentialSubject": map[string]any{"body": "b"}}}); ok {
		t.Fatal("missing validFrom accepted")
	}
	bad := forkEmb(forkCase{body: "b", start: 0})
	bad["validUntil"] = "not a time"
	if ok, _ := CheckNoFork([]map[string]any{good, bad}); ok {
		t.Fatal("bad validUntil accepted")
	}
}
