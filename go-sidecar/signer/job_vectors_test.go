package signer

// The job card vectors, Go side (test-vectors/job/): the suggester gives the
// same bytes as Rust, Python and TypeScript; the card text round trips; the
// card, call resource, call digest and job step are the core's; and a memory
// counter and a folder counter play counter.json and edge.json step by step,
// so one family shares one set of limits whatever language its guard is
// written in.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
)

func jobVector(t *testing.T, name string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "job", name))
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := core.IntoNumbers(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// canon is the JCS text of a value, so two values compare by their JSON.
func jobCanon(t *testing.T, value any) string {
	t.Helper()
	text, err := core.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	out, err := CanonicalizeJSON(text)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func jobSame(t *testing.T, what string, got, want any) {
	t.Helper()
	if g, w := jobCanon(t, got), jobCanon(t, want); g != w {
		t.Fatalf("%s:\n got %s\nwant %s", what, g, w)
	}
}

func jobMust(t *testing.T, fn string, request map[string]any) map[string]any {
	t.Helper()
	out, err := jobRule(fn, request)
	if err != nil {
		t.Fatalf("%s: %v", fn, err)
	}
	return out
}

func jobList(value any) []any {
	out, _ := value.([]any)
	return out
}

func jobObj(value any) map[string]any {
	out, _ := value.(map[string]any)
	return out
}

func TestJobSuggesterGivesTheVectorsCards(t *testing.T) {
	vector := jobVector(t, "suggest.json")
	for i, each := range jobList(vector["cases"]) {
		c := jobObj(each)
		got := jobMust(t, "job.suggest", jobObj(c["request"]))
		jobSame(t, fmt.Sprintf("case %d body", i), got["body"], c["body"])
		jobSame(t, fmt.Sprintf("case %d why", i), got["why"], c["why"])
		text := jobMust(t, "job.toText", map[string]any{"body": c["body"]})["text"]
		if text != c["text"] {
			t.Fatalf("case %d text:\n%v\nwant\n%v", i, text, c["text"])
		}
	}
	// The same bytes every time, and in any tool order.
	request := jobObj(jobList(vector["cases"])[0])["request"].(map[string]any)
	first := jobCanon(t, jobMust(t, "job.suggest", request))
	tools := append([]any(nil), jobList(request["tools"])...)
	for round := 0; round < 10; round++ {
		tools = append(tools[1:], tools[0])
		turned := map[string]any{}
		for name, value := range request {
			turned[name] = value
		}
		turned["tools"] = tools
		if got := jobCanon(t, jobMust(t, "job.suggest", turned)); got != first {
			t.Fatalf("round %d gave other bytes", round)
		}
	}
}

func TestJobCardTextRoundTrips(t *testing.T) {
	vector := jobVector(t, "text.json")
	for i, each := range jobList(vector["cases"]) {
		c := jobObj(each)
		ask := map[string]any{"body": c["body"]}
		if target, ok := c["target"]; ok {
			ask["target"] = target
		}
		if got := jobMust(t, "job.toText", ask)["text"]; got != c["text"] {
			t.Fatalf("case %d:\n%v\nwant\n%v", i, got, c["text"])
		}
		jobSame(t, fmt.Sprintf("case %d read back", i), jobMust(t, "job.fromText", map[string]any{"text": c["text"]})["body"], c["body"])
	}
	for i, each := range jobList(vector["refused"]) {
		c := jobObj(each)
		_, err := jobRule("job.fromText", map[string]any{"text": c["text"]})
		if err == nil {
			t.Fatalf("refused case %d was read", i)
		}
		if line, ok := c["line"]; ok && !strings.Contains(err.Error(), fmt.Sprintf("line %v", line)) {
			t.Fatalf("refused case %d names no line %v: %v", i, line, err)
		}
	}
}

func TestJobCardOnTheWire(t *testing.T) {
	vector := jobVector(t, "wire.json")
	for _, each := range jobList(vector["issue"]) {
		c := jobObj(each)
		jobSame(t, "issue", jobMust(t, "job.issue", jobObj(c["request"])), c["answer"])
	}
	for _, each := range jobList(vector["callResource"]) {
		c := jobObj(each)
		got, err := JobCallResource(fmt.Sprint(c["cardId"]), jobObj(c["arguments"]))
		if err != nil || got != c["resource"] {
			t.Fatalf("call resource %v: %q %v", c["arguments"], got, err)
		}
	}
	for _, each := range jobList(vector["callDigest"]) {
		c := jobObj(each)
		got := jobMust(t, "job.callDigest", map[string]any{"action": c["action"], "target": c["target"], "resource": c["resource"]})
		if got["callDigest"] != c["callDigest"] {
			t.Fatalf("call digest: %v", got)
		}
	}
	for i, each := range jobList(vector["check"]) {
		c := jobObj(each)
		got := jobMust(t, "job.check", map[string]any{"credential": c["credential"], "call": c["call"], "storeId": c["storeId"]})
		jobSame(t, fmt.Sprintf("check %d", i), got, c["check"])
	}
	if _, err := JobCallResource("CsFXbjXghw9E3bxgTZwZkQ", map[string]any{"credential": "x"}); err == nil {
		t.Fatal("arguments that hold the credential name made a resource")
	}
}

// withoutKeys is a copy of an object without some of its members.
func jobWithout(value any, names ...string) map[string]any {
	out := map[string]any{}
	for name, member := range jobObj(value) {
		out[name] = member
	}
	for _, name := range names {
		delete(out, name)
	}
	return out
}

// playCounter plays counter.json on a store: every step's answer at its time,
// the owner's yes, the stop and the end.
func playCounter(t *testing.T, store JobStore) {
	vector := jobVector(t, "counter.json")
	card := jobObj(vector["card"])
	for i, each := range jobList(vector["steps"]) {
		step := jobObj(each)
		for _, e := range jobList(vector["events"]) {
			event := jobObj(e)
			if fmt.Sprint(event["after"]) != fmt.Sprint(i) {
				continue
			}
			if event["kind"] == "stop" {
				if err := store.Stop(nil, nil, ""); err != nil {
					t.Fatal(err)
				}
				continue
			}
			held, err := store.Read()
			if err != nil {
				t.Fatal(err)
			}
			n, _ := event["n"].(json.Number).Int64()
			request := jobWithout(jobList(held["requests"])[n-1], "approved", "used")
			build := map[string]any{
				"card": card, "request": request, "now": event["now"], "seconds": event["seconds"],
				"seed": event["seed"],
			}
			// The card names the owner's ML-DSA key, so the yes is signed
			// with both keys.
			if secret, ok := event["mldsaSecretKey"]; ok {
				build["mldsaSecretKey"] = secret
			}
			built := jobMust(t, "approval.build", build)
			if err := store.Approve(int(n), jobObj(built["approval"]), card, fmt.Sprint(event["now"])); err != nil {
				t.Fatalf("step %d: approve: %v", i, err)
			}
		}
		check := jobObj(step["check"])
		var taken map[string]any
		if check["kind"] == "free" {
			taken = store.Free(check)
		} else {
			taken = store.Take(check, jobObj(step["arguments"]), fmt.Sprint(step["now"]))
		}
		said := jobWithout(taken, "usedApproval")
		jobSame(t, fmt.Sprintf("step %d (%v) taken", i, step["what"]), said, step["taken"])
		answer := jobMust(t, "job.answer", map[string]any{"check": check, "taken": taken})
		jobSame(t, fmt.Sprintf("step %d (%v) answer", i, step["what"]), answer, step["answer"])
	}
	held, err := store.Read()
	if err != nil {
		t.Fatal(err)
	}
	end := jobObj(vector["end"])
	jobSame(t, "lines", held["lines"], end["lines"])
	var requests []any
	for _, r := range jobList(held["requests"]) {
		requests = append(requests, jobWithout(r, "requestId"))
	}
	jobSame(t, "requests", requests, end["requests"])
	jobSame(t, "members", jobByDID(jobList(held["members"])), jobByDID(jobList(end["members"])))
	family := jobMust(t, "job.family", map[string]any{"members": held["members"]})
	jobSame(t, "family", family, end["family"])
}

func jobByDID(members []any) []any {
	out := append([]any(nil), members...)
	sort.Slice(out, func(i, j int) bool { return fmt.Sprint(jobObj(out[i])["did"]) < fmt.Sprint(jobObj(out[j])["did"]) })
	return out
}

func TestJobCounterVectorOnAMemoryCounter(t *testing.T) {
	store, err := NewMemoryJobStore(fmt.Sprint(jobVector(t, "counter.json")["storeId"]))
	if err != nil {
		t.Fatal(err)
	}
	playCounter(t, store)
}

func TestJobCounterVectorOnAFolderCounter(t *testing.T) {
	id := fmt.Sprint(jobVector(t, "counter.json")["storeId"])
	store, err := OpenFileJobStore(id, filepath.Join(t.TempDir(), "jobs", id), true)
	if err != nil {
		t.Fatal(err)
	}
	playCounter(t, store)
}

// playEdge plays edge.json on counters made by open, one for each store.
func playEdge(t *testing.T, open func(id string) JobStore) {
	vector := jobVector(t, "edge.json")
	card := jobObj(vector["card"])
	stores := map[string]JobStore{}
	at := func(id string) JobStore {
		if stores[id] == nil {
			stores[id] = open(id)
		}
		return stores[id]
	}
	for i, each := range jobList(vector["steps"]) {
		step := jobObj(each)
		for _, e := range jobList(vector["events"]) {
			event := jobObj(e)
			if fmt.Sprint(event["after"]) != fmt.Sprint(i) {
				continue
			}
			store := at(fmt.Sprint(event["store"]))
			if event["kind"] == "approve" {
				n, _ := event["n"].(json.Number).Int64()
				if err := store.Approve(int(n), jobObj(event["approval"]), card, fmt.Sprint(event["now"])); err != nil {
					t.Fatalf("step %d: approve: %v", i, err)
				}
			} else {
				// A stop is checked against the event's own card, when it has one.
				forCard := card
				if event["card"] != nil {
					forCard = jobObj(event["card"])
				}
				if err := store.Stop(jobObj(event["stop"]), forCard, fmt.Sprint(event["now"])); err != nil {
					t.Fatalf("step %d: stop: %v", i, err)
				}
			}
		}
		call := jobObj(step["call"])
		checked := jobMust(t, "job.check", map[string]any{"credential": step["credential"], "call": call, "storeId": step["store"]})
		jobSame(t, fmt.Sprintf("step %d (%v) check", i, step["what"]), checked, step["check"])
		var taken map[string]any
		switch {
		case checked["refusal"] != nil:
			taken = map[string]any{"answer": "unavailable"}
		case checked["kind"] == "free":
			taken = at(fmt.Sprint(step["store"])).Free(checked)
		default:
			taken = jobWithout(at(fmt.Sprint(step["store"])).Take(checked, jobObj(call["arguments"]), fmt.Sprint(step["now"])), "usedApproval")
		}
		jobSame(t, fmt.Sprintf("step %d (%v) taken", i, step["what"]), taken, step["taken"])
		answer := jobMust(t, "job.answer", map[string]any{"check": checked, "taken": taken})
		jobSame(t, fmt.Sprintf("step %d (%v) answer", i, step["what"]), answer, step["answer"])
	}
	end := jobObj(vector["end"])
	for _, id := range jobList(vector["alone"]) {
		held, err := at(fmt.Sprint(id)).Read()
		if err != nil {
			t.Fatal(err)
		}
		jobSame(t, fmt.Sprintf("end of %v", id), held, end[fmt.Sprint(id)])
	}
	hub, err := at(fmt.Sprint(vector["hub"])).Read()
	if err != nil {
		t.Fatal(err)
	}
	jobSame(t, "end of the hub", hub["lines"], jobObj(end[fmt.Sprint(vector["hub"])])["lines"])
}

func TestJobEdgeVectorOnMemoryCounters(t *testing.T) {
	playEdge(t, func(id string) JobStore {
		// Boot text "": the vector's request ids are the ones with no boot text.
		store, err := NewMemoryJobStore(id, WithJobBoot(""))
		if err != nil {
			t.Fatal(err)
		}
		return store
	})
}

func TestJobEdgeVectorOnFolderCounters(t *testing.T) {
	folder := t.TempDir()
	playEdge(t, func(id string) JobStore {
		store, err := OpenFileJobStore(id, filepath.Join(folder, "jobs", id), true)
		if err != nil {
			t.Fatal(err)
		}
		return store
	})
}

func TestJobStopFileThatIsNotTheOwnersIsRefused(t *testing.T) {
	vector := jobVector(t, "edge.json")
	card := jobObj(vector["card"])
	var stop map[string]any
	for _, e := range jobList(vector["events"]) {
		if jobObj(e)["kind"] == "stop" {
			stop = jobObj(jobObj(e)["stop"])
		}
	}
	text, _ := core.Marshal(stop)
	var forged map[string]any
	_ = core.IntoNumbers(bytes.Clone(text), &forged)
	jobObj(forged["credentialSubject"])["job"] = "uEiAnother"
	device, _ := NewMemoryJobStore(fmt.Sprint(jobList(vector["alone"])[0]))
	if err := device.Stop(forged, card, "2026-12-28T10:30:00Z"); err == nil {
		t.Fatal("a forged stop stopped the device")
	}
	other, _ := NewMemoryJobStore(fmt.Sprint(vector["other"]))
	if err := other.Stop(stop, card, "2026-12-28T10:30:00Z"); err == nil {
		t.Fatal("a stop for a card not counted here stopped the store")
	}
	if held, _ := device.Read(); held["stopped"] != false {
		t.Fatal("the device stopped")
	}
}

func TestJobStoreRefusesACallCountedElsewhere(t *testing.T) {
	step := jobObj(jobList(jobVector(t, "counter.json")["steps"])[0])
	store, _ := NewMemoryJobStore("")
	jobSame(t, "wrong store", store.Take(jobObj(step["check"]), jobObj(step["arguments"]), ""), map[string]any{"answer": "wrong_store"})
	answer := jobMust(t, "job.answer", map[string]any{"check": step["check"], "taken": map[string]any{"answer": "wrong_store"}})
	if answer["code"] != "job_wrong_store" {
		t.Fatalf("answer: %v", answer)
	}
}

func TestJobAStrangersStopForTheirOwnCardStopsOnlyThatCard(t *testing.T) {
	vector := jobVector(t, "edge.json")
	var event map[string]any
	for _, e := range jobList(vector["events"]) {
		if jobObj(e)["kind"] == "stop" && jobObj(e)["card"] != nil {
			event = jobObj(e)
		}
	}
	deviceID := fmt.Sprint(jobList(vector["alone"])[0])
	stores := map[string]JobStore{}
	stores["memory"], _ = NewMemoryJobStore(deviceID, WithJobBoot(""))
	folder, err := OpenFileJobStore(deviceID, filepath.Join(t.TempDir(), "device"), true)
	if err != nil {
		t.Fatal(err)
	}
	stores["folder"] = folder
	for kind, device := range stores {
		if err := device.Stop(jobObj(event["stop"]), jobObj(event["card"]), fmt.Sprint(event["now"])); err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		held, _ := device.Read()
		if held["stopped"] != false || len(jobList(held["stoppedCards"])) != 1 {
			t.Fatalf("%s: %v", kind, held)
		}
		for _, each := range jobList(vector["steps"]) {
			step := jobObj(each)
			if step["what"] != "device B, a free line" {
				continue
			}
			checked := jobMust(t, "job.check", map[string]any{"credential": step["credential"], "call": step["call"], "storeId": deviceID})
			jobSame(t, kind+": the owner's card goes on", device.Free(checked), map[string]any{"answer": "allowed"})
		}
		if err := device.Stop(jobObj(event["stop"]), jobObj(vector["card"]), fmt.Sprint(event["now"])); err == nil {
			t.Fatalf("%s: the stranger's stop checked out against the owner's card", kind)
		}
	}
}

func TestJobAMemoryStoreGivesEachStartItsOwnRequestIDs(t *testing.T) {
	vector := jobVector(t, "edge.json")
	var asked map[string]any
	for _, each := range jobList(vector["steps"]) {
		if jobObj(each)["what"] == "device A asks the owner" {
			asked = jobObj(each)
		}
	}
	ids := []any{}
	for i := 0; i < 2; i++ {
		device, _ := NewMemoryJobStore(fmt.Sprint(jobList(vector["alone"])[0]))
		taken := device.Take(jobObj(asked["check"]), jobObj(jobObj(asked["call"])["arguments"]), fmt.Sprint(asked["now"]))
		if taken["answer"] != "need_approval" {
			t.Fatalf("taken: %v", taken)
		}
		held, _ := device.Read()
		ids = append(ids, jobObj(jobList(held["requests"])[0])["requestId"])
	}
	if ids[0] == ids[1] {
		t.Fatalf("the same request id after a restart: %v", ids)
	}
}

func TestJobsFolderExpandsOnlyTheHomeFolder(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for given, want := range map[string]string{
		"~":       filepath.Join(home, "jobs"),
		"~/x":     filepath.Join(home, "x", "jobs"),
		"~bob/x":  filepath.Join("~bob", "x", "jobs"),
		"/srv/vd": filepath.Join("/srv/vd", "jobs"),
	} {
		t.Setenv("VOUCH_DIR", given)
		got, err := JobsFolder()
		if err != nil || got != want {
			t.Fatalf("%s: %q, %v; want %q", given, got, err, want)
		}
	}
}

// The two-proof cases: an owner who signs with Ed25519 and ML-DSA-44.
func TestJobPostQuantumVector(t *testing.T) {
	cases := jobList(jobObj(jobVector(t, "edge.json")["postQuantum"])["cases"])
	if len(cases) < 20 {
		t.Fatalf("only %d post-quantum cases", len(cases))
	}
	for i, each := range cases {
		c := jobObj(each)
		request := jobObj(c["request"])
		got, err := jobRule(fmt.Sprint(request["fn"]), request)
		what := fmt.Sprintf("case %d (%v)", i, c["what"])
		if want, fails := c["error"]; fails {
			if err == nil || !strings.Contains(err.Error(), fmt.Sprint(want)) {
				t.Fatalf("%s: want an error holding %q, got %v", what, want, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		jobSame(t, what, got, c["answer"])
	}
}

// One call signed under a card, and read at the guard (calls.json).
func TestJobCallsVector(t *testing.T) {
	vector := jobVector(t, "calls.json")
	ran := 0
	for i, each := range jobList(vector["callIntent"]) {
		c := jobObj(each)
		request := jobWithout(c["request"], "fn")
		got, err := jobRule("job.callIntent", request)
		if refused, _ := c["refused"].(bool); refused {
			if err == nil {
				t.Fatalf("callIntent %d was not refused: %v", i, got)
			}
		} else if err != nil {
			t.Fatalf("callIntent %d: %v", i, err)
		} else {
			jobSame(t, fmt.Sprintf("callIntent %d", i), got, c["answer"])
		}
		ran++
	}
	for _, name := range []string{"readCall", "requests", "lookAlike"} {
		for i, each := range jobList(vector[name]) {
			c := jobObj(each)
			fn, _ := jobObj(c["request"])["fn"].(string)
			got := jobMust(t, fn, jobWithout(c["request"], "fn"))
			jobSame(t, fmt.Sprintf("%s %d", name, i), got, c["answer"])
			ran++
		}
	}
	for i, each := range jobList(vector["replicaRule"]) {
		c := jobObj(each)
		got, err := grantRule(map[string]any{"fn": "replicaRuleBroken", "intents": c["intents"]})
		if err != nil {
			t.Fatalf("replicaRule %d: %v", i, err)
		}
		jobSame(t, fmt.Sprintf("replicaRule %d", i), got, c["answer"])
		ran++
	}
	if ran < 26 {
		t.Fatalf("only %d cases ran", ran)
	}
}
