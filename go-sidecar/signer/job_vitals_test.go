package signer_test

// Go guards on several servers count one job card at one vitals service (a
// Python vouch vitals --counter), the way Python and TypeScript guards do: one
// limit across guards, one use of each signed call, one stop, every call
// refused while the counter is down, and only the vitals service's own signed
// answer to this very request believed. A Python guard shares the card.

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// vitalsTarget is the target the Python helper's guard checks calls for.
const vitalsTarget = "acme-dev"

func pythonForVitals() string {
	if p := os.Getenv("VOUCH_PYTHON"); p != "" {
		return p
	}
	return "python3"
}

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func pythonEnv(root, home string) []string {
	var env []string
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		switch name {
		case "VOUCH_KEY", "VOUCH_DID", "VOUCH_GRANT", "VOUCH_POLICY", "PYTHONPATH", "HOME", "VOUCH_DIR":
			continue
		}
		env = append(env, kv)
	}
	return append(env, "PYTHONPATH="+root, "HOME="+home, "VOUCH_DIR="+filepath.Join(home, ".vouch"))
}

// pythonVitals is a Python vitals service counting one store in memory
// (packages/sdk-ts/tests/helpers/vitals_counter.py, shared by every SDK).
type pythonVitals struct {
	URL, Vitals, StoreID string
	in                   io.WriteCloser
	out                  *bufio.Scanner
	cmd                  *exec.Cmd
	mu                   sync.Mutex
}

// startPythonVitals starts it, trusting owner. On CI it must be there; on
// a machine without the Python package the test is skipped.
func startPythonVitals(t *testing.T, owner string) *pythonVitals {
	t.Helper()
	root := repoRoot(t)
	python := pythonForVitals()
	probe := exec.Command(python, "-c", "import uvicorn, vouch.servers.vitals.count, vouch.job.vitals")
	probe.Env = pythonEnv(root, t.TempDir())
	if err := probe.Run(); err != nil {
		why := python + " cannot run a vitals counter: install the Python package with pip install -e \".[vitals]\", or set VOUCH_PYTHON"
		if os.Getenv("CI") == "true" {
			t.Fatal(why)
		}
		t.Skip(why)
	}
	script := filepath.Join(root, "packages", "sdk-ts", "tests", "helpers", "vitals_counter.py")
	cmd := exec.Command(python, script, owner)
	cmd.Env = pythonEnv(root, t.TempDir())
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	v := &pythonVitals{in: in, out: bufio.NewScanner(out), cmd: cmd}
	v.out.Buffer(make([]byte, 1<<20), 1<<24)
	t.Cleanup(func() {
		_ = in.Close()
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			_ = cmd.Process.Kill()
		}
	})
	if !v.out.Scan() {
		t.Fatal("the Python vitals service said nothing")
	}
	var started map[string]string
	if err := json.Unmarshal(v.out.Bytes(), &started); err != nil {
		t.Fatalf("the Python vitals service said %q", v.out.Text())
	}
	v.URL, v.Vitals, v.StoreID = started["url"], started["vitals"], started["storeId"]
	return v
}

func (v *pythonVitals) send(t *testing.T, command map[string]any) map[string]any {
	t.Helper()
	v.mu.Lock()
	defer v.mu.Unlock()
	line, err := json.Marshal(command)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.in.Write(append(line, '\n')); err != nil {
		t.Fatal(err)
	}
	if !v.out.Scan() {
		t.Fatal("the Python vitals service stopped answering")
	}
	var reply map[string]any
	if err := json.Unmarshal(v.out.Bytes(), &reply); err != nil {
		t.Fatalf("the Python vitals service said %q", v.out.Text())
	}
	return reply
}

type vitalsFamily struct {
	owner, agent *signer.AgentIdentity
	vitals       *pythonVitals
	card         map[string]any
	cardID       string
}

func newVitalsFamily(t *testing.T) vitalsFamily {
	t.Helper()
	owner, err := signer.NewAgentIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	agent, err := signer.NewAgentIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	vitals := startPythonVitals(t, owner.DID())
	store := vitalsStore(t, vitals.URL, vitals.Vitals, vitals.StoreID)
	card, err := owner.JobCard(jobPrompt, signer.JobCardOptions{
		To: agent.DID(), Tools: jobTools, Target: vitalsTarget, Store: store,
		Approve: func(string, map[string]any) bool { return true },
	})
	if err != nil {
		t.Fatal(err)
	}
	resource := card["credentialSubject"].(map[string]any)["intent"].(map[string]any)["resource"].(string)
	return vitalsFamily{owner: owner, agent: agent, vitals: vitals, card: card, cardID: strings.TrimPrefix(resource, "job:")}
}

func vitalsStore(t *testing.T, address, vitals, storeID string) *signer.VitalsJobStore {
	t.Helper()
	store, err := signer.NewVitalsJobStore(address, signer.VitalsJobStoreOptions{Vitals: vitals, StoreID: storeID})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

// server is one guard, a server of its own with a replay store of its own,
// counting at store.
func (f vitalsFamily) server(t *testing.T, store signer.JobStore) *signer.Guard {
	t.Helper()
	doc := map[string]any{
		"target": vitalsTarget, "rules": allowAll, "checks": map[string]any{"revocation": false}, "audit": false,
		"trust": map[string]any{"roots": []any{f.owner.DID()}},
	}
	guard, err := loadPolicy(t, doc).Guard(
		signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)),
		signer.WithGuardClock(time.Now),
		signer.WithGuardLog(nil),
		signer.WithGuardJobStore(store),
	)
	if err != nil {
		t.Fatal(err)
	}
	return guard
}

func (f vitalsFamily) sign(t *testing.T, action string, arguments map[string]any) map[string]any {
	t.Helper()
	resource, err := signer.JobCallResource(f.cardID, arguments)
	if err != nil {
		t.Fatal(err)
	}
	made, err := f.agent.Sign(signer.SignOptions{
		Intent:           map[string]any{"action": action, "target": vitalsTarget, "resource": resource},
		ParentCredential: f.card,
	})
	if err != nil {
		t.Fatalf("sign %s: %v", action, err)
	}
	return made
}

func (f vitalsFamily) at(guard *signer.Guard, credential map[string]any, action string, arguments map[string]any) string {
	if arguments == nil {
		arguments = map[string]any{}
	}
	resource, _ := signer.JobCallResource(f.cardID, arguments)
	d := guard.Check(credential, signer.GuardCall{Action: action, Resource: resource, Arguments: arguments})
	if d.Allowed {
		return "allowed"
	}
	if d.Code == "" {
		return d.Reason
	}
	return d.Code
}

func (f vitalsFamily) call(t *testing.T, guard *signer.Guard, action string, arguments map[string]any) string {
	t.Helper()
	return f.at(guard, f.sign(t, action, arguments), action, arguments)
}

// python checks a call at the Python guard of the vitals helper.
func (f vitalsFamily) python(t *testing.T, credential map[string]any, action string, arguments map[string]any) string {
	t.Helper()
	if arguments == nil {
		arguments = map[string]any{}
	}
	said := f.vitals.send(t, map[string]any{"op": "check", "credential": credential, "action": action, "arguments": arguments})
	if said["allowed"] == true {
		return "allowed"
	}
	code, _ := said["code"].(string)
	return code
}

func (f vitalsFamily) stop(t *testing.T) {
	t.Helper()
	stop, err := f.owner.SignJobStop(f.card)
	if err != nil {
		t.Fatal(err)
	}
	if said := f.vitals.send(t, map[string]any{"op": "stop", "stop": stop, "card": f.card}); said["ok"] != true {
		t.Fatalf("the stop was not taken: %v", said)
	}
}

func (f vitalsFamily) counted(t *testing.T) []any {
	t.Helper()
	lines, _ := f.vitals.send(t, map[string]any{"op": "counts"})["lines"].([]any)
	return lines
}

func expectCode(t *testing.T, got, want string) {
	t.Helper()
	if got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestVitalsJobStoreKeepsOneLimitOneUseAndOneStopAcrossGoAndPythonGuards(t *testing.T) {
	f := newVitalsFamily(t)
	a := f.server(t, vitalsStore(t, f.vitals.URL, f.vitals.Vitals, f.vitals.StoreID))
	b := f.server(t, vitalsStore(t, f.vitals.URL, f.vitals.Vitals, f.vitals.StoreID))
	c1 := map[string]any{"customer_id": "C1"}
	expectCode(t, f.call(t, a, "crm_lookup", c1), "allowed")
	expectCode(t, f.python(t, f.sign(t, "crm_lookup", map[string]any{"customer_id": "C2"}), "crm_lookup", map[string]any{"customer_id": "C2"}), "allowed")
	expectCode(t, f.call(t, b, "crm_lookup", c1), "allowed")
	expectCode(t, f.call(t, b, "crm_lookup", map[string]any{"customer_id": "C3"}), "job_full")
	expectCode(t, f.call(t, a, "crm_lookup", map[string]any{"customer_id": "C4"}), "job_full")
	// One signed call, sent to two servers: counted once.
	credential := f.sign(t, "crm_lookup", c1)
	expectCode(t, f.at(a, credential, "crm_lookup", c1), "allowed")
	expectCode(t, f.at(b, credential, "crm_lookup", c1), "job_already_used")
	expectCode(t, f.python(t, credential, "crm_lookup", c1), "job_already_used")
	expectCode(t, f.call(t, a, "deploy", map[string]any{"env": "prod"}), "job_ask")
	expectCode(t, f.call(t, b, "run_tests", nil), "allowed")
	f.stop(t)
	expectCode(t, f.call(t, a, "run_tests", nil), "job_stopped")
	expectCode(t, f.call(t, b, "crm_lookup", c1), "job_stopped")
	expectCode(t, f.python(t, f.sign(t, "run_tests", nil), "run_tests", nil), "job_stopped")
	store := vitalsStore(t, f.vitals.URL, f.vitals.Vitals, f.vitals.StoreID)
	if store.StillAllowed(mustJSON(t, f.sign(t, "run_tests", nil)), "") {
		t.Fatal("the last look says a stopped job may still run")
	}
}

func TestVitalsJobStoreRefusesEveryCallWhileTheCounterIsDownAndCountsNothing(t *testing.T) {
	f := newVitalsFamily(t)
	a := f.server(t, vitalsStore(t, f.vitals.URL, f.vitals.Vitals, f.vitals.StoreID))
	expectCode(t, f.call(t, a, "run_tests", nil), "allowed")
	f.vitals.send(t, map[string]any{"op": "down"})
	expectCode(t, f.call(t, a, "run_tests", nil), "job_store_unavailable")
	expectCode(t, f.call(t, a, "crm_lookup", map[string]any{"customer_id": "C1"}), "job_store_unavailable")
	f.vitals.send(t, map[string]any{"op": "up"})
	if lines := f.counted(t); len(lines) != 0 {
		t.Fatalf("a call was counted while the counter was down: %v", lines)
	}
	expectCode(t, f.call(t, a, "crm_lookup", map[string]any{"customer_id": "C1"}), "allowed")
}

func TestVitalsJobStoreBelievesOnlyTheVitalsServiceItWasGiven(t *testing.T) {
	f := newVitalsFamily(t)
	other, err := signer.NewAgentIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	// The right address, the wrong DID: no answer checks out.
	wrongDID := f.server(t, vitalsStore(t, f.vitals.URL, other.DID(), f.vitals.StoreID))
	expectCode(t, f.call(t, wrongDID, "run_tests", nil), "job_store_unavailable")
	// The right vitals service, another store: refused too.
	wrongStore := f.server(t, vitalsStore(t, f.vitals.URL, f.vitals.Vitals, "st_other"))
	if got := f.call(t, wrongStore, "run_tests", nil); got == "allowed" {
		t.Fatal("a guard counting at another store let a call through")
	}
	if lines := f.counted(t); len(lines) != 0 {
		t.Fatalf("nothing should be counted: %v", lines)
	}
}

// relay stands between the guard and the vitals service.
type relay struct {
	target   *url.URL
	dropOnce atomic.Bool
	lookAs   atomic.Value // a path the last look is sent to instead
	counts   atomic.Int64
	slow     atomic.Int64 // how long a count waits on the way there, in ms
}

func newRelay(t *testing.T, to string) (*relay, string) {
	t.Helper()
	target, err := url.Parse(to)
	if err != nil {
		t.Fatal(err)
	}
	r := &relay{target: target}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		path := req.URL.Path
		if path == "/still-allowed" {
			if swap, _ := r.lookAs.Load().(string); swap != "" {
				path = swap
			}
		}
		if req.URL.Path == "/count" {
			r.counts.Add(1)
			time.Sleep(time.Duration(r.slow.Load()) * time.Millisecond)
		}
		forward, _ := http.NewRequest(req.Method, r.target.String()+path, strings.NewReader(string(body)))
		forward.Header = req.Header.Clone()
		reply, err := http.DefaultClient.Do(forward)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer reply.Body.Close()
		answer, _ := io.ReadAll(reply.Body)
		if req.URL.Path == "/count" && r.dropOnce.CompareAndSwap(true, false) {
			// The count happened; its answer is lost on the way back.
			time.Sleep(400 * time.Millisecond)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(reply.StatusCode)
		_, _ = w.Write(answer)
	}))
	t.Cleanup(server.Close)
	return r, server.URL
}

func TestVitalsJobStoreAsksOnceMoreWhenAnAnswerIsLostAndIsCountedOnce(t *testing.T) {
	f := newVitalsFamily(t)
	r, address := newRelay(t, f.vitals.URL)
	store, err := signer.NewVitalsJobStore(address, signer.VitalsJobStoreOptions{
		Vitals: f.vitals.Vitals, StoreID: f.vitals.StoreID, Timeout: 200 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	a := f.server(t, store)
	r.dropOnce.Store(true)
	expectCode(t, f.call(t, a, "crm_lookup", map[string]any{"customer_id": "C1"}), "allowed")
	if got := r.counts.Load(); got != 2 {
		t.Fatalf("the guard sent %d count requests, want 2", got)
	}
	lines := f.counted(t)
	if len(lines) != 1 || fmtNumber(lines[0].(map[string]any)["values"]) != "1" {
		t.Fatalf("the resent request should be counted once: %v", lines)
	}
}

func TestVitalsJobStoreUsesASlowCountAnswerThatCameWithinTheWait(t *testing.T) {
	f := newVitalsFamily(t)
	r, address := newRelay(t, f.vitals.URL)
	store, err := signer.NewVitalsJobStore(address, signer.VitalsJobStoreOptions{
		Vitals: f.vitals.Vitals, StoreID: f.vitals.StoreID, Timeout: 15 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	a := f.server(t, store)
	// Seven seconds on the way: more than the five a guard's clock may be off
	// from the counter's, so the answer is signed seven seconds after the
	// guard asked, and well within the guard's wait.
	r.slow.Store(7000)
	started := time.Now()
	expectCode(t, f.call(t, a, "crm_lookup", map[string]any{"customer_id": "C1"}), "allowed")
	if took := time.Since(started); took < 7*time.Second {
		t.Fatalf("the count came back in %v, before the relay let it through", took)
	}
}

func TestVitalsJobStoreRefusesWhenTheLastLookGetsAnAnswerToAnotherRequest(t *testing.T) {
	f := newVitalsFamily(t)
	r, address := newRelay(t, f.vitals.URL)
	a := f.server(t, vitalsStore(t, address, f.vitals.Vitals, f.vitals.StoreID))
	// Something on the way sends the last look to /count: a signed answer,
	// but to another kind of request.
	r.lookAs.Store("/count")
	expectCode(t, f.call(t, a, "run_tests", nil), "job_store_unavailable")
	r.lookAs.Store("")
	expectCode(t, f.call(t, a, "run_tests", nil), "allowed")
}

func TestVitalsJobStoreTakesOnlyAnAddressACountMayGoTo(t *testing.T) {
	did := "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
	for _, bad := range []string{"http://vitals.example.com", "ftp://127.0.0.1", "http://user:pw@127.0.0.1:1", "not a url"} {
		if _, err := signer.NewVitalsJobStore(bad, signer.VitalsJobStoreOptions{Vitals: did, StoreID: "st_1"}); err == nil {
			t.Fatalf("%q was taken", bad)
		}
	}
	if _, err := signer.NewVitalsJobStore("https://vitals.example.com", signer.VitalsJobStoreOptions{Vitals: "did:web:x", StoreID: "st_1"}); err == nil {
		t.Fatal("a vitals DID that is not a did:key was taken")
	}
	store, err := signer.NewVitalsJobStore("http://127.0.0.1:1", signer.VitalsJobStoreOptions{Vitals: did, StoreID: "st_1"})
	if err != nil {
		t.Fatal(err)
	}
	if said := store.Take(nil, nil, ""); said["answer"] != "unavailable" {
		t.Fatalf("Take without the signed call said %v", said)
	}
	if store.Stop(nil, nil, "") == nil || store.Approve(1, nil, nil, "") == nil {
		t.Fatal("the owner's actions are taken here")
	}
	if _, err := store.Read(); err == nil {
		t.Fatal("the counts are read here")
	}
	if said := store.Count([]byte(`{}`), nil, nil, nil, ""); said["answer"] != "unavailable" {
		t.Fatalf("nothing answers, yet the count said %v", said)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	out, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// After the owner's stop, a call with no job pass says the job was stopped,
// the same refusal every guard gives: the guard asks the counter's signed
// look first. Before the stop it is the missing pass.
func TestAfterAStopACallWithNoJobPassSaysTheJobWasStopped(t *testing.T) {
	f := newVitalsFamily(t)
	made := f.vitals.send(t, map[string]any{"op": "vitalsCard", "agent": f.agent.DID()})
	card, _ := made["card"].(map[string]any)
	if card == nil {
		t.Fatalf("no vitals card: %v", made)
	}
	url, _ := made["url"].(string)
	vitals, _ := made["vitals"].(string)
	owner, _ := made["owner"].(string)
	doc := map[string]any{
		"target": vitalsTarget, "rules": allowAll, "checks": map[string]any{"revocation": false}, "audit": false,
		"trust": map[string]any{"roots": []any{owner}},
	}
	guard, err := loadPolicy(t, doc).Guard(
		signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)),
		signer.WithGuardClock(time.Now),
		signer.WithGuardLog(nil),
		signer.WithGuardJobStore(vitalsStore(t, url, vitals, vitals)),
	)
	if err != nil {
		t.Fatal(err)
	}
	resource := card["credentialSubject"].(map[string]any)["intent"].(map[string]any)["resource"].(string)
	stopped := vitalsFamily{owner: f.owner, agent: f.agent, vitals: f.vitals, card: card, cardID: strings.TrimPrefix(resource, "job:")}
	expectCode(t, stopped.call(t, guard, "run_tests", nil), "job_pass_missing")
	if said := f.vitals.send(t, map[string]any{"op": "stopVitalsCard"}); said["ok"] != true {
		t.Fatalf("the stop was not taken: %v", said)
	}
	expectCode(t, stopped.call(t, guard, "run_tests", nil), "job_stopped")
}

// A call under a card that a vitals service counts carries the job pass and
// session proof of the agent's heartbeats: an MCP call, and a wrapped tool with
// a guard. Without them the guard refuses it.
func TestACallUnderAVitalsCardCarriesItsJobPassAndSessionProof(t *testing.T) {
	f := newVitalsFamily(t)
	made := f.vitals.send(t, map[string]any{"op": "vitalsCard", "agent": f.agent.DID()})
	card, _ := made["card"].(map[string]any)
	if card == nil {
		t.Fatalf("no vitals card: %v", made)
	}
	url, _ := made["url"].(string)
	vitals, _ := made["vitals"].(string)
	guard, err := loadPolicy(t, map[string]any{
		"target": vitalsTarget, "rules": allowAll, "checks": map[string]any{"revocation": false}, "audit": false,
		"trust": map[string]any{"roots": []any{made["owner"]}},
	}).Guard(
		signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)), signer.WithGuardClock(time.Now),
		signer.WithGuardLog(nil), signer.WithGuardJobStore(vitalsStore(t, url, vitals, vitals)),
	)
	if err != nil {
		t.Fatal(err)
	}
	helper, err := f.agent.Helper([]string{"run_tests"}, signer.HelperOptions{ParentChain: []map[string]any{card}})
	if err != nil {
		t.Fatal(err)
	}
	var code string
	session := &signer.McpSession{
		ListTools: func(context.Context, string) (json.RawMessage, error) {
			return json.RawMessage(`{"tools":[{"name":"run_tests","inputSchema":{"type":"object"},` +
				`"_meta":{"com.vouch-protocol/intent":{"arguments":"all"}}}]}`), nil
		},
		CallTool: func(_ context.Context, r signer.ToolRequest) (json.RawMessage, error) {
			params := map[string]any{"name": r.Name, "arguments": r.Arguments, "_meta": r.Meta}
			code = decisionCode(guard.CheckToolCall(params, signer.ToolCallOptions{InputSchema: schemaOf()}).GuardDecision)
			return json.RawMessage(`{}`), nil
		},
	}
	call := func() string {
		t.Helper()
		if _, err := helper.Call(context.Background(), session, "run_tests", nil); err != nil {
			t.Fatal(err)
		}
		return code
	}
	expectCode(t, call(), "no job pass")
	if helper.JobPass() != nil {
		t.Fatal("a job pass before any heartbeat")
	}
	var problems []string
	at := signer.HeartbeatsAtOptions{Every: time.Hour, OnProblem: func(why string) { problems = append(problems, why) }}
	if err := helper.StartHeartbeatsAt(url, at); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(helper.StopHeartbeats)
	expectCode(t, call(), "allowed")
	pass := helper.JobPass()
	if pass == nil || pass["id"] != helper.JobPass()["id"] {
		t.Fatalf("the job pass is not kept: %v", pass)
	}
	options := signer.SignToolsOptions{Guard: guard}
	if _, err := runTool(t, helper, options, "run_tests", nil); err != nil {
		t.Fatalf("a wrapped tool with a guard: %v", err)
	}
	// The next session goes on at once: it shows it follows the last one.
	helper.StopHeartbeats()
	if err := helper.StartHeartbeatsAt(url, at); err != nil {
		t.Fatal(err)
	}
	expectCode(t, call(), "allowed")
	if len(problems) != 0 {
		t.Fatalf("problems: %v", problems)
	}
	if err := f.owner.StartHeartbeatsAt(url, signer.HeartbeatsAtOptions{Card: f.card}); err == nil {
		t.Fatal("heartbeats under a card that no vitals service counts")
	}
}

// A guard the card names in watchedBy reports each try outside the card to
// the vitals service, in the background: its answer comes at once, and the
// vitals service, checking each try again itself, pauses the agent after
// three. A guard with a key but no vitals store does not start.
func TestAGuardTheCardNamesReportsTriesInTheBackground(t *testing.T) {
	f := newVitalsFamily(t)
	watcher, err := signer.NewAgentIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	made := f.vitals.send(t, map[string]any{"op": "watchedTries", "guard": watcher.DID(), "n": 3})
	tries, _ := made["tries"].([]any)
	if len(tries) != 3 {
		t.Fatalf("no tries: %v", made)
	}
	url, _ := made["url"].(string)
	vitals, _ := made["vitals"].(string)
	owner, _ := made["owner"].(string)
	agent, _ := made["agent"].(string)
	doc := map[string]any{
		"target": vitalsTarget, "rules": allowAll, "checks": map[string]any{"revocation": false}, "audit": false,
		"trust": map[string]any{"roots": []any{owner}},
	}
	// The guard's clock stands still, 2 seconds back: each report it sends
	// carries that time, never the computer's.
	fixed := time.Now().Add(-2 * time.Second).Truncate(time.Second).UTC()
	options := func(extra ...signer.GuardOption) []signer.GuardOption {
		return append([]signer.GuardOption{
			signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)),
			signer.WithGuardClock(func() time.Time { return fixed }),
			signer.WithGuardLog(nil),
		}, extra...)
	}
	if _, err := loadPolicy(t, doc).Guard(options(signer.WithGuardIdentity(watcher))...); err == nil {
		t.Fatal("a guard with a key and no vitals store started")
	}
	guard, err := loadPolicy(t, doc).Guard(options(
		signer.WithGuardIdentity(watcher),
		signer.WithGuardJobStore(vitalsStore(t, url, vitals, vitals)),
	)...)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range tries {
		try := raw.(map[string]any)
		credential := try["credential"].(map[string]any)
		resource := credential["credentialSubject"].(map[string]any)["intent"].(map[string]any)["resource"].(string)
		d := guard.Check(credential, signer.GuardCall{
			Action: "read_file", Resource: resource, Arguments: try["arguments"].(map[string]any),
			LivePass: try["livePass"], SessionProof: try["sessionProof"],
		})
		expectCode(t, d.Code, "job_outside")
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		said := f.vitals.send(t, map[string]any{"op": "watchedPaused"})
		paused, _ := said["paused"].([]any)
		if len(paused) == 1 && paused[0] == agent {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the agent was not paused after three reported tries: %v (reports sent: %d)", said, guard.ReportsSent())
		}
		time.Sleep(50 * time.Millisecond)
	}
	if guard.ReportsSent() < 1 {
		t.Fatalf("the guard says it sent no report")
	}
	times, _ := f.vitals.send(t, map[string]any{"op": "watchedReportTimes"})["times"].([]any)
	if len(times) == 0 {
		t.Fatal("the vitals service was sent no report")
	}
	for _, at := range times {
		if at != fixed.Format("2006-01-02T15:04:05Z") {
			t.Fatalf("a report says it was made at %v, not at the guard's time %s", at, fixed.Format(time.RFC3339))
		}
	}
}
