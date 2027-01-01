package signer_test

// The Go guard counts calls under a job card the way the Python and
// TypeScript guards do: the core's job.guard says each step (check, mark,
// late checks, take, answer), and a refused call takes no slot. The
// adversarial cases: a call that is not on the card, a call over its limit, a
// yes used twice, and a card changed after the owner signed it.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

var jobTools = []signer.JobTool{
	{Name: "crm_lookup", Arguments: []string{"customer_id"}},
	{Name: "run_tests"},
	{Name: "deploy", Arguments: []string{"env"}},
	{Name: "send_email", Arguments: []string{"to", "body"}},
}

type jobFamily struct {
	owner, agent *signer.AgentIdentity
	store        *signer.MemoryJobStore
	card         map[string]any
	cardID       string
	guard        *signer.Guard
}

// newJobFamily is an owner, an agent, a card and a guard that counts it. Each
// extra map adds its members to the guard's policy.
func newJobFamily(t *testing.T, prompt string, withStore bool, extra ...map[string]any) jobFamily {
	t.Helper()
	owner := postQuantumOwner(t)
	agent, err := signer.NewAgentIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	store, err := signer.NewMemoryJobStore("")
	if err != nil {
		t.Fatal(err)
	}
	line, err := agent.AgentLine()
	if err != nil {
		t.Fatal(err)
	}
	card, err := owner.JobCard(prompt, signer.JobCardOptions{
		To: line, Tools: jobTools, Target: guardTarget, Store: store,
		Approve: func(string, map[string]any) bool { return true },
	})
	if err != nil {
		t.Fatal(err)
	}
	subject := card["credentialSubject"].(map[string]any)
	resource := subject["intent"].(map[string]any)["resource"].(string)
	opts := []signer.GuardOption{
		signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)),
		signer.WithGuardClock(time.Now),
		signer.WithGuardLog(nil),
	}
	if withStore {
		opts = append(opts, signer.WithGuardJobStore(store))
	}
	doc := map[string]any{
		"target": guardTarget, "rules": allowAll, "checks": map[string]any{"revocation": false}, "audit": false,
		"trust": map[string]any{"roots": []any{owner.DID()}},
	}
	for _, more := range extra {
		for name, value := range more {
			doc[name] = value
		}
	}
	guard, err := loadPolicy(t, doc).Guard(opts...)
	if err != nil {
		t.Fatal(err)
	}
	return jobFamily{owner: owner, agent: agent, store: store, card: card, cardID: strings.TrimPrefix(resource, "job:"), guard: guard}
}

// postQuantumOwner is a card owner who holds an ML-DSA-44 key as well, so
// the card, the yes and the stop carry both proofs and the card names the
// owner's ML-DSA key. The agents here sign Ed25519 alone.
func postQuantumOwner(t *testing.T) *signer.AgentIdentity {
	t.Helper()
	made, err := signer.GenerateIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	owner, err := signer.LoadAgentIdentity(signer.Config{DID: made.DID, Ed25519Seed: made.Seed, MLDSAPrivateKey: signer.MLDSATestKey(t)})
	if err != nil {
		t.Fatal(err)
	}
	return owner
}

// signCall signs one call under the card, as the agent.
func (f jobFamily) signCall(t *testing.T, action string, arguments map[string]any) map[string]any {
	t.Helper()
	resource, err := signer.JobCallResource(f.cardID, arguments)
	if err != nil {
		t.Fatal(err)
	}
	made, err := f.agent.Sign(signer.SignOptions{
		Intent:           map[string]any{"action": action, "target": guardTarget, "resource": resource},
		ParentCredential: f.card,
	})
	if err != nil {
		t.Fatalf("sign %s: %v", action, err)
	}
	return made
}

// run checks a freshly signed call: its code, or "allowed".
func (f jobFamily) run(t *testing.T, action string, arguments map[string]any) string {
	t.Helper()
	return f.check(f.signCall(t, action, arguments), action, arguments)
}

func (f jobFamily) check(credential map[string]any, action string, arguments map[string]any) string {
	resource, _ := signer.JobCallResource(f.cardID, arguments)
	d := f.guard.Check(credential, signer.GuardCall{Action: action, Resource: resource, Arguments: arguments})
	if d.Allowed {
		return "allowed"
	}
	if d.Code == "" {
		return d.Reason
	}
	return d.Code
}

func (f jobFamily) lines(t *testing.T) []map[string]any {
	t.Helper()
	held, err := f.store.Read()
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, line := range held["lines"].([]any) {
		out = append(out, line.(map[string]any))
	}
	return out
}

const jobPrompt = "Look up 2 customers, run the tests, deploy, and email asha@acme.com when done"

func TestJobGuardCountsDifferentCustomersAndStopsTheThird(t *testing.T) {
	f := newJobFamily(t, jobPrompt, true)
	for _, id := range []string{"C1", "C2", "C1"} {
		if got := f.run(t, "crm_lookup", map[string]any{"customer_id": id}); got != "allowed" {
			t.Fatalf("%s: %s", id, got)
		}
	}
	// Adversarial: over the limit.
	if got := f.run(t, "crm_lookup", map[string]any{"customer_id": "C3"}); got != "job_full" {
		t.Fatalf("the third customer: %s", got)
	}
	lines := f.lines(t)
	if len(lines) != 1 || lines[0]["values"] != 2 {
		t.Fatalf("lines: %v", lines)
	}
}

func TestJobGuardRefusesACallThatIsNotOnTheCard(t *testing.T) {
	f := newJobFamily(t, jobPrompt, true)
	// Adversarial: an email to someone the card does not name, and a tool the
	// card does not list.
	if got := f.run(t, "send_email", map[string]any{"to": "eve@evil.example", "body": "hi"}); got != "job_outside" {
		t.Fatalf("an email to eve: %s", got)
	}
	resource, _ := signer.JobCallResource(f.cardID, map[string]any{})
	if _, err := f.agent.Sign(signer.SignOptions{
		Intent:           map[string]any{"action": "delete_everything", "target": guardTarget, "resource": resource},
		ParentCredential: f.card,
	}); err == nil {
		t.Fatal("a tool the card does not list was signed under it")
	}
	if lines := f.lines(t); len(lines) != 0 {
		t.Fatalf("a refused call was counted: %v", lines)
	}
}

func TestJobGuardMarksBeforeItCountsSoAReplayTakesNoSlot(t *testing.T) {
	f := newJobFamily(t, jobPrompt, true)
	args := map[string]any{"customer_id": "C1"}
	credential := f.signCall(t, "crm_lookup", args)
	if got := f.check(credential, "crm_lookup", args); got != "allowed" {
		t.Fatal(got)
	}
	if got := f.check(credential, "crm_lookup", args); got != "nonce_replay" {
		t.Fatalf("the replay: %s", got)
	}
	if lines := f.lines(t); fmtNumber(lines[0]["n"]) != "1" {
		t.Fatalf("lines: %v", lines)
	}
}

func fmtNumber(v any) string {
	if n, ok := v.(json.Number); ok {
		return n.String()
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func TestJobGuardRefusesArgumentsTheCredentialDidNotSign(t *testing.T) {
	f := newJobFamily(t, jobPrompt, true)
	credential := f.signCall(t, "crm_lookup", map[string]any{"customer_id": "C1"})
	other := map[string]any{"customer_id": "C2"}
	if got := f.check(credential, "crm_lookup", other); got == "allowed" {
		t.Fatal("arguments the credential did not sign ran")
	}
	// The same, with the resource of the arguments that were signed.
	signed, _ := signer.JobCallResource(f.cardID, map[string]any{"customer_id": "C1"})
	d := f.guard.Check(credential, signer.GuardCall{Action: "crm_lookup", Resource: signed, Arguments: other})
	if d.Allowed || d.Code != "job_arguments_mismatch" {
		t.Fatalf("other arguments: %+v", d)
	}
}

func TestJobGuardAsksTheOwnerAndAYesIsUsedOnce(t *testing.T) {
	f := newJobFamily(t, jobPrompt, true)
	prod := map[string]any{"env": "prod"}
	if got := f.run(t, "deploy", prod); got != "job_ask" {
		t.Fatalf("deploy before the yes: %s", got)
	}
	held, _ := f.store.Read()
	request := held["requests"].([]any)[0].(map[string]any)
	approval, err := f.owner.SignJobApproval(f.card, request, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.Approve(1, approval, f.card, ""); err != nil {
		t.Fatal(err)
	}
	if got := f.run(t, "deploy", prod); got != "allowed" {
		t.Fatalf("deploy after the yes: %s", got)
	}
	// Adversarial: the same yes again, for a new signed call, and kept again.
	if got := f.run(t, "deploy", prod); got != "job_ask" {
		t.Fatalf("deploy on a used yes: %s", got)
	}
	if err := f.store.Approve(1, approval, f.card, ""); err == nil || !strings.Contains(err.Error(), "used already") {
		t.Fatalf("a used yes was kept again: %v", err)
	}
	// A yes signed by anybody but the owner is no yes.
	if _, err := f.agent.SignJobApproval(f.card, request, 0); err == nil {
		t.Fatal("the agent signed the owner's yes")
	}
}

func TestJobGuardRefusesATamperedCard(t *testing.T) {
	f := newJobFamily(t, jobPrompt, true)
	args := map[string]any{"customer_id": "C1"}
	honest := f.signCall(t, "crm_lookup", args)
	// Adversarial: the agent raises its own limit in the card it carries, and
	// signs its call again around the changed chain.
	text, _ := json.Marshal(honest["credentialSubject"].(map[string]any)["delegationChain"])
	var chain []map[string]any
	_ = json.Unmarshal(text, &chain)
	card := chain[0]["parentCredential"].(map[string]any)
	intent := card["credentialSubject"].(map[string]any)["intent"].(map[string]any)
	for _, each := range intent["policy"].(map[string]any)["job"].(map[string]any)["lines"].([]any) {
		if line := each.(map[string]any); line["max"] != nil {
			line["max"] = 1000
		}
	}
	resource, _ := signer.JobCallResource(f.cardID, args)
	forged, err := f.agent.Signer().Sign(signer.SignOptions{
		Intent:          map[string]any{"action": "crm_lookup", "target": guardTarget, "resource": resource},
		DelegationChain: chain,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := f.check(forged, "crm_lookup", args); got == "allowed" {
		t.Fatal("a call under a tampered card ran")
	}
	if lines := f.lines(t); len(lines) != 0 {
		t.Fatalf("a call under a tampered card was counted: %v", lines)
	}
	// The honest call still runs.
	if got := f.check(honest, "crm_lookup", args); got != "allowed" {
		t.Fatalf("the honest call: %s", got)
	}
}

func TestJobGuardWithoutAStoreRefusesEveryCallUnderACard(t *testing.T) {
	// No store, and no folder store for the card's store id on this computer.
	t.Setenv("VOUCH_DIR", t.TempDir())
	f := newJobFamily(t, jobPrompt, false)
	if got := f.run(t, "crm_lookup", map[string]any{"customer_id": "C1"}); got != "job_store_unavailable" {
		t.Fatalf("a counted call: %s", got)
	}
	if got := f.run(t, "run_tests", map[string]any{}); got != "job_store_unavailable" {
		t.Fatalf("a free call: %s", got)
	}
}

func TestJobGuardStopsEveryCallOnceTheJobIsStopped(t *testing.T) {
	f := newJobFamily(t, jobPrompt, true)
	if got := f.run(t, "run_tests", map[string]any{}); got != "allowed" {
		t.Fatalf("a free call: %s", got)
	}
	if err := f.store.Stop(nil, nil, ""); err != nil {
		t.Fatal(err)
	}
	if got := f.run(t, "run_tests", map[string]any{}); got != "job_stopped" {
		t.Fatalf("after the stop: %s", got)
	}
}

func TestJobGuardCountsAToolCall(t *testing.T) {
	f := newJobFamily(t, jobPrompt, true)
	args := map[string]any{"customer_id": "C9"}
	credential := f.signCall(t, "crm_lookup", args)
	params := map[string]any{"name": "crm_lookup", "arguments": map[string]any{"customer_id": "C9", "credential": credential}}
	if d := f.guard.CheckToolCall(params, signer.ToolCallOptions{}); !d.Allowed {
		t.Fatalf("the tool call: %+v", d)
	}
	if lines := f.lines(t); len(lines) != 1 {
		t.Fatalf("the tool call was not counted: %v", lines)
	}
}

func TestJobCardSignsOnlyOnAYes(t *testing.T) {
	owner, _ := signer.NewAgentIdentity("")
	agent, _ := signer.NewAgentIdentity("")
	store, _ := signer.NewMemoryJobStore("")
	base := signer.JobCardOptions{To: agent.DID(), Tools: jobTools, Target: guardTarget, Store: store}
	if _, err := owner.JobCard(jobPrompt, base); err == nil || !strings.Contains(err.Error(), "run: vouch job") {
		t.Fatalf("no approve: %v", err)
	}
	base.Approve = func(string, map[string]any) bool { return false }
	if _, err := owner.JobCard(jobPrompt, base); err == nil || !strings.Contains(err.Error(), "said no") {
		t.Fatalf("a no: %v", err)
	}
	var shown string
	base.Approve = func(screen string, _ map[string]any) bool { shown = screen; return true }
	card, err := owner.JobCard(jobPrompt, base)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(shown, "Your key is not locked") {
		t.Fatalf("the screen: %s", shown)
	}
	if card["issuer"] != owner.DID() {
		t.Fatalf("issuer: %v", card["issuer"])
	}
	job := card["credentialSubject"].(map[string]any)["intent"].(map[string]any)["policy"].(map[string]any)["job"].(map[string]any)
	if job["countedAt"].(map[string]any)["store"] != store.StoreID() {
		t.Fatalf("countedAt: %v", job["countedAt"])
	}
	// A card with two proofs verifies plainly, with the ML-DSA key it names.
	if out, err := owner.Verify(card); err != nil || !out.Valid {
		t.Fatalf("the card does not verify: %+v %v", out, err)
	}
}

func TestJobGuardLastCheckRefusalUsesNoSlotAndNoRequest(t *testing.T) {
	f := newJobFamily(t, jobPrompt, true)
	asked := 0
	refuse := func(allowed signer.GuardDecision) *signer.GuardDecision {
		asked++
		if !allowed.Allowed || allowed.Issuer != f.agent.DID() || allowed.Passport == nil {
			t.Fatalf("the last check saw: %+v", allowed)
		}
		return &signer.GuardDecision{Reason: "not a trusted input", Issuer: allowed.Issuer, Passport: allowed.Passport}
	}
	hooked := func(action string, arguments map[string]any) signer.GuardDecision {
		resource, _ := signer.JobCallResource(f.cardID, arguments)
		call := signer.GuardCall{Action: action, Resource: resource, Arguments: arguments}
		return signer.CheckWithLastCheck(f.guard, f.signCall(t, action, arguments), call, refuse)
	}
	held := func() (int, int) {
		read, err := f.store.Read()
		if err != nil {
			t.Fatal(err)
		}
		lines, _ := read["lines"].([]any)
		requests, _ := read["requests"].([]any)
		return len(lines), len(requests)
	}
	// Adversarial: the last check refuses the first lookup. The store is never
	// asked, so nothing is counted.
	args := map[string]any{"customer_id": "C1"}
	if d := hooked("crm_lookup", args); d.Allowed || d.Reason != "not a trusted input" {
		t.Fatalf("the refused lookup: %+v", d)
	}
	if asked != 1 {
		t.Fatalf("the last check ran %d times", asked)
	}
	if lines, requests := held(); lines != 0 || requests != 0 {
		t.Fatalf("a refused call used the store: %d lines, %d requests", lines, requests)
	}
	// A later good call, with a fresh credential, still gets the slot.
	if got := f.run(t, "crm_lookup", args); got != "allowed" {
		t.Fatalf("the good lookup: %s", got)
	}
	if lines := f.lines(t); len(lines) != 1 || fmtNumber(lines[0]["n"]) != "1" {
		t.Fatalf("lines: %v", lines)
	}
	// Adversarial: a refused call on an ask line files no request.
	if d := hooked("deploy", map[string]any{"env": "prod"}); d.Allowed || d.Reason != "not a trusted input" {
		t.Fatalf("the refused deploy: %+v", d)
	}
	if _, requests := held(); requests != 0 {
		t.Fatalf("a refused deploy filed %d requests", requests)
	}
	if asked != 2 {
		t.Fatalf("the last check ran %d times", asked)
	}
}

func TestJobCardWithoutAStoreCountsInAFolderTheGuardFindsByItself(t *testing.T) {
	t.Setenv("VOUCH_DIR", t.TempDir())
	owner, _ := signer.NewAgentIdentity("")
	agent, _ := signer.NewAgentIdentity("")
	card, err := owner.JobCard(jobPrompt, signer.JobCardOptions{
		To: agent.DID(), Tools: jobTools, Target: guardTarget,
		Approve: func(string, map[string]any) bool { return true },
	})
	if err != nil {
		t.Fatal(err)
	}
	job := card["credentialSubject"].(map[string]any)["intent"].(map[string]any)["policy"].(map[string]any)["job"].(map[string]any)
	storeID := job["countedAt"].(map[string]any)["store"].(string)
	jobs, _ := signer.JobsFolder()
	if _, err := os.Stat(filepath.Join(jobs, storeID, "card.json")); err != nil {
		t.Fatalf("the card is not kept beside its counts: %v", err)
	}
	doc := map[string]any{
		"target": guardTarget, "rules": allowAll, "checks": map[string]any{"revocation": false}, "audit": false,
		"trust": map[string]any{"roots": []any{owner.DID()}},
	}
	guard, err := loadPolicy(t, doc).Guard(signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)), signer.WithGuardLog(nil))
	if err != nil {
		t.Fatal(err)
	}
	resource := card["credentialSubject"].(map[string]any)["intent"].(map[string]any)["resource"].(string)
	f := jobFamily{owner: owner, agent: agent, card: card, cardID: strings.TrimPrefix(resource, "job:"), guard: guard}
	if got := f.run(t, "crm_lookup", map[string]any{"customer_id": "C1"}); got != "allowed" {
		t.Fatalf("a counted call: %s", got)
	}
	counter, _ := signer.OpenFileJobStore(storeID, "", false)
	held, err := counter.Read()
	if err != nil || len(held["lines"].([]any)) != 1 {
		t.Fatalf("not counted in the folder: %v %v", held, err)
	}
}

func TestJobGuardTakesNoSlotWhenTheRequiredAuditEntryCannotBeWritten(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes anywhere")
	}
	folder := t.TempDir()
	trail := filepath.Join(folder, "audit.jsonl")
	f := newJobFamily(t, jobPrompt, true)
	doc := map[string]any{
		"target": guardTarget, "rules": allowAll, "checks": map[string]any{"revocation": false},
		"audit": map[string]any{"file": trail, "required": true},
		"trust": map[string]any{"roots": []any{f.owner.DID()}},
	}
	guard, err := loadPolicy(t, doc).Guard(signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)),
		signer.WithGuardLog(nil), signer.WithGuardJobStore(f.store))
	if err != nil {
		t.Fatal(err)
	}
	f.guard = guard
	args := map[string]any{"to": "asha@acme.com"}
	_ = os.Remove(trail)
	if err := os.Chmod(folder, 0o500); err != nil {
		t.Fatal(err)
	}
	credential := f.signCall(t, "send_email", args)
	got := f.check(credential, "send_email", args)
	_ = os.Chmod(folder, 0o700)
	if got != "audit_not_written" && got != signer.GuardReasonAuditNotWritten {
		t.Fatalf("with no trail: %s", got)
	}
	if lines := f.lines(t); len(lines) != 0 {
		t.Fatalf("a slot was taken: %v", lines)
	}
	// The same credential goes through once the trail can be written.
	if got := f.check(credential, "send_email", args); got != "allowed" {
		t.Fatalf("once the trail can be written: %s", got)
	}
}

func TestJobGuardTakesAToolCallSignedOnTheArgumentsAsSent(t *testing.T) {
	f := newJobFamily(t, jobPrompt, true)
	// The server lists a default for body; the agent signs only what it sends.
	schema := map[string]any{"type": "object", "properties": map[string]any{
		"to": map[string]any{"type": "string"}, "body": map[string]any{"type": "string", "default": "hi"},
	}}
	sent := map[string]any{"to": "asha@acme.com"}
	credential := f.signCall(t, "send_email", sent)
	params := map[string]any{"name": "send_email", "arguments": map[string]any{"to": "asha@acme.com", "credential": credential}}
	if d := f.guard.CheckToolCall(params, signer.ToolCallOptions{InputSchema: schema}); !d.Allowed {
		t.Fatalf("signed as sent: %+v", d)
	}
}

func TestJobOwnerSignsAYesAndAStop(t *testing.T) {
	f := newJobFamily(t, jobPrompt, true)
	if got := f.run(t, "deploy", map[string]any{"env": "prod"}); got != "job_ask" {
		t.Fatalf("deploy: %s", got)
	}
	held, _ := f.store.Read()
	request := held["requests"].([]any)[0].(map[string]any)
	if _, err := f.agent.SignJobApproval(f.card, request, 0); err == nil {
		t.Fatal("the agent signed the owner's yes")
	}
	yes, err := f.owner.SignJobApproval(f.card, request, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.Approve(1, yes, f.card, ""); err != nil {
		t.Fatal(err)
	}
	if got := f.run(t, "deploy", map[string]any{"env": "prod"}); got != "allowed" {
		t.Fatalf("after the yes: %s", got)
	}
	if _, err := f.agent.SignJobStop(f.card); err == nil {
		t.Fatal("the agent signed the owner's stop")
	}
	stop, err := f.owner.SignJobStop(f.card)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.Stop(stop, f.card, ""); err != nil {
		t.Fatal(err)
	}
	if got := f.run(t, "run_tests", map[string]any{}); got != "job_stopped" {
		t.Fatalf("after the stop: %s", got)
	}
}

// proofSuites are the cryptosuites of a document's proofs, in order.
func proofSuites(doc map[string]any) string {
	text, _ := json.Marshal(doc["proof"])
	var many []map[string]any
	if json.Unmarshal(text, &many) != nil {
		var one map[string]any
		_ = json.Unmarshal(text, &one)
		many = []map[string]any{one}
	}
	var out []string
	for _, proof := range many {
		suite, _ := proof["cryptosuite"].(string)
		out = append(out, suite)
	}
	return strings.Join(out, ",")
}

const bothSuites = "eddsa-jcs-2022,mldsa44-jcs-2024"

func TestJobAPostQuantumOwnerSignsTheCardTheYesAndTheStopTwice(t *testing.T) {
	f := newJobFamily(t, jobPrompt, true)
	named := f.card["credentialSubject"].(map[string]any)["intent"].(map[string]any)["policy"].(map[string]any)["job"].(map[string]any)["mldsaPublicKey"]
	key, err := f.owner.Signer().PublicKeyMLDSAMultikey()
	if err != nil || named != key {
		t.Fatalf("the card names %v, not the owner's key: %v", named, err)
	}
	if got := proofSuites(f.card); got != bothSuites {
		t.Fatalf("the card's proofs: %s", got)
	}
	// A limited call is allowed and counted.
	if got := f.run(t, "crm_lookup", map[string]any{"customer_id": "C1"}); got != "allowed" {
		t.Fatalf("a limited call: %s", got)
	}
	if lines := f.lines(t); len(lines) != 1 || fmtNumber(lines[0]["n"]) != "1" {
		t.Fatalf("lines: %v", lines)
	}
	// An ask line files a request, and the owner's yes lets it go once.
	prod := map[string]any{"env": "prod"}
	if got := f.run(t, "deploy", prod); got != "job_ask" {
		t.Fatalf("deploy before the yes: %s", got)
	}
	held, _ := f.store.Read()
	request := held["requests"].([]any)[0].(map[string]any)
	yes, err := f.owner.SignJobApproval(f.card, request, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := proofSuites(yes); got != bothSuites {
		t.Fatalf("the yes's proofs: %s", got)
	}
	if err := f.store.Approve(1, yes, f.card, ""); err != nil {
		t.Fatal(err)
	}
	if got := f.run(t, "deploy", prod); got != "allowed" {
		t.Fatalf("deploy after the yes: %s", got)
	}
	if got := f.run(t, "deploy", prod); got != "job_ask" {
		t.Fatalf("deploy on a used yes: %s", got)
	}
	// Adversarial: the same card with its ML-DSA proof removed.
	// The agent refuses to sign under it, so it builds the chain by hand.
	call := f.signCall(t, "run_tests", map[string]any{})
	text, _ := json.Marshal(f.card)
	var stripped map[string]any
	_ = json.Unmarshal(text, &stripped)
	stripped["proof"] = stripped["proof"].([]any)[0]
	resource, _ := signer.JobCallResource(f.cardID, map[string]any{})
	byHand := func(card map[string]any) map[string]any {
		chainText, _ := json.Marshal(call["credentialSubject"].(map[string]any)["delegationChain"])
		var chain []map[string]any
		_ = json.Unmarshal(chainText, &chain)
		chain[0]["parentCredential"] = card
		made, err := f.agent.Signer().Sign(signer.SignOptions{
			Intent:          map[string]any{"action": "run_tests", "target": guardTarget, "resource": resource},
			DelegationChain: chain,
		})
		if err != nil {
			t.Fatal(err)
		}
		return made
	}
	if got := f.check(byHand(stripped), "run_tests", map[string]any{}); got != "link_signature_invalid" {
		t.Fatalf("a card without its ML-DSA proof: %s", got)
	}
	// The same hand-built call with the whole card runs, so only the proof matters.
	if got := f.check(byHand(f.card), "run_tests", map[string]any{}); got != "allowed" {
		t.Fatalf("the whole card: %s", got)
	}
	// The owner's stop, with both proofs, stops the job.
	stop, err := f.owner.SignJobStop(f.card)
	if err != nil {
		t.Fatal(err)
	}
	if got := proofSuites(stop); got != bothSuites {
		t.Fatalf("the stop's proofs: %s", got)
	}
	if err := f.store.Stop(stop, f.card, ""); err != nil {
		t.Fatal(err)
	}
	if got := f.run(t, "run_tests", map[string]any{}); got != "job_stopped" {
		t.Fatalf("after the stop: %s", got)
	}
}

func TestJobAnEd25519OwnerSignsOneProof(t *testing.T) {
	made, err := signer.GenerateIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	owner, err := signer.LoadAgentIdentity(signer.Config{DID: made.DID, Ed25519Seed: made.Seed})
	if err != nil {
		t.Fatal(err)
	}
	agent, _ := signer.NewAgentIdentity("")
	store, _ := signer.NewMemoryJobStore("")
	card, err := owner.JobCard(jobPrompt, signer.JobCardOptions{
		To: agent.DID(), Tools: jobTools, Target: guardTarget, Store: store,
		Approve: func(string, map[string]any) bool { return true },
	})
	if err != nil {
		t.Fatal(err)
	}
	job := card["credentialSubject"].(map[string]any)["intent"].(map[string]any)["policy"].(map[string]any)["job"].(map[string]any)
	if _, named := job["mldsaPublicKey"]; named || proofSuites(card) != "eddsa-jcs-2022" {
		t.Fatalf("the card: %s %v", proofSuites(card), job)
	}
	stop, err := owner.SignJobStop(card)
	if err != nil || proofSuites(stop) != "eddsa-jcs-2022" {
		t.Fatalf("the stop: %s %v", proofSuites(stop), err)
	}
}

// TestJobRequirePostQuantumJobCardsAsksTheOwnersPinAndNotTheAgents: with
// credential.requirePostQuantumJobCards, a pinned owner's card lets the
// agent's Ed25519-only calls through, and a card whose owner is not pinned,
// or is pinned with Ed25519 alone, is refused with nothing counted.
func TestJobRequirePostQuantumJobCardsAsksTheOwnersPinAndNotTheAgents(t *testing.T) {
	f := newJobFamily(t, jobPrompt, true)
	ed, err := f.owner.Signer().PublicKeyMultikey()
	if err != nil {
		t.Fatal(err)
	}
	ml, err := f.owner.Signer().PublicKeyMLDSAMultikey()
	if err != nil {
		t.Fatal(err)
	}
	guardWith := func(keys map[string]any) *signer.Guard {
		trust := map[string]any{"roots": []any{f.owner.DID()}}
		if keys != nil {
			trust["keys"] = map[string]any{f.owner.DID(): keys}
		}
		doc := map[string]any{
			"target": guardTarget, "rules": allowAll, "checks": map[string]any{"revocation": false}, "audit": false,
			"trust": trust, "credential": map[string]any{"requirePostQuantumJobCards": true},
		}
		guard, err := loadPolicy(t, doc).Guard(
			signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)),
			signer.WithGuardClock(time.Now),
			signer.WithGuardLog(nil),
			signer.WithGuardJobStore(f.store),
		)
		if err != nil {
			t.Fatal(err)
		}
		return guard
	}
	f.guard = guardWith(map[string]any{"ed25519": ed, "mldsa": ml})
	call := f.signCall(t, "crm_lookup", map[string]any{"customer_id": "C1"})
	if got := proofSuites(call); got != "eddsa-jcs-2022" {
		t.Fatalf("the agent's call carries %s", got)
	}
	if got := f.check(call, "crm_lookup", map[string]any{"customer_id": "C1"}); got != "allowed" {
		t.Fatalf("a pinned owner's card: %s", got)
	}
	for _, keys := range []map[string]any{nil, {"ed25519": ed}} {
		f.guard = guardWith(keys)
		if got := f.run(t, "crm_lookup", map[string]any{"customer_id": "C2"}); got != "job_no_card" {
			t.Fatalf("an unpinned owner's card (%v): %s", keys, got)
		}
	}
	if lines := f.lines(t); len(lines) != 1 {
		t.Fatalf("a refused card counted: %v", lines)
	}
}

// ownerCeiling is a guard policy that allows read_sales and, at the critical
// tier, read_salaries: the owner's ceiling for a job card draft.
const ownerCeiling = `{"version":1,"target":"acme","trust":{"issuers":["did:web:acme.com"]},
"rules":[{"did":"*","allow":[{"action":"read_sales","resource":"**"},
{"action":"read_salaries","resource":"**","tier":"critical"}]}]}`

func draftGroups(body map[string]any) map[string]string {
	out := map[string]string{}
	lines, _ := body["lines"].([]any)
	for _, l := range lines {
		line := l.(map[string]any)
		action := line["action"].(string)
		switch {
		case line["ask"] == true:
			out[action] = "ask"
		case line["max"] != nil || line["total"] != nil:
			out[action] = "limited"
		default:
			out[action] = "free"
		}
	}
	return out
}

func TestJobCardDraftNeverGoesPastTheOwnersPolicy(t *testing.T) {
	owner, _ := signer.NewAgentIdentity("")
	agent, _ := signer.NewAgentIdentity("")
	store, _ := signer.NewMemoryJobStore("")
	tools := []signer.JobTool{{Name: "run_sql"}, {Name: "read_sales"}, {Name: "read_salaries"}, {Name: "deploy"}}
	var body map[string]any
	_, err := owner.JobCard("Compare sales and salaries this year", signer.JobCardOptions{
		To: agent.DID(), Tools: tools, Target: "acme", Store: store, Policy: ownerCeiling,
		Approve: func(_ string, b map[string]any) bool { body = b; return true },
	})
	if err != nil {
		t.Fatal(err)
	}
	got := draftGroups(body)
	if len(got) != 2 || got["read_sales"] != "free" || got["read_salaries"] != "ask" {
		t.Fatalf("the draft went past the owner's policy: %v", got)
	}
	// Adversarial: a policy that does not load is refused, not ignored.
	_, err = owner.JobCard("Compare sales", signer.JobCardOptions{
		To: agent.DID(), Tools: tools, Target: "acme", Store: store, Policy: `{"version":9}`,
		Approve: func(string, map[string]any) bool { return true },
	})
	if err == nil {
		t.Fatal("a policy that does not load was ignored")
	}
}

func TestJobCardDraftReadsAToolsDescription(t *testing.T) {
	owner, _ := signer.NewAgentIdentity("")
	agent, _ := signer.NewAgentIdentity("")
	store, _ := signer.NewMemoryJobStore("")
	var body map[string]any
	_, err := owner.JobCard("Fetch the notes for room 4", signer.JobCardOptions{
		To: agent.DID(), Target: "acme", Store: store,
		Tools:   []signer.JobTool{{Name: "fetch_notes", Description: "Fetch a patient's clinical notes"}},
		Approve: func(_ string, b map[string]any) bool { body = b; return true },
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := draftGroups(body)["fetch_notes"]; got == "free" {
		t.Fatalf("health data by its description came out free: %v", draftGroups(body))
	}
}
