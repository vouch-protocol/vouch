package signer_test

// A helper under the card the agent holds, one call signed under it, and the
// guard's matching check, each in one line. The adversarial cases: changed
// arguments, a request that is not a signed call, a helper wider than its
// grant, and a replica under the card.

import (
	"encoding/json"
	"fmt"
	"log"
	"maps"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

func underCard(f jobFamily) signer.HelperOptions {
	return signer.HelperOptions{ParentChain: []map[string]any{f.card}}
}

func decisionCode(d signer.GuardDecision) string {
	switch {
	case d.Allowed:
		return "allowed"
	case d.Code != "":
		return d.Code
	}
	return d.Reason
}

func TestJobCallsAHelperFamilySignsCallsTheGuardCounts(t *testing.T) {
	f := newJobFamily(t, jobPrompt, true)
	helper, err := f.agent.Helper([]string{"crm_lookup"}, underCard(f))
	if err != nil {
		t.Fatal(err)
	}
	request, err := helper.SignCall("crm_lookup", map[string]any{"customer_id": "C1"}, signer.SignCallOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got := decisionCode(f.guard.CheckCall(request, signer.CheckCallOptions{})); got != "allowed" {
		t.Fatalf("the helper's call: %s", got)
	}
	// Adversarial: the same signed call again.
	if got := decisionCode(f.guard.CheckCall(request, signer.CheckCallOptions{})); got != "nonce_replay" {
		t.Fatalf("the replay: %s", got)
	}
	// A helper of the helper needs no ParentChain, and the request may come as text.
	grand, err := helper.Helper([]string{"crm_lookup"}, signer.HelperOptions{})
	if err != nil {
		t.Fatal(err)
	}
	second, err := grand.SignCall("crm_lookup", map[string]any{"customer_id": "C2"}, signer.SignCallOptions{Target: guardTarget})
	if err != nil {
		t.Fatal(err)
	}
	text, _ := json.Marshal(second)
	if got := decisionCode(f.guard.CheckCall(string(text), signer.CheckCallOptions{})); got != "allowed" {
		t.Fatalf("the grand helper's call: %s", got)
	}
	// Adversarial: the whole family shares the card's limit of two customers.
	third, err := grand.SignCall("crm_lookup", map[string]any{"customer_id": "C3"}, signer.SignCallOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got := decisionCode(f.guard.CheckCall(third, signer.CheckCallOptions{})); got != "job_full" {
		t.Fatalf("the third customer: %s", got)
	}
}

func TestJobCallsChangedArgumentsAreRefused(t *testing.T) {
	f := newJobFamily(t, jobPrompt, true)
	helper, err := f.agent.Helper([]string{"crm_lookup"}, underCard(f))
	if err != nil {
		t.Fatal(err)
	}
	request, err := helper.SignCall("crm_lookup", map[string]any{"customer_id": "C1"}, signer.SignCallOptions{})
	if err != nil {
		t.Fatal(err)
	}
	request["arguments"] = map[string]any{"customer_id": "C2"}
	d := f.guard.CheckCall(request, signer.CheckCallOptions{})
	if d.Allowed || d.Detail != signer.GuardDetailResource {
		t.Fatalf("changed arguments: %+v", d)
	}
	if lines := f.lines(t); len(lines) != 0 {
		t.Fatalf("a refused call was counted: %v", lines)
	}
}

func TestJobCallsARequestThatIsNotASignedCallIsRefused(t *testing.T) {
	f := newJobFamily(t, jobPrompt, true)
	for _, request := range []any{
		nil, "", "not json", "[]", "42", `{"action":"crm_lookup"}`,
		`{"action":"crm_lookup","arguments":{},"credential":{},"extra":1}`,
		`{"action":"crm_lookup","arguments":{},"credential":"text"}`,
		`{"action":"crm_lookup","action":"deploy","arguments":{},"credential":{}}`,
		strings.Repeat("[", 5000) + strings.Repeat("]", 5000),
		map[string]any{"action": "crm_lookup", "arguments": map[string]any{}, "credential": map[string]any{}},
		map[string]any{"action": func() {}},
	} {
		d := f.guard.CheckCall(request, signer.CheckCallOptions{})
		if d.Allowed || d.Reason == "" || d.Help == "" {
			t.Fatalf("%v: %+v", request, d)
		}
	}
}

func TestJobCallsAHelperCannotGoWiderThanItsGrant(t *testing.T) {
	f := newJobFamily(t, jobPrompt, true)
	helper, err := f.agent.Helper([]string{"crm_lookup"}, underCard(f))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := helper.Helper([]string{"send_email"}, signer.HelperOptions{}); err == nil {
		t.Fatal("a helper handed on an action it does not hold")
	}
	if _, err := helper.Helper(nil, signer.HelperOptions{}); err == nil || err.Error() != "actions must be a list of tool names" {
		t.Fatalf("no actions: %v", err)
	}
	if _, err := helper.SignCall("send_email", map[string]any{"to": "asha@acme.com"}, signer.SignCallOptions{}); err == nil ||
		!strings.HasPrefix(err.Error(), "cannot sign 'send_email': ") {
		t.Fatalf("an action outside the grant: %v", err)
	}
	if _, err := helper.SignCall("crm_lookup", map[string]any{"customer_id": "C1"}, signer.SignCallOptions{Target: "prod"}); err == nil {
		t.Fatal("a call for another target was signed")
	}
	if _, err := f.owner.SignCall("crm_lookup", map[string]any{}, signer.SignCallOptions{}); err == nil ||
		!strings.Contains(err.Error(), "holds no job card") {
		t.Fatalf("no card: %v", err)
	}
}

func TestJobCallsAReplicaIsAnIdentityThatHoldsItsGrant(t *testing.T) {
	f := newJobFamily(t, jobPrompt, true)
	helper, err := f.agent.Helper([]string{"crm_lookup"}, underCard(f))
	if err != nil {
		t.Fatal(err)
	}
	resource := "job:" + f.cardID
	var replica *signer.AgentIdentity
	var chain []map[string]any
	replica, chain, err = helper.IssueReplica("crm_lookup", guardTarget, resource, signer.ReplicaOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// Under the card the chain is the whole chain, root first: the card, the
	// helper's grant, then the replica grant, as in every other language.
	root, _ := json.Marshal(chain[0])
	card, _ := json.Marshal(f.card)
	if len(chain) != 3 || string(root) != string(card) {
		t.Fatalf("the replica's chain: %d links", len(chain))
	}
	last := chain[2]["credentialSubject"].(map[string]any)["intent"].(map[string]any)
	if last[signer.ReplicaOf] != helper.DID() || last["delegatee"] != replica.DID() {
		t.Fatalf("the replica grant: %v", last)
	}
	request, err := replica.SignCall("crm_lookup", map[string]any{"customer_id": "C1"}, signer.SignCallOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got := decisionCode(f.guard.CheckCall(request, signer.CheckCallOptions{})); got != "allowed" {
		t.Fatalf("the replica's call: %s", got)
	}
	// Under a card a replica may make a helper, never another replica.
	if _, err := replica.Helper([]string{"crm_lookup"}, signer.HelperOptions{}); err != nil {
		t.Fatalf("the replica's helper: %v", err)
	}
	if _, _, err := replica.IssueReplica("crm_lookup", guardTarget, resource, signer.ReplicaOptions{}); err == nil {
		t.Fatal("a replica made another replica")
	}
	// Without a card, a replica signs under its grant with no ParentChain, and
	// hands nothing on.
	parent, err := signer.NewAgentIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	copyOf, _, err := parent.IssueReplica("read", "crm", "customers", signer.ReplicaOptions{})
	if err != nil {
		t.Fatal(err)
	}
	made, err := copyOf.Sign(signer.SignOptions{Intent: map[string]any{"action": "read", "target": "crm", "resource": "customers/7"}})
	if err != nil {
		t.Fatal(err)
	}
	if links, _ := made["credentialSubject"].(map[string]any)["delegationChain"].([]any); len(links) != 1 {
		t.Fatalf("the replica signed outside its grant: %v", made["credentialSubject"])
	}
	other, _ := signer.NewAgentIdentity("")
	if _, err := copyOf.Delegate(signer.DelegateOptions{Action: "read", Target: "crm", Resource: "customers", To: other.DID()}); err == nil {
		t.Fatal("a replica with no card handed its grant on")
	}
	if _, err := copyOf.Helper([]string{"read"}, signer.HelperOptions{}); err == nil {
		t.Fatal("a replica with no card made a helper")
	}
}

func TestJobCallsTheLivePassReachesTheCheck(t *testing.T) {
	vitals := newParty(t)
	f := newJobFamily(t, jobPrompt, true, map[string]any{
		"heartbeat": map[string]any{"vitals": []any{vitals.did}, "quorum": 1},
		"freshness": map[string]any{"tiers": map[string]any{"routine": map[string]any{"requireSession": true}}},
	})
	helper, err := f.agent.Helper([]string{"crm_lookup"}, underCard(f))
	if err != nil {
		t.Fatal(err)
	}
	sign := func(id string) map[string]any {
		request, err := helper.SignCall("crm_lookup", map[string]any{"customer_id": id}, signer.SignCallOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return request
	}
	// Adversarial: no live pass, and one for another agent.
	d := f.guard.CheckCall(sign("C1"), signer.CheckCallOptions{})
	if d.Allowed || d.Reason != signer.GuardReasonNoSession || d.Detail != signer.GuardDetailPassMissing {
		t.Fatalf("no live pass: %+v", d)
	}
	now := time.Now()
	other := livePass(t, vitals, f.agent.DID(), now.Add(-time.Second), 300)
	if d := f.guard.CheckCall(sign("C1"), signer.CheckCallOptions{LivePass: other}); d.Detail != signer.GuardDetailPassOther {
		t.Fatalf("another agent's live pass: %+v", d)
	}
	pass := livePass(t, vitals, helper.DID(), now.Add(-time.Second), 300)
	if got := decisionCode(f.guard.CheckCall(sign("C1"), signer.CheckCallOptions{LivePass: pass})); got != "allowed" {
		t.Fatalf("with its live pass: %s", got)
	}
}

func TestJobCallsTheLeadKeepsTheCardItWasGivenOnce(t *testing.T) {
	f := newJobFamily(t, jobPrompt, true)
	if _, err := f.agent.Helper([]string{"crm_lookup"}, underCard(f)); err != nil {
		t.Fatal(err)
	}
	second, err := f.agent.Helper([]string{"crm_lookup"}, signer.HelperOptions{})
	if err != nil {
		t.Fatalf("a second helper with no card given: %v", err)
	}
	request, err := second.SignCall("crm_lookup", map[string]any{"customer_id": "C1"}, signer.SignCallOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got := decisionCode(f.guard.CheckCall(request, signer.CheckCallOptions{})); got != "allowed" {
		t.Fatalf("the second helper's call: %s", got)
	}
	// SignCall keeps it too.
	g := newJobFamily(t, jobPrompt, true)
	if _, err := g.agent.SignCall("crm_lookup", map[string]any{"customer_id": "C1"}, signer.SignCallOptions{ParentChain: []map[string]any{g.card}}); err != nil {
		t.Fatal(err)
	}
	if _, err := g.agent.SignCall("crm_lookup", map[string]any{"customer_id": "C2"}, signer.SignCallOptions{}); err != nil {
		t.Fatalf("a second call with no card given: %v", err)
	}
	// Adversarial: a plain grant is no job card, so no helper is made under it.
	owner, _ := signer.NewAgentIdentity("")
	agent, _ := signer.NewAgentIdentity("")
	plain, err := owner.Delegate(signer.DelegateOptions{Action: "crm_lookup", Target: guardTarget, Resource: "customers", To: agent.DID()})
	if err != nil {
		t.Fatal(err)
	}
	_, err = agent.Helper([]string{"crm_lookup"}, signer.HelperOptions{ParentChain: plain})
	want := "this agent holds no job card: the first grant of its chain is not one. A helper is made under a job card " +
		"(vouch job, or owner.JobCard(...))"
	if err == nil || err.Error() != want {
		t.Fatalf("a helper under a plain grant: %v", err)
	}
	if _, err := agent.Helper([]string{"crm_lookup"}, signer.HelperOptions{}); err == nil {
		t.Fatal("a refused helper left the plain grant kept")
	}
}

func TestJobCallsTheAmountTheToolSpendsIsChecked(t *testing.T) {
	f := newJobFamily(t, jobPrompt, true)
	helper, err := f.agent.Helper([]string{"crm_lookup"}, underCard(f))
	if err != nil {
		t.Fatal(err)
	}
	request, err := helper.SignCall("crm_lookup", map[string]any{"customer_id": "C1"}, signer.SignCallOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// Adversarial: the call states no amount, and the tool says it spends 10.
	spent := 10.0
	if d := f.guard.CheckCall(request, signer.CheckCallOptions{Amount: &spent}); d.Allowed {
		t.Fatal("a call that states no amount ran with a spend of 10")
	}
}

func TestJobCallsOneHelperRepeatingARefusalIsCountedAndEveryOtherHelperStillShows(t *testing.T) {
	f := newJobFamily(t, jobPrompt, true)
	doc := map[string]any{
		"target": guardTarget, "rules": allowAll, "checks": map[string]any{"revocation": false}, "audit": false,
		"trust": map[string]any{"roots": []any{f.owner.DID()}},
	}
	guard, err := loadPolicy(t, doc).Guard(signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)), signer.WithGuardJobStore(f.store))
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	signer.GuardDenyLines(guard, func(line string) { lines = append(lines, line) })
	var said strings.Builder
	log.SetOutput(&said)
	defer log.SetOutput(os.Stderr)
	helpers := make([]*signer.AgentIdentity, 20)
	for i := range helpers {
		if helpers[i], err = f.agent.Helper([]string{"crm_lookup"}, underCard(f)); err != nil {
			t.Fatal(err)
		}
	}
	try := func(h *signer.AgentIdentity, customer string) bool {
		request, err := h.SignCall("crm_lookup", map[string]any{"customer_id": customer}, signer.SignCallOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return guard.CheckCall(request, signer.CheckCallOptions{}).Allowed
	}
	// Twenty helpers made in memory say nothing each.
	if strings.Contains(said.String(), "minted identity") {
		t.Fatalf("a line per helper: %s", said.String())
	}
	// The card allows two customers.
	if !try(helpers[0], "C0") || !try(helpers[1], "C1") {
		t.Fatal("the first two customers are allowed")
	}
	// One helper asks for a third customer eight times: five lines in full,
	// then counted.
	for range 8 {
		if try(helpers[2], "C2") {
			t.Fatal("a third customer is refused")
		}
	}
	if len(lines) != 5 {
		t.Fatalf("lines %d: %q", len(lines), lines)
	}
	// Adversarial: every other helper's refusal is its own, said in full,
	// even after the first used up its five lines.
	for i, h := range helpers[3:] {
		try(h, fmt.Sprintf("C%d", i+3))
	}
	if len(lines) != 5+17 {
		t.Fatalf("lines %d: %q", len(lines), lines)
	}
	for _, line := range lines {
		if !strings.HasPrefix(line, "DENY   ") {
			t.Fatalf("line: %q", line)
		}
	}
	// Close says the count not said yet, with who was refused.
	head := strings.Fields(lines[0])[1]
	lines = nil
	guard.Close()
	if len(lines) != 1 || !strings.HasPrefix(lines[0], "DENY x3  "+head+"  ") {
		t.Fatalf("the count line: %q", lines)
	}
	guard.Close()
	if len(lines) != 1 {
		t.Fatalf("a count is said once: %q", lines)
	}
	// A log function of your own gets every line.
	var own []string
	mine, err := loadPolicy(t, doc).Guard(signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)), signer.WithGuardJobStore(f.store),
		signer.WithGuardLog(func(line string, _ signer.GuardDecision) { own = append(own, line) }))
	if err != nil {
		t.Fatal(err)
	}
	for i, h := range helpers {
		request, err := h.SignCall("crm_lookup", map[string]any{"customer_id": fmt.Sprintf("D%d", i)}, signer.SignCallOptions{})
		if err != nil {
			t.Fatal(err)
		}
		mine.CheckCall(request, signer.CheckCallOptions{})
	}
	if len(own) != 20 {
		t.Fatalf("your own log got %d lines", len(own))
	}
}

// proofCount is how many proofs a signed grant or credential carries.
func proofCount(t *testing.T, document any) int {
	t.Helper()
	text, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	var read struct {
		Proof any `json:"proof"`
	}
	if err := json.Unmarshal(text, &read); err != nil {
		t.Fatal(err)
	}
	switch proof := read.Proof.(type) {
	case []any:
		return len(proof)
	case map[string]any:
		return 1
	}
	return 0
}

func TestJobCallsHelperAndSignCallSignWithEd25519AloneUnlessToldOtherwise(t *testing.T) {
	signer.RealPQDefaults(t)
	for _, c := range []struct {
		name   string
		choice *bool
		proofs int
	}{{"default", nil, 1}, {"on", signer.Bool(true), 2}, {"off", signer.Bool(false), 1}} {
		f := newJobFamily(t, jobPrompt, true)
		options := underCard(f)
		options.PostQuantum = c.choice
		helper, err := f.agent.Helper([]string{"crm_lookup"}, options)
		if err != nil {
			t.Fatal(err)
		}
		request, err := helper.SignCall("crm_lookup", map[string]any{"customer_id": "C1"},
			signer.SignCallOptions{PostQuantum: c.choice})
		if err != nil {
			t.Fatal(err)
		}
		credential := request["credential"].(map[string]any)
		if got := proofCount(t, credential); got != c.proofs {
			t.Fatalf("%s: the call carries %d proofs, want %d", c.name, got, c.proofs)
		}
		links := credential["credentialSubject"].(map[string]any)["delegationChain"].([]any)
		if got := proofCount(t, links[len(links)-1].(map[string]any)["parentCredential"]); got != c.proofs {
			t.Fatalf("%s: the helper's grant carries %d proofs, want %d", c.name, got, c.proofs)
		}
	}
}

// TestJobCallsHelpersWorkUnderTheDefaultPolicyAndNothingElseIsEased: under
// the default policy, with only the owner pinned with both keys, a helper's
// call under the owner's card runs. An Ed25519-only call under no card, from
// a trusted did:key root with no ML-DSA pin, is refused, and the log says how
// to pin it. The helper's call is refused when the guard does not pin the
// owner.
func TestJobCallsHelpersWorkUnderTheDefaultPolicyAndNothingElseIsEased(t *testing.T) {
	signer.RealPQDefaults(t)
	f := newJobFamily(t, jobPrompt, true)
	pin := func(agent *signer.AgentIdentity) map[string]any {
		ed, err := agent.Signer().PublicKeyMultikey()
		if err != nil {
			t.Fatal(err)
		}
		ml, err := agent.Signer().PublicKeyMLDSAMultikey()
		if err != nil {
			t.Fatal(err)
		}
		return map[string]any{"ed25519": ed, "mldsa": ml}
	}
	// A root of its own, with both keys, that signs under no card.
	root, err := signer.NewAgentIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	guardWith := func(keys map[string]any) *signer.Guard {
		doc := map[string]any{
			"target": guardTarget, "rules": allowAll, "checks": map[string]any{"revocation": false}, "audit": false,
			"trust": map[string]any{"roots": []any{f.owner.DID(), root.DID()}, "keys": keys},
		}
		guard, err := loadPolicy(t, doc).Guard(
			signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)),
			signer.WithGuardClock(time.Now),
			signer.WithGuardLog(func(line string, _ signer.GuardDecision) { lines = append(lines, line) }),
			signer.WithGuardJobStore(f.store),
		)
		if err != nil {
			t.Fatal(err)
		}
		return guard
	}
	guard := guardWith(map[string]any{f.owner.DID(): pin(f.owner)})
	helper, err := f.agent.Helper([]string{"crm_lookup"}, underCard(f))
	if err != nil {
		t.Fatal(err)
	}
	request, err := helper.SignCall("crm_lookup", map[string]any{"customer_id": "C1"}, signer.SignCallOptions{})
	if err != nil {
		t.Fatal(err)
	}
	const alone = "the call under the job card is signed with Ed25519 alone"
	d := guard.CheckCall(request, signer.CheckCallOptions{})
	if !d.Allowed || d.Note != alone {
		t.Fatalf("the helper's call under the default policy: %+v", d)
	}
	if last := lines[len(lines)-1]; !strings.HasSuffix(last, " ["+alone+"]") {
		t.Fatalf("the log line: %s", last)
	}
	// An Ed25519-only call under no card, from a trusted did:key root with no
	// ML-DSA pin: refused, and the log says how to pin its key.
	plain, err := root.Sign(signer.SignOptions{
		Intent:      map[string]any{"action": "crm_lookup", "target": guardTarget, "resource": "db:customers"},
		PostQuantum: signer.Bool(false),
	})
	if err != nil {
		t.Fatal(err)
	}
	d = guard.Check(plain, call("crm_lookup", "db:customers"))
	lead := root.DID()
	pinNote := "post-quantum checks are on, and the policy pins no ML-DSA key for " + lead +
		": a did:key names only its Ed25519 key. Pin its ML-DSA key in trust.keys: \"" + lead +
		"\": {\"ed25519\": \"" + strings.TrimPrefix(lead, "did:key:") +
		"\", \"mldsa\": \"<what vouch whoami --mldsa-key prints on the signer's computer>\"}"
	if d.Allowed || d.Reason != signer.GuardReasonDidNotVerify || d.Note != pinNote {
		t.Fatalf("an Ed25519-only call under no card: %+v", d)
	}
	if last := lines[len(lines)-1]; !strings.HasSuffix(last, " ["+pinNote+"]") {
		t.Fatalf("the log line: %s", last)
	}
	// Signed with both keys and the root pinned, the same call runs: the rule
	// above is what refused it.
	dual, err := root.Sign(signer.SignOptions{
		Intent: map[string]any{"action": "crm_lookup", "target": guardTarget, "resource": "db:customers"},
	})
	if err != nil {
		t.Fatal(err)
	}
	both := guardWith(map[string]any{f.owner.DID(): pin(f.owner), lead: pin(root)})
	if d := both.Check(dual, call("crm_lookup", "db:customers")); !d.Allowed {
		t.Fatalf("a call with both proofs from a pinned root: %+v", d)
	}
	// The same helper's call, when the guard does not pin the owner.
	again, err := helper.SignCall("crm_lookup", map[string]any{"customer_id": "C2"}, signer.SignCallOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if d := guardWith(map[string]any{}).CheckCall(again, signer.CheckCallOptions{}); d.Allowed {
		t.Fatalf("a helper's call when the guard does not pin the owner: %+v", d)
	}
}

// TestJobCallsALeadsTwoSignaturesUnderAPinnedOwnersCard: a guard that pins only
// the owner checks the lead's Ed25519 proof and says so. With the lead's
// ML-DSA key pinned, both proofs are needed.
func TestJobCallsALeadsTwoSignaturesUnderAPinnedOwnersCard(t *testing.T) {
	signer.RealPQDefaults(t)
	f := newJobFamily(t, jobPrompt, true)
	pin := func(agent *signer.AgentIdentity) map[string]any {
		ed, err := agent.Signer().PublicKeyMultikey()
		if err != nil {
			t.Fatal(err)
		}
		ml, err := agent.Signer().PublicKeyMLDSAMultikey()
		if err != nil {
			t.Fatal(err)
		}
		return map[string]any{"ed25519": ed, "mldsa": ml}
	}
	guardWith := func(keys map[string]any) *signer.Guard {
		guard, err := loadPolicy(t, map[string]any{
			"target": guardTarget, "rules": allowAll, "checks": map[string]any{"revocation": false}, "audit": false,
			"trust": map[string]any{"roots": []any{f.owner.DID()}, "keys": keys},
		}).Guard(
			signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)),
			signer.WithGuardClock(time.Now),
			signer.WithGuardJobStore(f.store),
		)
		if err != nil {
			t.Fatal(err)
		}
		return guard
	}
	made := func(id string) map[string]any {
		request, err := f.agent.SignCall("crm_lookup", map[string]any{"customer_id": id},
			signer.SignCallOptions{ParentChain: []map[string]any{f.card}, PostQuantum: signer.Bool(true)})
		if err != nil {
			t.Fatal(err)
		}
		return request
	}
	check := func(g *signer.Guard, request map[string]any) signer.GuardDecision {
		return g.CheckCall(request, signer.CheckCallOptions{})
	}
	lead := f.agent.DID()
	owner := map[string]any{f.owner.DID(): pin(f.owner)}
	d := check(guardWith(owner), made("C1"))
	if !d.Allowed || len(d.OneSignature) != 1 || d.OneSignature[0] != lead ||
		d.Note != "only the Ed25519 signature was checked for "+lead {
		t.Fatalf("only the owner pinned: %+v", d)
	}
	for _, keys := range []map[string]any{{}, {f.owner.DID(): map[string]any{"ed25519": pin(f.owner)["ed25519"]}}} {
		if d := check(guardWith(keys), made("C2")); d.Allowed {
			t.Fatalf("the owner's ML-DSA key is not pinned: %+v", d)
		}
	}
	guard := guardWith(map[string]any{f.owner.DID(): pin(f.owner), lead: pin(f.agent)})
	one, two := made("C3"), made("C4")
	credential := one["credential"].(map[string]any)
	proofs := credential["proof"].([]any)
	other := two["credential"].(map[string]any)["proof"].([]any)[1]
	for name, proof := range map[string]any{"stripped": proofs[0], "swapped": []any{proofs[0], other}} {
		changed, bad := maps.Clone(one), maps.Clone(credential)
		bad["proof"] = proof
		changed["credential"] = bad
		if d := check(guard, changed); d.Allowed {
			t.Fatalf("%s, with the lead's key pinned: %+v", name, d)
		}
	}
	if d := check(guard, one); !d.Allowed || d.Note != "" || d.OneSignature != nil {
		t.Fatalf("both proofs, with the lead's key pinned: %+v", d)
	}
	wrong := guardWith(map[string]any{f.owner.DID(): pin(f.owner),
		lead: map[string]any{"ed25519": pin(f.agent)["ed25519"], "mldsa": pin(f.owner)["mldsa"]}})
	if d := check(wrong, two); d.Allowed {
		t.Fatalf("a proof made with another key than the pin: %+v", d)
	}
}
