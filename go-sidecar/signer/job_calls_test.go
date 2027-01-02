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

func TestJobCallsHelperAndSignCallSignWithBothKeysUnlessToldOtherwise(t *testing.T) {
	signer.RealPQDefaults(t)
	for _, c := range []struct {
		name   string
		choice *bool
		proofs int
	}{{"default", nil, 2}, {"on", signer.Bool(true), 2}, {"off", signer.Bool(false), 1}} {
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

// TestJobCallsTheDefaultPolicyAsksForBothSignatures: under the default policy,
// with only the owner pinned, the calls of the agent the card is for, its
// helper and a helper's helper run with both signatures. A call or a grant
// with one is refused, and the log says what to do.
func TestJobCallsTheDefaultPolicyAsksForBothSignatures(t *testing.T) {
	signer.RealPQDefaults(t)
	f := newJobFamily(t, "Look up 20 customers", true)
	ed, err := f.owner.Signer().PublicKeyMultikey()
	if err != nil {
		t.Fatal(err)
	}
	ml, err := f.owner.Signer().PublicKeyMLDSAMultikey()
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	guardWith := func(keys, credential map[string]any) *signer.Guard {
		t.Helper()
		guard, err := loadPolicy(t, map[string]any{
			"target": guardTarget, "rules": allowAll, "checks": map[string]any{"revocation": false}, "audit": false,
			"trust": map[string]any{"roots": []any{f.owner.DID()}, "keys": keys}, "credential": credential,
		}).Guard(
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
	pinned := map[string]any{f.owner.DID(): map[string]any{"ed25519": ed, "mldsa": ml}}
	guard := guardWith(pinned, map[string]any{})
	helper := func(from *signer.AgentIdentity, options signer.HelperOptions) *signer.AgentIdentity {
		t.Helper()
		made, err := from.Helper([]string{"crm_lookup"}, options)
		if err != nil {
			t.Fatal(err)
		}
		return made
	}
	signed := func(agent *signer.AgentIdentity, choice *bool) map[string]any {
		t.Helper()
		request, err := agent.SignCall("crm_lookup", map[string]any{"customer_id": "C1"},
			signer.SignCallOptions{PostQuantum: choice})
		if err != nil {
			t.Fatal(err)
		}
		return request
	}
	check := func(guard *signer.Guard, agent *signer.AgentIdentity, choice *bool) signer.GuardDecision {
		t.Helper()
		return guard.CheckCall(signed(agent, choice), signer.CheckCallOptions{})
	}
	first := helper(f.agent, underCard(f))
	for _, agent := range []*signer.AgentIdentity{f.agent, first, helper(first, signer.HelperOptions{})} {
		if d := check(guard, agent, nil); !d.Allowed || d.Note != "" {
			t.Fatalf("a call with both signatures: %+v", d)
		}
	}
	oneSignature := func(what string) string {
		return "this policy asks for two signatures, Ed25519 and ML-DSA, and " + what + " has Ed25519 alone. Make the " +
			"grant and sign the call with Vouch Protocol 5.1.0 or later, which signs with both. To take one signature " +
			"instead, set credential.requirePostQuantum to false in this policy"
	}
	refused := func(d signer.GuardDecision, note string) {
		t.Helper()
		if d.Allowed || d.Reason != signer.GuardReasonDidNotVerify || d.Note != note {
			t.Fatalf("want a refusal that says %q: %+v", note, d)
		}
		if last := lines[len(lines)-1]; !strings.Contains(last, " ["+note+"]") {
			t.Fatalf("the log line: %s", last)
		}
	}
	// One signature on the call, though the grant names the key.
	refused(check(guard, first, signer.Bool(false)), oneSignature("the call"))
	// One signature on the helper's grant, which then names no key.
	options := underCard(f)
	options.PostQuantum = signer.Bool(false)
	old := helper(f.agent, options)
	refused(check(guard, old, nil), oneSignature("a grant in its chain"))
	refused(check(guard, old, signer.Bool(false)), oneSignature("the call"))
	// The call's second signature taken away on the way.
	cut := signed(first, nil)
	credential := cut["credential"].(map[string]any)
	credential["proof"] = credential["proof"].([]any)[0]
	refused(guard.CheckCall(cut, signer.CheckCallOptions{}), oneSignature("the call"))
	// The owner is not pinned here.
	if d := check(guardWith(map[string]any{}, map[string]any{}), first, nil); d.Allowed {
		t.Fatalf("an owner that is not pinned: %+v", d)
	}
	// The card names the lead's ML-DSA key, so its proof is asked for even by an
	// owner who takes one signature.
	if d := check(guardWith(pinned, map[string]any{"requirePostQuantum": false}), old, signer.Bool(false)); d.Allowed {
		t.Fatalf("one signature under a card that names the key: %+v", d)
	}
}

// A card for a DID alone names no key: even under a pinned owner's card the
// call is refused, and the log says which key is missing.
func TestJobCallsACardForADIDAloneIsRefusedAndSaysWhichKey(t *testing.T) {
	signer.RealPQDefaults(t)
	f := newJobFamily(t, jobPrompt, true)
	lead, err := signer.NewAgentIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	card, err := f.owner.JobCard(jobPrompt, signer.JobCardOptions{
		To: lead.DID(), Tools: jobTools, Target: guardTarget, Store: f.store,
		Approve: func(string, map[string]any) bool { return true },
	})
	if err != nil {
		t.Fatal(err)
	}
	ed, _ := f.owner.Signer().PublicKeyMultikey()
	ml, _ := f.owner.Signer().PublicKeyMLDSAMultikey()
	guardWith := func(credential map[string]any) *signer.Guard {
		t.Helper()
		guard, err := loadPolicy(t, map[string]any{
			"target": guardTarget, "rules": allowAll, "checks": map[string]any{"revocation": false}, "audit": false,
			"trust": map[string]any{"roots": []any{f.owner.DID()},
				"keys": map[string]any{f.owner.DID(): map[string]any{"ed25519": ed, "mldsa": ml}}},
			"credential": credential,
		}).Guard(signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)), signer.WithGuardClock(time.Now),
			signer.WithGuardLog(nil), signer.WithGuardJobStore(f.store))
		if err != nil {
			t.Fatal(err)
		}
		return guard
	}
	guard := guardWith(map[string]any{})
	helper, err := lead.Helper([]string{"crm_lookup"}, signer.HelperOptions{ParentChain: []map[string]any{card}})
	if err != nil {
		t.Fatal(err)
	}
	for _, agent := range []*signer.AgentIdentity{lead, helper} {
		request, err := agent.SignCall("crm_lookup", map[string]any{"customer_id": "C1"}, signer.SignCallOptions{})
		if err != nil {
			t.Fatal(err)
		}
		d := guard.CheckCall(request, signer.CheckCallOptions{})
		// The card names no key of the lead, so the lead's ML-DSA proof cannot
		// be checked: refused, with the way out, for the helper below it too.
		want := "a grant does not name the ML-DSA key of " + lead.DID()
		if d.Allowed || !strings.HasPrefix(d.Note, want) {
			t.Fatalf("a card that names no key: %+v", d)
		}
	}
	one := signer.Bool(false)
	single, err := helper.SignCall("crm_lookup", map[string]any{"customer_id": "C1"}, signer.SignCallOptions{PostQuantum: one})
	if err != nil {
		t.Fatal(err)
	}
	if d := guard.CheckCall(single, signer.CheckCallOptions{}); d.Allowed {
		t.Fatalf("one signature from a helper whose key the lead names: %+v", d)
	}
	old, err := lead.Helper([]string{"crm_lookup"}, signer.HelperOptions{PostQuantum: one})
	if err != nil {
		t.Fatal(err)
	}
	request, err := old.SignCall("crm_lookup", map[string]any{"customer_id": "C1"}, signer.SignCallOptions{PostQuantum: one})
	if err != nil {
		t.Fatal(err)
	}
	d := guardWith(map[string]any{"requirePostQuantum": false}).CheckCall(request, signer.CheckCallOptions{})
	if !d.Allowed || d.Note != "the call under the job card is signed with Ed25519 alone" {
		t.Fatalf("one signature by choice: %+v", d)
	}
}

// TestJobCallsALeadsTwoSignaturesUnderAPinnedOwnersCard: under a card for a DID
// alone, a guard that pins only the owner refuses the lead's call. With the
// lead's ML-DSA key pinned, both proofs are needed and checked.
func TestJobCallsALeadsTwoSignaturesUnderAPinnedOwnersCard(t *testing.T) {
	signer.RealPQDefaults(t)
	f := newJobFamily(t, jobPrompt, true)
	// A card for the lead's DID alone, which names no key of the lead.
	card, err := f.owner.JobCard(jobPrompt, signer.JobCardOptions{
		To: f.agent.DID(), Tools: jobTools, Target: guardTarget, Store: f.store,
		Approve: func(string, map[string]any) bool { return true },
	})
	if err != nil {
		t.Fatal(err)
	}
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
			signer.SignCallOptions{ParentChain: []map[string]any{card}, PostQuantum: signer.Bool(true)})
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
	// The card names no key of the lead, so with only the owner pinned the
	// lead's ML-DSA proof has no key to be checked with: refused, and the log
	// says which key is missing.
	if d.Allowed || !strings.HasPrefix(d.Note, "a grant does not name the ML-DSA key of "+lead) {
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
	if d := check(guard, one); !d.Allowed || d.Note != "" {
		t.Fatalf("both proofs, with the lead's key pinned: %+v", d)
	}
	wrong := guardWith(map[string]any{f.owner.DID(): pin(f.owner),
		lead: map[string]any{"ed25519": pin(f.agent)["ed25519"], "mldsa": pin(f.owner)["mldsa"]}})
	if d := check(wrong, two); d.Allowed {
		t.Fatalf("a proof made with another key than the pin: %+v", d)
	}
}
