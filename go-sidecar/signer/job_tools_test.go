package signer_test

// Wrapped tools and MCP calls under a job card: SignTools, AgentIdentity.Call,
// and what a guard with its default settings says to them. Mirrors
// tests/test_job_card_wrappers.py.

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// newToolJob is a job whose guard has the default settings and pins the owner
// alone, with the owner's two keys.
func newToolJob(t *testing.T) jobFamily {
	t.Helper()
	signer.RealPQDefaults(t)
	t.Setenv("VOUCH_GRANT", "")
	os.Unsetenv("VOUCH_GRANT")
	f := newJobFamily(t, jobPrompt, true)
	f.guard = f.defaultGuard(t, f.store)
	return f
}

// defaultGuard is one more guard for the same card, counting in store.
func (f jobFamily) defaultGuard(t *testing.T, store signer.JobStore) *signer.Guard {
	t.Helper()
	return f.guardWith(t, store, signer.NewMemoryReplayStore(0))
}

func (f jobFamily) guardWith(t *testing.T, store signer.JobStore, used signer.ReplayStore) *signer.Guard {
	t.Helper()
	ed, err := f.owner.Signer().PublicKeyMultikey()
	if err != nil {
		t.Fatal(err)
	}
	ml, err := f.owner.Signer().PublicKeyMLDSAMultikey()
	if err != nil {
		t.Fatal(err)
	}
	doc := map[string]any{
		"target": guardTarget, "rules": allowAll, "checks": map[string]any{"revocation": false}, "audit": false,
		"trust": map[string]any{"roots": []any{f.owner.DID()}, "keys": map[string]any{
			f.owner.DID(): map[string]any{"ed25519": ed, "mldsa": ml},
		}},
	}
	guard, err := loadPolicy(t, doc).Guard(
		signer.WithGuardReplayStore(used), signer.WithGuardLog(nil), signer.WithGuardJobStore(store))
	if err != nil {
		t.Fatal(err)
	}
	return guard
}

func (f jobFamily) helper(t *testing.T, actions ...string) *signer.AgentIdentity {
	t.Helper()
	helper, err := f.agent.Helper(actions, underCard(f))
	if err != nil {
		t.Fatal(err)
	}
	return helper
}

// runTool runs one wrapped tool: the credential it was given, or why it did
// not run.
func runTool(t *testing.T, agent *signer.AgentIdentity, options signer.SignToolsOptions, name string, arguments map[string]any) (map[string]any, error) {
	t.Helper()
	var given map[string]any
	tools, err := signer.SignTools(agent, map[string]signer.ToolFunc{
		name: func(_ context.Context, _ map[string]any, credential map[string]any) (any, error) {
			given = credential
			return nil, nil
		},
	}, options)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tools[name](context.Background(), arguments)
	if (given == nil) != (err != nil) {
		t.Fatalf("the tool ran and refused, or did neither: %v", err)
	}
	return given, err
}

func mustRun(t *testing.T, agent *signer.AgentIdentity, options signer.SignToolsOptions, name string, arguments map[string]any) map[string]any {
	t.Helper()
	credential, err := runTool(t, agent, options, name, arguments)
	if err != nil {
		t.Fatal(err)
	}
	return credential
}

func (f jobFamily) decide(name string, arguments, credential map[string]any) signer.GuardDecision {
	return f.guard.CheckCall(map[string]any{"action": name, "arguments": arguments, "credential": credential}, signer.CheckCallOptions{})
}

func intentOf(credential map[string]any) map[string]any {
	return credential["credentialSubject"].(map[string]any)["intent"].(map[string]any)
}

func customer(id string) map[string]any { return map[string]any{"customer_id": id} }

func TestJobToolsALeadAndItsHelpersShareOneLimit(t *testing.T) {
	f := newToolJob(t)
	lead := mustRun(t, f.agent, signer.SignToolsOptions{ParentChain: []map[string]any{f.card}}, "crm_lookup", customer("C1"))
	want, _ := signer.JobCallResource(f.cardID, customer("C1"))
	if got := intentOf(lead); got["target"] != guardTarget || got["resource"] != want || proofCount(t, lead) != 1 {
		t.Fatalf("the lead's call: %v, %d proofs", got, proofCount(t, lead))
	}
	if d := f.decide("crm_lookup", customer("C1"), lead); !d.Allowed {
		t.Fatalf("the lead's call: %+v", d)
	}
	// A template says nothing under a card: the call signs its own arguments.
	helper := mustRun(t, f.helper(t, "crm_lookup"), signer.SignToolsOptions{Resource: "customers/{customer_id}"}, "crm_lookup", customer("C2"))
	if d := f.decide("crm_lookup", customer("C2"), helper); !d.Allowed {
		t.Fatalf("the helper's call: %+v", d)
	}
	over := mustRun(t, f.helper(t, "crm_lookup"), signer.SignToolsOptions{}, "crm_lookup", customer("C3"))
	if d := f.decide("crm_lookup", customer("C3"), over); d.Allowed || d.Code != "job_full" {
		t.Fatalf("the third customer: %+v", d)
	}
}

func TestJobToolsACallOutsideTheCardOrTheGrantDoesNotRun(t *testing.T) {
	f := newToolJob(t)
	helper := f.helper(t, "crm_lookup")
	under := signer.SignToolsOptions{ParentChain: []map[string]any{f.card}}
	mail := map[string]any{"to": "asha@acme.com"}
	for _, c := range []struct {
		what      string
		agent     *signer.AgentIdentity
		options   signer.SignToolsOptions
		name      string
		arguments map[string]any
		why       string
	}{
		{"not on the card", f.agent, under, "wire_money", nil, "outside the job card"},
		{"another address", f.agent, under, "send_email", map[string]any{"to": "eve@evil.com"}, "outside the job card"},
		{"not in the helper's grant", helper, signer.SignToolsOptions{}, "send_email", mail, "it cannot be signed under the grant"},
		// Adversarial: the lead's own, wider grant is for the lead alone.
		{"the lead's grant", helper, under, "send_email", mail, "it cannot be signed under the grant"},
		{"another target", helper, signer.SignToolsOptions{Target: "prod"}, "crm_lookup", customer("C1"), "it cannot be signed under the grant"},
	} {
		if _, err := runTool(t, c.agent, c.options, c.name, c.arguments); err == nil || !strings.Contains(err.Error(), c.why) {
			t.Errorf("%s: %v", c.what, err)
		}
	}
}

func TestJobToolsAChangedArgumentIsRefused(t *testing.T) {
	f := newToolJob(t)
	call := mustRun(t, f.helper(t, "crm_lookup"), signer.SignToolsOptions{}, "crm_lookup", customer("C1"))
	if d := f.decide("crm_lookup", customer("C9"), call); d.Allowed || d.Detail != signer.GuardDetailResource {
		t.Fatalf("changed arguments: %+v", d)
	}
}

func TestJobToolsBothSignaturesWhenAskedForAndWithNoCard(t *testing.T) {
	f := newToolJob(t)
	both := mustRun(t, f.helper(t, "crm_lookup"), signer.SignToolsOptions{PostQuantum: signer.Bool(true)}, "crm_lookup", customer("C1"))
	if proofCount(t, both) != 2 {
		t.Fatal("asked for both, and one was made")
	}
	ordinary := mustRun(t, f.owner, signer.SignToolsOptions{}, "crm_lookup", map[string]any{"id": "r/1"})
	if got := intentOf(ordinary); proofCount(t, ordinary) != 2 || got["target"] != "agent:tool-call" || got["resource"] != "r/1" {
		t.Fatalf("an agent with no card: %v", got)
	}
}

func TestJobToolsTheGrantHeldComesBeforeTheOneVouchGrantNames(t *testing.T) {
	f := newToolJob(t)
	helper := f.helper(t, "crm_lookup")
	other, err := f.owner.Delegate(signer.DelegateOptions{Action: "crm_lookup", Target: "elsewhere", Resource: "db", To: helper.DID()})
	if err != nil {
		t.Fatal(err)
	}
	text, _ := json.Marshal(other)
	file := filepath.Join(t.TempDir(), "grant.json")
	if err := os.WriteFile(file, text, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VOUCH_GRANT", file)
	held := mustRun(t, helper, signer.SignToolsOptions{}, "crm_lookup", customer("C1"))
	if d := f.decide("crm_lookup", customer("C1"), held); !d.Allowed {
		t.Fatalf("under the grant it holds: %+v", d)
	}
	given := mustRun(t, helper, signer.SignToolsOptions{ParentChain: other, Resource: "db/{customer_id}"}, "crm_lookup", customer("C1"))
	if got := intentOf(given); got["resource"] != "db/C1" || proofCount(t, given) != 2 {
		t.Fatalf("under the grant given: %v", got)
	}
}

func TestJobToolsTheGuardGivenCountsEachCallHere(t *testing.T) {
	f := newToolJob(t)
	here := signer.SignToolsOptions{Guard: f.guard}
	first, second := f.helper(t, "crm_lookup"), f.helper(t, "crm_lookup")
	mustRun(t, first, here, "crm_lookup", customer("C1"))
	mustRun(t, second, here, "crm_lookup", customer("C2"))
	if _, err := runTool(t, first, here, "crm_lookup", customer("C3")); err == nil || !strings.Contains(err.Error(), "the guard refused it: job limit reached") {
		t.Fatalf("the third customer: %v", err)
	}
	if _, err := runTool(t, f.owner, here, "crm_lookup", customer("C4")); err == nil || !strings.Contains(err.Error(), "this call is under none") {
		t.Fatalf("no card: %v", err)
	}
}

func TestJobToolsAHelpersMcpCallIsSignedUnderItsCard(t *testing.T) {
	f := newToolJob(t)
	helper := f.helper(t, "crm_lookup")
	schema := map[string]any{"type": "object", "properties": map[string]any{
		"customer_id": map[string]any{"type": "string"}, "fields": map[string]any{"type": "string", "default": "all"},
	}}
	var codes []string
	var last map[string]any
	session := func(name string) *signer.McpSession {
		return &signer.McpSession{
			ListTools: func(context.Context, string) (json.RawMessage, error) {
				return json.Marshal(map[string]any{"tools": []any{map[string]any{
					"name": name, "inputSchema": schema,
					"_meta": map[string]any{"com.vouch-protocol/intent": map[string]any{"resource": "customers/{customer_id}"}},
				}}})
			},
			CallTool: func(_ context.Context, r signer.ToolRequest) (json.RawMessage, error) {
				var meta map[string]map[string]any
				if err := json.Unmarshal(r.Meta, &meta); err != nil {
					t.Fatal(err)
				}
				last = meta["com.vouch-protocol/credential"]
				params := map[string]any{"name": r.Name, "arguments": r.Arguments, "_meta": meta}
				d := f.guard.CheckToolCall(params, signer.ToolCallOptions{Resource: "customers/{customer_id}", InputSchema: schema})
				codes = append(codes, decisionCode(d.GuardDecision))
				return json.RawMessage(`{}`), nil
			},
		}
	}
	// The target comes from the card, so nobody has to say it.
	for _, id := range []string{"C1", "C2", "C3"} {
		if _, err := helper.Call(context.Background(), session("crm_lookup"), "crm_lookup", customer(id)); err != nil {
			t.Fatal(err)
		}
	}
	if got := strings.Join(codes, " "); got != "allowed allowed job_full" || proofCount(t, last) != 1 {
		t.Fatalf("the server said %s", got)
	}
	if _, err := helper.Call(context.Background(), session("crm_lookup"), "crm_lookup", customer("C1"), signer.CallOptions{PostQuantum: signer.Bool(true)}); err != nil || proofCount(t, last) != 2 {
		t.Fatalf("both signatures: %v", err)
	}
	codes = nil
	if _, err := helper.Call(context.Background(), session("send_email"), "send_email", customer("C1")); err == nil || codes != nil || !strings.Contains(err.Error(), "was not sent") {
		t.Fatalf("a tool outside the helper's grant: %v", err)
	}
}

func TestJobToolsAnOpenAICallUnderACardIsCounted(t *testing.T) {
	f := newToolJob(t)
	helper := f.helper(t, "crm_lookup")
	var codes []string
	for _, id := range []string{"C1", "C2", "C3"} {
		text, _ := json.Marshal(customer(id))
		asked := map[string]any{"function": map[string]any{"name": "crm_lookup", "arguments": string(text)}}
		d := f.guard.CheckOpenAIToolCall(asked, mustRun(t, helper, signer.SignToolsOptions{}, "crm_lookup", customer(id)), signer.OpenAIToolCallOptions{})
		codes = append(codes, decisionCode(d.GuardDecision))
	}
	if got := strings.Join(codes, " "); got != "allowed allowed job_full" {
		t.Fatalf("the guard said %s", got)
	}
	// Adversarial: the model's arguments are not the ones that were signed.
	call := mustRun(t, helper, signer.SignToolsOptions{}, "crm_lookup", customer("C1"))
	asked := map[string]any{"function": map[string]any{"name": "crm_lookup", "arguments": `{"customer_id":"C9"}`}}
	if d := f.guard.CheckOpenAIToolCall(asked, call, signer.OpenAIToolCallOptions{}); d.Allowed || d.Detail != signer.GuardDetailResource {
		t.Fatalf("changed arguments: %+v", d)
	}
}

func TestJobToolsAToolWrappedTwiceKeepsEachSignerAndGrant(t *testing.T) {
	f := newToolJob(t)
	tools := map[string]signer.ToolFunc{
		"crm_lookup": func(_ context.Context, _ map[string]any, credential map[string]any) (any, error) {
			return credential, nil
		},
	}
	under := signer.SignToolsOptions{ParentChain: []map[string]any{f.card}}
	first, err := signer.SignTools(f.agent, tools, under)
	if err != nil {
		t.Fatal(err)
	}
	other, err := f.owner.Delegate(signer.DelegateOptions{Action: "crm_lookup", Target: "elsewhere", Resource: "db", To: f.agent.DID()})
	if err != nil {
		t.Fatal(err)
	}
	under.ParentChain[0] = other[0]
	second, err := signer.SignTools(f.owner, tools, signer.SignToolsOptions{})
	if err != nil {
		t.Fatal(err)
	}
	run := func(tools map[string]signer.SignedToolFunc) map[string]any {
		credential, err := tools["crm_lookup"](context.Background(), customer("C1"))
		if err != nil {
			t.Fatal(err)
		}
		return credential.(map[string]any)
	}
	if got := run(second); got["issuer"] != f.owner.DID() {
		t.Fatalf("the second wrapper signs as %v", got["issuer"])
	}
	call := run(first)
	if d := f.decide("crm_lookup", customer("C1"), call); call["issuer"] != f.agent.DID() || !d.Allowed {
		t.Fatalf("the first wrapper: %v, %+v", call["issuer"], d)
	}
}

func TestJobToolsTheToolRunsWithEveryArgumentThatWasSigned(t *testing.T) {
	f := newToolJob(t)
	helper := f.helper(t, "crm_lookup")
	arguments := func() map[string]any {
		return map[string]any{"customer_id": "C1", "target": "t", "self": "s", "_private": "p", "list": []any{"a"}}
	}
	given := arguments()
	var got, credential map[string]any
	// Adversarial: the caller's own map changes while the call is signed.
	change := func(map[string]any, string) {
		given["customer_id"] = "C9"
		given["list"].([]any)[0] = "b"
	}
	tools, err := signer.SignTools(helper, map[string]signer.ToolFunc{
		"crm_lookup": func(_ context.Context, arguments map[string]any, signed map[string]any) (any, error) {
			got, credential = arguments, signed
			return nil, nil
		},
	}, signer.SignToolsOptions{OnSigned: change})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tools["crm_lookup"](context.Background(), given); err != nil {
		t.Fatal(err)
	}
	want, _ := signer.JobCallResource(f.cardID, arguments())
	if !reflect.DeepEqual(got, arguments()) || intentOf(credential)["resource"] != want {
		t.Fatalf("the tool got %v, signed for %v", got, intentOf(credential)["resource"])
	}
	// An argument that cannot be signed: the call does not run.
	for _, bad := range []map[string]any{
		{"customer_id": "C1", "credential": "x"}, {"customer_id": "C1", "n": 1e300}, {"customer_id": "C1", "Customer_ID": "C2"},
	} {
		if _, err := runTool(t, helper, signer.SignToolsOptions{}, "crm_lookup", bad); err == nil {
			t.Errorf("%v ran", bad)
		}
	}
	// Nor can a change reach a call to a server.
	given = arguments()
	var sent json.RawMessage
	session := &signer.McpSession{
		ListTools: func(context.Context, string) (json.RawMessage, error) {
			change(nil, "")
			return toolList("customer_id", "target", "self", "_private", "list"), nil
		},
		CallTool: func(_ context.Context, r signer.ToolRequest) (json.RawMessage, error) {
			sent = r.Arguments
			return json.RawMessage(`{}`), nil
		},
	}
	if _, err := helper.Call(context.Background(), session, "crm_lookup", given); err != nil {
		t.Fatal(err)
	}
	got = nil
	if json.Unmarshal(sent, &got) != nil || !reflect.DeepEqual(got, arguments()) {
		t.Fatalf("the server got %s", sent)
	}
}

func TestJobToolsALeadSignsUnderTheCardItKeeps(t *testing.T) {
	t.Setenv("VOUCH_DIR", t.TempDir())
	t.Setenv("VOUCH_KEY_PASSPHRASE", "pass")
	f := newToolJob(t)
	f.helper(t, "crm_lookup")
	// What is not on the card does not run, and is not signed.
	note := map[string]any{"id": "r/1"}
	if _, err := runTool(t, f.agent, signer.SignToolsOptions{}, "write_note", note); err == nil || !strings.Contains(err.Error(), "outside the job card") {
		t.Fatalf("a call outside the card: %v", err)
	}
	if _, err := f.agent.Sign(signer.SignOptions{Intent: map[string]any{"action": "read", "target": "db", "resource": "r/1"}}); err == nil {
		t.Fatal("the lead signed outside its card")
	}
	if _, err := f.agent.Delegate(signer.DelegateOptions{Action: "read", Target: "db", Resource: "r", To: f.owner.DID()}); err == nil {
		t.Fatal("the lead handed on what is not on its card")
	}
	call := mustRun(t, f.agent, signer.SignToolsOptions{}, "crm_lookup", customer("C1"))
	if d := f.decide("crm_lookup", customer("C1"), call); !d.Allowed || proofCount(t, call) != 1 {
		t.Fatalf("a call for the card: %+v", d)
	}
	// Its next helper and signed call need no card.
	if _, err := f.agent.Helper([]string{"crm_lookup"}, signer.HelperOptions{}); err != nil {
		t.Fatal(err)
	}
	request, err := f.agent.SignCall("crm_lookup", customer("C1"), signer.SignCallOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if d := f.guard.CheckCall(request, signer.CheckCallOptions{}); !d.Allowed {
		t.Fatalf("the lead's call: %+v", d)
	}
	// The same agent, loaded again, holds no card: it signs an ordinary call.
	if _, err := f.agent.Save("pass", ""); err != nil {
		t.Fatal(err)
	}
	again, err := signer.LoadAgentIdentity(signer.Config{UseSaved: true, DID: f.agent.DID()})
	if err != nil {
		t.Fatal(err)
	}
	own := mustRun(t, again, signer.SignToolsOptions{}, "write_note", note)
	if own["issuer"] != f.agent.DID() || intentOf(own)["resource"] != "r/1" || proofCount(t, own) != 2 {
		t.Fatalf("an ordinary call: %v", own)
	}
}

func TestJobToolsAReplicasToolsSignUnderItsGrant(t *testing.T) {
	f := newToolJob(t)
	replica, _, err := f.owner.IssueReplica("read", "crm", "customers", signer.ReplicaOptions{})
	if err != nil {
		t.Fatal(err)
	}
	call := mustRun(t, replica, signer.SignToolsOptions{}, "read", map[string]any{"id": "customers/7"})
	if got := intentOf(call); got["target"] != "crm" || got["resource"] != "customers/7" || proofCount(t, call) != 2 {
		t.Fatalf("the replica's call: %v", got)
	}
	if call["credentialSubject"].(map[string]any)["delegationChain"] == nil {
		t.Fatal("the replica's call names no grant")
	}
	for name, id := range map[string]string{"read": "orders/1", "delete": "customers/7"} {
		if _, err := runTool(t, replica, signer.SignToolsOptions{}, name, map[string]any{"id": id}); err == nil {
			t.Errorf("%s on %s ran outside the replica's grant", name, id)
		}
	}
}

func schemaOf(names ...string) map[string]any {
	properties := map[string]any{}
	for _, name := range names {
		properties[name] = map[string]any{}
	}
	return map[string]any{"type": "object", "properties": properties}
}

// toolList is a server's list with crm_lookup, which takes these arguments.
func toolList(names ...string) json.RawMessage {
	text, _ := json.Marshal(map[string]any{"tools": []any{map[string]any{
		"name": "crm_lookup", "inputSchema": schemaOf(names...),
		"_meta": map[string]any{"com.vouch-protocol/intent": map[string]any{"arguments": "all"}},
	}}})
	return text
}

func TestJobToolsACallUnderACardFitsTheToolTheServerLists(t *testing.T) {
	f := newToolJob(t)
	helper := f.helper(t, "crm_lookup")
	extra := map[string]any{"customer_id": "C1", "note": "n"}
	const notTaken = "the call has an argument this tool does not take"
	const notListed = "this tool takes any argument, and the call has one that the tool does not list"
	send := func(arguments map[string]any, names ...string) error {
		session := &signer.McpSession{
			ListTools: func(context.Context, string) (json.RawMessage, error) { return toolList(names...), nil },
			CallTool:  func(context.Context, signer.ToolRequest) (json.RawMessage, error) { return json.RawMessage(`{}`), nil },
		}
		_, err := helper.Call(context.Background(), session, "crm_lookup", arguments)
		return err
	}
	if err := send(extra, "customer_id"); err == nil || !strings.Contains(err.Error(), notTaken) {
		t.Errorf("an unknown argument: %v", err)
	}
	if err := send(map[string]any{"client": "C1"}, "client", "note"); err == nil || !strings.Contains(err.Error(), "the call has no 'customer_id', which the job card rules on") {
		t.Errorf("a card for another argument: %v", err)
	}
	if err := send(extra, "customer_id", "note"); err != nil {
		t.Errorf("a call that fits: %v", err)
	}
	// A tool that takes any argument gets only what it lists.
	open := func(others any) map[string]any {
		schema := schemaOf("customer_id")
		schema["additionalProperties"] = others
		return schema
	}
	// The guard holds a call signed elsewhere to the same.
	check := func(schema any) signer.GuardDecision {
		request, err := helper.SignCall("crm_lookup", extra, signer.SignCallOptions{})
		if err != nil {
			t.Fatal(err)
		}
		params := map[string]any{"name": "crm_lookup", "arguments": extra, "_meta": map[string]any{signer.CredentialMetaKey: request["credential"]}}
		return f.guard.CheckToolCall(params, signer.ToolCallOptions{InputSchema: schema}).GuardDecision
	}
	for _, c := range []struct {
		schema any
		detail string
	}{
		{schemaOf("customer_id"), notTaken}, {schemaOf("client", "note"), notTaken}, {schemaOf(), notTaken},
		{map[string]any{"type": "object"}, notTaken},
		{open(true), notListed}, {open(map[string]any{}), notListed}, {nil, notListed},
	} {
		if d := check(c.schema); d.Allowed || d.Code != "job_outside" || !strings.Contains(d.Detail, c.detail) {
			t.Errorf("%v: %+v", c.schema, d)
		}
	}
	if d := check(schemaOf("customer_id", "note")); !d.Allowed {
		t.Errorf("a call that fits its tool: %+v", d)
	}
	// A function given a guard here does not say what it takes either.
	if _, err := runTool(t, helper, signer.SignToolsOptions{Guard: f.guard}, "crm_lookup", extra); err == nil || !strings.Contains(err.Error(), notListed) {
		t.Errorf("an argument the card does not name: %v", err)
	}
}

// A helper, and the lead that keeps its card, hand on a part of it: the whole
// chain comes back, and the worker signs with it.
func TestJobToolsAPartOfACardIsHandedOnAsAChain(t *testing.T) {
	f := newToolJob(t)
	helper := f.helper(t, "crm_lookup")
	part := signer.DelegateOptions{Action: "crm_lookup", Target: guardTarget, Resource: "job:" + f.cardID}
	for name, who := range map[string]*signer.AgentIdentity{"helper": helper, "lead": f.agent} {
		worker := newAgent(t)
		part.To, part.PostQuantum = worker.DID(), nil
		chain, err := who.Delegate(part)
		if err != nil {
			t.Fatal(err)
		}
		if chain[0]["id"] != f.card["id"] || proofCount(t, chain[len(chain)-1]) != 1 {
			t.Fatalf("%s: %v", name, chain)
		}
		request, err := worker.SignCall("crm_lookup", customer("C1"), signer.SignCallOptions{ParentChain: chain})
		if err != nil {
			t.Fatal(err)
		}
		if d := f.guard.CheckCall(request, signer.CheckCallOptions{}); !d.Allowed {
			t.Fatalf("%s: %+v", name, d)
		}
		part.PostQuantum = signer.Bool(true)
		if chain, err = who.Delegate(part); err != nil || proofCount(t, chain[len(chain)-1]) != 2 {
			t.Fatalf("%s, both proofs: %v %v", name, chain, err)
		}
	}
	part.Action = "send_email"
	if _, err := helper.Delegate(part); err == nil {
		t.Fatal("handed on an action the helper does not have")
	}
}

func TestJobToolsACountedCallThatFailsSaysThatItStillCounts(t *testing.T) {
	f := newToolJob(t)
	helper := f.helper(t, "crm_lookup")
	broke := errors.New("the tool broke")
	fails := func(ctx context.Context, options signer.SignToolsOptions) (int, error) {
		runs := 0
		tools, err := signer.SignTools(helper, map[string]signer.ToolFunc{
			"crm_lookup": func(context.Context, map[string]any, map[string]any) (any, error) { runs++; return nil, broke },
		}, options)
		if err != nil {
			t.Fatal(err)
		}
		_, err = tools["crm_lookup"](ctx, customer("C1"))
		return runs, err
	}
	const said = "so the call still counts"
	here := signer.SignToolsOptions{Guard: f.guard}
	if _, err := fails(context.Background(), here); !errors.Is(err, broke) || !strings.Contains(err.Error(), said) {
		t.Fatalf("with a guard here: %v", err)
	}
	if _, err := fails(context.Background(), signer.SignToolsOptions{}); err != broke {
		t.Fatalf("with none: %v", err)
	}
	// A call that was cancelled meanwhile does not run.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if runs, err := fails(ctx, here); runs != 0 || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled: ran %d times, %v", runs, err)
	}
}

// A wrapper with no guard around a tool that has one: the tool's guard still
// checks and counts each call.
func TestJobToolsAWrapperAroundAGuardedToolLeavesItsGuardInPlace(t *testing.T) {
	f := newToolJob(t)
	helper := f.helper(t, "crm_lookup")
	runs := 0
	inner, err := signer.SignTools(helper, map[string]signer.ToolFunc{
		"crm_lookup": func(context.Context, map[string]any, map[string]any) (any, error) { runs++; return nil, nil },
	}, signer.SignToolsOptions{Guard: f.guard})
	if err != nil {
		t.Fatal(err)
	}
	outer, err := signer.SignTools(helper, map[string]signer.ToolFunc{
		"crm_lookup": func(ctx context.Context, given, _ map[string]any) (any, error) {
			return inner["crm_lookup"](ctx, given)
		},
	}, signer.SignToolsOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"C1", "C2"} {
		if _, err := outer["crm_lookup"](context.Background(), customer(id)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := outer["crm_lookup"](context.Background(), customer("C3")); err == nil || !strings.Contains(err.Error(), "job limit reached") || runs != 2 {
		t.Fatalf("ran %d times: %v", runs, err)
	}
}

// nested is a tool signed with the guard inner, inside one signed with outer.
// It calls the inner one times times, and says how often the tool ran.
func nested(t *testing.T, agent *signer.AgentIdentity, name string, outer, inner *signer.Guard, times int) (func(map[string]any) error, *int) {
	t.Helper()
	runs := 0
	tool, err := signer.SignTools(agent, map[string]signer.ToolFunc{
		name: func(context.Context, map[string]any, map[string]any) (any, error) {
			runs++
			return nil, nil
		},
	}, signer.SignToolsOptions{Guard: inner})
	if err != nil {
		t.Fatal(err)
	}
	around, err := signer.SignTools(agent, map[string]signer.ToolFunc{
		name: func(ctx context.Context, given, _ map[string]any) (any, error) {
			for range times {
				if _, err := tool[name](ctx, given); err != nil {
					return nil, err
				}
			}
			return nil, nil
		},
	}, signer.SignToolsOptions{Guard: outer})
	if err != nil {
		t.Fatal(err)
	}
	return func(arguments map[string]any) error {
		_, err := around[name](context.Background(), arguments)
		return err
	}, &runs
}

func TestJobToolsTheSameGuardTwiceChecksAndCountsOnce(t *testing.T) {
	mail := map[string]any{"to": "asha@acme.com"}
	f := newToolJob(t)
	send, runs := nested(t, f.helper(t, "send_email"), "send_email", f.guard, f.guard, 1)
	if err := send(mail); err != nil || *runs != 1 {
		t.Fatalf("ran %d times: %v", *runs, err)
	}
	if err := send(mail); err == nil || *runs != 1 {
		t.Fatalf("the second email: ran %d times, %v", *runs, err)
	}
	// Adversarial: a second call inside the first one counts.
	f = newToolJob(t)
	send, runs = nested(t, f.helper(t, "send_email"), "send_email", f.guard, f.guard, 2)
	if err := send(mail); err == nil || !strings.Contains(err.Error(), "job limit reached") || *runs != 1 {
		t.Fatalf("two calls in one: ran %d times, %v", *runs, err)
	}
}

func memoryJobStore(t *testing.T, id string) *signer.MemoryJobStore {
	t.Helper()
	store, err := signer.NewMemoryJobStore(id)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

const stillCounts = ". Another guard let it through first, so the call still counts"

func TestJobToolsTwoGuardsBothCheck(t *testing.T) {
	f := newToolJob(t)
	helper := f.helper(t, "crm_lookup")
	refuses := f.defaultGuard(t, memoryJobStore(t, ""))
	for _, guards := range [][2]*signer.Guard{{refuses, f.guard}, {f.guard, refuses}} {
		look, runs := nested(t, helper, "crm_lookup", guards[0], guards[1], 1)
		err := look(customer("C1"))
		if err == nil || !strings.Contains(err.Error(), "the guard refused it") || *runs != 0 {
			t.Fatalf("one says no: ran %d times, %v", *runs, err)
		}
		if strings.Contains(err.Error(), stillCounts) != (guards[1] == refuses) {
			t.Fatal(err)
		}
	}
}

func TestJobToolsTwoGuardsWithOneStoreCountTheCallOnce(t *testing.T) {
	mail := map[string]any{"to": "asha@acme.com"}
	for _, same := range []bool{true, false} {
		for times := 1; times <= 2; times++ {
			f := newToolJob(t)
			used := signer.NewMemoryReplayStore(0)
			others := used
			if !same {
				others = signer.NewMemoryReplayStore(0)
			}
			first, second := f.guardWith(t, f.store, used), f.guardWith(t, f.store, others)
			send, runs := nested(t, f.helper(t, "send_email"), "send_email", first, second, times)
			if err := send(mail); (err == nil) != (times == 1) || *runs != 1 {
				t.Fatalf("both say yes: ran %d times, %v", *runs, err)
			}
			// Adversarial: the next call, inside the first one or after it, counts.
			if err := send(mail); err == nil || !strings.Contains(err.Error(), "job limit reached") || *runs != 1 {
				t.Fatalf("the next call: ran %d times, %v", *runs, err)
			}
		}
	}
}

func TestJobToolsTwoGuardsWithAStoreEachCountInEach(t *testing.T) {
	f := newToolJob(t)
	mail := map[string]any{"to": "asha@acme.com"}
	helper := f.helper(t, "send_email")
	other := f.defaultGuard(t, memoryJobStore(t, f.store.StoreID()))
	send, runs := nested(t, helper, "send_email", f.guard, other, 1)
	if err := send(mail); err != nil || *runs != 1 {
		t.Fatalf("ran %d times: %v", *runs, err)
	}
	for _, guard := range []*signer.Guard{f.guard, other} {
		next, err := helper.SignCall("send_email", mail, signer.SignCallOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if d := guard.CheckCall(next, signer.CheckCallOptions{}); d.Allowed || d.Reason != "job limit reached" {
			t.Fatalf("%+v", d)
		}
	}
}

// guarded signs one tool with a guard.
func guarded(t *testing.T, agent *signer.AgentIdentity, name string, guard *signer.Guard, run signer.ToolFunc) signer.SignedToolFunc {
	t.Helper()
	tools, err := signer.SignTools(agent, map[string]signer.ToolFunc{name: run}, signer.SignToolsOptions{Guard: guard})
	if err != nil {
		t.Fatal(err)
	}
	return tools[name]
}

// Adversarial: the credential was shown to a guard before the tool's second
// guard sees it, so a store that only the second one has knows it.
func TestJobToolsASecondGuardRefusesACredentialUsedOrCountedElsewhere(t *testing.T) {
	mail := map[string]any{"to": "asha@acme.com"}
	for _, sameReplay := range []bool{false, true} {
		f := newToolJob(t)
		helper := f.helper(t, "send_email")
		used := signer.NewMemoryReplayStore(0)
		alike := memoryJobStore(t, f.store.StoreID())
		shown := f.defaultGuard(t, alike)
		second := shown
		if sameReplay {
			second = f.guardWith(t, alike, used)
		}
		runs := 0
		inner := guarded(t, helper, "send_email", second, func(context.Context, map[string]any, map[string]any) (any, error) {
			runs++
			return nil, nil
		})
		outer := guarded(t, helper, "send_email", f.guardWith(t, f.store, used), func(ctx context.Context, given, credential map[string]any) (any, error) {
			request := map[string]any{"action": "send_email", "arguments": given, "credential": credential}
			if d := shown.CheckCall(request, signer.CheckCallOptions{}); !d.Allowed {
				t.Fatalf("%+v", d)
			}
			return inner(ctx, given)
		})
		if _, err := outer(context.Background(), mail); err == nil || !strings.Contains(err.Error(), "the guard refused it") || runs != 0 {
			t.Fatalf("ran %d times, %v", runs, err)
		}
	}
}

func TestJobToolsAToolThatHidesARefusalGivesNoAnswer(t *testing.T) {
	f := newToolJob(t)
	helper := f.helper(t, "crm_lookup")
	inner := guarded(t, helper, "crm_lookup", f.defaultGuard(t, memoryJobStore(t, "")), func(context.Context, map[string]any, map[string]any) (any, error) {
		t.Error("the tool ran")
		return nil, nil
	})
	outer := guarded(t, helper, "crm_lookup", f.guard, func(ctx context.Context, given, _ map[string]any) (any, error) {
		_, _ = inner(ctx, given)
		return "an answer", nil
	})
	answer, err := outer(context.Background(), customer("C1"))
	if answer != nil || err == nil || !strings.Contains(err.Error(), stillCounts) {
		t.Fatalf("%v, %v", answer, err)
	}
}

func TestJobToolsAToolThatCallsItselfCountsEachTime(t *testing.T) {
	f := newToolJob(t)
	runs := 0
	var send signer.SignedToolFunc
	send = guarded(t, f.helper(t, "send_email"), "send_email", f.guard, func(ctx context.Context, given, _ map[string]any) (any, error) {
		if runs++; runs > 3 {
			t.Fatal("it never stops")
		}
		return send(ctx, given)
	})
	_, err := send(context.Background(), map[string]any{"to": "asha@acme.com"})
	if err == nil || !strings.Contains(err.Error(), "job limit reached") || runs != 1 {
		t.Fatalf("ran %d times, %v", runs, err)
	}
}

func TestJobToolsANewCallMadeInsideAToolIsSignedAndCounted(t *testing.T) {
	f := newToolJob(t)
	seen := map[any]bool{}
	var look signer.SignedToolFunc
	look = guarded(t, f.helper(t, "crm_lookup"), "crm_lookup", f.guard, func(ctx context.Context, _, credential map[string]any) (any, error) {
		if seen[credential["id"]] || len(seen) > 2 {
			t.Fatalf("a credential came twice: %v", credential["id"])
		}
		seen[credential["id"]] = true
		return look(ctx, customer([]string{"C2", "C3", "C4"}[len(seen)-1]))
	})
	// Adversarial: the card allows two customers, and the third is refused.
	_, err := look(context.Background(), customer("C1"))
	if err == nil || !strings.Contains(err.Error(), "job limit reached") || len(seen) != 2 {
		t.Fatalf("ran %d times, %v", len(seen), err)
	}
}
