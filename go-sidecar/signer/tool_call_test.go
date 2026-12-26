package signer_test

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/policy"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// The shared cases: what a template gives for a call's arguments.
func TestResourceTemplateVector(t *testing.T) {
	raw, err := os.ReadFile("../../test-vectors/resource-template/vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Cases []struct {
			Name, Template string
			Arguments      json.RawMessage
			Text           *string
		}
		BadTemplates []string
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	if len(vector.Cases) < 85 || len(vector.BadTemplates) < 12 {
		t.Fatalf("only %d and %d cases", len(vector.Cases), len(vector.BadTemplates))
	}
	for _, c := range vector.Cases {
		got, err := signer.CallResource(c.Arguments, c.Template)
		if c.Text == nil && (err == nil || got != "") {
			t.Errorf("%s: gave %q, want a refusal", c.Name, got)
		}
		if c.Text != nil && (err != nil || got != *c.Text) {
			t.Errorf("%s: gave %q (%v), want %q", c.Name, got, err, *c.Text)
		}
	}
	for _, template := range vector.BadTemplates {
		if template == "" {
			continue // in Go "" is no template: every argument is signed
		}
		if got, err := signer.CallResource(`{"path":"x","a":"x","b":"y"}`, template); err == nil {
			t.Errorf("the template %q gave %q", template, got)
		}
	}
}

func TestCallResourceOfAllTheArguments(t *testing.T) {
	for _, c := range []struct {
		args any
		want string
	}{
		{map[string]any{"to": "bob", "amount": 10, "credential": "x"}, `{"amount":10,"to":"bob"}`},
		{`{"b": 1.0, "a": [true, null]}`, `{"a":[true,null],"b":1}`},
		{struct {
			ID int `json:"id"`
		}{7}, `{"id":7}`},
		{map[string]any{}, `{}`},
		{`{"n": 18446744073709551615}`, `{"n":18446744073709551615}`},
	} {
		if got, err := signer.CallResource(c.args, ""); err != nil || got != c.want {
			t.Errorf("%v: got %q, %v, want %q", c.args, got, err, c.want)
		}
	}
	for name, args := range map[string]any{
		"a number past 64 bits": `{"n": 18446744073709551616}`,
		"one inside a list":     `{"n": [{"m": -9223372036854775809}]}`,
		"a list":                `[1]`,
		"nothing":               nil,
		"no JSON":               `{"a":`,
		"one name twice":        `{"a": 1, "a": 2}`,
		"half a character":      `{"a": "\ud800"}`,
		"text not UTF-8":        map[string]any{"a": "\xff"},
		"NaN":                   `{"a": NaN}`,
		"too large a number":    `{"a": 1e999}`,
		"a function":            map[string]any{"a": func() {}},
	} {
		if got, err := signer.CallResource(args, ""); err == nil {
			t.Errorf("%s: gave %q", name, got)
		}
	}
}

// -- checking a tools/call ---------------------------------------------------------

// params is the params object of a tools/call, as an MCP client sends it.
func params(t *testing.T, tool string, args, credential any, more ...string) []byte {
	t.Helper()
	out := map[string]any{"name": tool, "arguments": args}
	if credential != nil {
		out["_meta"] = map[string]any{signer.CredentialMetaKey: credential}
	}
	for _, key := range more {
		out[key] = "given"
	}
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func toolGuard(t *testing.T, agent party) *signer.Guard {
	return newGuard(t, map[string]any{"trust": map[string]any{"issuers": []any{agent.did}}}, time.Now())
}

func refusedWith(t *testing.T, what string, d signer.ToolCallDecision, reason, detail string) {
	t.Helper()
	if d.Allowed || d.Arguments != nil {
		t.Errorf("%s: allowed", what)
	}
	if d.Reason != reason || !strings.HasPrefix(d.Detail, detail) || (detail == "" && d.Detail != "") {
		t.Errorf("%s: got %q (%q), want %q (%q)", what, d.Reason, d.Detail, reason, detail)
	}
	if d.Help == "" {
		t.Errorf("%s: no help", what)
	}
}

func TestAToolCallIsCheckedForItsTemplate(t *testing.T) {
	agent := newParty(t)
	g := toolGuard(t, agent)
	opts := signer.ToolCallOptions{Resource: "customers/{id}"}
	cred := credential(t, agent, "read_customer", "customers/7")
	d := g.CheckToolCall(params(t, "read_customer", map[string]any{"id": 7}, cred), opts)
	if !d.Allowed || d.Name != "read_customer" || string(d.Arguments) != `{"id":7}` || d.Passport == nil {
		t.Fatalf("refused: %+v", d)
	}
	// The same credential a second time, and one for another customer.
	refusedWith(t, "used twice", g.CheckToolCall(params(t, "read_customer", map[string]any{"id": 7}, cred), opts), signer.GuardReasonAlreadyUsed, "")
	fresh := func(resource string) map[string]any { return credential(t, agent, "read_customer", resource) }
	refusedWith(t, "another customer", g.CheckToolCall(params(t, "read_customer", map[string]any{"id": 8}, fresh("customers/7")), opts),
		signer.GuardReasonMismatch, signer.GuardDetailResource)
	refusedWith(t, "another tool", g.CheckToolCall(params(t, "delete_customer", map[string]any{"id": 7}, fresh("customers/7")), opts),
		signer.GuardReasonMismatch, "intent.action is 'read_customer', called 'delete_customer'")
	refusedWith(t, "a climb", g.CheckToolCall(params(t, "read_customer", map[string]any{"id": "../staff/7"}, fresh("staff/7")), opts),
		signer.GuardReasonMismatch, signer.GuardDetailTemplate+": {id} has a '.' or '..' part")
	refusedWith(t, "no id", g.CheckToolCall(params(t, "read_customer", map[string]any{}, fresh("customers/7")), opts),
		signer.GuardReasonMismatch, signer.GuardDetailTemplate+": the template 'customers/{id}' names {id}, which this call does not pass")
	refusedWith(t, "a star", g.CheckToolCall(params(t, "read_customer", map[string]any{"id": "*"}, fresh("customers/*")), opts),
		signer.GuardReasonMismatch, signer.GuardDetailTemplate+": {id} holds '*'")
	refusedWith(t, "a bad template", g.CheckToolCall(params(t, "read_customer", map[string]any{"id": 7}, fresh("customers/7")),
		signer.ToolCallOptions{Resource: "customers/{id"}), signer.GuardReasonMismatch, signer.GuardDetailTemplate+": the resource template")
	refusedWith(t, "no credential", g.CheckToolCall(params(t, "read_customer", map[string]any{"id": 7}, nil), opts), signer.GuardReasonNoCredential, "")
}

func TestAToolCallIsCheckedForAllItsArguments(t *testing.T) {
	agent := newParty(t)
	g := toolGuard(t, agent)
	args := map[string]any{"id": 7, "full": true}
	resource, err := signer.CallResource(args, "")
	if err != nil {
		t.Fatal(err)
	}
	if d := g.CheckToolCall(params(t, "read", args, credential(t, agent, "read", resource)), signer.ToolCallOptions{}); !d.Allowed {
		t.Fatalf("refused: %+v", d)
	}
	more := map[string]any{"id": 7, "full": true, "also": "x"}
	refusedWith(t, "one more argument", g.CheckToolCall(params(t, "read", more, credential(t, agent, "read", resource)), signer.ToolCallOptions{}),
		signer.GuardReasonMismatch, signer.GuardDetailResource)
	// No arguments at all, however the client writes that.
	for _, text := range []string{`{"name":"read","_meta":%}`, `{"name":"read","arguments":null,"_meta":%}`, `{"name":"read","arguments":{},"_meta":%}`} {
		meta, _ := json.Marshal(map[string]any{signer.CredentialMetaKey: credential(t, agent, "read", "{}")})
		d := g.CheckToolCall(strings.Replace(text, "%", string(meta), 1), signer.ToolCallOptions{})
		if !d.Allowed || string(d.Arguments) != "{}" {
			t.Errorf("%s: %+v", text, d)
		}
	}
}

// The credential comes in _meta, or as an argument for a client that cannot
// send that; as an object, or as its text.
func TestWhereAToolCallCarriesItsCredential(t *testing.T) {
	agent := newParty(t)
	g := toolGuard(t, agent)
	opts := signer.ToolCallOptions{Resource: "c/{id}"}
	text := func(v any) string { raw, _ := json.Marshal(v); return string(raw) }
	made := func() map[string]any { return credential(t, agent, "read", "c/7") }
	for name, body := range map[string]map[string]any{
		"in _meta":                {"name": "read", "arguments": map[string]any{"id": 7}, "_meta": map[string]any{signer.CredentialMetaKey: made()}},
		"in _meta, as text":       {"name": "read", "arguments": map[string]any{"id": 7}, "_meta": map[string]any{signer.CredentialMetaKey: text(made())}},
		"as an argument":          {"name": "read", "arguments": map[string]any{"id": 7, "credential": made()}},
		"as an argument, as text": {"name": "read", "arguments": map[string]any{"id": 7, "credential": text(made())}},
		"_meta is empty":          {"name": "read", "arguments": map[string]any{"id": 7, "credential": made()}, "_meta": map[string]any{signer.CredentialMetaKey: ""}},
		"_meta is null":           {"name": "read", "arguments": map[string]any{"id": 7, "credential": made()}, "_meta": map[string]any{signer.CredentialMetaKey: nil}},
	} {
		d := g.CheckToolCall(text(body), opts)
		if !d.Allowed || string(d.Arguments) != `{"id":7}` {
			t.Errorf("%s: %+v", name, d)
		}
	}
	// The params as an MCP library holds them, in a value of its own.
	d := g.CheckToolCall(&struct {
		Meta map[string]any  `json:"_meta"`
		Name string          `json:"name"`
		Args json.RawMessage `json:"arguments"`
	}{map[string]any{signer.CredentialMetaKey: made()}, "read", json.RawMessage(`{"id": 7}`)}, opts)
	if !d.Allowed || string(d.Arguments) != `{"id":7}` {
		t.Errorf("a library's value: %+v", d)
	}
	// _meta comes first, whatever the argument says.
	both := map[string]any{"name": "read", "arguments": map[string]any{"id": 7, "credential": made()},
		"_meta": map[string]any{signer.CredentialMetaKey: 5}}
	refusedWith(t, "a number in _meta", g.CheckToolCall(text(both), opts), signer.GuardReasonNotReadable, signer.GuardDetailNotObject)
}

// What the check reads and what the tool reads must be the same thing.
func TestAToolCallThatCouldBeReadTwoWaysIsRefused(t *testing.T) {
	agent := newParty(t)
	g := toolGuard(t, agent)
	raw, _ := json.Marshal(credential(t, agent, "read", "c/7"))
	cred := string(raw)
	body := func(rest string) string {
		return `{"_meta":{"` + signer.CredentialMetaKey + `":` + cred + `},` + rest + `}`
	}
	opts := signer.ToolCallOptions{Resource: "c/{userId}", Amount: "cost"}
	for name, text := range map[string]string{
		"two names":            body(`"name":"read","name":"delete","arguments":{"userId":7}`),
		"two spellings":        body(`"name":"read","Name":"delete","arguments":{"userId":7}`),
		"two sets":             body(`"name":"read","arguments":{"userId":7},"Arguments":{"userId":8}`),
		"an argument twice":    body(`"name":"read","arguments":{"userId":7,"userId":8}`),
		"no name":              body(`"arguments":{"userId":7}`),
		"a name that is empty": body(`"name":"","arguments":{"userId":7}`),
		"a name that is a map": body(`"name":{},"arguments":{"userId":7}`),
		"not an object":        `[1]`,
		"not JSON":             `{"name":`,
		"NaN":                  body(`"name":"read","arguments":{"userId":NaN}`),
		"nothing":              ``,
	} {
		refusedWith(t, name, g.CheckToolCall(text, opts), signer.GuardReasonMismatch, signer.GuardDetailNotCanonical)
	}
	for name, text := range map[string]string{
		"arguments as a list": body(`"name":"read","arguments":[7]`),
		"arguments as text":   body(`"name":"read","arguments":"x"`),
		"half a character":    body(`"name":"read","arguments":{"userId":7,"x":"\ud800"}`),
	} {
		refusedWith(t, name, g.CheckToolCall(text, opts), signer.GuardReasonMismatch, signer.GuardDetailNotCanonical)
	}
	// Go reads "userid" into the field for "userId", so the tool would act on 8.
	refusedWith(t, "an argument in two spellings", g.CheckToolCall(body(`"name":"read","arguments":{"userId":7,"userid":8,"cost":1}`), opts),
		signer.GuardReasonMismatch, signer.GuardDetailTemplate+": the argument 'userid' differs from {userId} only in letter case")
	refusedWith(t, "beside a default", g.CheckToolCall(body(`"name":"read","arguments":{"userid":8,"cost":1}`),
		signer.ToolCallOptions{Resource: "c/{userId}", InputSchema: `{"properties":{"userId":{"default":7},"cost":{}}}`}),
		signer.GuardReasonMismatch, signer.GuardDetailTemplate)
	spends := credential(t, agent, "read", "c/7", func(o *signer.SignOptions) { o.Intent["amount"] = 1 })
	refusedWith(t, "an amount in two spellings",
		g.CheckToolCall(params(t, "read", map[string]any{"userId": 7, "cost": 1, "COST": 1000}, spends), opts),
		signer.GuardReasonMismatch, signer.GuardDetailCallAmount)
}

// Who is calling comes before what is wrong with the call.
func TestAStrangerHearsThatItIsNotTrusted(t *testing.T) {
	agent, stranger := newParty(t), newParty(t)
	g := toolGuard(t, agent)
	opts := signer.ToolCallOptions{Resource: "c/{id}"}
	d := g.CheckToolCall(params(t, "read", map[string]any{"id": "../x"}, credential(t, stranger, "read", "c/7")), opts)
	refusedWith(t, "a stranger", d, signer.GuardReasonUntrustedIssuer, stranger.did)
	d = g.CheckToolCall(params(t, "read", map[string]any{"id": "../x"}, "{"), opts)
	refusedWith(t, "an unreadable credential", d, signer.GuardReasonNotReadable, signer.GuardDetailNotJSON)
	d = g.CheckToolCall(params(t, "read", map[string]any{"id": "../x"}, nil), opts)
	refusedWith(t, "none", d, signer.GuardReasonNoCredential, "")
}

func TestAForgedCredentialForAToolCallIsRefused(t *testing.T) {
	agent := newParty(t)
	g := toolGuard(t, agent)
	opts := signer.ToolCallOptions{Resource: "c/{id}"}
	forged := credential(t, agent, "read", "c/7")
	forged["credentialSubject"].(map[string]any)["intent"].(map[string]any)["resource"] = "c/8"
	refusedWith(t, "another resource written in", g.CheckToolCall(params(t, "read", map[string]any{"id": 8}, forged), opts),
		signer.GuardReasonDidNotVerify, signer.GuardDetailFailed)
	other := newParty(t)
	posing := credential(t, other, "read", "c/7")
	posing["issuer"] = agent.did
	refusedWith(t, "the wrong key", g.CheckToolCall(params(t, "read", map[string]any{"id": 7}, posing), opts),
		signer.GuardReasonDidNotVerify, signer.GuardDetailFailed)
}

func TestTheToolsDefaultsCount(t *testing.T) {
	agent := newParty(t)
	g := toolGuard(t, agent)
	schema := map[string]any{"type": "object", "properties": map[string]any{
		"id": map[string]any{"type": "integer", "default": 7}, "full": map[string]any{"default": nil}}}
	check := func(args map[string]any, resource, template string) signer.ToolCallDecision {
		return g.CheckToolCall(params(t, "read", args, credential(t, agent, "read", resource)),
			signer.ToolCallOptions{Resource: template, InputSchema: schema})
	}
	if d := check(map[string]any{}, "c/7", "c/{id}"); !d.Allowed || string(d.Arguments) != `{"id":7}` {
		t.Errorf("the default in a template: %+v", d)
	}
	// Signed for the arguments as sent, or with the default filled in.
	for _, resource := range []string{`{}`, `{"id":7}`} {
		if d := check(map[string]any{}, resource, ""); !d.Allowed {
			t.Errorf("signed for %s: %+v", resource, d)
		}
	}
	refusedWith(t, "another value than the default", check(map[string]any{}, `{"id":8}`, ""), signer.GuardReasonMismatch, signer.GuardDetailResource)
	refusedWith(t, "the default for a call that says more", check(map[string]any{"id": 8}, `{}`, ""), signer.GuardReasonMismatch, signer.GuardDetailResource)
	// An argument the tool does not take is still part of the call.
	refusedWith(t, "an argument the tool does not take", check(map[string]any{"x": 1}, `{"id":7}`, ""), signer.GuardReasonMismatch, signer.GuardDetailResource)
	refusedWith(t, "a template for what the tool does not take", check(map[string]any{"path": "a"}, "c/a", "c/{path}"),
		signer.GuardReasonMismatch, signer.GuardDetailTemplate)
	refusedWith(t, "a schema that is no object", g.CheckToolCall(params(t, "read", map[string]any{"id": 7}, credential(t, agent, "read", "c/7")),
		signer.ToolCallOptions{Resource: "c/{id}", InputSchema: `[]`}), signer.GuardReasonMismatch, signer.GuardDetailNotCanonical)
}

// A tool that takes a "credential" for itself would never get it.
func TestAToolWithACredentialOfItsOwn(t *testing.T) {
	agent := newParty(t)
	g := toolGuard(t, agent)
	check := func(schema string) signer.ToolCallDecision {
		args := map[string]any{"id": 7, "credential": "the tool's"}
		return g.CheckToolCall(params(t, "read", args, credential(t, agent, "read", "c/7")),
			signer.ToolCallOptions{Resource: "c/{id}", InputSchema: schema})
	}
	// Any schema that lists "credential" counts, as in Python and the core,
	// whatever its type and whether or not it is required.
	for _, schema := range []string{
		`{"properties":{"id":{},"credential":{"type":"object"}}}`,
		`{"properties":{"id":{},"credential":{"type":"string"}},"required":["credential"]}`,
		`{"properties":{"id":{},"credential":{"type":"string"}}}`,
		`{"properties":{"id":{},"credential":{}}}`,
	} {
		refusedWith(t, schema, check(schema), signer.GuardReasonNotProtected, signer.GuardDetailOwnCredential)
	}
	// A schema that does not list it leaves the argument to the caller.
	if d := check(`{"properties":{"id":{}}}`); !d.Allowed || string(d.Arguments) != `{"id":7}` {
		t.Errorf("no credential of its own: %+v", d)
	}
}

func TestATemplateThatNamesNoArgumentCoversNoCallWithSome(t *testing.T) {
	agent := newParty(t)
	g := toolGuard(t, agent)
	fixed := signer.ToolCallOptions{Resource: "reports"}
	if d := g.CheckToolCall(params(t, "list", map[string]any{}, credential(t, agent, "list", "reports")), fixed); !d.Allowed {
		t.Errorf("a call with no arguments: %+v", d)
	}
	want := signer.GuardDetailTemplate + ": the resource template names none of the tool's arguments"
	refusedWith(t, "a call with some", g.CheckToolCall(params(t, "list", map[string]any{"x": 1}, credential(t, agent, "list", "reports")), fixed),
		signer.GuardReasonMismatch, want)
	fixed.InputSchema = `{"properties":{"x":{}}}`
	refusedWith(t, "a tool that takes some", g.CheckToolCall(params(t, "list", map[string]any{}, credential(t, agent, "list", "reports")), fixed),
		signer.GuardReasonMismatch, want)
}

func TestAToolCallsAmount(t *testing.T) {
	agent := newParty(t)
	g := toolGuard(t, agent)
	opts := signer.ToolCallOptions{Resource: "pay/{to}", Amount: "cost"}
	check := func(cost, stated any) signer.ToolCallDecision {
		args := map[string]any{"to": "bob"}
		if cost != nil {
			args["cost"] = cost
		}
		return g.CheckToolCall(params(t, "pay", args, credential(t, agent, "pay", "pay/bob", func(o *signer.SignOptions) {
			if stated != nil {
				o.Intent["amount"] = stated
			}
		})), opts)
	}
	if d := check(50, 50); !d.Allowed {
		t.Fatalf("refused: %+v", d)
	}
	refusedWith(t, "more than stated", check(51, 50), signer.GuardReasonMismatch, signer.GuardDetailAmount)
	refusedWith(t, "not stated", check(50, nil), signer.GuardReasonMismatch, signer.GuardDetailAmount)
	refusedWith(t, "no amount in the call", check(nil, 50), signer.GuardReasonMismatch, signer.GuardDetailCallAmount)
	refusedWith(t, "an amount as text", check("50", 50), signer.GuardReasonMismatch, signer.GuardDetailCallAmount)
	refusedWith(t, "an amount too large", check(json.Number("1e999"), 50), signer.GuardReasonMismatch, signer.GuardDetailCallAmount)
}

func TestALaterRoundNeedsItsOwnCredential(t *testing.T) {
	agent := newParty(t)
	g := toolGuard(t, agent)
	opts := signer.ToolCallOptions{Resource: "c/{id}"}
	args := map[string]any{"id": 7}
	cred := credential(t, agent, "read", "c/7")
	if d := g.CheckToolCall(params(t, "read", args, cred), opts); !d.Allowed {
		t.Fatal(d)
	}
	refusedWith(t, "the first round's credential", g.CheckToolCall(params(t, "read", args, cred, "requestState"), opts),
		signer.GuardReasonAlreadyUsed, signer.GuardDetailNewRound)
	refusedWith(t, "none", g.CheckToolCall(params(t, "read", args, nil, "inputResponses"), opts),
		signer.GuardReasonNoCredential, signer.GuardDetailNewRound)
}

type downStore struct{ answer string }

func (s downStore) CheckAndMark(string, time.Time) (bool, error) {
	if s.answer == "panic" {
		panic("down")
	}
	if s.answer == "yes" {
		return true, errors.New("down")
	}
	return false, errors.New("down")
}

func TestAStoreThatFailsRefusesTheToolCall(t *testing.T) {
	agent := newParty(t)
	rules := policy.NewRules(policy.WithTarget(guardTarget), policy.WithIssuers(agent.did),
		policy.WithSection("checks", map[string]any{"revocation": false})).Allow("read", "c/**")
	for _, how := range []string{"no", "yes", "panic"} {
		g, err := rules.Guard(signer.WithGuardReplayStore(downStore{how}), signer.WithGuardLog(nil))
		if err != nil {
			t.Fatal(err)
		}
		d := g.CheckToolCall(params(t, "read", map[string]any{"id": 7}, credential(t, agent, "read", "c/7")), signer.ToolCallOptions{Resource: "c/{id}"})
		if d.Allowed || d.Arguments != nil || d.Help == "" {
			t.Errorf("a store that says %s: %+v", how, d)
		}
	}
}

// A log line never shows the arguments, and there is one for each call.
func TestTheLogShowsNoArguments(t *testing.T) {
	agent := newParty(t)
	var lines []string
	g, err := loadPolicy(t, map[string]any{"target": guardTarget, "rules": allowAll, "trust": map[string]any{"issuers": []any{agent.did}},
		"checks": map[string]any{"revocation": false}}).Guard(
		signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)),
		signer.WithGuardLog(func(line string, _ signer.GuardDecision) { lines = append(lines, line) }))
	if err != nil {
		t.Fatal(err)
	}
	args := map[string]any{"id": 7, "note": "my-secret"}
	resource, _ := signer.CallResource(args, "")
	g.CheckToolCall(params(t, "read", args, credential(t, agent, "read", resource)), signer.ToolCallOptions{})
	g.CheckToolCall(params(t, "read", args, credential(t, agent, "read", "c/7")), signer.ToolCallOptions{Resource: "c/{id}"})
	g.CheckToolCall(`{"name":"read\nALLOW","arguments":{"note":"my-secret"}}`, signer.ToolCallOptions{})
	if len(lines) != 3 || strings.Contains(strings.Join(lines, ""), "secret") || strings.Contains(strings.Join(lines, ""), "\n") {
		t.Fatalf("%q", lines)
	}
	if !strings.HasPrefix(lines[0], "ALLOW") || !strings.Contains(lines[0], "args=sha256:") || !strings.Contains(lines[1], "c/7 args=sha256:") {
		t.Fatalf("%q", lines)
	}
}

func TestRefusalText(t *testing.T) {
	g := toolGuard(t, newParty(t))
	d := g.CheckToolCall(params(t, "read", map[string]any{"id": 7}, nil), signer.ToolCallOptions{})
	want := `{"error":"refused","reason":"no credential","tool":"read","help":`
	if text := d.RefusalText(d.Name); !strings.HasPrefix(text, want) || !json.Valid([]byte(text)) {
		t.Fatalf("%s", text)
	}
}
