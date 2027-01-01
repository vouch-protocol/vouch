package signer_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// Hostile input for the agent card check, the OpenAI tool-call check, the
// Hasura webhook, the revocation registry, the late amount and the spans.

func extraAgent(t *testing.T) *signer.Signer {
	t.Helper()
	return newParty(t).sign
}

func extraGuard(t *testing.T, agent *signer.Signer, opts ...signer.GuardOption) *signer.Guard {
	t.Helper()
	guard, err := loadPolicy(t, map[string]any{"target": guardTarget, "rules": allowAll, "trust": map[string]any{"issuers": []any{agent.DID()}}}).
		Guard(append([]signer.GuardOption{signer.WithGuardLog(nil)}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	return guard
}

func extraCredential(t *testing.T, agent *signer.Signer, intent map[string]any) string {
	t.Helper()
	credential, err := agent.Sign(signer.SignOptions{Intent: intent, ValidSeconds: 120})
	if err != nil {
		t.Fatal(err)
	}
	text, err := json.Marshal(credential)
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

func signedCard(t *testing.T, agent *signer.Signer) map[string]any {
	t.Helper()
	card := map[string]any{"name": "helper", "url": "https://agent.example/a2a", "description": "helps"}
	digest, err := signer.AgentCardDigest(card)
	if err != nil {
		t.Fatal(err)
	}
	card["vouchCredential"] = json.RawMessage(extraCredential(t, agent, map[string]any{
		"action": "operate", "target": "https://agent.example/a2a", "resource": "a2a:agent-card", "cardDigest": digest,
	}))
	return card
}

func TestAgentCardHostile(t *testing.T) {
	agent, other := extraAgent(t), extraAgent(t)
	guard := extraGuard(t, agent)
	card := signedCard(t, agent)
	text, _ := json.Marshal(card)
	for i := 0; i < 2; i++ {
		if d := guard.CheckAgentCard(text, false); !d.Allowed {
			t.Fatalf("a good card, time %d: %+v", i, d)
		}
	}
	if d := guard.CheckAgentCard(text, true); !d.Allowed {
		t.Fatalf("first single use: %+v", d)
	}
	if d := guard.CheckAgentCard(text, true); d.Allowed || d.Reason != signer.GuardReasonAlreadyUsed {
		t.Errorf("replay: %+v", d)
	}
	changed := strings.Replace(string(text), "helps", "harms", 1)
	if d := guard.CheckAgentCard(changed, false); d.Allowed || d.Detail != signer.GuardDetailCardChanged {
		t.Errorf("tamper: %+v", d)
	}
	theirs, _ := json.Marshal(signedCard(t, other))
	if d := guard.CheckAgentCard(theirs, false); d.Allowed {
		t.Errorf("wrong key: %+v", d)
	}
	for _, bad := range []any{
		nil, 7, []any{}, "", "{", "null", "[]", `"card"`, `{"a":1}{}`, `{"a":1,"a":2}`, `{"a":NaN}`,
		strings.Repeat(`{"a":`, 100000), map[string]any(nil), map[string]any{"x": func() {}},
		`{"vouchCredential":7}`, `{"vouchCredential":[1]}`, "{\"url\":\"\xff\"}",
	} {
		if d := guard.CheckAgentCard(bad, false); d.Allowed || d.Reason == "" {
			t.Errorf("allowed %v", bad)
		}
	}
}

func TestSignAgentCard(t *testing.T) {
	agent, owner := extraAgent(t), extraAgent(t)
	const url = "https://agent.example/a2a"
	plain := map[string]any{"name": "helper", "url": url}
	declares := map[string]any{"name": "helper", "url": url, "capabilities": map[string]any{
		"extensions": []any{map[string]any{"uri": signer.A2AExtensionURI}},
	}}
	for lasts, card := range map[time.Duration]map[string]any{0: plain, 30 * 24 * time.Hour: declares} {
		before, _ := json.Marshal(card)
		signed, err := agent.SignAgentCard(card, signer.AgentCardOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if d := extraGuard(t, agent).CheckAgentCard(signed, false); !d.Allowed {
			t.Errorf("a signed card: %+v", d)
		} else if lasts != 0 {
			since, _ := time.Parse(time.RFC3339, d.Passport.ValidFrom)
			until, _ := time.Parse(time.RFC3339, d.Passport.ValidUntil)
			if until.Sub(since) != lasts {
				t.Errorf("it lasts %v", until.Sub(since))
			}
		}
		signed["name"] = "other"
		if d := extraGuard(t, agent).CheckAgentCard(signed, false); d.Allowed {
			t.Error("a changed card passed")
		}
		if after, _ := json.Marshal(card); string(after) != string(before) {
			t.Error("signing changed the card it was given")
		}
	}
	if _, err := agent.SignAgentCard(map[string]any{"url": "http://agent.example/"}, signer.AgentCardOptions{}); err == nil {
		t.Error("signed an address that is not https")
	}

	grant, err := owner.Sign(signer.SignOptions{Intent: map[string]any{
		"action": "operate", "target": url, "resource": signer.AgentCardResource, "delegatee": agent.DID(),
	}, ValidSeconds: 600})
	if err != nil {
		t.Fatal(err)
	}
	under := signer.AgentCardOptions{ParentChain: []map[string]any{grant}}
	if _, err := agent.SignAgentCard(declares, under); err != nil {
		t.Errorf("under a grant: %v", err)
	}
	wider := map[string]any{"url": url, "additionalInterfaces": []any{map[string]any{"url": "https://other.example/"}}}
	if _, err := agent.SignAgentCard(wider, under); err == nil || !strings.Contains(err.Error(), "https://other.example/") {
		t.Errorf("outside the grant: %v", err)
	}
}

// A grant to the agent's own line names its second key, so a guard that knows
// the owner alone takes its card. A grant that names another key signs none.
func TestSignAgentCardUnderAGrantThatNamesItsKey(t *testing.T) {
	signer.RealPQDefaults(t)
	identity := func() *signer.AgentIdentity {
		made, err := signer.NewAgentIdentity("")
		if err != nil {
			t.Fatal(err)
		}
		return made
	}
	owner, agent := identity(), identity()
	line := func(a *signer.AgentIdentity) string {
		text, err := a.AgentLine()
		if err != nil {
			t.Fatal(err)
		}
		return text
	}
	const url = "https://agent.example/a2a"
	sign := func(to string) (map[string]any, error) {
		grant, err := owner.Delegate(signer.DelegateOptions{To: to, Action: "operate", Target: url, Resource: signer.AgentCardResource})
		if err != nil {
			t.Fatal(err)
		}
		return agent.SignAgentCard(map[string]any{"name": "helper", "url": url}, signer.AgentCardOptions{ParentChain: grant})
	}
	ed25519, err := owner.Signer().PublicKeyMultikey()
	if err != nil {
		t.Fatal(err)
	}
	mldsa, err := owner.Signer().PublicKeyMLDSAMultikey()
	if err != nil {
		t.Fatal(err)
	}
	guard, err := loadPolicy(t, map[string]any{"target": guardTarget, "rules": allowAll, "trust": map[string]any{
		"roots": []any{owner.DID()}, "keys": map[string]any{owner.DID(): map[string]any{"ed25519": ed25519, "mldsa": mldsa}},
	}}).Guard(signer.WithGuardLog(nil))
	if err != nil {
		t.Fatal(err)
	}
	for to, allowed := range map[string]bool{line(agent): true, agent.DID(): false} {
		card, err := sign(to)
		if err != nil {
			t.Fatal(err)
		}
		if d := guard.CheckAgentCard(card, false); d.Allowed != allowed {
			t.Errorf("under a grant to %s: %+v", to, d)
		}
	}
	if _, err := sign(agent.DID() + strings.TrimPrefix(line(owner), owner.DID())); err == nil || !strings.Contains(err.Error(), "key") {
		t.Errorf("under a grant that names another key: %v", err)
	}
}

func TestOpenAIToolCallHostile(t *testing.T) {
	agent := extraAgent(t)
	guard := extraGuard(t, agent)
	good := extraCredential(t, agent, map[string]any{"action": "read", "target": "files", "resource": `{"path":"q3"}`})
	call := func(arguments string) map[string]any {
		return map[string]any{"function": map[string]any{"name": "read", "arguments": arguments}}
	}
	for _, bad := range []any{
		nil, 5, "", "{", []any{}, map[string]any{}, map[string]any{"function": nil},
		map[string]any{"function": "read"}, call(`{"path":"q4"}`), call(`{"path":"q3","path":"q3"}`),
		call(`{"path":NaN}`), call(`[1]`), call(`{"path":"\ud800"}`), call(strings.Repeat("[", 100000)),
		call(`{"path":1e400}`), call(`{"path":100000000000000000000000000}`),
	} {
		if d := guard.CheckOpenAIToolCall(bad, good, signer.OpenAIToolCallOptions{}); d.Allowed || d.Arguments != nil {
			t.Errorf("allowed %.80v", bad)
		}
	}
	d := guard.CheckOpenAIToolCall(call(`{"path":"q3","credential":"x"}`), good, signer.OpenAIToolCallOptions{})
	if !d.Allowed || string(d.Arguments) != `{"path":"q3"}` {
		t.Fatalf("a good call: %+v %s", d.GuardDecision, d.Arguments)
	}
	if d := guard.CheckOpenAIToolCall(call(`{"path":"q3"}`), good, signer.OpenAIToolCallOptions{}); d.Allowed {
		t.Error("replay allowed")
	}
}

func TestHasuraHostile(t *testing.T) {
	agent := extraAgent(t)
	if _, err := signer.NewHasuraWebhook(nil, signer.HasuraOptions{Resource: "x"}); err == nil {
		t.Error("built with no guard")
	}
	if _, err := signer.NewHasuraWebhook(extraGuard(t, agent), signer.HasuraOptions{}); err == nil {
		t.Error("built with no resource")
	}
	webhook, err := signer.NewHasuraWebhook(extraGuard(t, agent), signer.HasuraOptions{Resource: "graphql"})
	if err != nil {
		t.Fatal(err)
	}
	credential := extraCredential(t, agent, map[string]any{"action": signer.HasuraAction, "target": "files", "resource": "graphql"})
	two := http.Header{}
	two.Add("Vouch-Credential", credential)
	two.Add("Vouch-Credential", credential)
	for _, bad := range []http.Header{nil, {}, two, {"Vouch-Credential": {"nonsense"}}} {
		if ok, body := webhook.Authenticate(bad); ok || body["error"] == "" {
			t.Errorf("allowed %v", bad)
		}
	}
	one := http.Header{}
	one.Set("vouch-credential", credential)
	if ok, body := webhook.Authenticate(one); !ok || body["X-Hasura-User-Id"] != agent.DID() {
		t.Fatalf("a good request: %v", body)
	}
	if ok, _ := webhook.Authenticate(one); ok {
		t.Error("replay allowed")
	}
	for path, status := range map[string]int{"/health": 200, "/auth": 401, "/other": 404} {
		answer := httptest.NewRecorder()
		webhook.ServeHTTP(answer, httptest.NewRequest(http.MethodGet, path, nil))
		if answer.Code != status {
			t.Errorf("%s: %d", path, answer.Code)
		}
	}
	answer := httptest.NewRecorder()
	webhook.ServeHTTP(answer, httptest.NewRequest(http.MethodPost, "/auth", nil))
	if answer.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", answer.Code)
	}
}

type panickyRegistry struct{}

func (panickyRegistry) IsRevoked(context.Context, string) (bool, error) { panic("boom") }

func TestRegistryAndAmountFailClosed(t *testing.T) {
	agent := extraAgent(t)
	intent := map[string]any{"action": "pay", "target": "files", "resource": "invoice", "amount": 5}
	check := func(guard *signer.Guard, amount func() (float64, error)) signer.GuardDecision {
		return guard.Check(extraCredential(t, agent, intent),
			signer.GuardCall{Action: "pay", Resource: "invoice", AmountFunc: amount})
	}
	d := check(extraGuard(t, agent, signer.WithGuardRevocationRegistry(panickyRegistry{})), nil)
	if d.Allowed || d.Reason != signer.GuardReasonStatusUnavailable {
		t.Errorf("a registry that panics: %+v", d)
	}
	registry := signer.NewRevocationRegistry(nil, signer.NewHTTPRevocationStore(nil))
	guard := extraGuard(t, agent, signer.WithGuardRevocationRegistry(registry))
	five := func() (float64, error) { return 5, nil }
	if d := check(guard, five); !d.Allowed {
		t.Fatalf("not revoked: %+v", d)
	}
	for name, amount := range map[string]func() (float64, error){
		"other":  func() (float64, error) { return 6, nil },
		"error":  func() (float64, error) { return 5, errors.New("no") },
		"panics": func() (float64, error) { panic("boom") },
	} {
		if d := check(guard, amount); d.Allowed || d.Reason != signer.GuardReasonMismatch {
			t.Errorf("%s: %+v", name, d)
		}
	}
	if _, err := registry.Revoke(context.Background(), agent.DID(), "lost", "", time.Time{}); err != nil {
		t.Fatal(err)
	}
	asked := false
	d = check(guard, func() (float64, error) { asked = true; return 5, nil })
	if d.Allowed || d.Reason != signer.GuardReasonRevoked || asked {
		t.Errorf("revoked: %+v, amount asked %v", d, asked)
	}
}

type brokenTracer struct{}

func (brokenTracer) StartSpan(string) signer.TelemetrySpan { panic("no tracing today") }

func TestTelemetryNeverChangesADecision(t *testing.T) {
	agent := extraAgent(t)
	if err := signer.EnableTelemetry(brokenTracer{}); err != nil {
		t.Fatal(err)
	}
	defer signer.DisableTelemetry()
	guard := extraGuard(t, agent)
	credential := extraCredential(t, agent, map[string]any{"action": "read", "target": "files", "resource": "q3"})
	if d := guard.Check(credential, signer.GuardCall{Action: "read", Resource: "q3"}); !d.Allowed {
		t.Errorf("%+v", d)
	}
	if d := guard.Check(nil, signer.GuardCall{Action: "read", Resource: "q3"}); d.Allowed {
		t.Errorf("%+v", d)
	}
}
