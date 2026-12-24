package core

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// saysYes reports whether an answer holds a yes a caller could act on.
func saysYes(value any) bool {
	switch v := value.(type) {
	case map[string]any:
		for name, member := range v {
			if (name == "allow" || name == "allowed") && member != false {
				return true
			}
			if saysYes(member) {
				return true
			}
		}
	case []any:
		for _, item := range v {
			if saysYes(item) {
				return true
			}
		}
	}
	return false
}

// These hold for the finished core and for a build that does not have a rule
// yet: a bad request is an error or a refusal, never a yes.
func TestPolicyAndGuardRulesNeverSayYesByMistake(t *testing.T) {
	policy := `{"version":1,"target":"files","trust":{"allowAnyIssuer":true},` +
		`"rules":[{"did":"*","allow":[{"action":"*","resource":"**"}]}]}`
	call := map[string]any{"action": "read", "target": "files", "resource": "a/b", "consume": true}
	step := func(change map[string]any) map[string]any {
		out := map[string]any{
			"fn": "step", "policy": policy, "credential": "not a credential", "call": call,
			"now": "2026-12-24T10:00:00Z", "revokedList": nil, "can": []string{}, "answers": map[string]any{},
		}
		for name, value := range change {
			out[name] = value
		}
		return out
	}
	check := func(policy any) map[string]any {
		return map[string]any{
			"fn": "check", "policy": policy, "did": "did:web:a.example", "action": "read",
			"target": "files", "resource": "a/b", "chain": []string{},
		}
	}
	cases := []struct {
		name    string
		rule    func(any) ([]byte, error)
		request any
	}{
		{"no rule name", PolicyRules, map[string]any{}},
		{"no rule name", GuardRules, map[string]any{}},
		{"not an object", PolicyRules, []any{"check"}},
		{"not an object", GuardRules, true},
		{"unknown rule", PolicyRules, map[string]any{"fn": "step"}},
		{"unknown rule", GuardRules, map[string]any{"fn": "check"}},
		{"no policy", PolicyRules, check(nil)},
		{"empty policy", PolicyRules, check("")},
		{"a policy with no rules", PolicyRules, check(`{"version":1}`)},
		{"no credential", GuardRules, step(map[string]any{"credential": nil})},
		{"not a credential", GuardRules, step(nil)},
		{"a yes from the caller", GuardRules, step(map[string]any{"allowed": true})},
		{"no policy", GuardRules, step(map[string]any{"policy": nil})},
		{"no clock", GuardRules, step(map[string]any{"now": nil})},
	}
	for _, c := range cases {
		out, err := c.rule(c.request)
		if err != nil {
			var refused *Error
			if !errors.As(err, &refused) || refused.Msg == "" || out != nil {
				t.Errorf("%s: want the core's error and no answer, got %v %s", c.name, err, out)
			}
			continue
		}
		var answer any
		if err := json.Unmarshal(out, &answer); err != nil {
			t.Errorf("%s: the answer is not JSON: %v", c.name, err)
		}
		if saysYes(answer) {
			t.Errorf("%s: got a yes: %s", c.name, out)
		}
	}
	// A NUL byte would cut the request short, so the call is not made.
	if _, err := GuardRules(json.RawMessage("{\"fn\":\"step\x00\"}")); err == nil {
		t.Error("a request with a NUL byte was sent")
	}
}

// A library that gives back nothing at all is an error too.
func TestNoAnswerIsAnError(t *testing.T) {
	out, err := take(nil, nil)
	if err == nil || out != nil || !strings.Contains(err.Error(), "no answer") {
		t.Fatalf("got %s %v", out, err)
	}
}
