package core

import (
	"errors"
	"testing"
)

func TestCanonicalizeThroughTheCore(t *testing.T) {
	out, err := Canonicalize([]byte(`{"b":1,"a":[1.0,"é"]}`))
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != `{"a":[1,"é"],"b":1}` {
		t.Fatalf("got %s", out)
	}
}

func TestErrorsCarryTheCoreMessage(t *testing.T) {
	_, err := Canonicalize([]byte(`{"a":`))
	var ce *Error
	if !errors.As(err, &ce) || ce.Msg == "" {
		t.Fatalf("want a core error, got %v", err)
	}
	if _, err := Canonicalize([]byte("{\"a\":\"x\x00\"}")); !errors.Is(err, ErrNUL) {
		t.Fatalf("a NUL byte must be refused before the call, got %v", err)
	}
}

func TestIssueWipesNothingVisibleAndSigns(t *testing.T) {
	seed := make([]byte, 32)
	seed[0] = 7
	out, err := IssueCredential(map[string]any{
		"issuer": "did:web:example.com",
		"intent": map[string]any{"action": "read", "target": "t", "resource": "https://x/y"},
		"now":    "2026-04-26T10:00:00Z",
	}, map[string][]byte{"ed25519Seed": seed})
	if err != nil {
		t.Fatal(err)
	}
	var cred map[string]any
	if err := Into(out, &cred); err != nil || cred["proof"] == nil {
		t.Fatalf("no signed credential: %v %s", err, out)
	}
	if seed[0] != 7 {
		t.Fatal("the caller's seed must not be changed")
	}
}

func TestVersion(t *testing.T) {
	if Version() == "" {
		t.Fatal("no version")
	}
}

func TestRoboticsCall(t *testing.T) {
	out, err := Robotics("genesis_prev_hash", map[string]any{})
	if err != nil || string(out) != `"uAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"` {
		t.Fatalf("genesis: %s %v", out, err)
	}
	if _, err := Robotics("no_such_facade", map[string]any{}); err == nil {
		t.Fatal("an unknown facade must be refused")
	}
}
