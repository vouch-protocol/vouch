package signer

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

// proofCount is how many proofs a credential carries.
func proofCount(t *testing.T, cred map[string]any) int {
	t.Helper()
	switch proof := cred["proof"].(type) {
	case []any:
		return len(proof)
	case map[string]any:
		return 1
	}
	t.Fatalf("no proof: %v", cred["proof"])
	return 0
}

// classicalAgent is an identity with no post-quantum key.
func classicalAgent(t *testing.T) *AgentIdentity {
	t.Helper()
	made, err := GenerateIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	agent, err := LoadAgentIdentity(Config{DID: made.DID, Ed25519Seed: made.Seed})
	if err != nil {
		t.Fatal(err)
	}
	return agent
}

func TestSignToolsSignsBothProofsByDefault(t *testing.T) {
	realPQDefaults(t)
	t.Setenv("VOUCH_GRANT", "")
	os.Unsetenv("VOUCH_GRANT")
	run := func(agent *AgentIdentity, postQuantum *bool) (map[string]any, error) {
		var seen map[string]any
		tools, err := SignTools(agent, map[string]ToolFunc{
			"read": func(_ context.Context, _ map[string]any, credential map[string]any) (any, error) {
				seen = credential
				return nil, nil
			},
		}, SignToolsOptions{Target: "crm", Resource: "customers/{id}", PostQuantum: postQuantum})
		if err != nil {
			t.Fatal(err)
		}
		_, err = tools["read"](context.Background(), map[string]any{"id": "7"})
		return seen, err
	}
	agent, err := NewAgentIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	cred, err := run(agent, nil)
	if err != nil || proofCount(t, cred) != 2 {
		t.Fatalf("default: %v", err)
	}
	if ok, _, err := Verify(cred, agent.signer.PublicKeyEd25519(), 30, agent.signer.PublicKeyMLDSA()); !ok || err != nil {
		t.Fatalf("the call does not verify with both keys: %v", err)
	}
	cred, err = run(agent, Bool(false))
	if err != nil || proofCount(t, cred) != 1 {
		t.Fatalf("opt-out: %v", err)
	}
	// An identity with no ML-DSA key refuses by default and names the way out.
	classical := classicalAgent(t)
	var refused *SigningRefused
	if _, err := run(classical, nil); !errors.As(err, &refused) || !strings.Contains(err.Error(), "holds no post-quantum key") || !strings.Contains(err.Error(), "PostQuantum") {
		t.Fatalf("no ML-DSA key, default: %v", err)
	}
	if cred, err := run(classical, Bool(false)); err != nil || proofCount(t, cred) != 1 {
		t.Fatalf("no ML-DSA key, opt-out: %v", err)
	}
}

func TestCallSignsBothProofsByDefault(t *testing.T) {
	realPQDefaults(t)
	t.Setenv("VOUCH_GRANT", "")
	os.Unsetenv("VOUCH_GRANT")
	listed := json.RawMessage(`{"tools":[{"name":"read","inputSchema":{"type":"object","properties":{"id":{"type":"string"}}},` +
		`"_meta":{"com.vouch-protocol/intent":{"resource":"customers/{id}"}}}]}`)
	call := func(agent *AgentIdentity, postQuantum *bool) (map[string]any, error) {
		var sent *ToolRequest
		session := &McpSession{
			ListTools: func(context.Context, string) (json.RawMessage, error) { return listed, nil },
			CallTool: func(_ context.Context, r ToolRequest) (json.RawMessage, error) {
				sent = &r
				return json.RawMessage(`{"content":[]}`), nil
			},
		}
		_, err := agent.Call(context.Background(), session, "read", map[string]any{"id": "7"}, CallOptions{Target: "crm", PostQuantum: postQuantum})
		if err != nil {
			return nil, err
		}
		var meta map[string]map[string]any
		if sent == nil || json.Unmarshal(sent.Meta, &meta) != nil {
			t.Fatal("nothing sent")
		}
		return meta["com.vouch-protocol/credential"], nil
	}
	agent, err := NewAgentIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	if cred, err := call(agent, nil); err != nil || proofCount(t, cred) != 2 {
		t.Fatalf("default: %v", err)
	}
	if cred, err := call(agent, Bool(false)); err != nil || proofCount(t, cred) != 1 {
		t.Fatalf("opt-out: %v", err)
	}
	classical := classicalAgent(t)
	var notSent *CallNotSent
	if _, err := call(classical, nil); !errors.As(err, &notSent) || !strings.Contains(err.Error(), "holds no post-quantum key") {
		t.Fatalf("no ML-DSA key, default: %v", err)
	}
	if cred, err := call(classical, Bool(false)); err != nil || proofCount(t, cred) != 1 {
		t.Fatalf("no ML-DSA key, opt-out: %v", err)
	}
}
