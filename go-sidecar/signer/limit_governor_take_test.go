package signer_test

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/policy"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// taskGrantTool is a tool that takes calls under a task grant of calls
// calls, and signs fresh credentials for it.
type taskGrantTool struct {
	tool  *signer.TaskGrantGuard
	store *signer.MemoryReplayStore
	sign  func() map[string]any
	right map[string]any
}

func newTaskGrantTool(t *testing.T, calls int) taskGrantTool {
	t.Helper()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	party := func() *signer.Signer {
		agent, err := signer.NewAgentIdentity("")
		check(err)
		return agent.Signer()
	}
	owner, governor, worker := party(), party(), party()
	store := signer.NewMemoryReplayStore(0)
	guardFor := func(text []byte, err error) *signer.Guard {
		t.Helper()
		check(err)
		parsed, err := policy.Parse(text, "governor", func(string) string { return "" })
		check(err)
		guard, err := signer.NewGuard(parsed.GuardPolicy(), signer.WithAudit(signer.Audit{Off: true}),
			signer.WithGuardLog(func(string, signer.GuardDecision) {}), signer.WithGuardReplayStore(store))
		check(err)
		return guard
	}
	request := "send the note to ana@example.com"
	owned, err := signer.SignOwnerRequest(owner, request, governor.DID(), 300, time.Time{})
	check(err)
	levels := signer.NewInputLevels(guardFor(signer.InputPolicy(owner.DID(), governor.DID(), "", nil)),
		signer.InputLevelsOptions{OwnerDID: owner.DID(), WorkerDID: worker.DID()})
	assignment, err := levels.Assign(map[string]any{
		"owner_policy":    request,
		"owner_signature": map[string]any{"credential": owned},
	})
	check(err)
	standing, err := owner.Sign(signer.SignOptions{ValidSeconds: 600, Intent: map[string]any{
		"action": "send_email", "target": "mail", "resource": "tool-call", "delegatee": governor.DID(),
	}})
	check(err)
	plan, err := signer.CompileTask(governor, signer.CompileTaskOptions{
		Tools: map[string]any{"send_email": map[string]any{
			"arguments": map[string]any{"to": map[string]any{"value": "ana@example.com", "source": "owner"}},
			"calls":     calls,
		}},
		Assignment: assignment, Standing: standing, Worker: worker.DID(), Target: "mail",
	})
	check(err)
	chain := plan.Grants["send_email"]
	tool := signer.NewTaskGrantGuard(
		guardFor(signer.ToolPolicy(map[string]any{
			"owner": owner.DID(), "target": "mail", "tools": map[string]any{"send_email": "routine"},
		})),
		signer.TaskGrantGuardOptions{GovernorDID: governor.DID()},
	)
	right := map[string]any{"to": "ana@example.com"}
	anchors := []any{map[string]any{"type": "artifact", "claim": "asked", "ref": "urn:request:1", "evidenceHash": "uAAAA"}}
	sign := func() map[string]any {
		t.Helper()
		call, err := signer.SignGovernedCall(worker, chain, "send_email", right,
			signer.GovernedCallOptions{Target: "mail", Anchors: anchors})
		check(err)
		return call.Credential
	}
	return taskGrantTool{tool: tool, store: store, sign: sign, right: right}
}

// replayKeyOf is the replay key the guard marks for credential.
func replayKeyOf(t *testing.T, credential map[string]any) string {
	t.Helper()
	issuer, _ := credential["issuer"].(string)
	if m, ok := credential["issuer"].(map[string]any); ok {
		issuer, _ = m["id"].(string)
	}
	proofs, ok := credential["proof"].([]any)
	if !ok {
		proofs = []any{credential["proof"]}
	}
	for _, p := range proofs {
		proof, _ := p.(map[string]any)
		if proof["cryptosuite"] == "eddsa-jcs-2022" {
			value, _ := proof["proofValue"].(string)
			if key := signer.ReplayKey(issuer, value); key != "" {
				return key
			}
		}
	}
	t.Fatal("no eddsa-jcs-2022 proof")
	return ""
}

func TestACallRefusedAfterTheGrantRuleTakesNoCall(t *testing.T) {
	fx := newTaskGrantTool(t, 2)
	// This credential was used already, elsewhere on the same store: the
	// guard's mark refuses it, after the grant's rule said yes.
	used := fx.sign()
	if fresh, err := fx.store.CheckAndMark(replayKeyOf(t, used), time.Now().Add(time.Hour)); err != nil || !fresh {
		t.Fatal(fresh, err)
	}
	refused := fx.tool.Check(used, "send_email", fx.right)
	if refused.Allowed || refused.Reason != signer.GuardReasonAlreadyUsed {
		t.Fatalf("got %+v", refused.GuardDecision)
	}
	// The grant still has both of its calls.
	for i := 0; i < 2; i++ {
		if d := fx.tool.Check(fx.sign(), "send_email", fx.right); !d.Allowed {
			t.Fatalf("call %d: %s %s %s", i, d.Reason, d.Detail, d.Note)
		}
	}
	if d := fx.tool.Check(fx.sign(), "send_email", fx.right); d.Allowed {
		t.Fatal("a third call ran under a grant of two")
	}
}

func TestManyCallsAtOnceNeverRunPastTheGrant(t *testing.T) {
	const calls, tries = 3, 24
	fx := newTaskGrantTool(t, calls)
	credentials := make([]map[string]any, tries)
	for i := range credentials {
		credentials[i] = fx.sign()
	}
	var allowed atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for _, credential := range credentials {
		wg.Add(1)
		go func(credential map[string]any) {
			defer wg.Done()
			<-start
			if fx.tool.Check(credential, "send_email", fx.right).Allowed {
				allowed.Add(1)
			}
		}(credential)
	}
	close(start)
	wg.Wait()
	if got := allowed.Load(); got != calls {
		t.Fatalf("%d calls ran under a grant of %d", got, calls)
	}
}
