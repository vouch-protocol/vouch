package signer_test

import (
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/policy"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

func TestTaskFromRequestToTool(t *testing.T) {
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
	owner, governor, peer, worker := party(), party(), party(), party()
	guardFor := func(text []byte, err error) *signer.Guard {
		t.Helper()
		check(err)
		parsed, err := policy.Parse(text, "governor", func(string) string { return "" })
		check(err)
		guard, err := signer.NewGuard(parsed.GuardPolicy(), signer.WithAudit(signer.Audit{Off: true}),
			signer.WithGuardLog(func(string, signer.GuardDecision) {}))
		check(err)
		return guard
	}

	request, message := "send the note to ana@example.com", "the note is ready"
	owned, err := signer.SignOwnerRequest(owner, request, governor.DID(), 300, time.Time{})
	check(err)
	grant, err := signer.PeerGrant(owner, peer.DID(), []string{"data"}, governor.DID(), 600, time.Time{})
	check(err)
	anchors := []any{map[string]any{"type": "artifact", "claim": "asked", "ref": "urn:request:1", "evidenceHash": "uAAAA"}}
	said, err := signer.SignPeerMessage(peer, message, signer.PeerMessageOptions{
		Scope: "data", GovernorDID: governor.DID(), Anchors: anchors, Grant: grant, ValidSeconds: 300,
	})
	check(err)
	levels := signer.NewInputLevels(guardFor(signer.InputPolicy(owner.DID(), governor.DID(), "", nil)),
		signer.InputLevelsOptions{OwnerDID: owner.DID(), WorkerDID: worker.DID()})
	assignment, err := levels.Assign(map[string]any{
		"owner_policy":    request,
		"owner_signature": map[string]any{"credential": owned},
		"peer_inputs":     []any{map[string]any{"text": message, "source": "peer", "credential": said}},
	})
	check(err)
	if denied, _ := assignment["denied"].([]any); len(denied) != 0 {
		t.Fatal(assignment)
	}
	if spans, _ := assignment["spans"].([]any); len(spans) < 2 {
		t.Fatal(assignment)
	}

	standing, err := owner.Sign(signer.SignOptions{ValidSeconds: 600, Intent: map[string]any{
		"action": "send_email", "target": "mail", "resource": "tool-call", "delegatee": governor.DID(),
	}})
	check(err)
	key := governor.PublicKeyEd25519()
	epochs, err := signer.NewAuthorityEpochs(map[string]ed25519.PublicKey{governor.DID(): key})
	check(err)
	store := signer.NewMemoryLimitStore(0)
	issuing := signer.NewIssuingEpochs(governor, signer.PublishTo(epochs), signer.IssuingEpochsOptions{Store: store})
	epoch, err := issuing.Start(worker.DID())
	check(err)
	compile := func() []map[string]any {
		t.Helper()
		plan, err := signer.CompileTask(governor, signer.CompileTaskOptions{
			Tools: map[string]any{"send_email": map[string]any{
				"arguments": map[string]any{"to": map[string]any{"value": "ana@example.com", "source": "owner"}},
				"calls":     2,
			}},
			Assignment: assignment, Standing: standing, Worker: worker.DID(), Target: "mail", WorkerEpoch: &epoch,
		})
		check(err)
		return plan.Grants["send_email"]
	}
	chain := compile()
	tool := signer.NewTaskGrantGuard(
		guardFor(signer.ToolPolicy(map[string]any{
			"owner": owner.DID(), "target": "mail", "tools": map[string]any{"send_email": "routine"},
		})),
		signer.TaskGrantGuardOptions{GovernorDID: governor.DID(), Epochs: epochs},
	)
	right := map[string]any{"to": "ana@example.com"}
	sign := func(chain []map[string]any) map[string]any {
		t.Helper()
		call, err := signer.SignGovernedCall(worker, chain, "send_email", right,
			signer.GovernedCallOptions{Target: "mail", Anchors: anchors})
		check(err)
		return call.Credential
	}
	want := func(d signer.TaskDecision, allowed bool) {
		t.Helper()
		if d.Allowed != allowed {
			t.Fatal(d.Reason, d.Detail, d.Note)
		}
	}
	first := sign(chain)
	want(tool.Check(first, "send_email", map[string]any{"to": "eve@evil.example"}), false)
	ran := tool.Check(first, "send_email", right)
	want(ran, true)
	if ran.Arguments["to"] != "ana@example.com" {
		t.Fatal(ran.Arguments)
	}
	want(tool.Check(first, "send_email", right), false) // the same call again
	want(tool.Check(sign(chain), "send_email", right), true)
	want(tool.Check(sign(chain), "send_email", right), false) // past the grant's two calls

	before := sign(compile())
	// A restart over the same store still cancels.
	restarted := signer.NewIssuingEpochs(governor, signer.PublishTo(epochs), signer.IssuingEpochsOptions{Store: store})
	next, err := restarted.Cancel(worker.DID())
	check(err)
	if next != epoch+1 {
		t.Fatal(next)
	}
	want(tool.Check(before, "send_email", right), false)
	if _, err := issuing.Start(worker.DID()); err == nil {
		t.Fatal("a second start was taken")
	}
	// A governor the tools do not trust cannot publish.
	wrong := signer.NewIssuingEpochs(worker, signer.PublishTo(epochs), signer.IssuingEpochsOptions{Store: signer.NewMemoryLimitStore(0)})
	if _, err := wrong.Start(peer.DID()); err == nil {
		t.Fatal("a state under an unknown key was taken")
	}

	record, err := signer.BuildDecisionRecord(map[string]any{
		"assignment": assignment, "requestId": "r-1", "governor": governor.DID(), "verdict": "deny", "reasons": []any{"test"},
	})
	check(err)
	signed, err := signer.SignDecisionRecord(record, governor)
	check(err)
	if ok, why, err := signer.VerifyDecisionRecord(signed, governor.DID(), nil); !ok || err != nil {
		t.Fatal(why, err)
	}
	signed["requestId"] = "r-2"
	if ok, _, _ := signer.VerifyDecisionRecord(signed, governor.DID(), nil); ok {
		t.Fatal("a changed record verified")
	}
}
