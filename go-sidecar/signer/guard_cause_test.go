package signer

import (
	"strings"
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/shown"
)

// When a grant is refused over its proofs, the guard's log line names the
// cause. The caller gets the same fixed reason as before.
func TestTheLogNamesWhichProofOfAGrantWasRefused(t *testing.T) {
	for _, tc := range []struct {
		both, pinned bool
		cause        string
	}{
		{true, false, "a proof whose key is not known"},
		{false, true, "a post-quantum proof is missing"},
	} {
		root, agent := didKeySigner(t), didKeySigner(t)
		sign := root.Sign
		if tc.both {
			sign = root.SignPostQuantum
		}
		grant, err := sign(SignOptions{Intent: map[string]any{
			"action": "read", "target": "files", "resource": "db", "delegatee": agent.DID(),
		}})
		if err != nil {
			t.Fatal(err)
		}
		policy := GuardPolicy{Target: "files", Roots: []string{root.DID()}, DelegatesAccepted: true, Rules: allowRules("")}
		if tc.pinned {
			ed, err := root.PublicKeyMultikey()
			if err != nil {
				t.Fatal(err)
			}
			ml, err := root.PublicKeyMLDSA44Multikey()
			if err != nil {
				t.Fatal(err)
			}
			policy.Keys = map[string]GuardKey{root.DID(): {Ed25519: ed, MLDSA44: ml}}
		}
		var lines []string
		g, err := NewGuard(policy, WithGuardReplayStore(NewMemoryReplayStore(10)),
			WithGuardLog(func(line string, _ GuardDecision) { lines = append(lines, line) }))
		if err != nil {
			t.Fatal(err)
		}
		cred, err := agent.Sign(SignOptions{
			Intent:           map[string]any{"action": "read", "target": "files", "resource": "db/x"},
			ParentCredential: grant,
		})
		if err != nil {
			t.Fatal(err)
		}
		d := g.Check(cred, GuardCall{Action: "read", Resource: "db/x"})
		if d.Reason != GuardReasonDidNotVerify || strings.Contains(d.Detail, "proof") {
			t.Errorf("both=%v pinned=%v: refusal %+v", tc.both, tc.pinned, d)
		}
		if len(lines) != 1 || !strings.Contains(lines[0], "["+tc.cause+"]") {
			t.Errorf("both=%v pinned=%v: log %q, want %q", tc.both, tc.pinned, lines, tc.cause)
		}
	}
}

// What a caller sends may not write lines of its own in the log.
func TestACallerCannotForgeALogLine(t *testing.T) {
	var lines []string
	g, err := NewGuard(GuardPolicy{Target: "files", AllowAnyIssuer: true, Rules: allowRules("")},
		WithGuardReplayStore(NewMemoryReplayStore(10)),
		WithGuardLog(func(line string, _ GuardDecision) { lines = append(lines, line) }))
	if err != nil {
		t.Fatal(err)
	}
	actions := []string{"read\nALLOW  did:web:boss.example  pay", "read\x1b[31m", "read\u2028x", strings.Repeat("a", 5000)}
	for _, action := range actions {
		g.Check(nil, GuardCall{Action: action, Resource: "db/x"})
	}
	if len(lines) != len(actions) {
		t.Fatalf("%d lines", len(lines))
	}
	for i, line := range lines {
		if strings.ContainsAny(line, "\n\x1b\u2028") || len(line) > 300 || !strings.Contains(line, "no credential") {
			t.Errorf("%q", line)
		}
		// A refused line shows a digest of the action, never the action.
		if !strings.Contains(line, "  "+shown.Digest(actions[i])+"  ") || strings.Contains(line, "read") || strings.Contains(line, "aaaa") {
			t.Errorf("%q", line)
		}
	}
}
