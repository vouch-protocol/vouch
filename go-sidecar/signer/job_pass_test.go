package signer_test

// Job passes and session proofs, Go side (test-vectors/job/job-pass.json): a
// call under a card counted at a vitals service needs that card's job pass and
// a proof by the session key it names. The core decides; the Go guard passes
// the card, the proof and the signed call on.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

type jobPassCase struct {
	What    string         `json:"what"`
	Request map[string]any `json:"request"`
	Code    *string        `json:"code"`
}

func jobPassCases(t *testing.T) []jobPassCase {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "job", "job-pass.json"))
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Cases []jobPassCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	return file.Cases
}

func jobPassCaseOf(t *testing.T, what string) map[string]any {
	t.Helper()
	for _, c := range jobPassCases(t) {
		if c.What == what {
			return c.Request
		}
	}
	t.Fatalf("no case %q", what)
	return nil
}

func TestTheGoGuardWantsTheJobPassAndTheSessionProof(t *testing.T) {
	request := jobPassCaseOf(t, "the call has its job pass and a session proof")
	credential := request["call"].(map[string]any)
	subject := credential["credentialSubject"].(map[string]any)
	chain := subject["delegationChain"].([]any)
	card := chain[0].(map[string]any)["parentCredential"].(map[string]any)
	owner, _ := card["issuer"].(string)
	if owner == "" {
		owner = card["issuer"].(map[string]any)["id"].(string)
	}
	resource := subject["intent"].(map[string]any)["resource"].(string)
	now, _ := time.Parse(time.RFC3339, "2026-12-28T10:00:00Z")
	store, err := signer.NewMemoryJobStore("")
	if err != nil {
		t.Fatal(err)
	}
	doc := map[string]any{
		"target": "acme-dev", "checks": map[string]any{"revocation": false}, "audit": false,
		"trust": map[string]any{"roots": []any{owner}},
		"rules": []any{map[string]any{"did": "*", "allow": []any{map[string]any{"action": "*", "resource": "job:*/*"}}}},
	}
	viaCheckCall := false
	decide := func(livePass, proof any) string {
		guard, err := loadPolicy(t, doc).Guard(
			signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)),
			signer.WithGuardClock(func() time.Time { return now }),
			signer.WithGuardLog(nil),
			signer.WithGuardJobStore(store),
		)
		if err != nil {
			t.Fatal(err)
		}
		var d signer.GuardDecision
		if viaCheckCall {
			// The signed call as SignCall gives it, with the pass and the
			// proof beside it.
			signed := map[string]any{"action": "run_tests", "arguments": map[string]any{}, "credential": credential}
			d = guard.CheckCall(signed, signer.CheckCallOptions{LivePass: livePass, SessionProof: proof})
		} else {
			d = guard.Check(credential, signer.GuardCall{
				Action: "run_tests", Resource: resource, Arguments: map[string]any{},
				LivePass: livePass, SessionProof: proof,
			})
		}
		if d.Allowed {
			return "allowed"
		}
		if d.Code == "" {
			return d.Reason
		}
		return d.Code
	}
	pass, proof := request["livePass"], request["sessionProof"]
	other := jobPassCaseOf(t, "a pass from another vitals service")["livePass"]
	thief := jobPassCaseOf(t, "a session proof by another key")["sessionProof"]
	for _, c := range []struct {
		what            string
		livePass, proof any
		want            string
	}{
		// With both, the session step passes, and the job step goes on to
		// the counter: here a memory store, not the card's vitals.
		{"both", pass, proof, "job_wrong_store"},
		{"no proof", pass, nil, "job_session_proof_missing"},
		{"no pass", nil, proof, "job_pass_missing"},
		{"another vitals", other, proof, "job_pass_wrong_vitals"},
		{"another key", pass, thief, "job_session_proof_invalid"},
	} {
		for _, call := range []bool{false, true} {
			viaCheckCall = call
			if got := decide(c.livePass, c.proof); got != c.want {
				t.Errorf("%s (CheckCall %v): got %s, want %s", c.what, call, got, c.want)
			}
		}
	}
}
