package signer

import (
	"strings"
	"testing"
	"time"
)

func TestDelegateUnderAnExpiredGrantSaysWhenItEnded(t *testing.T) {
	t.Setenv("VOUCH_DIR", t.TempDir())
	var agents [3]*AgentIdentity
	for i := range agents {
		agent, err := NewAgentIdentity("")
		if err != nil {
			t.Fatal(err)
		}
		agents[i] = agent
	}
	owner, helper, other := agents[0], agents[1], agents[2]
	options := DelegateOptions{Action: "read", Target: "files", Resource: "reports", To: helper.DID(), ValidSeconds: 300}
	// The grant is made at a fixed time long past, so it has ended.
	made := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	timeNow = func() time.Time { return made }
	defer func() { timeNow = time.Now }()
	chain, err := owner.Delegate(options)
	if err != nil {
		t.Fatal(err)
	}
	timeNow = time.Now

	options.To, options.ValidSeconds, options.ParentChain = other.DID(), 0, chain
	_, err = helper.Delegate(options)
	if err == nil {
		t.Fatal("expected a refusal")
	}
	want := "Delegation refused: the parent grant has expired. This permission ended at 2026-05-01 10:05 UTC. " +
		"Ask whoever gave it for a new one. To make the next one last longer, give valid_seconds (on the command line, --valid-for)."
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("got %q, want %q", err.Error(), want)
	}
}
