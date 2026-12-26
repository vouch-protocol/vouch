package signer_test

import (
	"strings"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

func TestDelegateUnderAnExpiredGrantSaysWhenItEnded(t *testing.T) {
	t.Setenv("VOUCH_DIR", t.TempDir())
	var agents [3]*signer.AgentIdentity
	for i := range agents {
		agent, err := signer.NewAgentIdentity("")
		if err != nil {
			t.Fatal(err)
		}
		agents[i] = agent
	}
	owner, helper, other := agents[0], agents[1], agents[2]
	options := signer.DelegateOptions{Action: "read", Target: "files", Resource: "reports", To: helper.DID(), ValidSeconds: 1}
	chain, err := owner.Delegate(options)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond)

	options.To, options.ValidSeconds, options.ParentChain = other.DID(), 0, chain
	_, err = helper.Delegate(options)
	if err == nil {
		t.Fatal("expected a refusal")
	}
	ended := strings.Replace(chain[0]["validUntil"].(string)[:16], "T", " ", 1)
	want := "Delegation refused: the parent grant has expired. This permission ended at " + ended + " UTC. " +
		"Ask whoever gave it for a new one. To make the next one last longer, give valid_seconds (on the command line, --valid-for)."
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("got %q, want %q", err.Error(), want)
	}
}
