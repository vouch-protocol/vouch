package signer_test

import (
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
	"github.com/vouch-protocol/vouch/go-sidecar/spiffe"
)

// sayDetail is a peer check that refuses every call with one detail.
type sayDetail string

func (d sayDetail) Refusal(string, string, any, ed25519.PublicKey, time.Time) string {
	return string(d)
}

// The refused line copies package spiffe's details by hand (spiffe imports
// signer). Each one must still show on the line, in brackets.
func TestEverySpiffeDetailShowsOnTheRefusedLine(t *testing.T) {
	agent := newParty(t)
	for _, detail := range spiffe.Details {
		var lines []string
		g, err := loadPolicy(t, map[string]any{
			"target": guardTarget,
			"trust":  map[string]any{"issuers": []any{agent.did}},
			"rules":  allowAll,
			"checks": map[string]any{"revocation": false},
		}).Guard(
			signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)),
			signer.WithGuardPeerCheck(sayDetail(detail)),
			signer.WithGuardLog(func(line string, _ signer.GuardDecision) { lines = append(lines, line) }),
		)
		if err != nil {
			t.Fatal(err)
		}
		if d := g.Check(credential(t, agent, "read", "r"), call("read", "r")); d.Allowed || d.Detail != detail {
			t.Fatalf("%q: %+v", detail, d)
		}
		if len(lines) != 1 || !strings.Contains(lines[0], "("+detail+")") {
			t.Fatalf("%q is not on the line: %q", detail, lines)
		}
	}
}
