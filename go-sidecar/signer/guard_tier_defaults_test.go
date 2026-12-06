package signer_test

import (
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// A critical tier that requires a session and leaves trustThreshold out
// needs 0.9, as in Python and TypeScript: a voucher whose trust has decayed
// to about 0.61 is refused there, and still counts on a routine tier.
func TestAnUnwrittenTrustThresholdTakesTheTierDefault(t *testing.T) {
	agent, validator := newParty(t), newParty(t)
	now := time.Now().UTC().Truncate(time.Second)
	doc := map[string]any{
		"trust":     map[string]any{"issuers": []any{agent.did}},
		"heartbeat": map[string]any{"trustedValidators": []any{validator.did}, "quorum": 1},
		"freshness": map[string]any{"tiers": map[string]any{
			"critical": map[string]any{"requireSession": true},
			"routine":  map[string]any{"requireSession": true},
		}},
	}
	g := newGuard(t, doc, now)
	from := now.Add(-50 * time.Second)
	v := map[string]any{
		"@context":   []any{"https://www.w3.org/ns/credentials/v2"},
		"type":       []any{"VerifiableCredential", "SessionVoucher"},
		"issuer":     validator.did,
		"validFrom":  from.Format(time.RFC3339),
		"validUntil": from.Add(300 * time.Second).Format(time.RFC3339),
		"credentialSubject": map[string]any{
			"id":           agent.did,
			"initialTrust": 1.0,
			"decayLambda":  0.01,
		},
	}
	signed, err := validator.sign.AttachProof(v)
	if err != nil {
		t.Fatal(err)
	}
	critical := call("read", "c")
	critical.Tier, critical.SessionVoucher = "critical", signed
	if d := g.Check(credential(t, agent, "read", "c"), critical); d.Allowed || d.Reason != signer.GuardReasonLowTrust {
		t.Fatalf("critical tier at trust 0.61: %+v", d)
	}
	routine := call("read", "r")
	routine.Tier, routine.SessionVoucher = "routine", signed
	if d := g.Check(credential(t, agent, "read", "r"), routine); !d.Allowed {
		t.Fatalf("routine tier at trust 0.61: %+v", d)
	}
}
