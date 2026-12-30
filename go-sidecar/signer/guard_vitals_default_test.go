package signer_test

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// A policy that names a vitals service asks for a live pass on every tier,
// unless a tier writes "requireSession": false.
func TestGuardVitalsServiceAsksForALivePass(t *testing.T) {
	agent, vitals := newParty(t), newParty(t)
	now := time.Now().UTC().Truncate(time.Second)
	off := map[string]any{"requireSession": false}
	const line = "but these tiers take calls with no live pass"

	for _, c := range []struct {
		name    string
		vitals  []any
		tiers   map[string]any
		tier    string
		allowed bool
		said    string
	}{
		{"nothing written, routine", []any{vitals.did}, nil, "routine", false, ""},
		{"nothing written, sensitive", []any{vitals.did}, nil, "sensitive", false, ""},
		{"nothing written, critical", []any{vitals.did}, nil, "critical", false, ""},
		{"another setting written", []any{vitals.did},
			map[string]any{"routine": map[string]any{"trustThreshold": 0.1}}, "routine", false, ""},
		{"written false", []any{vitals.did},
			map[string]any{"routine": off, "sensitive": off}, "routine", true, "pass: routine, sensitive"},
		{"another tier written false", []any{vitals.did},
			map[string]any{"routine": off}, "critical", false, "pass: routine"},
		{"no vitals service", []any{}, nil, "routine", true, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			var out bytes.Buffer
			doc := map[string]any{
				"trust":     map[string]any{"issuers": []any{agent.did}},
				"heartbeat": map[string]any{"vitals": c.vitals},
			}
			if c.tiers != nil {
				doc["freshness"] = map[string]any{"tiers": c.tiers}
			}
			if _, has := doc["target"]; !has {
				doc["target"] = guardTarget
			}
			doc["rules"] = allowAll
			doc["checks"] = map[string]any{"revocation": false}
			// The start-up line goes through the guard's own log.
			g, err := loadPolicy(t, doc).Guard(
				signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)),
				signer.WithGuardClock(func() time.Time { return now }),
				signer.WithGuardLog(func(line string, _ signer.GuardDecision) {
					if strings.Contains(line, "no live pass") {
						out.WriteString(line + "\n")
					}
				}),
			)
			if err != nil {
				t.Fatalf("guard: %v", err)
			}
			asked := call("read", "a")
			asked.Tier = c.tier
			d := g.Check(credential(t, agent, "read", "a"), asked)
			if d.Allowed != c.allowed || (!c.allowed && d.Reason != signer.GuardReasonNoSession) {
				t.Fatalf("decision: %+v", d)
			}
			said := strings.Count(out.String(), line)
			if (c.said == "" && said != 0) || (c.said != "" && (said != 1 || !strings.Contains(out.String(), c.said+"\n"))) {
				t.Fatalf("start-up line: %q", out.String())
			}
		})
	}
}

// A guard whose settings are built in code and list no tier asks too.
func TestGuardBuiltInCodeWithAVitalsServiceAsksForALivePass(t *testing.T) {
	agent, vitals := newParty(t), newParty(t)
	g, err := signer.NewGuard(signer.GuardPolicy{
		Target: guardTarget, Issuers: []string{agent.did}, TrustedVitals: []string{vitals.did},
		Rules: func(string, string, string, string) (bool, string, string, string) { return true, "", "", "routine" },
	}, signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)), signer.WithGuardLog(nil))
	if err != nil {
		t.Fatal(err)
	}
	if d := g.Check(credential(t, agent, "read", "a"), call("read", "a")); d.Allowed || d.Reason != signer.GuardReasonNoSession {
		t.Fatalf("decision: %+v", d)
	}
}
