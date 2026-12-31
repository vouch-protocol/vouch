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
			map[string]any{"routine": off, "sensitive": off}, "routine", true, `"requireSession": false: routine, sensitive`},
		{"another tier written false", []any{vitals.did},
			map[string]any{"routine": off}, "critical", false, `"requireSession": false: routine`},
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

// A policy file that names no vitals service, with one added in code before
// the guard starts, asks for a live pass on every tier: the file wrote no
// requireSession, so nothing turns the pass off.
func TestGuardFileWithNoVitalsAndOneAddedInCodeAsksForALivePass(t *testing.T) {
	agent, vitals := newParty(t), newParty(t)
	doc := map[string]any{
		"target": guardTarget, "trust": map[string]any{"issuers": []any{agent.did}},
		"rules": allowAll, "checks": map[string]any{"revocation": false},
		"freshness": map[string]any{"tiers": map[string]any{"routine": map[string]any{"trustThreshold": 0.1}}},
	}
	p := loadPolicy(t, doc)
	for name, tier := range p.Tiers {
		if tier.RequireSession != nil {
			t.Fatalf("%s: requireSession was not written, but reads %v", name, *tier.RequireSession)
		}
	}
	settings := p.GuardPolicy()
	settings.TrustedVitals = []string{vitals.did}
	var said []string
	g, err := signer.NewGuard(settings, signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)),
		signer.WithGuardLog(func(line string, _ signer.GuardDecision) { said = append(said, line) }))
	if err != nil {
		t.Fatal(err)
	}
	for _, tier := range []string{"routine", "sensitive", "critical"} {
		asked := call("read", "a")
		asked.Tier = tier
		if d := g.Check(credential(t, agent, "read", "a"), asked); d.Allowed || d.Reason != signer.GuardReasonNoSession {
			t.Fatalf("%s: decision: %+v", tier, d)
		}
	}
	for _, line := range said {
		if strings.Contains(line, "take calls with no live pass") {
			t.Fatalf("no tier wrote false, but the start said: %q", line)
		}
	}
}
