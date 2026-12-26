package signer_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

func newAgent(t *testing.T) *signer.AgentIdentity {
	t.Helper()
	agent, err := signer.NewAgentIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	return agent
}

func ask(resource string) signer.SignOptions {
	return signer.SignOptions{Action: "read", Target: "crm", Resource: resource}
}

func signed(t *testing.T, agent *signer.AgentIdentity, opts signer.SignOptions) map[string]any {
	t.Helper()
	made, err := agent.Sign(opts)
	if err != nil {
		t.Fatal(err)
	}
	return made
}

func TestAnAgentIdentitySignsAndVerifies(t *testing.T) {
	agent := newAgent(t)
	if !strings.HasPrefix(agent.DID(), "did:key:z6Mk") || agent.Signer().DID() != agent.DID() {
		t.Fatal(agent.DID())
	}
	made := signed(t, agent, ask("reports/q3"))
	text, _ := json.Marshal(made)
	outcome, err := agent.Verify(made)
	if err != nil || !outcome.Valid || outcome.Passport.Issuer != agent.DID() || outcome.Passport.Resource() != "reports/q3" {
		t.Fatalf("%+v, %v", outcome, err)
	}
	// Once only, in either form.
	if outcome, _ := agent.Verify(string(text)); outcome.Valid || outcome.Reason != signer.ErrCredentialAlreadyUsed.Error() {
		t.Fatalf("a second time: %+v", outcome)
	}
	if outcome, err := agent.Verify(text, signer.WithoutReplayStore()); err != nil || !outcome.Valid {
		t.Fatalf("as text: %+v, %v", outcome, err)
	}

	other := newAgent(t)
	theirs := signed(t, other, ask("reports/q3"))
	if outcome, _ := agent.Verify(theirs); outcome.Valid {
		t.Error("another agent's credential with no key given")
	}
	if outcome, err := agent.Verify(theirs, signer.WithPublicKey(other.PublicKey())); err != nil || !outcome.Valid {
		t.Errorf("with its key: %+v, %v", outcome, err)
	}
	// The caller's key counts over the agent's own.
	if outcome, _ := agent.Verify(signed(t, agent, ask("x")), signer.WithPublicKey(other.PublicKey())); outcome.Valid {
		t.Error("verified with the wrong key")
	}
	changed := signed(t, agent, ask("reports/q3"))
	changed["credentialSubject"].(map[string]any)["intent"].(map[string]any)["resource"] = "salaries"
	for name, bad := range map[string]any{
		"changed": changed, "nothing": nil, "text": "x", "a list": []any{}, "half": `{"issuer":`, "a number": 5,
		"said twice": strings.Replace(string(text), "{", `{"issuer":"did:web:x",`, 1),
	} {
		if outcome, _ := agent.Verify(bad, signer.WithoutReplayStore()); outcome.Valid || outcome.Reason == "" {
			t.Errorf("%s: %+v", name, outcome)
		}
	}
}

func TestLoadingAnAgentIdentity(t *testing.T) {
	kept, err := signer.GenerateIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	agent, err := signer.LoadAgentIdentity(signer.Config{DID: kept.DID, Ed25519Seed: kept.Seed})
	if err != nil || agent.DID() != kept.DID || !agent.PublicKey().Equal(kept.PublicKey) {
		t.Fatal(agent, err)
	}
	web, err := signer.NewAgentIdentity("agent.example")
	if err != nil || web.DID() != "did:web:agent.example" {
		t.Fatal(web, err)
	}
	if outcome, err := web.Verify(signed(t, web, ask("x"))); err != nil || !outcome.Valid {
		t.Errorf("a did:web agent checks its own: %+v, %v", outcome, err)
	}
	other, _ := signer.GenerateIdentity("")
	for name, cfg := range map[string]signer.Config{
		"another key's did:key": {DID: other.DID, Ed25519Seed: kept.Seed},
		"a broken did:key":      {DID: "did:key:zzz", Ed25519Seed: kept.Seed},
		"no DID":                {Ed25519Seed: kept.Seed},
		"no DID, but text":      {DID: "agent.example", Ed25519Seed: kept.Seed},
		"a short seed":          {DID: "did:web:a.example", Ed25519Seed: kept.Seed[:31]},
	} {
		if agent, err := signer.LoadAgentIdentity(cfg); err == nil || agent != nil {
			t.Errorf("%s: loaded", name)
		}
	}
}

func TestAnAgentIdentityDelegates(t *testing.T) {
	boss, helper, third := newAgent(t), newAgent(t), newAgent(t)
	most := 100.0
	chain, err := boss.Delegate(signer.DelegateOptions{Action: "read", Target: "crm", Resource: "customers", To: helper.DID(), MaxSpend: &most})
	if err != nil || len(chain) != 1 {
		t.Fatal(chain, err)
	}
	under := func(agent *signer.AgentIdentity, chain []map[string]any, resource string, amount any) (map[string]any, error) {
		opts := ask(resource)
		opts.ParentChain, opts.Intent = chain, map[string]any{"amount": amount}
		return agent.Sign(opts)
	}
	made, err := under(helper, chain, "customers/7", 5)
	if err != nil {
		t.Fatal(err)
	}
	if outcome, err := boss.Verify(made, signer.WithTrustedRoots(boss.DID())); err != nil || !outcome.Valid {
		t.Fatalf("under a grant: %+v, %v", outcome, err)
	}
	if outcome, _ := boss.Verify(signed(t, helper, ask("customers/7")), signer.WithTrustedRoots(boss.DID())); outcome.Valid {
		t.Error("verified with no grant")
	}
	smaller, err := helper.Delegate(signer.DelegateOptions{
		Action: "read", Target: "crm", Resource: "customers/7", To: third.DID(), MaxSpend: &most, ParentChain: chain})
	if err != nil || len(smaller) != 2 {
		t.Fatal(smaller, err)
	}
	made, err = under(third, smaller, "customers/7", 5)
	if err != nil {
		t.Fatal(err)
	}
	if outcome, err := boss.Verify(made, signer.WithTrustedRoots(boss.DID())); err != nil || !outcome.Valid {
		t.Fatalf("under a smaller grant: %+v, %v", outcome, err)
	}
	for name, try := range map[string]func() error{
		"outside the grant":         func() error { _, err := under(helper, chain, "staff/7", 5); return err },
		"over the cap":              func() error { _, err := under(helper, chain, "customers/7", 101); return err },
		"somebody else's grant":     func() error { _, err := under(third, chain, "customers/7", 5); return err },
		"outside the smaller grant": func() error { _, err := under(third, smaller, "customers/8", 5); return err },
	} {
		if try() == nil {
			t.Errorf("%s: signed", name)
		}
	}
	less, nan := -1.0, 0.0
	nan /= nan
	for name, opts := range map[string]signer.DelegateOptions{
		"to nobody":        {Action: "read", Target: "crm", Resource: "x"},
		"no resource":      {Action: "read", Target: "crm", To: third.DID()},
		"less than zero":   {Action: "read", Target: "crm", Resource: "x", To: third.DID(), MaxSpend: &less},
		"no number":        {Action: "read", Target: "crm", Resource: "x", To: third.DID(), MaxSpend: &nan},
		"more than it has": {Action: "read", Target: "crm", Resource: "staff", To: third.DID(), MaxSpend: &most, ParentChain: chain},
		"an empty chain":   {Action: "read", Target: "crm", Resource: "customers", To: third.DID(), ParentChain: []map[string]any{}},
	} {
		if grant, err := helper.Delegate(opts); err == nil {
			t.Errorf("%s: gave %v", name, grant)
		}
	}
}

func TestAnAgentIdentitySignsUnderTheOperatorsGrant(t *testing.T) {
	boss, helper, third := newAgent(t), newAgent(t), newAgent(t)
	chain, err := boss.Delegate(signer.DelegateOptions{Action: "read", Target: "crm", Resource: "customers", To: helper.DID()})
	if err != nil {
		t.Fatal(err)
	}
	own, err := boss.Delegate(signer.DelegateOptions{Action: "read", Target: "crm", Resource: "staff", To: third.DID()})
	if err != nil {
		t.Fatal(err)
	}
	keep := func(value any) string {
		file := filepath.Join(t.TempDir(), "grant.json")
		raw, _ := json.Marshal(value)
		if err := os.WriteFile(file, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return file
	}
	for name, file := range map[string]string{"a grant": keep(chain[0]), "a chain": keep(chain)} {
		t.Setenv("VOUCH_GRANT", file)
		made := signed(t, helper, ask("customers/7"))
		if outcome, err := boss.Verify(made, signer.WithTrustedRoots(boss.DID())); err != nil || !outcome.Valid {
			t.Errorf("%s: %+v, %v", name, outcome, err)
		}
		if _, err := helper.Sign(ask("staff/7")); err == nil || strings.Contains(err.Error(), file) || !strings.Contains(err.Error(), "VOUCH_GRANT") {
			t.Errorf("%s, outside of it: %v", name, err)
		}
		if _, err := third.Sign(ask("customers/7")); err == nil || strings.Contains(err.Error(), file) {
			t.Errorf("%s, for another agent: %v", name, err)
		}
		handed, err := helper.Delegate(signer.DelegateOptions{Action: "read", Target: "crm", Resource: "customers/7", To: third.DID()})
		if err != nil || len(handed) != 2 {
			t.Errorf("%s, handed on: %v, %v", name, handed, err)
		}
		grant := ask("customers/7")
		grant.Intent = map[string]any{"delegatee": third.DID()}
		if _, err := helper.Sign(grant); err == nil || !strings.Contains(err.Error(), "Use Delegate") {
			t.Errorf("%s, a grant through Sign: %v", name, err)
		}
		// A grant in code comes first.
		opts := ask("staff/7")
		opts.ParentChain = own
		signed(t, third, opts)
	}
	for name, value := range map[string]string{
		"empty": "", "the grant itself": ` {"id": 1}`, "no file": "/no/such/file", "a folder": t.TempDir(),
		"a number": keep(5), "an empty chain": keep([]any{}), "an empty grant": keep(map[string]any{}), "a chain of nothing": keep([]any{nil}),
	} {
		t.Setenv("VOUCH_GRANT", value)
		if made, err := helper.Sign(ask("customers/7")); err == nil || made != nil || !strings.Contains(err.Error(), "VOUCH_GRANT") {
			t.Errorf("%s: signed, %v", name, err)
		}
		if made, err := helper.Delegate(signer.DelegateOptions{Action: "read", Target: "crm", Resource: "x", To: third.DID()}); err == nil || made != nil {
			t.Errorf("%s: delegated", name)
		}
	}
}
