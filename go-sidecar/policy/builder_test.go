package policy

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

const builderDID = "did:key:z6MkfNgp2mX1VXAdG8p2bfSamJrFyBFb4CTxzp2bHEdpctXz"

// ruleOf turns an allow entry of a document into the call that writes it. ok
// is false for one Rules cannot write: a field that is not text, or a key it
// does not take.
func ruleOf(did any, entry map[string]any) (action, resource string, opts []RuleOption, ok bool) {
	text := map[string]string{}
	for key, value := range entry {
		if list, isList := value.([]any); isList && key == "except" {
			var patterns []string
			for _, item := range list {
				pattern, isText := item.(string)
				if !isText {
					return "", "", nil, false
				}
				patterns = append(patterns, pattern)
			}
			opts = append(opts, WithExcept(patterns...))
			continue
		}
		s, isText := value.(string)
		if !isText {
			return "", "", nil, false
		}
		text[key] = s
	}
	who, isText := did.(string)
	if !isText {
		return "", "", nil, false
	}
	opts = append(opts, ForDID(who))
	for key, value := range text {
		switch key {
		case "action", "resource":
		case "target":
			opts = append(opts, ForTarget(value))
		case "tier":
			opts = append(opts, WithTier(value))
		case "id":
			opts = append(opts, WithID(value))
		default:
			return "", "", nil, false
		}
	}
	return text["action"], text["resource"], opts, true
}

// build writes rules with Rules, or says that it cannot. empty: a block with no
// rule is left out, as it decides nothing.
func build(rules *Rules, blocks any, empty bool) (*Rules, bool) {
	list, isList := blocks.([]any)
	if !isList {
		return nil, false
	}
	for _, b := range list {
		block, isObj := b.(map[string]any)
		allow, isAllow := block["allow"].([]any)
		if !isObj || !isAllow || len(block) != 2 || (len(allow) == 0 && !empty) {
			return nil, false
		}
		for _, e := range allow {
			entry, isEntry := e.(map[string]any)
			if !isEntry {
				return nil, false
			}
			action, resource, opts, ok := ruleOf(block["did"], entry)
			if !ok {
				return nil, false
			}
			rules = rules.Allow(action, resource, opts...)
		}
	}
	return rules, true
}

func readJSON(t *testing.T, path string, into any) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, into); err != nil {
		t.Fatal(err)
	}
}

// The shared decision vectors give the same answers through Rules.
func TestRulesGiveTheSharedDecisions(t *testing.T) {
	dir := "../../test-vectors/policy-rules"
	var shared struct {
		DID          string `json:"did"`
		DefaultRules string `json:"default_rules"`
		Cases        []struct {
			Name     string         `json:"name"`
			Rules    map[string]any `json:"rules"`
			DID      *string        `json:"did"`
			Action   string         `json:"action"`
			Target   string         `json:"target"`
			Resource any            `json:"resource"`
			Chain    []string       `json:"chain"`
			Expect   struct {
				Allow  bool   `json:"allow"`
				Reason string `json:"reason"`
			} `json:"expect"`
		} `json:"cases"`
	}
	readJSON(t, filepath.Join(dir, "cases.json"), &shared)
	var standard map[string]any
	readJSON(t, filepath.Join(dir, shared.DefaultRules), &standard)
	ran := 0
	for _, c := range shared.Cases {
		document := c.Rules
		if document == nil {
			document = standard
		}
		resource, isText := c.Resource.(string)
		rules, ok := build(NewRules(), document["rules"], true)
		if !ok || !isText || document["version"] != 2.0 || document["deny_default"] == false {
			continue // about the older file's own shape, or a value that is no text
		}
		did := shared.DID
		if c.DID != nil {
			did = *c.DID
		}
		p, err := rules.Policy()
		if err != nil {
			if c.Expect.Allow {
				t.Errorf("%s: refused, want allowed: %v", c.Name, err)
			}
			continue
		}
		ran++
		d := p.Rules.CheckChain(did, c.Chain, c.Action, c.Target, resource)
		if d.Allow != c.Expect.Allow || d.Reason != c.Expect.Reason {
			t.Errorf("%s: got %v %q, want %v %q", c.Name, d.Allow, d.Reason, c.Expect.Allow, c.Expect.Reason)
		}
	}
	if ran < 60 {
		t.Fatalf("only %d vectors ran", ran)
	}
}

// Rules gives an error exactly when the file gives one, and each line it gives
// is one the file gives. Rules stops at the first step that fails, and the file
// reads to the end.
func TestEveryLoaderErrorIsTheSameThroughRules(t *testing.T) {
	var vectors struct {
		Cases []struct {
			Name     string   `json:"name"`
			Document any      `json:"document"`
			Text     *string  `json:"text"`
			Errors   []string `json:"errors"`
		} `json:"cases"`
	}
	readJSON(t, filepath.Join(repoTests, "error_vectors.json"), &vectors)
	ran := 0
	for _, c := range vectors.Cases {
		document, isObj := c.Document.(map[string]any)
		if !isObj || c.Text != nil || document["version"] != 1.0 {
			continue // Rules always writes a JSON object with version 1
		}
		var opts []RulesOption
		for name, value := range document {
			if name != "version" && name != "rules" {
				opts = append(opts, WithSection(name, value))
			}
		}
		rules := NewRules(opts...)
		if blocks, has := document["rules"]; has {
			var ok bool
			if rules, ok = build(rules, blocks, false); !ok {
				continue
			}
		}
		ran++
		want := map[string]bool{}
		for _, line := range c.Errors {
			want[strings.TrimPrefix(line, "vouch-policy.json: ")] = true
		}
		_, err := rules.Policy()
		if (err == nil) != (len(want) == 0) {
			t.Errorf("%s: got %v, the file gives %q", c.Name, err, c.Errors)
			continue
		}
		for _, line := range lines(err) {
			if !want[strings.TrimPrefix(line, "<rules>: ")] || !strings.HasPrefix(line, "<rules>: ") {
				t.Errorf("%s: %q is no line the file gives: %q", c.Name, line, c.Errors)
			}
		}
	}
	if ran < 70 {
		t.Fatalf("only %d vectors ran", ran)
	}
}

func TestRulesWriteTheFileAPersonWouldWrite(t *testing.T) {
	rules := NewRules(WithTarget("crm"), WithTrustedRoot(builderDID)).
		Allow("read_customer", "customers/**").
		Allow("send_email", "mail/**", WithTier("sensitive"), WithID("mail")).
		Allow("audit", "**", ForDID(builderDID), ForTarget("logs"))
	raw, err := json.Marshal(rules)
	if err != nil {
		t.Fatal(err)
	}
	var got, want any
	_ = json.Unmarshal(raw, &got)
	_ = json.Unmarshal([]byte(`{"version": 1, "target": "crm", "trust": {"roots": ["`+builderDID+`"]}, "rules": [
		{"did": "*", "allow": [{"action": "read_customer", "resource": "customers/**"},
			{"action": "send_email", "resource": "mail/**", "tier": "sensitive", "id": "mail"}]},
		{"did": "`+builderDID+`", "allow": [{"action": "audit", "target": "logs", "resource": "**"}]}]}`), &want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %v\nwant %v", got, want)
	}
	fromFile, err := Parse(raw, "vouch-policy.json", noEnv)
	if err != nil {
		t.Fatal(err)
	}
	here, err := rules.Policy()
	if err != nil {
		t.Fatal(err)
	}
	here.Source, fromFile.Source = "", ""
	if !reflect.DeepEqual(here, fromFile) {
		t.Fatalf("the file and the rules differ:\n%+v\n%+v", here, fromFile)
	}
}

func TestNothingIsAllowedByDefault(t *testing.T) {
	for _, rules := range []*Rules{NewRules(), NewRules(WithTarget("crm"), WithIssuers(builderDID))} {
		p, err := rules.Policy()
		if err != nil {
			t.Fatal(err)
		}
		if d := p.Rules.Check(builderDID, "read", "crm", "anything"); d.Allow || d.Reason != ReasonUnknownDID {
			t.Fatalf("empty rules: %+v", d)
		}
		if g, err := rules.Guard(); g != nil || err == nil {
			t.Fatal("a guard started on rules that allow nothing")
		}
	}
	// Rules that trust nobody start no guard either.
	g, err := NewRules(WithTarget("crm")).Allow("read", "**").Guard()
	if g != nil || err == nil || !strings.Contains(err.Error(), "trusts nobody") {
		t.Fatalf("got %v", err)
	}
	g, err = NewRules(WithTarget("crm"), WithTrustedRoot()).Allow("read", "**").Guard()
	if g != nil || err == nil || !strings.Contains(err.Error(), "trusts nobody") {
		t.Fatalf("no root named: %v", err)
	}
}

func TestAMistakeGivesTheFilesMessage(t *testing.T) {
	base := NewRules(WithTarget("crm"))
	for _, c := range []struct {
		name  string
		rules *Rules
		want  string
	}{
		{"no resource", base.Allow("read", ""), "<rules>: /rules/0/allow/0/resource: must be a non-empty string"},
		{"no action", base.Allow("", "**"), "<rules>: /rules/0/allow/0/action: must be a non-empty string"},
		{"a climb", base.Allow("read", "a/../b"), "/rules/0/allow/0/resource: pattern is not a valid resource pattern"},
		{"too long", base.Allow("read", strings.Repeat("x/", 65)), "pattern has more than 64 segments"},
		{"tier", base.Allow("read", "**", WithTier("high")), "/rules/0/allow/0/tier: must be one of routine, sensitive, critical"},
		{"caller", base.Allow("read", "**", ForDID("x")), `/rules/0/did: must be a DID or "*"`},
		{"an empty caller", base.Allow("read", "**", ForDID("")), `/rules/0/did: must be a DID or "*"`},
		{"target", base.Allow("read", "**", ForTarget("")), "/rules/0/allow/0/target: must be a non-empty string"},
		{"no target", NewRules().Allow("read", "**"), "/rules/0/allow/0: has no target and the policy has no top-level target"},
		{"an empty policy target", NewRules(WithTarget("")), "<rules>: /target: must be a non-empty string"},
		{"an issuer", NewRules(WithIssuers("bogus")), "<rules>: /trust/issuers/0: is not a DID"},
		{"a root", NewRules(WithTrustedRoot("not a did")), "<rules>: /trust/roots/0: is not a DID or a domain name"},
		{"a section", NewRules(WithSection("resourse", 1)), `<rules>: unknown key "resourse"`},
		{"a number for a duration", NewRules(WithSection("credential", map[string]any{"maxLifetime": 3600})), "<rules>: /credential/maxLifetime: must be a duration"},
		{"the second rule", base.Allow("a", "**").Allow("b", ""), "<rules>: /rules/0/allow/1/resource: must be a non-empty string"},
		{"rules as a section", NewRules(WithSection("rules", []any{})), "add rules with Allow(...), one at a time"},
		{"both spellings", NewRules(WithTrustedRoot(builderDID), WithTrustedRoots(builderDID)), "name the trusted root once, as WithTrustedRoot or WithTrustedRoots, not both"},
		{"both spellings, one empty", NewRules(WithTrustedRoot(), WithTrustedRoots(builderDID)), "name the trusted root once"},
		{"roots twice", NewRules(WithTrustedRoot(builderDID), WithSection("trust", map[string]any{"roots": []string{builderDID}})), "trust.roots is given twice"},
		{"issuers twice", NewRules(WithSection("trust", map[string]any{"issuers": []string{}}), WithIssuers(builderDID)), "trust.issuers is given twice"},
		{"a section twice", NewRules(WithTarget("crm"), WithTarget("other")), `"target" is given twice`},
		{"trust that is no object", NewRules(WithSection("trust", "x")), "<rules>: /trust: must be an object"},
	} {
		if err := c.rules.Err(); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", c.name, err, c.want)
			continue
		}
		// The mistake stays: nothing usable comes out, whatever is added.
		later := c.rules.Allow("other", "**", ForTarget("crm"))
		if p, err := later.Policy(); p != nil || err == nil {
			t.Errorf("%s: a policy came out", c.name)
		}
		if g, err := later.Guard(); g != nil || err == nil {
			t.Errorf("%s: a guard came out", c.name)
		}
		if raw, err := json.Marshal(later); raw != nil || err == nil {
			t.Errorf("%s: a file came out", c.name)
		}
	}
	if _, err := (&Rules{}).Policy(); err == nil {
		t.Error("the zero Rules gave a policy")
	}
}

func TestAValueNoFileCanHoldIsRefused(t *testing.T) {
	for name, rules := range map[string]*Rules{
		"NaN":                NewRules(WithSection("freshness", map[string]any{"defaultTier": math.NaN()})),
		"infinity":           NewRules(WithSection("freshness", []any{math.Inf(1)})),
		"a function":         NewRules(WithSection("checks", func() {})),
		"text not UTF-8":     NewRules(WithTarget("crm\xff")),
		"an action so":       NewRules(WithTarget("crm")).Allow("read\xff", "**"),
		"a resource so":      NewRules(WithTarget("crm")).Allow("read", "customers/\xff"),
		"half a character":   NewRules(WithTarget("crm")).Allow("read", "customers/\xed\xa0\x80"),
		"a caller not UTF-8": NewRules(WithTarget("crm")).Allow("read", "**", ForDID("did:web:\xff")),
	} {
		err := rules.Err()
		if err == nil || !strings.HasPrefix(err.Error(), "<rules>: holds a value a policy file cannot hold") {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func TestRulesNeverChange(t *testing.T) {
	section := map[string]any{"maxLifetime": "1h"}
	base := NewRules(WithTarget("crm"), WithIssuers(builderDID), WithSection("credential", section))
	section["maxLifetime"] = 3600
	one := base.Allow("read", "reports/**")
	two, three := one.Allow("write", "a/**"), one.Allow("write", "b/**")
	allows := func(r *Rules, action, resource string) bool {
		p, err := r.Policy()
		if err != nil {
			t.Fatal(err)
		}
		return p.Rules.Check(builderDID, action, "crm", resource).Allow
	}
	if allows(base, "read", "reports/x") || !allows(one, "read", "reports/x") {
		t.Fatal("Allow changed the rules it was called on")
	}
	if !allows(two, "write", "a/x") || allows(two, "write", "b/x") || !allows(three, "write", "b/x") || allows(three, "write", "a/x") {
		t.Fatal("two rules made from one share a rule")
	}
}

// Rules take a file's place in a guard, and a grant from the trusted root counts.
func TestAGuardRunsOnRules(t *testing.T) {
	boss, err := signer.GenerateIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	helper, _ := signer.GenerateIdentity("")
	bossSigner, _ := signer.New(signer.Config{DID: boss.DID, Ed25519Seed: boss.Seed})
	helperSigner, _ := signer.New(signer.Config{DID: helper.DID, Ed25519Seed: helper.Seed})
	grant, err := bossSigner.Sign(signer.SignOptions{Intent: map[string]any{
		"action": "read", "target": "crm", "resource": "customers", "delegatee": helper.DID}})
	if err != nil {
		t.Fatal(err)
	}
	sign := func(resource string, parent map[string]any) map[string]any {
		made, err := helperSigner.Sign(signer.SignOptions{Action: "read", Target: "crm", Resource: resource, ParentCredential: parent})
		if err != nil {
			t.Fatal(err)
		}
		return made
	}
	for name, root := range map[string]RulesOption{"one": WithTrustedRoot(boss.DID), "plural": WithTrustedRoots(boss.DID)} {
		gate, err := NewRules(WithTarget("crm"), root).Allow("read", "customers/**").Guard(
			signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)), signer.WithGuardClock(time.Now), signer.WithGuardLog(nil))
		if err != nil {
			t.Fatal(err)
		}
		if d := gate.Check(sign("customers/7", grant), signer.GuardCall{Action: "read", Resource: "customers/7"}); !d.Allowed {
			t.Errorf("%s: refused: %+v", name, d)
		}
		if d := gate.Check(sign("customers/7", nil), signer.GuardCall{Action: "read", Resource: "customers/7"}); d.Allowed {
			t.Errorf("%s: allowed with no grant", name)
		}
	}
}

func TestTheEnvironmentsReplayStoreCounts(t *testing.T) {
	rules := NewRules(WithTarget("crm"))
	t.Setenv("VOUCH_REPLAY_STORE", "redis://store")
	p, err := rules.Policy()
	if err != nil || p.Network.ReplayStore != "redis://store" {
		t.Fatalf("got %v, %v", p, err)
	}
	t.Setenv("VOUCH_REPLAY_STORE", "nonsense")
	if p, err := rules.Policy(); p != nil || err == nil {
		t.Fatal("a bad replay store gave a policy")
	}
}

func TestRulesExcept(t *testing.T) {
	base := NewRules(WithTarget("crm"), WithTrustedRoot(builderDID))
	rules := base.Allow("*", "reports/**", WithExcept("reports/private/**"))
	p, err := rules.Policy()
	if err != nil {
		t.Fatal(err)
	}
	if d := p.Rules.Check(builderDID, "read", "crm", "reports/q3.txt"); !d.Allow {
		t.Errorf("outside the except: %+v", d)
	}
	for _, resource := range []string{"reports/private/pay.txt", "Reports/Private/pay.txt"} {
		if d := p.Rules.Check(builderDID, "read", "crm", resource); d.Allow {
			t.Errorf("%s is left out, got %+v", resource, d)
		}
	}

	// A second rule for the whole folder, before or after, does not open the
	// part left out: an except can only take away.
	for _, opened := range []*Rules{
		rules.Allow("read", "reports/**"),
		base.Allow("read", "reports/**").Allow("*", "reports/**", WithExcept("reports/private/**")),
	} {
		p, err := opened.Policy()
		if err != nil {
			t.Fatal(err)
		}
		if d := p.Rules.Check(builderDID, "read", "crm", "reports/private/pay.txt"); d.Allow {
			t.Errorf("another rule opened the part left out: %+v", d)
		}
	}

	// Given twice, the patterns add up.
	twice, err := base.Allow("*", "reports/**", WithExcept("reports/a/**"), WithExcept("reports/b/**")).Policy()
	if err != nil {
		t.Fatal(err)
	}
	for _, resource := range []string{"reports/a/x", "reports/b/x"} {
		if d := twice.Rules.Check(builderDID, "read", "crm", resource); d.Allow {
			t.Errorf("%s is left out, got %+v", resource, d)
		}
	}

	// The patterns are copied: changing the slice later changes nothing.
	given := []string{"reports/private/**"}
	option := WithExcept(given...)
	given[0] = "reports/other/**"
	held := base.Allow("*", "reports/**", option)
	if p, err := held.Policy(); err != nil {
		t.Fatal(err)
	} else if d := p.Rules.Check(builderDID, "read", "crm", "reports/private/pay.txt"); d.Allow {
		t.Errorf("a changed slice opened the part left out: %+v", d)
	}

	many := make([]string, 65)
	for i := range many {
		many[i] = fmt.Sprintf("reports/p%d", i)
	}
	for name, bad := range map[string]*Rules{
		"no pattern":          base.Allow("read", "reports/**", WithExcept()),
		"empty":               base.Allow("read", "reports/**", WithExcept("")),
		"with a query":        base.Allow("read", "reports/**", WithExcept("reports/a?b")),
		"too many":            base.Allow("read", "reports/**", WithExcept(many...)),
		"all of the resource": base.Allow("read", "reports/**", WithExcept("reports/**")),
		"the folder itself":   base.Allow("read", "reports/**", WithExcept("reports")),
		"wider than the rule": base.Allow("read", "reports/q3/**", WithExcept("reports/**")),
		"outside the rule":    base.Allow("read", "reports/**", WithExcept("mail/**")),
	} {
		if err := bad.Err(); err == nil || !strings.Contains(err.Error(), "/rules/0/allow/0/except") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
