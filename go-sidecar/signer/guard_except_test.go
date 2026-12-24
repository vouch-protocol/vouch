package signer_test

import (
	"strings"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// An allow entry's "except" list at the guard: the fences of every DID in the
// caller's verified chain hold, and a fenced call reads like any other call
// outside what is allowed.

func fencedBlock(did, id string) map[string]any {
	return map[string]any{"did": did, "allow": []any{map[string]any{
		"id": id, "action": "read", "target": guardTarget, "resource": "reports/**", "except": []any{"reports/private/**"},
	}}}
}

func readBlock(did, id, resource string) map[string]any {
	return map[string]any{"did": did, "allow": []any{map[string]any{"id": id, "action": "read", "target": guardTarget, "resource": resource}}}
}

func readGrantTo(t *testing.T, from party, to string, parent ...map[string]any) map[string]any {
	t.Helper()
	opts := signer.SignOptions{Intent: map[string]any{"action": "read", "target": guardTarget, "resource": "reports", "delegatee": to}, ValidSeconds: 600}
	if len(parent) == 1 {
		opts.ParentCredential = parent[0]
	} else if len(parent) > 1 {
		opts.ParentChain = parent
	}
	grant, err := from.sign.Sign(opts)
	if err != nil {
		t.Fatal(err)
	}
	return grant
}

func TestGuardHoldsTheRootsFenceForItsHelper(t *testing.T) {
	root, helper := newParty(t), newParty(t)
	grant := readGrantTo(t, root, helper.did)
	var logged strings.Builder
	doc := map[string]any{"trust": map[string]any{"roots": []any{root.did}}, "target": guardTarget, "checks": map[string]any{"revocation": false},
		"rules": []any{fencedBlock(root.did, "root-fence"), readBlock(helper.did, "helper", "reports/**")}}
	g, err := loadPolicy(t, doc).Guard(
		signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)),
		signer.WithGuardLog(func(line string, _ signer.GuardDecision) { logged.WriteString(line + "\n") }),
	)
	if err != nil {
		t.Fatal(err)
	}
	inside := credential(t, helper, "read", "reports/private/q3", func(o *signer.SignOptions) { o.ParentCredential = grant })
	d := g.Check(inside, call("read", "reports/private/q3"))
	if d.Allowed || d.Reason != "resource outside scope" || d.Detail != "" {
		t.Fatalf("fenced: %+v", d)
	}
	// Only the server's log names the entry that fenced it.
	if !strings.Contains(logged.String(), "root-fence") {
		t.Errorf("the log does not name the fence: %s", logged.String())
	}
	if strings.Contains(d.Reason+d.Detail, "root-fence") {
		t.Errorf("the refusal names the fence: %+v", d)
	}
	beside := credential(t, helper, "read", "reports/public/q3", func(o *signer.SignOptions) { o.ParentCredential = grant })
	if d := g.Check(beside, call("read", "reports/public/q3")); !d.Allowed || d.RuleID != "helper" {
		t.Fatalf("beside the fence: %+v", d)
	}
}

func TestGuardHoldsAFenceInTheMiddleOfTheChain(t *testing.T) {
	root, alice, helper := newParty(t), newParty(t), newParty(t)
	g1 := readGrantTo(t, root, alice.did)
	g2 := readGrantTo(t, alice, helper.did, g1)
	g := newGuard(t, map[string]any{"trust": map[string]any{"roots": []any{root.did}},
		"rules": []any{readBlock(root.did, "root", "reports/**"), fencedBlock(alice.did, "alice"), readBlock(helper.did, "helper", "reports/**")}}, time.Now())
	chain := []map[string]any{g1, g2}
	inside := credential(t, helper, "read", "reports/private/x", func(o *signer.SignOptions) { o.ParentChain = chain })
	if d := g.Check(inside, call("read", "reports/private/x")); d.Allowed || d.Reason != "resource outside scope" {
		t.Fatalf("fenced in the middle: %+v", d)
	}
	beside := credential(t, helper, "read", "reports/public/x", func(o *signer.SignOptions) { o.ParentChain = chain })
	if d := g.Check(beside, call("read", "reports/public/x")); !d.Allowed {
		t.Fatalf("beside the fence: %+v", d)
	}
}

func TestGuardHoldsAFenceForEveryoneForARoot(t *testing.T) {
	root := newParty(t)
	everyone := map[string]any{"did": "*", "allow": []any{map[string]any{"id": "vault", "action": "*", "target": "*", "resource": "**", "except": []any{"vault/**"}}}}
	g := newGuard(t, map[string]any{"trust": map[string]any{"roots": []any{root.did}}, "rules": []any{everyone, readBlock(root.did, "root", "**")}}, time.Now())
	if d := g.Check(credential(t, root, "read", "vault/keys"), call("read", "vault/keys")); d.Allowed || d.Reason != "resource outside scope" {
		t.Fatalf("a root walked past the fence: %+v", d)
	}
	if d := g.Check(credential(t, root, "read", "public/x"), call("read", "public/x")); !d.Allowed {
		t.Fatalf("beside the fence: %+v", d)
	}
}

func TestGuardFencedRefusalReadsLikeAnyOther(t *testing.T) {
	root, helper := newParty(t), newParty(t)
	grant := readGrantTo(t, root, helper.did)
	g := newGuard(t, map[string]any{"trust": map[string]any{"roots": []any{root.did}},
		"rules": []any{fencedBlock(root.did, "root-fence"), readBlock(helper.did, "helper", "reports/public/**")}}, time.Now())
	under := func(o *signer.SignOptions) { o.ParentCredential = grant }
	fenced := g.Check(credential(t, helper, "read", "reports/private/q3", under), call("read", "reports/private/q3"))
	other := g.Check(credential(t, helper, "read", "reports/eu/q3", under), call("read", "reports/eu/q3"))
	if other.Reason != "resource outside scope" || fenced.Reason != other.Reason || fenced.Detail != other.Detail || fenced.RuleID != other.RuleID {
		t.Fatalf("%+v != %+v", fenced, other)
	}
	hidden := g.Check(credential(t, helper, "read", "reports/%70rivate/q3", under), call("read", "reports/%70rivate/q3"))
	if hidden.Allowed || hidden.Reason != "resource outside scope" {
		t.Fatalf("an encoded letter: %+v", hidden)
	}
}
