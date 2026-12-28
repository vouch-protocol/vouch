package signer_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// The shared vectors: Python and TypeScript read the same file.
func TestGrantLifetimeVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "grant-lifetime", "cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Cases []struct {
			Name    string   `json:"name"`
			Limit   *string  `json:"limit"`
			Windows [][2]any `json:"windows"`
			Expect  *int     `json:"expect"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Cases) < 10 {
		t.Fatalf("only %d cases", len(file.Cases))
	}
	unit := map[byte]int64{'s': 1, 'm': 60, 'h': 3600, 'd': 86400}
	for _, c := range file.Cases {
		var limit int64
		if c.Limit != nil {
			s := *c.Limit
			n, err := strconv.ParseInt(s[:len(s)-1], 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			limit = n * unit[s[len(s)-1]]
		}
		want := -1
		if c.Expect != nil {
			want = *c.Expect
		}
		if got := signer.GrantTooLong(c.Windows, limit); got != want {
			t.Errorf("%s: got %d, want %d", c.Name, got, want)
		}
	}
}

// grantChainCall signs a call at the end of a chain of grants, root first,
// each lasting the seconds given.
func grantChainCall(t *testing.T, seconds ...int) (party, map[string]any) {
	t.Helper()
	root := newParty(t)
	holder := root
	var grants []map[string]any
	for _, s := range seconds {
		next := newParty(t)
		opts := signer.SignOptions{Intent: map[string]any{"action": "read", "target": guardTarget, "resource": "cal", "delegatee": next.did}, ValidSeconds: s}
		if grants != nil {
			opts.ParentChain = grants
		}
		grant, err := holder.sign.Sign(opts)
		if err != nil {
			t.Fatal(err)
		}
		if grants == nil {
			grants = []map[string]any{grant}
		} else if grants, err = signer.GrantChain(grants, grant); err != nil {
			t.Fatal(err)
		}
		holder = next
	}
	leaf := credential(t, holder, "read", "cal/x", func(o *signer.SignOptions) { o.ParentChain = grants; o.ValidSeconds = 60 })
	return root, leaf
}

func grantLimitGuard(t *testing.T, root party, limit string) *signer.Guard {
	t.Helper()
	doc := map[string]any{"trust": map[string]any{"roots": []any{root.did}}}
	if limit != "" {
		doc["credential"] = map[string]any{"maxGrantLifetime": limit}
	}
	return newGuard(t, doc, time.Now())
}

func TestGuardGrantLifetime(t *testing.T) {
	day := 86400
	root, leaf := grantChainCall(t, 30*day)
	if d := grantLimitGuard(t, root, "7d").Check(leaf, call("read", "cal/x")); d.Allowed || d.Detail != signer.GuardDetailGrantLifetime {
		t.Fatalf("long grant: %+v", d)
	}
	if d := grantLimitGuard(t, root, "").Check(leaf, call("read", "cal/x")); !d.Allowed {
		t.Fatalf("no limit: %+v", d)
	}

	root, leaf = grantChainCall(t, 30*day, 30*day, 3600)
	if n := len(leaf["credentialSubject"].(map[string]any)["delegationChain"].([]any)); n != 3 {
		t.Fatalf("chain of %d", n)
	}
	if d := grantLimitGuard(t, root, "7d").Check(leaf, call("read", "cal/x")); d.Allowed || d.Detail != signer.GuardDetailGrantLifetime {
		t.Fatalf("short last grant under long ones: %+v", d)
	}

	root, leaf = grantChainCall(t, 3600)
	if d := grantLimitGuard(t, root, "1h").Check(leaf, call("read", "cal/x")); !d.Allowed {
		t.Fatalf("exactly the limit: %+v", d)
	}
	root, leaf = grantChainCall(t, 3601)
	if d := grantLimitGuard(t, root, "1h").Check(leaf, call("read", "cal/x")); d.Allowed || d.Detail != signer.GuardDetailGrantLifetime {
		t.Fatalf("one second over: %+v", d)
	}
}

func TestGuardGrantLifetimeTamperedEndFailsItsSignatureFirst(t *testing.T) {
	for _, how := range []string{"2099-01-01T00:00:00Z", "remove", "shorter"} {
		root, leaf := grantChainCall(t, 3*86400)
		raw, _ := json.Marshal(leaf)
		var forged map[string]any
		_ = json.Unmarshal(raw, &forged)
		link := forged["credentialSubject"].(map[string]any)["delegationChain"].([]any)[0].(map[string]any)
		grant := link["parentCredential"].(map[string]any)
		switch how {
		case "remove":
			delete(grant, "validUntil")
		case "shorter":
			grant["validUntil"] = grant["validFrom"]
		default:
			grant["validUntil"] = how
		}
		d := grantLimitGuard(t, root, "7d").Check(forged, call("read", "cal/x"))
		if d.Allowed || d.Reason != signer.GuardReasonDidNotVerify || d.Detail == signer.GuardDetailGrantLifetime {
			t.Fatalf("%s: %+v", how, d)
		}
	}
}

func TestGuardRefusesAGrantLimitOutOfBounds(t *testing.T) {
	for _, seconds := range []int64{-1, 59, 400*86400 + 1} {
		p := loadPolicy(t, map[string]any{"target": guardTarget, "trust": map[string]any{"roots": []any{"did:web:example.com"}}, "rules": allowAll}).GuardPolicy()
		p.MaxGrantLifetime = seconds
		if _, err := signer.NewGuard(p); err == nil {
			t.Fatalf("%d seconds was accepted", seconds)
		}
	}
}
