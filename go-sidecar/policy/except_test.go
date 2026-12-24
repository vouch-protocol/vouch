package policy

import (
	"strings"
	"testing"
	"time"
)

// An allow entry's "except" list is a fence no other rule opens. The shared
// vectors (test-vectors/policy-rules) decide the rules; these tests try the
// rest: a grant that reaches into a fence, the signer's own rules, and the
// limits on long lists.

func exceptPolicy(t *testing.T, rules string) *Policy {
	t.Helper()
	p, err := Parse([]byte(`{"version": 1, "rules": [`+rules+`]}`), "p.json", noEnv)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

const fenceRules = `{"did": "did:web:a", "allow": [{"id": "keep-out", "action": "read", "target": "files", "resource": "reports/**", "except": ["reports/private/**"]}]}`

func TestTheDecisionNamesTheFenceForTheLog(t *testing.T) {
	rs := exceptPolicy(t, fenceRules).Rules
	d := rs.Check("did:web:a", "read", "files", "reports/private/x")
	if d.Allow || d.Reason != ReasonResourceOutsideScope || d.RuleID != "" || d.Fence != "keep-out" {
		t.Fatalf("%+v", d)
	}
	if d := rs.Check("did:web:a", "read", "files", "reports/public/x"); !d.Allow || d.Fence != "" {
		t.Fatalf("%+v", d)
	}
}

func TestAStarOrTheCallerInTheChainCountsOnce(t *testing.T) {
	rs := exceptPolicy(t, fenceRules+`, {"did": "*", "allow": [{"action": "read", "target": "files", "resource": "**"}]}`).Rules
	for _, chain := range [][]string{{"*"}, {"did:web:a"}, {"did:web:a", "*", "did:web:a"}} {
		if rs.Check("did:web:a", "read", "files", "reports/private/x", chain...).Allow {
			t.Errorf("%v: the fence did not hold", chain)
		}
	}
	// A "*" in a chain names no block of its own; a DID in it does.
	if !rs.Check("did:web:b", "read", "files", "reports/private/x", "*").Allow {
		t.Error(`a "*" in the chain fenced`)
	}
	if rs.Check("did:web:b", "read", "files", "reports/private/x", "did:web:a").Allow {
		t.Error("a DID in the chain did not fence")
	}
}

// A grant for a resource covers everything under it, so it may not reach
// into a fence.
func TestAGrantMayNotReachIntoAFence(t *testing.T) {
	rs := exceptPolicy(t, fenceRules).Rules
	for resource, want := range map[string]bool{
		"reports": false, "reports/private": false, "reports/private/x": false, "REPORTS": false,
		"reports/public": true, "reports/privateer": true,
	} {
		if got := rs.CoversEverythingUnder("did:web:a", "read", "files", resource); got != want {
			t.Errorf("everything under %s: got %v", resource, got)
		}
	}
	starred := exceptPolicy(t, `{"did": "did:web:a", "allow": [{"action": "read", "target": "files", "resource": "reports/**", "except": ["reports/*/private/**"]}]}`).Rules
	if starred.CoversEverythingUnder("did:web:a", "read", "files", "reports/eu") {
		t.Error("reports/eu/private is under reports/eu")
	}
	if !starred.CoversEverythingUnder("did:web:a", "read", "files", "reports/eu/public") {
		t.Error("reports/eu/public holds nothing fenced")
	}
	// The fences of every DID in the chain hold for the grant too.
	chained := exceptPolicy(t, fenceRules+`, {"did": "did:web:b", "allow": [{"action": "read", "target": "files", "resource": "**"}]}`).Rules
	if !chained.CoversEverythingUnder("did:web:b", "read", "files", "reports") {
		t.Fatal("b alone is not fenced")
	}
	if chained.CoversEverythingUnder("did:web:b", "read", "files", "reports", "did:web:a", "did:web:b") {
		t.Error("a's fence did not hold for a grant under its chain")
	}
}

// A signer that the "*" rules do not cover is still held to their fences.
func TestAFenceForEveryoneHoldsForASignerTheStarRulesDoNotCover(t *testing.T) {
	p := exceptPolicy(t, `{"did": "*", "allow": [{"action": "read", "target": "files", "resource": "**", "except": ["vault/**"]}]},
		{"did": "did:web:me", "allow": [{"action": "read", "target": "files", "resource": "**"}]}`)
	p.Issuers = []string{"did:web:other"}
	own := p.SignerRules("did:web:me", false)
	if own.Check("did:web:me", "read", "files", "vault/keys").Allow {
		t.Error(`the "*" fence did not hold`)
	}
	if own.CoversEverythingUnder("did:web:me", "read", "files", "vault") {
		t.Error(`a grant reached into the "*" fence`)
	}
	if !own.CoversEverythingUnder("did:web:me", "read", "files", "public") {
		t.Error("public holds nothing fenced")
	}
}

func TestLongExceptListsAnswerAtOnce(t *testing.T) {
	var many []string
	for i := 0; i < 64; i++ {
		many = append(many, `"`+strings.Repeat("a/**/", 31)+"b"+string(rune('0'+i%10))+string(rune('a'+i/10))+`"`)
	}
	rs := exceptPolicy(t, `{"did": "*", "allow": [{"action": "read", "target": "files", "resource": "**", "except": [`+strings.Join(many, ", ")+`]}]}`).Rules
	name := strings.TrimSuffix(strings.Repeat("a/", 4000), "/")
	started := time.Now()
	if !rs.Check("did:web:a", "read", "files", name).Allow {
		t.Error("a long name outside every except")
	}
	if rs.Check("did:web:a", "read", "files", name+"/b7a").Allow {
		t.Error("a long name inside an except")
	}
	if time.Since(started) > 5*time.Second {
		t.Errorf("took %v", time.Since(started))
	}
}

// The characters of an except are counted as Python counts them: 4096
// characters outside the 16-bit range hold the length, and only the plain-text
// check refuses them. One more, and the length refuses it first.
func TestAnExceptOf4096CharactersIsCountedInCharacters(t *testing.T) {
	long := "reports/" + strings.Repeat("\U0001F600", 4088)
	problem := func(except string) string {
		_, err := Parse([]byte(`{"version": 1, "target": "t", "trust": {"issuers": ["did:web:a.example"]}, "rules": [{"did": "*", "allow": [{"action": "a", "resource": "reports/**", "except": ["`+except+`"]}]}]}`), "p.json", noEnv)
		if err == nil {
			return ""
		}
		return err.Error()
	}
	if got := problem(long); !strings.Contains(got, "must be written plain") {
		t.Errorf("4096 characters: %s", got)
	}
	if got := problem(long + "x"); !strings.Contains(got, "must be at most 4096 characters") {
		t.Errorf("4097 characters: %s", got)
	}
}
