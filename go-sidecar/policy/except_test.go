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
		if rs.CheckChain("did:web:a", chain, "read", "files", "reports/private/x").Allow {
			t.Errorf("%v: the fence did not hold", chain)
		}
	}
	// A "*" in a chain names no block of its own; a DID in it does.
	if !rs.CheckChain("did:web:b", []string{"*"}, "read", "files", "reports/private/x").Allow {
		t.Error(`a "*" in the chain fenced`)
	}
	if rs.CheckChain("did:web:b", []string{"did:web:a"}, "read", "files", "reports/private/x").Allow {
		t.Error("a DID in the chain did not fence")
	}
}

// Code that does not know the caller's chain is not told that a fence in some
// other block is open: only CheckChain with no DIDs says there is none.
func TestWithoutAChainTheExceptsOfEveryBlockHold(t *testing.T) {
	rs := exceptPolicy(t, fenceRules+`, {"did": "did:web:b", "allow": [{"action": "read", "target": "files", "resource": "**"}]}`).Rules
	if !rs.CheckChain("did:web:b", nil, "read", "files", "reports/private/x").Allow {
		t.Error("b has no chain, so no fence")
	}
	if d := rs.Check("did:web:b", "read", "files", "reports/private/x"); d.Allow || d.Fence != "keep-out" {
		t.Errorf("%+v", d)
	}
	if !rs.Check("did:web:b", "read", "files", "reports/public/x").Allow {
		t.Error("beside every fence")
	}
	if rs.CoversEverythingUnder("did:web:b", "read", "files", "reports") {
		t.Error("a grant whose chain is not known reached into a fence")
	}
	if got := fenceID(rs, "did:web:b", nil, "read", "files", "reports/private/x", false); got != "" {
		t.Errorf("no chain: %q", got)
	}
	if got := fenceID(rs, "did:web:b", []string{"did:web:a"}, "read", "files", "reports", false); got != "" {
		t.Errorf("reports itself: %q", got)
	}
	if got := fenceID(rs, "did:web:b", []string{"did:web:a"}, "read", "files", "reports", true); got != "keep-out" {
		t.Errorf("everything under reports: %q", got)
	}
	var none *RuleSet
	if fenceID(none, "did:web:b", nil, "read", "files", "x", true) != "" {
		t.Error("no rules hold no except")
	}
}

func TestPlainProblem(t *testing.T) {
	for written, plain := range map[string]bool{
		"reports/q3.txt": true, "reports/my file (1).txt": true, "slack/#general": true, "#general": true,
		"C:/reports/q3.txt": true, "GET https://api.example:8443/items?page=2&q=*": true, "ssh://git@github.com/org": true,
		"s3://bucket/key": true, "sqlite:///data/app.db": true, "": true,
		"reports/%70rivate": false, "reports/a;b": false, "reports/a?b": false, "a#b": false, "reports/*": false,
		"reports/a.": false, "reports/a.:b": false, "a::$DATA": false, "PRIVAT~1": false,
		"GET https://api.example./x": false, "GET https://api.example.:8443/x": false, "GET https://api.example/*": false,
		"GET http://[::1]/x": false, "ssh://127.1/x": false, "ssh://git@127.1:22/x": false, "reports/caf\u00e9": false,
	} {
		if got := plainProblem(written, false) == ""; got != plain {
			t.Errorf("%q: %v", written, got)
		}
	}
	if plainProblem("* https://*.example:*/x/**", true) != "" || plainProblem("reports/*/pay*", true) != "" || plainProblem("reports/*.", true) == "" {
		t.Error("a * is plain in an except alone")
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
	if !chained.CoversEverythingUnderChain("did:web:b", nil, "read", "files", "reports") {
		t.Fatal("b alone is not fenced")
	}
	if chained.CoversEverythingUnderChain("did:web:b", []string{"did:web:a", "did:web:b"}, "read", "files", "reports") {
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

// The log says whether the except covers the call or the resource is only not
// written plain, and then why it is not.
func TestTheDecisionSaysWhenAResourceIsNotPlain(t *testing.T) {
	rs := exceptPolicy(t, fenceRules).Rules
	want := `the resource is not written plain, which the except in rule keep-out needs: it holds "$x", which is a variable to a shell`
	if d := rs.Check("did:web:a", "read", "files", "reports/$x/q3"); !d.NotPlain || d.FenceNote() != want {
		t.Errorf("%+v %q", d, d.FenceNote())
	}
	// A form that only the reading of a call refuses has words too.
	if why := PlainCallProblem("//fs.example@SSL/hr"); !strings.Contains(why, "Windows web folder") {
		t.Errorf("a web folder: %q", why)
	}
	if why := PlainCallProblem("reports/q3"); why != "" {
		t.Errorf("a plain call has words: %q", why)
	}
	if d := rs.Check("did:web:a", "read", "files", "reports/private/q3"); d.NotPlain || d.FenceNote() != "an except in rule keep-out" {
		t.Errorf("%+v %q", d, d.FenceNote())
	}
}

// With no chain known, the caller's block and "*" come first, then the rest by
// DID, as in Python and TypeScript; a nil chain is a caller with none.
func TestTheBlocksAreNamedInOneOrder(t *testing.T) {
	block := func(did, id string, except bool) string {
		out := `{"did": "` + did + `", "allow": [{"id": "` + id + `", "action": "read", "target": "t", "resource": "**"`
		if except {
			out += `, "except": ["r/p"]`
		}
		return out + `}]}`
	}
	rs := exceptPolicy(t, block("did:web:z", "z-fence", true)+", "+block("did:web:a", "a-fence", true)+", "+block("did:web:b", "b-open", false)).Rules
	if got := rs.Check("did:web:a", "read", "t", "r/p").Fence; got != "a-fence" {
		t.Errorf("the caller's own: %q", got)
	}
	if got := fenceIDAnyChain(rs, "did:web:b", "read", "t", "r/p/x", false); got != "a-fence" {
		t.Errorf("any chain: %q", got)
	}
	if got := fenceID(rs, "did:web:b", nil, "read", "t", "r/p/x", false); got != "" {
		t.Errorf("no chain: %q", got)
	}
}

// fenceID is the entry FenceHitChain names, or "".
func fenceID(rs *RuleSet, did string, chain []string, action, target, resource string, under bool) string {
	id, _ := rs.FenceHitChain(did, chain, action, target, resource, under)
	return id
}

// fenceIDAnyChain is the entry FenceHit names, or "".
func fenceIDAnyChain(rs *RuleSet, did, action, target, resource string, under bool) string {
	id, _ := rs.FenceHit(did, action, target, resource, under)
	return id
}

// A block with an except whose DID no caller can present does not load, as
// its except would hold for nobody. Same DIDs as the shared "load:" vectors.
func TestABlockDIDNoCallerCanPresentDoesNotLoad(t *testing.T) {
	scid := strings.Repeat("Q", 46)
	for _, did := range []string{
		"did:web:me%2Eexample", "did:web:me.example%3A0443", "did:web:me..example", "did:web:me.example/",
		"did:web:xn--me-.example", "did:web:me.example:%2E%2E", "did:web:127.0.0.1", "did:web:me.example%3A99999",
		"did:webvh:me.example", "did:webvh:" + scid + ":localhost", "did:WEB:me.example", "did:Web:me.example",
	} {
		if blockDIDProblem(did) == "" {
			t.Errorf("%s: loaded", did)
		}
	}
	for _, did := range []string{
		"did:web:me.example", "did:web:me.example:user:alice", "did:web:me.example%3A8443",
		"did:web:me.example%3a443", "did:webvh:" + scid + ":me.example", "did:key:z6MkExample",
	} {
		if problem := blockDIDProblem(did); problem != "" {
			t.Errorf("%s: %s", did, problem)
		}
	}
}
