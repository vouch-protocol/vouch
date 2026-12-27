package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"
)

const repoTests = "../../tests/policy_files"

func noEnv(string) string { return "" }

func write(t *testing.T, name, body string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func lines(err error) []string {
	if err == nil {
		return nil
	}
	pe, ok := err.(*Error)
	if !ok {
		return []string{"not a policy error: " + err.Error()}
	}
	out := append([]string(nil), pe.Lines...)
	sort.Strings(out)
	return out
}

// Every loader reports the same error lines for the same document.
func TestErrorVectorsMatchThePythonLoader(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoTests, "error_vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Cases []struct {
			Name     string          `json:"name"`
			Document json.RawMessage `json:"document"`
			Text     *string         `json:"text"`
			Errors   []string        `json:"errors"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors.Cases) < 50 {
		t.Fatalf("only %d vectors", len(vectors.Cases))
	}
	for _, c := range vectors.Cases {
		doc := []byte(c.Document)
		if c.Text != nil {
			doc = []byte(*c.Text) // the file text itself
		}
		_, err := Parse(doc, "vouch-policy.json", noEnv)
		want := append([]string(nil), c.Errors...)
		sort.Strings(want)
		got := lines(err)
		if len(want) == 0 {
			want = nil
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s:\n got  %q\n want %q", c.Name, got, want)
		}
	}
}

func TestWorkedExamplesLoad(t *testing.T) {
	a, err := Load(filepath.Join(repoTests, "example_a.json"))
	if err != nil {
		t.Fatal(err)
	}
	if a.Target != "reports" || !reflect.DeepEqual(a.Roots, []string{"did:web:acme.com"}) || a.MaxLifetime != 600 {
		t.Fatalf("example A: %+v", a)
	}
	if !a.Rules.Check("did:web:agents.acme.com:nightly", "read_file", "reports", "reports/q3.txt").Allow {
		t.Fatal("nightly may read reports")
	}
	if a.Rules.Check("did:web:other", "read_file", "reports", "reports/q3.txt").Allow {
		t.Fatal("another agent may read only reports/public")
	}
	b, err := Load(filepath.Join(repoTests, "example_b.json"))
	if err != nil {
		t.Fatal(err)
	}
	d := b.Rules.Check("did:web:agents.example.org:payer", "pay_invoice", "payments", "https://pay.example.org/invoices/17/pay")
	if !d.Allow || d.Tier != "critical" {
		t.Fatalf("payer pays: %+v", d)
	}
	if !reflect.DeepEqual(b.Network.AllowedHosts, []string{"vitals.example.org"}) {
		t.Fatalf("allowed hosts: %v", b.Network.AllowedHosts)
	}
}

func TestSigningDefaultsAndSection(t *testing.T) {
	p, err := Parse([]byte(`{"version": 1}`), "x", noEnv)
	if err != nil {
		t.Fatal(err)
	}
	if p.Signing != (Signing{DefaultValidity: 300, MaxValidity: 3600, Consent: "never"}) {
		t.Fatalf("defaults: %+v", p.Signing)
	}
	p, err = Parse([]byte(`{"version": 1, "signing": {"defaultValidity": "10m", "maxValidity": "2h", "hybrid": true, "consent": "first-use"}}`), "x", noEnv)
	if err != nil {
		t.Fatal(err)
	}
	if p.Signing != (Signing{DefaultValidity: 600, MaxValidity: 7200, Hybrid: true, Consent: "first-use"}) {
		t.Fatalf("signing: %+v", p.Signing)
	}
}

func TestSignerNeedsRulesForItsDID(t *testing.T) {
	p, _ := Parse([]byte(`{"version": 1}`), "x", noEnv)
	if err := p.CheckSigner("did:web:s.example"); err == nil || err.Error() != `the signer has no rules for its own DID did:web:s.example. Add what it may sign to "rules", for example {"did": "did:web:s.example", "allow": [{"action": "read_report", "target": "files", "resource": "reports/**"}]}` {
		t.Fatalf("got %v", err)
	}
	p, _ = Parse([]byte(`{"version": 1, "signing": {"allowAnyAction": true}}`), "x", noEnv)
	if p.CheckSigner("did:web:s.example") != nil {
		t.Fatal("allowAnyAction lets it sign")
	}
	p, _ = Parse([]byte(`{"version": 1, "rules": [{"did": "did:web:s.example", "allow": [{"action": "send_email", "target": "*", "resource": "**"}]}]}`), "x", noEnv)
	if p.CheckSigner("did:web:s.example") != nil || p.CheckSigner("did:web:o.example") == nil {
		t.Fatal("rules name the signer")
	}
	if !p.Rules.Check("did:web:s.example", "send_email", "anything", "a/b").Allow {
		t.Fatal("an allow-list entry becomes target * and resource **")
	}
}

func TestStrictJSON(t *testing.T) {
	cases := map[string]string{
		"bom":       "\xef\xbb\xbf{\"version\": 1}",
		"trailing":  `{"version": 1,}`,
		"not utf8":  "\xff\xfe",
		"surrogate": `{"version": 1, "description": "\ud800"}`,
		"nan":       `{"version": NaN}`,
		"long int":  `{"version": 1, "credential": {"maxBytes": ` + strings.Repeat("9", 4301) + `}}`,
	}
	for name, body := range cases {
		_, err := Parse([]byte(body), "p.json", noEnv)
		if err == nil || !strings.HasPrefix(err.Error(), "p.json: not valid JSON") {
			t.Errorf("%s: %v", name, err)
		}
	}
	_, err := Parse([]byte(strings.Repeat("[", 65)+strings.Repeat("]", 65)), "p.json", noEnv)
	if err == nil || err.Error() != "p.json: nested more than 64 levels" {
		t.Errorf("deep: %v", err)
	}
	_, err = Parse([]byte(`{"version": 1, "trust": {"issuers": [], "issuers": []}, "heartbeat": {"vitalsService": {"initialTrust": 1e999}}}`), "p.json", noEnv)
	got := lines(err)
	want := []string{
		"p.json: /heartbeat/vitalsService/initialTrust: NaN and Infinity are not allowed",
		"p.json: /heartbeat/vitalsService/initialTrust: must be a number",
		`p.json: /trust: duplicate key "issuers"`,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("problems:\n got  %q\n want %q", got, want)
	}
}

func TestFileRules(t *testing.T) {
	body := `{"version": 1}`
	if _, err := Load(write(t, "ok.json", body, 0o600)); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []os.FileMode{0o602, 0o666} {
		_, err := Load(write(t, "w.json", body, mode))
		if err == nil || !strings.Contains(err.Error(), ": policy file can be changed by other users (to fix it, run: chmod go-w ") {
			t.Errorf("mode %o: %v", mode, err)
		}
	}
	if got := ShellQuote("/srv/my server's/p.json"); got != `'/srv/my server'"'"'s/p.json'` {
		t.Errorf("quoted as %s", got)
	}
	for text, line := range map[string]string{
		"{\n  \"version\": 1,\n  \"target\" \"a\"\n}": "3", "{\n  \"version\": 1\n": "3", "": "1", "{\"a\": \"\\": "1",
	} {
		_, err := Load(write(t, "bad.json", text, 0o600))
		if err == nil || !strings.HasSuffix(err.Error(), ": not valid JSON (near line "+line+")") {
			t.Errorf("%q: %v", text, err)
		}
	}
	big := `{"version": 1, "description": "` + strings.Repeat("x", MaxPolicyBytes) + `"}`
	if _, err := Load(write(t, "big.json", big, 0o600)); err == nil || !strings.HasSuffix(err.Error(), ": policy file is larger than 1 MiB") {
		t.Errorf("big: %v", err)
	}
	dir := t.TempDir()
	if _, err := Load(dir); err == nil || !strings.Contains(err.Error(), "cannot read the policy file (not a regular file)") {
		t.Errorf("dir: %v", err)
	}
	fifo := filepath.Join(t.TempDir(), "fifo.json")
	if err := syscall.Mkfifo(fifo, 0o600); err == nil {
		if _, err := Load(fifo); err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Errorf("fifo: %v", err)
		}
	}
	missing := filepath.Join(t.TempDir(), "missing.json")
	if _, err := Load(missing); err == nil || err.Error() != missing+": there is no such file. To make it: "+
		"pip install vouch-protocol, then vouch policy init "+ShellQuote(missing)+" --root yourcompany.com" {
		t.Errorf("missing: %v", err)
	}
}

func TestSearchOrder(t *testing.T) {
	dir := t.TempDir()
	old, _ := os.Getwd()
	defer os.Chdir(old)
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	if Find("", noEnv) != "" {
		t.Fatal("nothing to find")
	}
	t.Setenv("VOUCH_POLICY", "")
	if _, err := Load(""); err == nil || err.Error() != NoPolicyMessage {
		t.Fatalf("no policy: %v", err)
	}
	os.WriteFile(filepath.Join(dir, "vouch-policy.json"), []byte(`{"version": 1, "target": "cwd"}`), 0o600)
	env := write(t, "env.json", `{"version": 1, "target": "env"}`, 0o600)
	t.Setenv("VOUCH_POLICY", env)
	if p, err := Load(""); err != nil || p.Target != "env" {
		t.Fatalf("VOUCH_POLICY: %v %v", p, err)
	}
	explicit := write(t, "x.json", `{"version": 1, "target": "explicit"}`, 0o600)
	if p, err := Load(explicit); err != nil || p.Target != "explicit" {
		t.Fatalf("explicit: %v %v", p, err)
	}
	t.Setenv("VOUCH_POLICY", "")
	if p, err := Load(""); err != nil || p.Target != "cwd" {
		t.Fatalf("cwd: %v %v", p, err)
	}
}

func TestReplayStoreOverrideIsNeverEchoed(t *testing.T) {
	env := func(k string) string {
		if k == "VOUCH_REPLAY_STORE" {
			return "http://:hunter2@x"
		}
		return ""
	}
	_, err := Parse([]byte(`{"version": 1}`), "p.json", env)
	if err == nil || strings.Contains(err.Error(), "hunter2") || !strings.Contains(err.Error(), "/network/replayStore") {
		t.Fatalf("got %v", err)
	}
	ok := func(k string) string {
		if k == "VOUCH_REPLAY_STORE" {
			return "rediss://:pw@cache:6380/0"
		}
		return ""
	}
	p, err := Parse([]byte(`{"version": 1}`), "p.json", ok)
	if err != nil || !strings.HasPrefix(p.Network.ReplayStore, "rediss://") {
		t.Fatalf("got %v %v", p, err)
	}
}

func TestRuleMatching(t *testing.T) {
	rs := &RuleSet{byDID: map[string][]Rule{
		"did:web:a": {{Action: "read", Target: "files", Resource: "reports/**", ID: "r"}},
		Any:         {{Action: "read", Target: "files", Resource: "public/*", ID: "p"}},
	}}
	cases := []struct {
		did, action, resource, reason string
	}{
		{"did:web:a", "read", "reports/2026/q3.txt", Allowed},
		{"did:web:a", "read", "reports", Allowed},
		{"did:web:b", "read", "public/a", Allowed},
		{"did:web:b", "read", "public/a/b", ReasonResourceOutsideScope},
		{"did:web:a", "write", "reports/x", ReasonNoMatchingRule},
		{"did:web:a", "read", "reports/../..", ReasonInvalidResource},
	}
	for _, c := range cases {
		if got := rs.Check(c.did, c.action, "files", c.resource).Reason; got != c.reason {
			t.Errorf("%v: got %q", c, got)
		}
	}
	// A grant for a resource covers everything under it, at any depth.
	for resource, want := range map[string]bool{
		"reports": true, "reports/2026": true, "public/a": false, "reports/../public": false, "..": false, "other": false,
	} {
		if got := rs.CoversEverythingUnder("did:web:a", "read", "files", resource); got != want {
			t.Errorf("everything under %s: got %v", resource, got)
		}
	}
	if rs.CoversEverythingUnder("did:web:a", "write", "files", "reports") || rs.CoversEverythingUnder("did:web:b", "read", "files", "reports") {
		t.Error("another action, or another DID's rule")
	}
	// In a web address the query or fragment is one piece: its text cannot
	// line up with a rule's segments, and a ".." in it is refused.
	urls := &RuleSet{byDID: map[string][]Rule{"did:web:a": {
		{Action: "GET", Target: "api", Resource: "GET https://api.example/**/public/**"},
		{Action: "GET", Target: "api", Resource: "GET https://api.example/open/**"},
	}}}
	for resource, want := range map[string]bool{
		"GET https://api.example/private/y?x=/public/z":     false,
		"GET https://api.example/private/y#/public/z":       false,
		"GET https://api.example/private/y?q=/../../open/z": false,
		"GET https://api.example/v1/public/a?page=2":        true,
		"GET https://api.example/open/?page=2":              true,
	} {
		if got := urls.CoversEverythingUnder("did:web:a", "GET", "api", resource); got != want {
			t.Errorf("everything under %s: got %v", resource, got)
		}
	}
	for pattern, want := range map[string]string{
		"GET https://a/b?q=/x//y": "GET https://a/b?q=/x//y", "GET https://a/b/?q": "GET https://a/b/?q",
		"GET https://a//b?q": "",
		"GET https://a#x":    "GET https://a#x", "https://a/b?q=1/**": "https://a/b?q=1",
		"GET https://a?q=/**/x": "", "GET https://a/**?q": "", "GET https://a?q=/../b": "",
		"GET https://a/..?q": "", "GET https://a?q=\\..": "",
		// Anything else reads as it always did: ? and # are ordinary text.
		"a//b?q=/x//y": "a/b?q=/x/y", "a?q=/**": "a?q=/**", "slack/#general/**": "slack/#general/**",
	} {
		if got, err := NormalizePattern(pattern); got != want || (err == nil) != (want != "") {
			t.Errorf("pattern %q: got %q, %v", pattern, got, err)
		}
	}
	everything := &RuleSet{byDID: map[string][]Rule{Any: {{Action: Any, Target: Any, Resource: "**"}}}}
	if !everything.CoversEverythingUnder("did:web:b", "read", "files", "x") {
		t.Error("** covers everything")
	}

	empty := &RuleSet{byDID: map[string][]Rule{}}
	if empty.Check("did:web:a", "read", "files", "x").Reason != ReasonUnknownDID {
		t.Error("no rules: unknown did")
	}
}

// One rule must cover a resource and everything under it, at every depth, for
// a grant to be safe to hand on. The same cases run in
// tests/test_policy_rules.py, so the sidecar and the MCP signer agree.
func TestCoveringEverythingUnderTakesOneRule(t *testing.T) {
	for _, c := range []struct {
		name     string
		patterns []string
		resource string
		deep     string
		covers   bool
	}{
		{"a name with # reads as before", []string{"files/*/**"}, "files/#general", "files/#general/x/y", true},
		{"two rules for a name with #", []string{"files/#general/*", "files/*/**"}, "files/#general", "files/#general/x/y", true},
		{"a * then ** covers a query and what is written under it", []string{"GET https://api.example/*/**"},
			"GET https://api.example/items?page=2", "GET https://api.example/items?page=2/x", true},
		{"one of two rules covers it alone", []string{"GET https://api.example/items?page=2/*", "GET https://api.example/*/**"},
			"GET https://api.example/items?page=2", "GET https://api.example/items?page=2/x/y", true},
		{"a rule with a query covers one level", []string{"GET https://api.example/items?page=*"},
			"GET https://api.example/items?page=2", "GET https://api.example/items?page=2/x", false},
		{"a * at the end covers one level", []string{"GET https://api.example/items/*"},
			"GET https://api.example/items", "GET https://api.example/items/x/y", false},
		{"a ** takes the query and what is under it", []string{"GET https://api.example/**"},
			"GET https://api.example/items?page=2", "GET https://api.example/items?page=2/x/y", true},
	} {
		var rules []Rule
		for _, pattern := range c.patterns {
			normalised, err := NormalizePattern(pattern)
			if err != nil {
				t.Fatalf("%s: %s: %v", c.name, pattern, err)
			}
			rules = append(rules, Rule{Action: "read", Target: "files", Resource: normalised})
		}
		rs := &RuleSet{byDID: map[string][]Rule{"did:web:a": rules}}
		if got := rs.CoversEverythingUnder("did:web:a", "read", "files", c.resource); got != c.covers {
			t.Errorf("%s: covers everything under %s: got %v", c.name, c.resource, got)
		}
		if deep := rs.Check("did:web:a", "read", "files", c.deep).Allow; deep != c.covers {
			t.Errorf("%s: %s allowed: %v", c.name, c.deep, deep)
		}
	}
}

func TestAnOriginCountsAsABrowserWritesIt(t *testing.T) {
	p, err := Parse([]byte(`{"version": 1, "network": {"allowedOrigins": ["https://App.Example.com",
		"https://app.example.com:443", "http://a.example:80", "http://a.example:443", "https://b.example:08443",
		"chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]}}`), "vouch-policy.json", noEnv)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"https://app.example.com", "http://a.example", "http://a.example:443", "https://b.example:8443",
		"chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
	if !reflect.DeepEqual(p.Network.AllowedOrigins, want) {
		t.Fatal(p.Network.AllowedOrigins)
	}
}

// The cases Python and TypeScript decide too, in test-vectors/policy-rules.
func TestTheSharedRuleCases(t *testing.T) {
	folder := filepath.Join("..", "..", "test-vectors", "policy-rules")
	read := func(name string, into any) {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(folder, name))
		if err == nil {
			err = json.Unmarshal(raw, into)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	type rulesFile struct {
		Rules json.RawMessage `json:"rules"`
	}
	var shared struct {
		DID        string
		StrictForm string `json:"strict_form"`
		Cases      []struct {
			Name, DID, Action, Target, Resource string
			Chain                               []string
			Rules                               *rulesFile
			Expect                              struct {
				Allow      bool
				Reason     string
				UnderFence json.RawMessage `json:"under_fence"`
				NotPlain   *bool           `json:"not_plain"`
			}
		}
	}
	var ordinary rulesFile
	read("cases.json", &shared)
	read("rules.json", &ordinary)
	checked := 0
	for _, c := range shared.Cases {
		if strings.HasPrefix(c.Name, "load:") {
			continue // about a rules file of its own, which Go does not read
		}
		rules := ordinary
		if c.Rules != nil {
			rules = *c.Rules
		}
		text := []byte(`{"version": 1, "rules": ` + string(rules.Rules) + `}`)
		p, err := Load(write(t, "vouch-policy.json", string(text), 0o600))
		if err != nil {
			t.Errorf("%s: %v", c.Name, err)
			continue
		}
		did := c.DID
		if did == "" {
			did = shared.DID
		}
		checked++
		got := p.Rules.CheckChain(did, c.Chain, c.Action, c.Target, c.Resource)
		if (got.Reason == Allowed) != c.Expect.Allow || got.Reason != c.Expect.Reason {
			t.Errorf("%s: %q, want %q", c.Name, got.Reason, c.Expect.Reason)
		}
		if c.Expect.NotPlain != nil {
			// Whether an except refused it as not in a strict form, and then
			// the words the server's log gets.
			want := ""
			if *c.Expect.NotPlain {
				want = shared.StrictForm
			}
			if got.NotPlain != *c.Expect.NotPlain || got.PlainProblem != want {
				t.Errorf("%s: not plain %v %q, want %v", c.Name, got.NotPlain, got.PlainProblem, *c.Expect.NotPlain)
			}
		}
		if c.Expect.UnderFence != nil {
			// For a grant: the entry whose except reaches anywhere under the
			// resource, or null for none.
			var want *string
			if err := json.Unmarshal(c.Expect.UnderFence, &want); err != nil {
				t.Fatalf("%s: under_fence: %v", c.Name, err)
			}
			fence, _ := p.Rules.FenceHitChain(did, c.Chain, c.Action, c.Target, c.Resource, true)
			if (want == nil && fence != "") || (want != nil && fence != *want) {
				t.Errorf("%s: under fence %q, want %v", c.Name, fence, c.Expect.UnderFence)
			}
		}
	}
	if checked < 60 {
		t.Fatalf("only %d cases", checked)
	}
	if shared.StrictForm != StrictForm {
		t.Errorf("the strict form words differ from the shared ones: %q", StrictForm)
	}
}

// A web address has one form. Text that starts like one but breaks it is
// unusable, as a resource and as a rule, and the same reading as Python's
// holds for the host, a query right after it and a query that is a part of
// its own.
func TestAWebAddressHasOneForm(t *testing.T) {
	for _, bad := range []string{
		"GET https:/a/../b", "https:/a/b", "/https://a/b", "GET  https://a/b", "GET\u00a0https://a/b",
		"https:///a", `https://a\b/c`, "https://a/b%2fc", "https://a@b/c", "proxy/https://a/../b", "a%3F/../x",
	} {
		if got, ok := NormalizeResource(bad); ok {
			t.Errorf("%q reads as %q", bad, got)
		}
	}
	for value, want := range map[string]string{
		"https://a/?q":      "https://a/?q",
		"file:///etc/x":     "file:///etc/x",
		"file:///":          "file://",
		"proxy/https://a/b": "proxy/https:/a/b",
		"C:/a/../b":         "C:/b",
	} {
		if got, ok := NormalizeResource(value); !ok || got != want {
			t.Errorf("%q reads as %q, %v, want %q", value, got, ok, want)
		}
	}
	for _, c := range []struct {
		pattern, resource string
		match             bool
	}{
		{"GET https://*.api.example/**", "GET https://other.example#.api.example", false},
		{"GET https://api.example/**", "GET https://api.example?x=1", true},
		{"POST https://api.example/items/*", "POST https://api.example/items/#sha256:ab", false},
		{"POST https://api.example/items/*", "POST https://api.example/items/42#sha256:ab", true},
		{"file:///srv/**", "file://srv/a.txt", false},
	} {
		pattern, err := NormalizePattern(c.pattern)
		if err != nil {
			t.Fatalf("%s: %v", c.pattern, err)
		}
		if got := ResourceMatches(pattern, c.resource); got != c.match {
			t.Errorf("%s against %s: %v", c.pattern, c.resource, got)
		}
	}
	for _, bad := range []string{"https:/a/**", "GET  https://a/**", `https://a\b/**`, "https:///**", "https://**?q"} {
		if got, err := NormalizePattern(bad); err == nil {
			t.Errorf("%q loads as %q", bad, got)
		}
	}
}

// Any HTTP method word starts a web address, one letter before "://" is a
// drive, a host has one form, a path holds no "//", and a part is a dot part
// up to its first ";", as in Python.
func TestAWebAddressHostAndPathHaveOneForm(t *testing.T) {
	for _, bad := range []string{
		"https://a//?q", "GET https://a//b?x", "file:////etc/x", "https://a;b/x", "https://a:80.b/x",
		"https://a:/x", "https://:80/x", "https://*.a/x", "https://a\uff0fb/x", "https://[::1]x/x",
		"https://a/b/..;/c", "https://a/b/.;x/c", "reports/..;/x", "reports/..%3B/x", "proxy/https://a?b/x",
		"jdbc:pg://a#b/x", "git/ssh://me@host/x", "proxy/https:/a%3fb/x", "* https://a/b?x",
		"..%2F..%2Fx# https://a/b", "..%3b https://a/b", "https://a/b ", "https://a/b /", "https://a/.. /b",
		"reports/.. /x", "reports/\uff0e\uff0e\uff0f\uff0e\uff0e\uff0fetc", "reports/\u2025/x", "reports/a\u2215../x",
		"https://a/\uff0e\uff0e/b", "https://\u1c8a.example/x", "https://\U0002ebf0.example/x", "ssh://a@b@c/x",
		"ssh://git@/x", "ssh://g%40t@h/x", "http:///x", "ftp://u@h/x",
	} {
		if got, ok := NormalizeResource(bad); ok {
			t.Errorf("%q reads as %q", bad, got)
		}
	}
	for value, want := range map[string]string{
		"M-SEARCH https://a/b":               "M-SEARCH https://a/b",
		"GET_2 https://a/b":                  "GET_2 https://a/b",
		"G.T https://a/b":                    "G.T https:/a/b",
		"reports/a b":                        "reports/a b",
		"reports/a\uff0eb":                   "reports/a\uff0eb",
		"sqlite:///data/x":                   "sqlite:///data/x",
		"ssh://git@github.com/x":             "ssh://git@github.com/x",
		"redis://:pw@cache:6379/0":           "redis://:pw@cache:6379/0",
		"C://a?/b":                           "C:/a?/b",
		"https://b\u00fccher.example:8443/x": "https://b\u00fccher.example:8443/x",
		"https://[::1]:8080/x":               "https://[::1]:8080/x",
		"reports/a;b/x":                      "reports/a;b/x",
		"proxy/https://a/b?c":                "proxy/https:/a/b?c",
	} {
		if got, ok := NormalizeResource(value); !ok || got != want {
			t.Errorf("%q reads as %q, %v, want %q", value, got, ok, want)
		}
	}
	if got, err := NormalizePattern("* https://*.example:*/**"); err != nil || got != "* https://*.example:*/**" {
		t.Errorf("a pattern with a * port: %q, %v", got, err)
	}
	anyHost, err := NormalizePattern("GET https://**/b/**")
	if err != nil {
		t.Fatal(err)
	}
	if ResourceMatches(anyHost, "GET https://b/x") || !ResourceMatches(anyHost, "GET https://h/b/x") {
		t.Error("a ** host must take a host first")
	}
	for bad, why := range map[string]string{
		"GET https://a//b/?x": `its path holds "//"; write one "/", as no rule can allow a path with "//"`,
		"https://a;b/**":      `its host holds ";"; write a host of letters and marks from Unicode 15.0, digits, ".", "-", "_" and "~", or its xn-- form`,
		"https://a:8x/**":     "its port is not a number; write it as digits, as in :8443",
		"https://u@a/**":      `"https:" takes no user name before the host; write https://host/path`,
		"https://a b/**":      "its host holds a space; take it out",
		"https://:80/**":      "it has a port and no host name; write the host before the port",
		"https:///**":         `"https:" needs a host; write https://host/path`,
		"https://[::1/x":      `its IPv6 address needs its closing "]"`,
		"https://h/x ":        "it ends with a space; take it out",
		"ssh://a@b@h/**":      `it holds a second "@" before its path, so no rule can allow it`,
		"https:/h/x":          `it has one "/" after "https:"; write two`,
		"GET  https://h/x":    "it has more than one space, or another kind of space, after the method word; write one plain space",
	} {
		_, err := NormalizePattern(bad)
		if err == nil || err.Error() != urlFormSaid+", but "+why {
			t.Errorf("%q: %v", bad, err)
		}
	}
	for _, bad := range []string{"reports/..;/x", "reports/.. /x", "reports/\uff0e\uff0e/x"} {
		if _, err := NormalizePattern(bad); err == nil || err.Error() != readsAsADot {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if _, err := NormalizePattern("G**T https://a/x"); err == nil || err.Error() != notAWholePart {
		t.Errorf("G**T https://a/x: %v", err)
	}
	if _, err := NormalizePattern("jdbc:pg://a?b/x"); err == nil || !strings.HasSuffix(err.Error(), "so no call can match it") {
		t.Errorf("jdbc:pg://a?b/x: %v", err)
	}
	if p, err := NormalizePattern("** https://a/**"); err != nil || !ResourceMatches(p, "M-SEARCH https://a/x") {
		t.Errorf("** https://a/**: %q %v", p, err)
	}
	if p, err := NormalizePattern("G*T https://a/x"); err != nil || !ResourceMatches(p, "GET https://a/x") {
		t.Errorf("G*T https://a/x: %q %v", p, err)
	}
}

func TestOtherSchemesMayHaveAnEmptyHostOrAUserName(t *testing.T) {
	for _, c := range []struct {
		pattern, resource string
		want              bool
	}{
		{"sqlite:///data/**", "sqlite:///data/app.db", true},
		{"sqlite://*/data/**", "sqlite:///data/app.db", false},
		{"file://**/etc/x", "file:///etc/x", false},
		{"ssh://git@github.com/org/**", "ssh://git@github.com/org/x", true},
		{"ssh://git@github.com/org/**", "ssh://other@github.com/org/x", false},
		{"ssh://*/org/**", "ssh://git@github.com/org/x", false},
		{"ssh://git@*.com/**", "ssh://git@github.com/org/x", true},
	} {
		p, err := NormalizePattern(c.pattern)
		r, ok := NormalizeResource(c.resource)
		if err != nil || !ok || ResourceMatches(p, r) != c.want {
			t.Errorf("%q on %q: %v %v, want %v", c.pattern, c.resource, err, ok, c.want)
		}
	}
}

func TestAStarInAQueryCoversOneValue(t *testing.T) {
	for _, c := range []struct {
		pattern, resource string
		want              bool
	}{
		{"https://h/login?next=/*", "https://h/login?next=/home", true},
		{"https://h/login?next=/*", "https://h/login?next=//other.example", false},
		{"https://h/login?next=/*", "https://h/login?next=/%2Fother.example", false},
		{"https://h/login?next=/*", "https://h/login?next=/a&next=x", false},
		{"https://h/s?q=*", "https://h/s?q=a&page=2", false},
		{"https://h/s?q=**", "https://h/s?q=a&page=2", true},
		{"https://h/s?a=/*/b", "https://h/s?a=//b", false},
		{"https://h/s?a=//b", "https://h/s?a=//b", true},
		{"https://h/items/*", "https://h/items/5?x=1&y=2", true},
		{"https://h/items/*", "https://h/items/5?x=1", true},
		{"https://h/s?q=*", "https://h/s?q=a;b=1", false},
		{"https://h/s?q=*", "https://h/s?q=a%3Bb=1", false},
		{"https://h/s?q=*;b=*", "https://h/s?q=a;b=1", true},
	} {
		p, err := NormalizePattern(c.pattern)
		r, ok := NormalizeResource(c.resource)
		if err != nil || !ok || ResourceMatches(p, r) != c.want {
			t.Errorf("%q on %q: %v %v, want %v", c.pattern, c.resource, err, ok, c.want)
		}
	}
}

func TestThePathAndTheQueryAreMatchedApart(t *testing.T) {
	for _, c := range []struct {
		pattern, resource string
		want              bool
	}{
		{"GET https://h/files/*.pdf", "GET https://h/files/a.txt?.pdf", false},
		{"GET https://h/files/*.pdf", "GET https://h/files/a.txt#.pdf", false},
		{"GET https://h/files/*.pdf", "GET https://h/files/a.txt?x=.pdf", false},
		{"GET https://h/files/*.pdf", "GET https://h/files/a.pdf?x=1", false},
		{"GET https://h/files/*.pdf", "GET https://h/files/a.pdf", true},
		{"GET https://h/v1/users/*", "GET https://h/v1/users/5?expand=a&fields=b", true},
		{"GET https://h/v1/users/*", "GET https://h/v1/users/5?a#f", true},
		{"GET https://h/v1/users/*", "GET https://h/v1/users/5?next=/a/b", true},
		{"GET https://h/v1/**", "GET https://h/v1?x=1", true},
		{"GET https://h/report", "GET https://h/report?x=1", false},
		{"GET https://h/report?**", "GET https://h/report?x=1", true},
		{"GET https://h/s?q=*", "GET https://h/s", false},
		{"*:/h/files/*.pdf", "https://h/files/a.txt?.pdf", false},
		{"GET https://h/api", "GET https://h/api/", false},
		{"GET https://h/api/", "GET https://h/api", false},
		{"GET https://h/api/**", "GET https://h/api/", true},
		{"GET https://h/api/**", "GET https://h/api", true},
		{"GET https://h/api/*", "GET https://h/api/", false},
		{"GET https://h/", "GET https://h", true},
	} {
		p, err := NormalizePattern(c.pattern)
		r, ok := NormalizeResource(c.resource)
		if err != nil || !ok || ResourceMatches(p, r) != c.want {
			t.Errorf("%q on %q: %v %v, want %v", c.pattern, c.resource, err, ok, c.want)
		}
	}
	if r, _ := NormalizeResource("GET https://h/api/"); r != "GET https://h/api/" {
		t.Errorf("a slash at the end of a path is kept: %q", r)
	}
	for pattern, why := range map[string]string{
		"GET https://h/**?*":   `"**" already covers any query and fragment, so drop "?*"`,
		"GET https://h/**?q=1": `or end the rule with "**", which covers any query`,
		"https://..:8443/**":   `its host or user name reads as "." or ".."`,
		"file://C:/a/**":       "it has a drive where the host goes; write three slashes before the drive",
		"mongodb://a,b/x":      "it names more than one host; a rule names one host, so write one rule for each",
		"mysql://u:p%40@a/x":   `its user name or password holds "%"; leave the password out of the rule`,
	} {
		if _, err := NormalizePattern(pattern); err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("%q: %v, want %q", pattern, err, why)
		}
	}
}

func TestMoreLookAlikesEncodedSpacesAndHostsAreRead(t *testing.T) {
	for _, bad := range []string{
		"reports/..\u2216..\u2216b", "reports/..\ufe68..\ufe68b", "reports/..\u00a5..\u00a5b", "reports/..\u20a9..\u20a9b",
		"reports/\ufe30/b", "reports/..%20/b", "reports/..%09/b", "reports/%2e%2e%20/b", "reports/..%C2%A0/b",
		"reports/..+/b", "https://h/files/..%20/b", "ssh://git@../x", "https://..:443/x", "ssh://..@h/x",
		"proxy/https://b%2f.a.example/x", "proxy/https://b\uff0f.a.example/x", "proxy/https://b\uff20x.a.example/x",
		"proxy/https://a%40b.example/x",
	} {
		if r, ok := NormalizeResource(bad); ok {
			t.Errorf("%q reads as %q", bad, r)
		}
	}
	for value, want := range map[string]string{
		"reports/a%20b":            "reports/a%20b",
		"reports/\u00a5100":        "reports/\u00a5100",
		"proxy/http\u017f://a?b/x": "proxy/http\u017f:/a?b/x",
	} {
		if r, ok := NormalizeResource(value); !ok || r != want {
			t.Errorf("%q reads as %q %v, want %q", value, r, ok, want)
		}
	}
}

func TestALongNameIsReadAtOnce(t *testing.T) {
	for _, value := range []string{
		strings.Repeat("a", 200000), strings.Repeat("a1", 100000), "x/" + strings.Repeat("a", 200000) + "!:/x?",
		"reports/" + strings.Repeat(" ", 200000) + "x",
		"GET https://h/" + strings.Repeat("a/", 100000), "GET https://h/" + strings.Repeat("/", 200000) + "x",
	} {
		began := time.Now()
		if _, ok := NormalizeResource(value); ok {
			t.Errorf("%.20q is read", value)
		}
		if _, err := NormalizePattern(value); err == nil || !strings.Contains(err.Error(), "longer than 16384 characters") {
			t.Errorf("%.20q loads: %v", value, err)
		}
		if took := time.Since(began); took > 2*time.Second {
			t.Errorf("%.20q took %v", value, took)
		}
	}
	// 16384 characters is the longest, counted as Python counts them.
	if _, ok := NormalizeResource("reports/" + strings.Repeat("\U0001F600", 16376)); !ok {
		t.Error("16384 characters are refused")
	}
	if _, ok := NormalizeResource("reports/" + strings.Repeat("\U0001F600", 16377)); ok {
		t.Error("16385 characters are read")
	}
}

func TestTheLongestResourceIsMatchedAtOnce(t *testing.T) {
	pattern, err := NormalizePattern("GET https://api.example/**/" + strings.Repeat("*/", 60) + "z")
	if err != nil {
		t.Fatal(err)
	}
	start := "GET https://api.example/"
	for _, c := range []struct {
		path string
		fits bool
	}{
		{strings.Repeat("a/", 8170) + "z", true},
		{strings.Repeat("a/", 8180), false},
		{strings.Repeat("a", 16300), false},
	} {
		resource, ok := NormalizeResource(start + c.path)
		if !ok || len(start+c.path) > 16384 {
			t.Fatalf("%.20q is not read", c.path)
		}
		began := time.Now()
		if got := ResourceMatches(pattern, resource); got != c.fits {
			t.Errorf("%.20q: %v", c.path, got)
		}
		if took := time.Since(began); took > 2*time.Second {
			t.Errorf("%.20q took %v", c.path, took)
		}
	}
}

// The one form of a web address, in a rule and in a call alike, shared with
// Python and TypeScript in test-vectors/policy-rules/one-form.json.
func TestTheOneFormOfAWebAddress(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "policy-rules", "one-form.json"))
	if err != nil {
		t.Fatal(err)
	}
	var shared struct {
		Cases []struct {
			Value             string
			Resource, Pattern *string
		}
	}
	if err := json.Unmarshal(raw, &shared); err != nil {
		t.Fatal(err)
	}
	show := func(s *string) string {
		if s == nil {
			return "<none>"
		}
		return *s
	}
	for _, c := range shared.Cases {
		var resource, pattern *string
		if got, ok := NormalizeResource(c.Value); ok {
			resource = &got
		}
		if got, err := NormalizePattern(c.Value); err == nil {
			pattern = &got
		}
		if show(resource) != show(c.Resource) || show(pattern) != show(c.Pattern) {
			t.Errorf("%q reads as %q and %q, want %q and %q", c.Value, show(resource), show(pattern), show(c.Resource), show(c.Pattern))
		}
		for _, written := range []*string{c.Resource, c.Pattern} {
			if written == nil {
				continue
			}
			if got, ok := NormalizeResource(*written); ok && got != *written {
				t.Errorf("%q reads again as %q", *written, got)
			}
			if c.Pattern != nil {
				if got, err := NormalizePattern(*written); err != nil || got != *written {
					t.Errorf("%q loads again as %q, %v", *written, got, err)
				}
			}
		}
	}
	if len(shared.Cases) < 50 {
		t.Fatalf("only %d cases", len(shared.Cases))
	}
}

// Text that is not UTF-8 is not a web address.
func TestAWebAddressThatIsNotUTF8IsRefused(t *testing.T) {
	if got, ok := NormalizeResource("https://h/a\xffb"); ok {
		t.Errorf("reads as %q", got)
	}
	if _, err := NormalizePattern("https://h/a\xffb"); err == nil {
		t.Error("loads")
	}
}
