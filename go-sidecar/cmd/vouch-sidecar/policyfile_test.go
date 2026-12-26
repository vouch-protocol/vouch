package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/policy"
)

func writePolicy(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vouch-policy.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// actionPolicy is a policy whose rules let the test signer sign the named actions,
// on any target and resource.
func actionPolicy(t *testing.T, actions ...string) *policy.Policy {
	t.Helper()
	var allow []string
	for _, action := range actions {
		allow = append(allow, `{"action": "`+action+`", "target": "*", "resource": "**"}`)
	}
	p, err := policy.Parse([]byte(`{"version": 1, "rules": [{"did": "`+testDID+`", "allow": [`+strings.Join(allow, ",")+`]}]}`),
		"p.json", func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestThePolicyFileSetsTheSigningSection(t *testing.T) {
	path := writePolicy(t, `{"version": 1, "signing": {"defaultValidity": "10m", "maxValidity": "2h", "hybrid": true, "consent": "first-use"},
		"network": {"allowedOrigins": ["https://app.example.com"], "allowedHosts": ["Sidecar.Example.com"]},
		"rules": [{"did": "*", "allow": [{"action": "*", "target": "*", "resource": "**"}]}]}`)
	got, err := loadSidecarPolicy(path)
	if err != nil || got.policy == nil {
		t.Fatalf("load: %v", err)
	}
	if got.defaultSeconds != 600 || got.maxSeconds != 7200 || !got.hybrid || got.consent != "first-use" {
		t.Fatalf("signing: %+v", got)
	}
	if len(got.origins) != 1 || got.origins[0] != "https://app.example.com" {
		t.Fatalf("origins: %v", got.origins)
	}
	if len(got.hosts) != 1 || !got.hosts["sidecar.example.com"] {
		t.Fatalf("hosts: %v", got.hosts)
	}
}

func TestThePolicyDefaultsSignForFiveMinutesUpToAnHour(t *testing.T) {
	got, err := loadSidecarPolicy(writePolicy(t, `{"version": 1, "signing": {"allowAnyAction": true}}`))
	if err != nil {
		t.Fatal(err)
	}
	if got.defaultSeconds != 300 || got.maxSeconds != 3600 || got.hybrid || got.consent != consentNever || got.origins != nil || got.hosts != nil {
		t.Fatalf("defaults: %+v", got)
	}
}

func TestABadPolicyFileStopsTheSidecarWithEveryProblem(t *testing.T) {
	path := writePolicy(t, `{"version": 1, "signing": {"maxValidity": "13h", "allowAny": true}}`)
	_, err := loadSidecarPolicy(path)
	if err == nil {
		t.Fatal("a bad policy must not load")
	}
	want := []string{path + `: /signing: unknown key "allowAny"`, path + ": /signing/maxValidity: must be between 1s and 12h"}
	for _, line := range want {
		if !strings.Contains(err.Error(), line) {
			t.Errorf("missing %q in %q", line, err.Error())
		}
	}
}

// Without a policy file the sidecar does not start, and the one line says
// where a policy can come from and how to write one, in the loaders' words.
func TestNoPolicyFileStopsTheSidecar(t *testing.T) {
	dir := t.TempDir()
	old, _ := os.Getwd()
	defer os.Chdir(old)
	os.Chdir(dir)
	t.Setenv("VOUCH_POLICY", "")
	t.Setenv("VOUCH_DIR", filepath.Join(dir, "home"))
	_, err := loadSidecarPolicy("")
	if err == nil {
		t.Fatal("no policy file must stop the sidecar")
	}
	want := "no policy file: pass one in code (or --policy), set VOUCH_POLICY, or put vouch-policy.json " +
		"in the working directory. To write one: pip install vouch-protocol, then " +
		"vouch policy init --signer --action ACTION (what it may sign for, such as send_email)"
	if err.Error() != want || strings.Contains(err.Error(), "\n") {
		t.Fatalf("got %q", err.Error())
	}
	// A named file that is not there is an error, never a fall-through.
	t.Setenv("VOUCH_POLICY", filepath.Join(dir, "missing.json"))
	if _, err := loadSidecarPolicy(""); err == nil || !strings.Contains(err.Error(),
		"missing.json: there is no such file. To make it: pip install vouch-protocol, then vouch policy init "+policy.ShellQuote(filepath.Join(dir, "missing.json"))) ||
		!strings.HasSuffix(err.Error(), "--signer --action ACTION (what it may sign for, such as send_email)") {
		t.Fatalf("missing VOUCH_POLICY file: %v", err)
	}
	// A YAML policy is a good one that this program cannot read.
	yaml := filepath.Join(dir, "p.YAML")
	os.WriteFile(yaml, []byte("version: 1\n"), 0o600)
	if _, err := loadSidecarPolicy(yaml); err == nil || !strings.Contains(err.Error(), "read a policy as JSON only") {
		t.Fatalf("a YAML policy: %v", err)
	}
}

// The user's own policy is the MCP signer's: the sidecar never reads it by
// itself, and with none of its own it says how to use that one.
func TestNoPolicyNamesTheUsersOwnPolicyAndHowToUseIt(t *testing.T) {
	dir := t.TempDir()
	old, _ := os.Getwd()
	defer os.Chdir(old)
	os.Chdir(dir)
	t.Setenv("VOUCH_POLICY", "")
	home := filepath.Join(dir, "home")
	t.Setenv("VOUCH_DIR", home)
	own := filepath.Join(home, "policy.json")
	os.MkdirAll(home, 0o700)
	os.WriteFile(own, []byte(`{"version": 1, "rules": [{"did": "*", "allow": [{"action": "*"}]}]}`), 0o600)
	_, err := loadSidecarPolicy("")
	if err == nil {
		t.Fatal("the user's own policy must not be read by itself")
	}
	if !strings.Contains(err.Error(), "Your own policy, "+own+", is the one the MCP signer reads") ||
		!strings.HasSuffix(err.Error(), "To use it here: --policy "+policy.ShellQuote(own)) ||
		strings.Contains(err.Error(), "\n") {
		t.Fatalf("got %q", err.Error())
	}
	// Named, it is read.
	if _, err := loadSidecarPolicy(own); err != nil && strings.Contains(err.Error(), "no policy file") {
		t.Fatalf("named: %v", err)
	}
	// A folder that is not a file is not named.
	os.Remove(own)
	os.MkdirAll(own, 0o700)
	if _, err := loadSidecarPolicy(""); err == nil || strings.Contains(err.Error(), "Your own policy") {
		t.Fatalf("a folder: %v", err)
	}
}

func TestTheStartLineSaysHowThePolicyWasFound(t *testing.T) {
	env := func(v string) func(string) string {
		return func(name string) string {
			if name == "VOUCH_POLICY" {
				return v
			}
			return ""
		}
	}
	for _, c := range []struct{ path, env, want string }{
		{"p.json", "", "named by --policy"},
		{"", "p.json", "named by VOUCH_POLICY"},
		{"", "  ", "found in the folder the sidecar started in"},
		{"", "", "found in the folder the sidecar started in"},
	} {
		if got := policyFoundBy(c.path, env(c.env)); got != c.want {
			t.Errorf("%q %q: got %q", c.path, c.env, got)
		}
	}
}

// network.allowedHosts: the Host names the sidecar answers to.
func TestAllowedHostsDecideWhichHostNamesAreAnswered(t *testing.T) {
	s := newTestSigner(t)
	hosts := map[string]bool{"sidecar.internal": true}
	cases := []struct {
		name     string
		loopback bool
		hosts    map[string]bool
		host     string
		want     int
	}{
		{"loopback, no list, local name", true, nil, "127.0.0.1:8877", http.StatusOK},
		{"loopback, no list, other name", true, nil, "evil.example:8877", http.StatusForbidden},
		{"loopback, listed name", true, hosts, "sidecar.internal:8877", http.StatusOK},
		{"loopback, listed name in capitals", true, hosts, "Sidecar.Internal", http.StatusOK},
		{"loopback with a list, local name still answered", true, hosts, "localhost:8877", http.StatusOK},
		{"loopback with a list, other name", true, hosts, "evil.example", http.StatusForbidden},
		{"exposed, no list, any name", false, nil, "anything.example", http.StatusOK},
		{"exposed, listed name", false, hosts, "sidecar.internal", http.StatusOK},
		{"exposed, other name", false, hosts, "evil.example", http.StatusForbidden},
		{"exposed, loopback name not listed", false, hosts, "127.0.0.1", http.StatusForbidden},
	}
	for _, c := range cases {
		h := newHandler(s, serverConfig{did: testDID, loopbackOnly: c.loopback, allowedHosts: c.hosts})
		req := httptest.NewRequest(http.MethodGet, "/health", nil)
		req.Host = c.host
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != c.want {
			t.Fatalf("%s: status %d, want %d (%s)", c.name, rec.Code, c.want, rec.Body.String())
		}
		if c.want == http.StatusForbidden && !c.loopback && !strings.Contains(rec.Body.String(), "network.allowedHosts") {
			t.Fatalf("%s: the refusal should name network.allowedHosts: %s", c.name, rec.Body.String())
		}
	}
}

func TestTheSidecarSignsOnlyWhatThePolicyRulesAllow(t *testing.T) {
	p, err := policy.Parse([]byte(`{"version": 1, "rules": [{"did": "`+testDID+`",
		"allow": [{"action": "read.file", "target": "report", "resource": "https://api.example.com/reports/*"}]}]}`), "p.json", func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	if err := p.CheckSigner(testDID); err != nil {
		t.Fatal(err)
	}
	h := localHandler(t, newTestSigner(t), serverConfig{policy: p, defaultValidSeconds: 300, maxValidSeconds: 3600})
	if rec := do(t, h, http.MethodPost, "/sign", goodIntent); rec.Code != http.StatusOK {
		t.Fatalf("allowed intent: %d %s", rec.Code, rec.Body.String())
	}
	other := `{"intent":{"action":"delete.file","target":"report","resource":"https://api.example.com/reports/1"}}`
	rec := do(t, h, http.MethodPost, "/sign", other)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "no matching rule") {
		t.Fatalf("refused intent: %d %s", rec.Code, rec.Body.String())
	}
	outside := `{"intent":{"action":"read.file","target":"report","resource":"https://api.example.com/admin/1"}}`
	if rec := do(t, h, http.MethodPost, "/sign", outside); rec.Code != http.StatusForbidden {
		t.Fatalf("outside scope: %d", rec.Code)
	}
	unspecified := `{"intent":{"action":"read.file","target":"report","resource":"unspecified"}}`
	if rec := do(t, h, http.MethodPost, "/sign", unspecified); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "requireResource") {
		t.Fatalf("unspecified: %d %s", rec.Code, rec.Body.String())
	}
}

// A web address with a "." or ".." part is refused, and the refusal says why.
func TestAURLWithADotPartIsRefusedWithItsReason(t *testing.T) {
	p, err := policy.Parse([]byte(`{"version": 1, "rules": [{"did": "`+testDID+`",
		"allow": [{"action": "read.file", "target": "report", "resource": "https://api.example.com/**"}]}]}`), "p.json", func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	for _, resource := range []string{"https://api.example.com/reports/../b", "https://api.example.com/files?path=docs/../readme",
		"https:/api.example.com/reports", "GET  https://api.example.com/reports"} {
		got := policyRefusal(p, testDID, "read.file", "report", resource, false)
		if !strings.Contains(got, "(invalid resource)") || !strings.HasSuffix(got, urlForm) {
			t.Errorf("%s: %s", resource, got)
		}
	}
	if got := policyRefusal(p, testDID, "read.file", "report", "https://api.example.com/app.js?v=1.2", false); got != "" {
		t.Errorf("?v=1.2 holds no . or .. part: %s", got)
	}
	if got := policyRefusal(p, testDID, "read.file", "report", "../x", false); strings.Contains(got, urlForm) {
		t.Errorf("not a URL: %s", got)
	}
}

func TestAllowAnyActionSignsAnything(t *testing.T) {
	p, err := policy.Parse([]byte(`{"version": 1, "signing": {"allowAnyAction": true}}`), "p.json", func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	if policyRefusal(p, testDID, "x", "y", "z", false) != "" {
		t.Fatal("allowAnyAction signs anything")
	}
	if policyRefusal(nil, testDID, "x", "y", "z", false) != "" {
		t.Fatal("no policy refuses nothing here")
	}
}

func TestExtensionOriginsFromThePolicyAreAcceptedByTheOriginCheck(t *testing.T) {
	chrome := "chrome-extension://abcdefghijklmnopabcdefghijklmnop"
	moz := "moz-extension://1b2c3d4e-5f60-4a7b-8c9d-0e1f2a3b4c5d"
	path := writePolicy(t, `{"version": 1, "network": {"allowedOrigins": ["`+chrome+`", "`+moz+`"]},
		"rules": [{"did": "*", "allow": [{"action": "*", "target": "*", "resource": "**"}]}]}`)
	got, err := loadSidecarPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	h := localHandler(t, newTestSigner(t), serverConfig{token: "tok", allowedOrigins: got.origins.set()})
	for _, origin := range []string{chrome, moz} {
		rec := do(t, h, http.MethodGet, "/health", "", fromOrigin(origin, "tok"))
		if rec.Code != http.StatusOK || rec.Header().Get("Access-Control-Allow-Origin") != origin {
			t.Fatalf("%s: %d %v", origin, rec.Code, rec.Header())
		}
	}
}
