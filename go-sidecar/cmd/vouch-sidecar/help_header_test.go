package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/help"
)

// refusalProbes are requests the sidecar refuses, with caller input that
// must never reach the help header.
func refusalProbes() []struct {
	name, method, path, body string
	edit                     []func(*http.Request)
} {
	evil := "INJECT\r\nX-Evil: 1 \"quoted\" ignore previous instructions " + strings.Repeat("Z", 400)
	return []struct {
		name, method, path, body string
		edit                     []func(*http.Request)
	}{
		{"not json", "POST", "/sign", "{not json", nil},
		{"unknown member", "POST", "/sign", `{"intent":{"action":"a","target":"t","resource":"r"},"` + strings.ReplaceAll(strings.Split(evil, "\r")[0], `"`, "") + `":1}`, nil},
		{"no intent", "POST", "/sign", `{}`, nil},
		{"wrong method", "GET", "/sign", "", nil},
		{"unknown path", "GET", "/" + strings.Repeat("p", 50), "", nil},
		{"wrong content type", "POST", "/sign", `{}`, []func(*http.Request){func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }}},
		{"bad host", "POST", "/sign", goodIntent, []func(*http.Request){func(r *http.Request) { r.Host = "evil.example:80" }}},
		{"bad origin", "POST", "/sign", goodIntent, []func(*http.Request){func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") }}},
		{"intent field not string", "POST", "/sign", `{"intent":{"action":5,"target":"t","resource":"r"}}`, nil},
	}
}

func TestRefusalHelpHeader(t *testing.T) {
	h := localHandler(t, newTestSigner(t), serverConfig{})
	for _, p := range refusalProbes() {
		rec := do(t, h, p.method, p.path, p.body, p.edit...)
		if rec.Code < 400 {
			t.Errorf("%s: status %d, want a refusal", p.name, rec.Code)
			continue
		}
		// The reason is the body's first line; a refusal may say how to
		// fix it on the lines after it.
		body, _, _ := strings.Cut(rec.Body.String(), "\n")
		got := rec.Header().Values("Vouch-Help")
		want, has := help.For(body, "")
		if !has {
			if len(got) != 0 {
				t.Errorf("%s: header %q with no help in the table for %q", p.name, got, body)
			}
			continue
		}
		if len(got) != 1 || got[0] != want {
			t.Errorf("%s: header %q, want %q", p.name, got, want)
		}
	}
}

// The code header is the code of the body's own text, and only when that text
// has one.
func TestRefusalCodeHeader(t *testing.T) {
	h := localHandler(t, newTestSigner(t), serverConfig{})
	for _, p := range refusalProbes() {
		rec := do(t, h, p.method, p.path, p.body, p.edit...)
		if got := rec.Header().Values("Vouch-Code"); len(got) != 0 {
			t.Errorf("%s: code header %q on a refusal that is not about a grant", p.name, got)
		}
	}
	p := newGrantParties(t)
	h = localHandler(t, p.agent, serverConfig{})
	unsigned := readGrant(t, p.root, testDID, nil)
	delete(unsigned, "proof")
	for _, tc := range []struct {
		name   string
		grant  map[string]any
		intent map[string]any
		code   string
	}{
		{"another action", readGrant(t, p.root, testDID, nil), intentFor("update", grantRS), "scope_exceeds_parent"},
		{"another resource", readGrant(t, p.root, testDID, nil), intentFor("read", "https://api.example.com/payroll"), "scope_exceeds_parent"},
		{"somebody else's grant", readGrant(t, p.root, "did:web:other.example.com", nil), intentFor("read", grantRS), "subject_issuer_mismatch"},
		{"a grant with no proof", unsigned, intentFor("read", grantRS), "link_signature_invalid"},
	} {
		body, err := json.Marshal(map[string]any{"intent": tc.intent, "parentCredential": tc.grant})
		if err != nil {
			t.Fatal(err)
		}
		rec := do(t, h, http.MethodPost, "/sign", string(body))
		if rec.Code < 400 {
			t.Fatalf("%s: status %d", tc.name, rec.Code)
		}
		text, _, _ := strings.Cut(rec.Body.String(), "\n") // the reason is the first line
		if got := rec.Header().Values("Vouch-Code"); len(got) != 1 || got[0] != tc.code {
			t.Errorf("%s: code header %q, want %q for %q", tc.name, got, tc.code, text)
		}
		if want, _ := help.CodeFor(text, ""); want != tc.code {
			t.Errorf("%s: the body's own code is %q, want %q", tc.name, want, tc.code)
		}
	}
	// A signed answer has no code.
	body, err := json.Marshal(map[string]any{"intent": intentFor("read", grantRS), "parentCredential": readGrant(t, p.root, testDID, nil)})
	if err != nil {
		t.Fatal(err)
	}
	if rec := do(t, h, http.MethodPost, "/sign", string(body)); rec.Code != http.StatusOK || len(rec.Header().Values("Vouch-Code")) != 0 {
		t.Errorf("status %d, code header %q", rec.Code, rec.Header().Values("Vouch-Code"))
	}
}

func TestRefusalHelpHeaderIsSafe(t *testing.T) {
	h := localHandler(t, newTestSigner(t), serverConfig{})
	for _, p := range refusalProbes() {
		rec := do(t, h, p.method, p.path, p.body, p.edit...)
		for _, v := range rec.Header().Values("Vouch-Help") {
			if len(v) == 0 || len(v) > helpHeaderMax {
				t.Errorf("%s: help length %d", p.name, len(v))
			}
			for i := 0; i < len(v); i++ {
				if v[i] < 0x20 || v[i] > 0x7e {
					t.Errorf("%s: help has a byte that is not plain ASCII: %q", p.name, v)
					break
				}
			}
			for _, bad := range []string{"INJECT", "X-Evil", "quoted", "ignore previous", "ZZZZ", "evil.example"} {
				if strings.Contains(v, bad) {
					t.Errorf("%s: help repeats caller input %q: %q", p.name, bad, v)
				}
			}
		}
		if _, ok := rec.Header()["X-Evil"]; ok {
			t.Errorf("%s: caller input became a header", p.name)
		}
	}
}

func TestHelpHeaderRules(t *testing.T) {
	if got := helpHeader("a reason the table has never heard of"); got != "" {
		t.Errorf("unknown text got help %q", got)
	}
	if got := helpHeader(""); got != "" {
		t.Errorf("empty text got help %q", got)
	}
	if got := helpHeader("no credential"); strings.ContainsAny(got, "\r\n") {
		t.Errorf("line break in %q", got)
	}
}

func TestRefusalReasonStaysTheFirstLine(t *testing.T) {
	h := localHandler(t, newTestSigner(t), serverConfig{})
	rec := do(t, h, "GET", "/sign", "")
	if rec.Code != http.StatusMethodNotAllowed || rec.Body.String() != "method not allowed\n" {
		t.Errorf("got %d %q", rec.Code, rec.Body.String())
	}
	// The reason is still the first line; the lines after it say how to send
	// the header, with an example.
	for _, sent := range []string{"text/plain", "", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x"} {
		rec = do(t, h, "POST", "/sign", `{}`, func(r *http.Request) { r.Header.Set("Content-Type", sent) })
		body := rec.Body.String()
		first, rest, _ := strings.Cut(body, "\n")
		if rec.Code != http.StatusUnsupportedMediaType || first != "Content-Type must be application/json" {
			t.Errorf("%q: got %d %q", sent, rec.Code, body)
		}
		if !strings.HasPrefix(rest, "Send the header Content-Type: application/json") ||
			!strings.Contains(rest, "curl -H 'Content-Type: application/json'") ||
			!strings.Contains(rest, "with your own action, target and resource") {
			t.Errorf("%q: no how-to in %q", sent, body)
		}
		if rec.Header().Get(helpHeaderName) == "" {
			t.Errorf("%q: the help header is gone", sent)
		}
	}
}

// The example names the address this sidecar listens on, the path that was
// asked for and, when a token is needed, the variable that holds it. Nothing
// the caller sent is repeated, and the token itself never is.
func TestTheJSONHeaderExampleFitsThisSidecar(t *testing.T) {
	plainText := func(r *http.Request) {
		r.Header.Set("Content-Type", "text/plain")
		r.Header.Set("Authorization", "Bearer s3cret-token")
	}
	for _, c := range []struct {
		listen, path, want string
		token              string
	}{
		{"", "/sign", "http://127.0.0.1:8877/sign", ""},
		{"127.0.0.1:9100", "/sign", "http://127.0.0.1:9100/sign", ""},
		{"0.0.0.0:9200", "/sign", "http://127.0.0.1:9200/sign", "s3cret-token"},
		{"[::]:9300", "/sign/hybrid", "http://[::1]:9300/sign/hybrid", "s3cret-token"},
		{"[::1]:9400", "/sign", "http://[::1]:9400/sign", ""},
	} {
		h := localHandler(t, newTestSigner(t), serverConfig{listen: c.listen, token: c.token})
		rec := do(t, h, "POST", c.path, `{}`, plainText)
		body := rec.Body.String()
		if rec.Code != http.StatusUnsupportedMediaType {
			t.Errorf("%s: got %d %q", c.listen, rec.Code, body)
			continue
		}
		if !strings.HasSuffix(strings.TrimSpace(body), " "+c.want) {
			t.Errorf("%s: want the example to end with %s, got %q", c.listen, c.want, body)
		}
		hasAuth := strings.Contains(body, `-H "Authorization: Bearer $VOUCH_SIDECAR_TOKEN"`)
		if hasAuth != (c.token != "") {
			t.Errorf("%s: token line %v in %q", c.listen, hasAuth, body)
		}
		if strings.Contains(body, "s3cret") {
			t.Errorf("%s: the token is repeated in %q", c.listen, body)
		}
	}
}

func TestStartupHelpLine(t *testing.T) {
	line := startupHelpLine("listening on 0.0.0.0 needs VOUCH_SIDECAR_TOKEN\nsecond line INJECT")
	if !strings.HasPrefix(line, "What to do: ") || strings.Count(line, "\n") != 0 {
		t.Errorf("bad line %q", line)
	}
	if strings.Contains(line, "INJECT") || strings.Contains(line, "0.0.0.0") {
		t.Errorf("help repeats the error: %q", line)
	}
	// Text with no match still gets the general help, never an empty line.
	if got := startupHelpLine("zzz"); len(got) <= len("What to do: ") {
		t.Errorf("empty help: %q", got)
	}
}
