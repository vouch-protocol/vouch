package main

import (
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
		body := strings.TrimSuffix(rec.Body.String(), "\n")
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

func TestRefusalBodiesAreUnchanged(t *testing.T) {
	h := localHandler(t, newTestSigner(t), serverConfig{})
	rec := do(t, h, "GET", "/sign", "")
	if rec.Code != http.StatusMethodNotAllowed || rec.Body.String() != "method not allowed\n" {
		t.Errorf("got %d %q", rec.Code, rec.Body.String())
	}
	rec = do(t, h, "POST", "/sign", `{}`, func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") })
	if rec.Code != http.StatusUnsupportedMediaType || rec.Body.String() != "Content-Type must be application/json\n" {
		t.Errorf("got %d %q", rec.Code, rec.Body.String())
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
