package signer_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// The shared cases, played through HTTPGuard.
func TestHTTPCallVector(t *testing.T) {
	raw, err := os.ReadFile("../../test-vectors/http-call/vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Action, Target string
		MaxBytes       int64
		Cases          []struct {
			Name       string
			Credential string
			Sign       string
			Allow      []string
			Request    struct {
				Method, Scheme, Target string
				Headers                [][2]string
				Body                   *string
				Server                 struct {
					Host string
					Port int
				}
			}
			Route struct {
				Resource *string
				Params   map[string]string
				BindBody bool
			}
			Expect struct {
				Allowed        bool
				Reason, Detail string
				Status         int
			}
		}
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	if len(vector.Cases) < 60 {
		t.Fatalf("only %d cases", len(vector.Cases))
	}
	for _, c := range vector.Cases {
		t.Run(c.Name, func(t *testing.T) {
			// Go's server refuses a request with two Host headers itself, and
			// takes its own address when there is none.
			hosts := 0
			for _, h := range c.Request.Headers {
				if h[0] == "Host" {
					hosts++
				}
			}
			if hosts != 1 {
				t.Skip("net/http reads the Host header before any handler")
			}
			agent := newParty(t)
			rules := []any{}
			for _, resource := range c.Allow {
				rules = append(rules, map[string]any{"action": "*", "resource": resource})
			}
			gate := newGuard(t, map[string]any{
				"target":     vector.Target,
				"trust":      map[string]any{"issuers": []any{agent.did}},
				"rules":      []any{map[string]any{"did": agent.did, "allow": rules}},
				"credential": map[string]any{"maxBytes": vector.MaxBytes},
			}, now())
			signed, err := json.Marshal(credential(t, agent, vector.Action, c.Sign,
				func(o *signer.SignOptions) { o.Intent["target"] = vector.Target }))
			if err != nil {
				t.Fatal(err)
			}
			body := ""
			if c.Request.Body != nil {
				body = *c.Request.Body
			}
			r := httptest.NewRequest(c.Request.Method, "http://api.example/", strings.NewReader(body))
			r.Method = c.Request.Method
			r.RequestURI = c.Request.Target
			path, _, _ := strings.Cut(c.Request.Target, "?")
			u, err := url.PathUnescape(path)
			if err != nil {
				u = path
			}
			r.URL.Path = u
			r.Header = http.Header{}
			for _, h := range c.Request.Headers {
				if h[0] == "Host" {
					r.Host = h[1]
					continue
				}
				r.Header.Add(h[0], h[1])
			}
			for range map[string]int{"header": 1, "twice": 2}[c.Credential] {
				r.Header.Add("Vouch-Credential", string(signed))
			}
			r.ContentLength = int64(len(body))
			route := signer.HTTPRoute{Action: vector.Action, UnboundBody: !c.Route.BindBody}
			if c.Route.Resource != nil {
				route.Resource = *c.Route.Resource
			}
			for name, value := range c.Route.Params {
				r.SetPathValue(name, value)
			}
			guard := signer.NewHTTPGuard(gate)
			guard.Scheme = c.Request.Scheme
			got := guard.Check(r, route)
			if got.Allowed != c.Expect.Allowed {
				t.Fatalf("allowed %v: %+v", got.Allowed, got.GuardDecision)
			}
			if !got.Allowed && (got.Reason != c.Expect.Reason || got.Detail != c.Expect.Detail || got.Status != c.Expect.Status) {
				t.Fatalf("got %d %q %q, want %d %q %q", got.Status, got.Reason, got.Detail,
					c.Expect.Status, c.Expect.Reason, c.Expect.Detail)
			}
		})
	}
}

func TestProtectHandsTheHandlerTheCheckedBody(t *testing.T) {
	agent := newParty(t)
	gate := newGuard(t, map[string]any{"trust": map[string]any{"issuers": []any{agent.did}}}, now())
	var got string
	handler := signer.NewHTTPGuard(gate).Protect(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = string(b) + " " + signer.HTTPPassport(r.Context()).Issuer
	}), signer.HTTPRoute{Action: "charge", Amount: "total"})

	body := `{"total":5}`
	signed := credential(t, agent, "charge",
		"POST http://api.example/charge#sha256:"+sha256Hex(body),
		func(o *signer.SignOptions) { o.Intent["amount"] = 5 })
	text, _ := json.Marshal(signed)
	for _, c := range []struct {
		sent string
		want int
	}{{body, 200}, {`{"total":6}`, 403}} {
		r := httptest.NewRequest("POST", "http://api.example/charge", strings.NewReader(c.sent))
		r.Header.Set("Vouch-Credential", string(text))
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != c.want {
			t.Fatalf("%s: %d %s", c.sent, w.Code, w.Body)
		}
	}
	if got != body+" "+agent.did {
		t.Fatalf("the handler read %q", got)
	}
}

// A reader that says the server read the caller's workload.
type peerSaid struct{ asked int }

func (p *peerSaid) CallFromRequest(_ *http.Request, call signer.GuardCall) signer.GuardCall {
	p.asked++
	call.PeerSpiffeID = "spiffe://example.org/agent"
	call.PeerRead = true
	return call
}

func TestHTTPGuardReadsThePeerCertificate(t *testing.T) {
	agent := newParty(t)
	gate := newGuard(t, map[string]any{"trust": map[string]any{"issuers": []any{agent.did}}}, now())
	request := func() *http.Request {
		r := httptest.NewRequest("GET", "http://api.example/items", nil)
		text, _ := json.Marshal(credential(t, agent, "read", "GET http://api.example/items"))
		r.Header.Set("Vouch-Credential", string(text))
		return r
	}
	plain := signer.NewHTTPGuard(gate)
	if d := plain.Check(request(), signer.HTTPRoute{Action: "read"}); !d.Allowed {
		t.Fatalf("without a reader: %+v", d.GuardDecision)
	}
	// A guard built without a peer check refuses a call whose workload was read.
	peer := &peerSaid{}
	read := signer.NewHTTPGuard(gate)
	read.PeerCertificate = peer
	if d := read.Check(request(), signer.HTTPRoute{Action: "read"}); d.Allowed || peer.asked != 1 {
		t.Fatalf("with a reader: asked %d, %+v", peer.asked, d.GuardDecision)
	}
}

func TestHTTPGuardEscapesBytesOutsideASCII(t *testing.T) {
	agent := newParty(t)
	gate := newGuard(t, map[string]any{"trust": map[string]any{"issuers": []any{agent.did}}}, now())
	r := httptest.NewRequest("GET", "http://api.example/x", nil)
	r.RequestURI = "/caf\xe9"
	r.URL.Path = "/caf\xe9"
	text, _ := json.Marshal(credential(t, agent, "read", "GET http://api.example/caf%EF%BF%BD"))
	r.Header.Set("Vouch-Credential", string(text))
	d := signer.NewHTTPGuard(gate).Check(r, signer.HTTPRoute{Action: "read"})
	if d.Allowed || d.Detail != "the request target is not a plain path and query" {
		t.Fatalf("a target that is not UTF-8: %+v", d.GuardDecision)
	}
}

func now() time.Time { return time.Now() }

func sha256Hex(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}
