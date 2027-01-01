package signer_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
	"github.com/vouch-protocol/vouch/go-sidecar/spiffe"
)

// The vector's client certificate cases: what a guard that checks the caller's
// workload needs. The signer binds itself to spiffeID, and the reader checks
// certificates with the bundles.
type httpPeer struct {
	SpiffeID string `json:"spiffeId"`
	Bundles  map[string][]string
}

// A party that also binds itself to a workload, and a guard that checks it.
func workloadGuard(t *testing.T, peer httpPeer, doc map[string]any) (party, *signer.Guard, *spiffe.PeerReader) {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	key := ed25519.NewKeyFromSeed(seed)
	pub := key.Public().(ed25519.PublicKey)
	did, err := signer.DIDKeyFromEd25519(pub)
	if err != nil {
		t.Fatal(err)
	}
	s, err := signer.New(signer.Config{DID: did, Ed25519Seed: seed, DefaultExpirySeconds: 300})
	if err != nil {
		t.Fatal(err)
	}
	agent := party{did: did, sign: s, pub: pub}
	binding, err := spiffe.IssueBindingForID(did, did+"#"+strings.TrimPrefix(did, "did:key:"), key, peer.SpiffeID,
		spiffe.IssueOptions{Lifetime: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	bindings, err := spiffe.NewBindings([]map[string]any{binding}, spiffe.BindingsOptions{})
	if err != nil {
		t.Fatal(err)
	}
	doc["trust"] = map[string]any{"issuers": []any{did}}
	rules := doc["rules"].([]any)
	rules[0].(map[string]any)["did"] = did
	if _, has := doc["checks"]; !has {
		doc["checks"] = map[string]any{"revocation": false}
	}
	gate, err := loadPolicy(t, doc).Guard(
		signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)),
		signer.WithGuardPeerCheck(bindings),
		signer.WithGuardLog(nil),
	)
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	var sets []*x509bundle.Bundle
	var domains []string
	for domain, pems := range peer.Bundles {
		td, err := spiffeid.TrustDomainFromString(domain)
		if err != nil {
			t.Fatal(err)
		}
		b, err := x509bundle.Parse(td, []byte(strings.Join(pems, "")))
		if err != nil {
			t.Fatal(err)
		}
		sets = append(sets, b)
		domains = append(domains, domain)
	}
	reader, err := spiffe.NewPeerReader(spiffe.PeerOptions{TrustDomains: domains, Bundles: x509bundle.NewSet(sets...)})
	if err != nil {
		t.Fatal(err)
	}
	return agent, gate, reader
}

// What crypto/tls hands a handler once it verified a client certificate.
func clientCertificate(t *testing.T, pems []string) *tls.ConnectionState {
	t.Helper()
	var chain []*x509.Certificate
	for _, text := range pems {
		block, _ := pem.Decode([]byte(text))
		if block == nil {
			t.Fatal("a certificate that is not PEM")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		chain = append(chain, cert)
	}
	return &tls.ConnectionState{HandshakeComplete: true, PeerCertificates: chain}
}

// The shared cases, played through HTTPGuard.
func TestHTTPCallVector(t *testing.T) {
	raw, err := os.ReadFile("../../test-vectors/http-call/vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Action, Target string
		MaxBytes       int64
		Peer           httpPeer
		Cases          []struct {
			Name       string
			Credential string
			Peer       *struct {
				Chain []string
			}
			Sign    string
			Allow   []string
			Request struct {
				Method, Scheme, Target string
				Headers                [][2]string
				Body                   *string
				Server                 struct {
					Host string
					Port int
				}
				RoutePath string
				BodyFails bool
			}
			Route struct {
				Resource *string
				Params   map[string]string
				BindBody bool
				Amount   string

				BodyHasNoAmount bool
				BodyCredential  bool
			}
			Amount *float64
			Sent   int
			Expect struct {
				Allowed        bool
				Reason, Detail string
				Status         int
				LookedInBody   bool
			}
		}
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	if len(vector.Cases) < 60 {
		t.Fatalf("only %d cases", len(vector.Cases))
	}
	workloadCases := 0
	for _, c := range vector.Cases {
		if c.Peer != nil {
			workloadCases++
		}
	}
	if workloadCases < 6 {
		t.Fatalf("only %d cases with a client certificate", workloadCases)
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
			rules := []any{}
			for _, resource := range c.Allow {
				rules = append(rules, map[string]any{"action": "*", "resource": resource})
			}
			var agent party
			var gate *signer.Guard
			var reader *spiffe.PeerReader
			// Without a client certificate, the agent holds both keys, the
			// guard pins both and asks for both proofs. A case with one binds
			// the agent to its workload with the Ed25519 key alone, so there
			// the package's classical default holds, as in guard_authority_test.go.
			postQuantum := c.Peer == nil
			if postQuantum {
				agent = newParty(t)
				ed, err := agent.sign.PublicKeyMultikey()
				if err != nil {
					t.Fatal(err)
				}
				ml, err := agent.sign.PublicKeyMLDSAMultikey()
				if err != nil {
					t.Fatal(err)
				}
				gate = newGuard(t, map[string]any{
					"target": vector.Target,
					"trust": map[string]any{
						"issuers": []any{agent.did},
						"keys":    map[string]any{agent.did: map[string]any{"ed25519": ed, "mldsa": ml}},
					},
					"rules":      []any{map[string]any{"did": agent.did, "allow": rules}},
					"credential": map[string]any{"maxBytes": vector.MaxBytes, "requirePostQuantum": true},
				}, now())
			} else {
				agent, gate, reader = workloadGuard(t, vector.Peer, map[string]any{
					"target":     vector.Target,
					"rules":      []any{map[string]any{"allow": rules}},
					"credential": map[string]any{"maxBytes": vector.MaxBytes},
				})
			}
			signed, err := json.Marshal(credential(t, agent, vector.Action, c.Sign,
				func(o *signer.SignOptions) {
					o.Intent["target"] = vector.Target
					o.PostQuantum = signer.Bool(postQuantum)
					if c.Amount != nil {
						o.Intent["amount"] = *c.Amount
					}
				}))
			if err != nil {
				t.Fatal(err)
			}
			body := ""
			if c.Request.Body != nil {
				body = strings.ReplaceAll(*c.Request.Body, "@credential@", string(signed))
			}
			var sent io.Reader = strings.NewReader(body)
			if c.Request.BodyFails {
				sent = io.MultiReader(sent, brokenReader{})
			}
			r := httptest.NewRequest(c.Request.Method, "http://api.example/", sent)
			r.Method = c.Request.Method
			r.RequestURI = c.Request.Target
			path, _, _ := strings.Cut(c.Request.Target, "?")
			u, err := url.PathUnescape(path)
			if err != nil {
				u = path
			}
			r.URL.Path = u
			if c.Request.RoutePath != "" {
				r.URL.Path = c.Request.RoutePath
			}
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
			if c.Credential == "long" {
				r.Header.Add("Vouch-Credential", strings.Repeat("x", int(vector.MaxBytes)+1))
			}
			r.ContentLength = int64(len(body))
			if c.Request.BodyFails {
				r.ContentLength = -1
			}
			route := signer.HTTPRoute{Action: vector.Action, UnboundBody: !c.Route.BindBody, Amount: c.Route.Amount,
				BodyHasNoAmount: c.Route.BodyHasNoAmount, BodyCredential: c.Route.BodyCredential}
			if c.Route.Resource != nil {
				route.Resource = *c.Route.Resource
			}
			for name, value := range c.Route.Params {
				r.SetPathValue(name, value)
				r.Pattern += "/{" + name + "}" // what ServeMux sets
			}
			guard := signer.NewHTTPGuard(gate)
			guard.Scheme = c.Request.Scheme
			if reader != nil {
				guard.PeerCertificate = reader
				if c.Peer.Chain != nil {
					r.TLS = clientCertificate(t, c.Peer.Chain)
				}
			}
			for range c.Sent - 1 {
				if first := guard.Check(r, route); !first.Allowed {
					t.Fatalf("the first time: %+v", first.GuardDecision)
				}
			}
			got := guard.Check(r, route)
			if got.Allowed != c.Expect.Allowed {
				t.Fatalf("allowed %v: %+v", got.Allowed, got.GuardDecision)
			}
			if got.Allowed && got.LookedInBody != c.Expect.LookedInBody {
				t.Fatalf("looked in the body: %v", got.LookedInBody)
			}
			if !got.Allowed && c.Expect.Reason != "" && (got.Reason != c.Expect.Reason || got.Detail != c.Expect.Detail || got.Status != c.Expect.Status) {
				t.Fatalf("got %d %q %q, want %d %q %q", got.Status, got.Reason, got.Detail,
					c.Expect.Status, c.Expect.Reason, c.Expect.Detail)
			}
		})
	}
}

// A body that stops before its end.
type brokenReader struct{}

func (brokenReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestHTTPRouteTemplates(t *testing.T) {
	raw, err := os.ReadFile("../../test-vectors/http-call/vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Templates []struct {
			Resource string
			Works    bool
		}
	}
	if err := json.Unmarshal(raw, &vector); err != nil || len(vector.Templates) == 0 {
		t.Fatal("no templates", err)
	}
	agent := newParty(t)
	guard := signer.NewHTTPGuard(newGuard(t, map[string]any{"trust": map[string]any{"issuers": []any{agent.did}}}, now()))
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("the handler ran") })
	for _, c := range vector.Templates {
		route := signer.HTTPRoute{Action: "read", Resource: c.Resource}
		made := func() (ok bool) {
			defer func() { ok = recover() == nil }()
			guard.Protect(next, route)
			return true
		}()
		if made != c.Works {
			t.Errorf("%s: made %v", c.Resource, made)
		}
		if c.Works {
			continue
		}
		// Check makes no route, so it refuses each request.
		r := httptest.NewRequest("GET", "http://api.example/files/a", nil)
		text, _ := json.Marshal(credential(t, agent, "read", c.Resource))
		r.Header.Set("Vouch-Credential", string(text))
		if d := guard.Check(r, route); d.Allowed {
			t.Errorf("%s: allowed", c.Resource)
		}
	}
}

func TestHTTPGuardReadsTheWholeBodyOrRefuses(t *testing.T) {
	agent := newParty(t)
	gate := newGuard(t, map[string]any{"trust": map[string]any{"issuers": []any{agent.did}}}, now())
	r := httptest.NewRequest("GET", "http://api.example/items", io.MultiReader(strings.NewReader(`{"total":1}`), brokenReader{}))
	r.ContentLength = -1
	text, _ := json.Marshal(credential(t, agent, "read", "GET http://api.example/items"))
	r.Header.Set("Vouch-Credential", string(text))
	if d := signer.NewHTTPGuard(gate).Check(r, signer.HTTPRoute{Action: "read"}); d.Allowed {
		t.Fatalf("a body that stops: %+v", d.GuardDecision)
	}
}

func TestHTTPGuardReadsThePathTheClientAskedFor(t *testing.T) {
	agent := newParty(t)
	gate := newGuard(t, map[string]any{"trust": map[string]any{"issuers": []any{agent.did}}}, now())
	handler := http.StripPrefix("/admin", signer.NewHTTPGuard(gate).Protect(
		http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}), signer.HTTPRoute{Action: "read"}))
	for resource, want := range map[string]int{
		"GET http://api.example/admin/x":  200,
		"GET http://api.example/x":        403,
		"GET http://api.example/public/x": 403,
	} {
		r := httptest.NewRequest("GET", "http://api.example/admin/x", nil)
		r.RequestURI = "/admin/x"
		text, _ := json.Marshal(credential(t, agent, "read", resource))
		r.Header.Set("Vouch-Credential", string(text))
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Errorf("%s: %d %s", resource, w.Code, w.Body)
		}
	}
}

func TestHTTPGuardReadsAPathAmountInThePathOnly(t *testing.T) {
	agent := newParty(t)
	gate := newGuard(t, map[string]any{"trust": map[string]any{"issuers": []any{agent.did}}}, now())
	guard := signer.NewHTTPGuard(gate)
	route := signer.HTTPRoute{Action: "pay", Amount: "total"}
	pay := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	inside := http.NewServeMux()
	inside.Handle("/pay/{total}", guard.Protect(pay, route))
	bare := http.NewServeMux()
	bare.Handle("/pay/{total}", pay)
	outside := guard.Protect(bare, route)
	inPath := signer.HTTPRoute{Action: "pay", Amount: "path:total"}
	named := http.NewServeMux()
	named.Handle("/pay/{total}", guard.Protect(pay, inPath))
	middleware := guard.Protect(http.HandlerFunc(bare.ServeHTTP), inPath)
	stripped := http.NewServeMux()
	stripped.Handle("/api/", guard.Protect(http.StripPrefix("/api", bare), inPath))
	capital := http.NewServeMux()
	capital.Handle("/pay/{Total}", guard.Protect(pay, route))
	inBody := signer.HTTPRoute{Action: "pay", Amount: "body:total"}
	capitalBody := http.NewServeMux()
	capitalBody.Handle("/pay/{Total}", guard.Protect(pay, inBody))
	ownRouter := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.SetPathValue("total", strings.TrimPrefix(r.URL.Path, "/pay/"))
		guard.Protect(pay, route).ServeHTTP(w, r)
	})
	toBob := http.NewServeMux()
	toBob.Handle("POST /pay/{to}", guard.Protect(pay, inBody))
	plainBob := http.NewServeMux()
	plainBob.Handle("POST /pay/{to}", guard.Protect(pay, route))
	charge := http.NewServeMux()
	charge.Handle("/charge", guard.Protect(pay, route))
	optional := http.NewServeMux()
	optional.Handle("/pay/{total...}", guard.Protect(pay, route))
	for _, c := range []struct {
		name, method, target, body string
		handler                    http.Handler
		want                       int
	}{
		{"inside the mux", "GET", "/pay/5", "", inside, 200},
		{"another amount", "GET", "/pay/6", "", inside, 403},
		{"the query beside it", "GET", "/pay/5?total=5", "", inside, 403},
		{"around the mux", "GET", "/pay/1000000?total=5", "", outside, 403},
		{"around the mux, with a body", "POST", "/pay/1000000", `{"total":5}`, guard.Protect(bare, inPath), 403},
		{"path:", "GET", "/pay/5", "", named, 200},
		{"path:, and the body says it too", "POST", "/pay/5", `{"total":5}`, named, 403},
		{"a plain name, on a route with no path value", "POST", "/charge", `{"total":5}`, charge, 200},
		{"a plain name, and no amount", "POST", "/charge", `{}`, charge, 403},
		{"a plain name in the query of a GET", "GET", "/charge?total=5", "", charge, 200},
		{"a plain name in the query of a POST", "POST", "/charge?total=5", "{}", charge, 403},
		{"a plain name in the body", "POST", "/pay/bob", `{"total":5}`, plainBob, 200},
		{"a plain name in the body and the query", "POST", "/pay/bob?total=5", `{"total":5}`, plainBob, 403},
		{"a path value that is empty", "POST", "/pay/", `{"total":5}`, optional, 403},
		{"around middleware", "POST", "/pay/1000000", `{"total":5}`, middleware, 403},
		{"around a prefix", "POST", "/api/pay/1000000", `{"total":5}`, stripped, 403},
		{"a pattern with a capital", "POST", "/pay/1000000", `{"total":5}`, capital, 403},
		{"a pattern with a capital, and body:", "POST", "/pay/1000000", `{"total":5}`, capitalBody, 403},
		{"body:, beside another path value", "POST", "/pay/bob", `{"total":5}`, toBob, 200},
		{"body:, on another router", "POST", "/pay/bob", `{"total":5}`, guard.Protect(pay, inBody), 200},
		{"a path value another router set", "POST", "/pay/5", `{}`, ownRouter, 200},
		{"another path value another router set", "POST", "/pay/6", `{"total":5}`, ownRouter, 403},
	} {
		resource := c.method + " http://api.example" + c.target
		if c.body != "" {
			resource += "#sha256:" + sha256Hex(c.body)
		}
		r := httptest.NewRequest(c.method, "http://api.example"+c.target, strings.NewReader(c.body))
		r.RequestURI = c.target
		text, _ := json.Marshal(credential(t, agent, "pay", resource,
			func(o *signer.SignOptions) { o.Intent["amount"] = 5 }))
		r.Header.Set("Vouch-Credential", string(text))
		w := httptest.NewRecorder()
		c.handler.ServeHTTP(w, r)
		if w.Code != c.want {
			t.Errorf("%s: %d %s", c.name, w.Code, w.Body)
		}
	}
}

func TestProtectHandsTheHandlerTheCheckedBody(t *testing.T) {
	agent := newParty(t)
	gate := newGuard(t, map[string]any{"trust": map[string]any{"issuers": []any{agent.did}}}, now())
	var got string
	handler := signer.NewHTTPGuard(gate).Protect(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = string(b) + " " + signer.HTTPPassport(r.Context()).Issuer
	}), signer.HTTPRoute{Action: "charge", Amount: "body:total"})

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
type peerSaid struct {
	asked int
	call  signer.GuardCall
}

func (p *peerSaid) CallFromRequest(_ *http.Request, call signer.GuardCall) signer.GuardCall {
	p.asked++
	p.call = call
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
	// The live pass and the session proof come beside the credential.
	r := request()
	r.Header.Set("Vouch-Live-Pass", `{"a":"pass"}`)
	r.Header.Set("Vouch-Session-Proof", `{"a":"proof"}`)
	read.Check(r, signer.HTTPRoute{Action: "read"})
	for want, got := range map[string]any{"pass": peer.call.LivePass, "proof": peer.call.SessionProof} {
		if held, ok := got.(map[string]any); !ok || held["a"] != want {
			t.Fatalf("the %s: %v", want, got)
		}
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
