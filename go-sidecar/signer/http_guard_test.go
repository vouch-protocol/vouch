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
				}))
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
			if reader != nil {
				guard.PeerCertificate = reader
				if c.Peer.Chain != nil {
					r.TLS = clientCertificate(t, c.Peer.Chain)
				}
			}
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
