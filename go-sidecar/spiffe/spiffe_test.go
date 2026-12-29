package spiffe_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign"
	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/proto/spiffe/workload"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"google.golang.org/grpc"

	"github.com/vouch-protocol/vouch/go-sidecar/policy"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
	"github.com/vouch-protocol/vouch/go-sidecar/spiffe"
)

const peer = "spiffe://example.org/ns/prod/sa/agent"
const otherPeer = "spiffe://example.org/ns/prod/sa/intruder"

var now = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

// ---------------------------------------------------------------------------
// Test material: a trust domain's CA and its SVIDs, generated per test.
// ---------------------------------------------------------------------------

type authority struct {
	td   spiffeid.TrustDomain
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
}

func newAuthority(t *testing.T, td string) authority {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	uri, _ := url.Parse("spiffe://" + td)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{Organization: []string{td}},
		NotBefore:             now.Add(-30 * 24 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		URIs:                  []*url.URL{uri},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return authority{td: spiffeid.RequireTrustDomainFromString(td), key: key, cert: cert}
}

func (a authority) svid(t *testing.T, id string, notBefore, notAfter time.Time) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	var uris []*url.URL
	if id != "" {
		u, _ := url.Parse(id)
		uris = []*url.URL{u}
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{Organization: []string{"SPIRE"}},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		URIs:                  uris,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.cert, &key.PublicKey, a.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return cert, key
}

func (a authority) bundle() *x509bundle.Bundle {
	return x509bundle.FromX509Authorities(a.td, []*x509.Certificate{a.cert})
}

type agent struct {
	did string
	vm  string
	key ed25519.PrivateKey
}

func newAgent(t *testing.T) agent {
	t.Helper()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	did, err := signer.DIDKeyFromEd25519(pub)
	if err != nil {
		t.Fatal(err)
	}
	return agent{did: did, vm: did + "#key-1", key: key}
}

func (a agent) bind(t *testing.T, id string, at time.Time) map[string]any {
	t.Helper()
	b, err := spiffe.IssueBindingForID(a.did, a.vm, a.key, id, spiffe.IssueOptions{Now: at})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func reason(err error) string { return spiffe.ReasonOf(err) }

// ---------------------------------------------------------------------------
// SVIDs
// ---------------------------------------------------------------------------

func TestX509SVIDChecks(t *testing.T) {
	ca, rogue, evil := newAuthority(t, "example.org"), newAuthority(t, "example.org"), newAuthority(t, "evil.example")
	good, _ := ca.svid(t, peer, now.Add(-time.Minute), now.Add(time.Hour))
	facts, err := spiffe.X509SVIDFacts([]*x509.Certificate{good}, ca.bundle(), spiffeid.TrustDomain{}, now)
	if err != nil || facts.ID.String() != peer || facts.Kind != "x509" {
		t.Fatalf("good SVID: %v %+v", err, facts)
	}

	expired, _ := ca.svid(t, peer, now.Add(-2*time.Hour), now.Add(-time.Second))
	early, _ := ca.svid(t, peer, now.Add(time.Minute), now.Add(time.Hour))
	forged, _ := rogue.svid(t, peer, now.Add(-time.Minute), now.Add(time.Hour))
	foreign, _ := evil.svid(t, "spiffe://evil.example/agent", now.Add(-time.Minute), now.Add(time.Hour))
	bare, _ := ca.svid(t, "spiffe://example.org", now.Add(-time.Minute), now.Add(time.Hour))
	none, _ := ca.svid(t, "", now.Add(-time.Minute), now.Add(time.Hour))
	long, _ := ca.svid(t, "spiffe://example.org/"+strings.Repeat("a", 2048), now.Add(-time.Minute), now.Add(time.Hour))
	cases := []struct {
		name string
		cert *x509.Certificate
		td   spiffeid.TrustDomain
		want string
	}{
		{"expired", expired, spiffeid.TrustDomain{}, spiffe.ReasonSVIDExpired},
		{"not yet valid", early, spiffeid.TrustDomain{}, spiffe.ReasonSVIDNotYetValid},
		{"another authority", forged, spiffeid.TrustDomain{}, spiffe.ReasonSVIDUntrusted},
		{"trust domain with no bundle", foreign, spiffeid.TrustDomain{}, spiffe.ReasonTrustDomain},
		{"trust domain not the one asked", good, spiffeid.RequireTrustDomainFromString("other.org"), spiffe.ReasonTrustDomain},
		{"no path", bare, spiffeid.TrustDomain{}, spiffe.ReasonSVIDMalformed},
		{"no SPIFFE ID", none, spiffeid.TrustDomain{}, spiffe.ReasonSVIDMalformed},
		{"a longer ID than the standard asks for", long, spiffeid.TrustDomain{}, spiffe.ReasonSVIDMalformed},
	}
	for _, c := range cases {
		_, err := spiffe.X509SVIDFacts([]*x509.Certificate{c.cert}, ca.bundle(), c.td, now)
		if reason(err) != c.want {
			t.Errorf("%s: got %v, want %s", c.name, err, c.want)
		}
	}
	if _, err := spiffe.X509SVIDFacts(nil, ca.bundle(), spiffeid.TrustDomain{}, now); reason(err) != spiffe.ReasonSVIDMalformed {
		t.Errorf("empty chain: %v", err)
	}
}

// The shared SVID chain vectors (test-vectors/spiffe/svid-chains.json): the
// Python SDK must reach the same verdict on every chain.
func TestTheSVIDChainVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "spiffe", "svid-chains.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Now         string `json:"now"`
		TrustDomain string `json:"trustDomain"`
		Cases       []struct {
			Name     string   `json:"name"`
			Note     string   `json:"note"`
			Chain    []string `json:"chain"`
			Bundle   []string `json:"bundle"`
			SpiffeID string   `json:"spiffeId"`
			Reason   string   `json:"reason"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	at, _ := time.Parse(time.RFC3339, v.Now)
	td := spiffeid.RequireTrustDomainFromString(v.TrustDomain)
	parse := func(blocks []string) []*x509.Certificate {
		var out []*x509.Certificate
		for _, text := range blocks {
			block, _ := pem.Decode([]byte(text))
			if block == nil {
				t.Fatal("a vector certificate is not PEM")
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				// Go's parser cannot load some certificates the other SDKs refuse
				// on their rules (a URI name constraint with a trailing dot): a
				// chain it cannot load is a refusal.
				return nil
			}
			out = append(out, cert)
		}
		return out
	}
	if len(v.Cases) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range v.Cases {
		bundle := x509bundle.FromX509Authorities(td, parse(c.Bundle))
		chain := parse(c.Chain)
		if len(chain) != len(c.Chain) {
			if c.SpiffeID != "" {
				t.Errorf("%s: Go could not load a certificate the vector accepts", c.Name)
			}
			continue
		}
		facts, err := spiffe.X509SVIDFacts(chain, bundle, td, at)
		if c.SpiffeID != "" {
			if err != nil || facts.ID.String() != c.SpiffeID {
				t.Errorf("%s: want %s, got %v %v (%s)", c.Name, c.SpiffeID, facts.ID, err, c.Note)
			}
			continue
		}
		if reason(err) != c.Reason {
			t.Errorf("%s: want %s, got %v (%s)", c.Name, c.Reason, err, c.Note)
		}
	}
}

func TestParseWorkloadID(t *testing.T) {
	long := "spiffe://example.org/" + strings.Repeat("a", 2048-len("spiffe://example.org/"))
	if _, err := spiffe.ParseWorkloadID(long); err != nil {
		t.Fatal(err)
	}
	if _, err := spiffe.ParseWorkloadID(long + "a"); reason(err) != spiffe.ReasonSpiffeIDMalformed {
		t.Fatalf("a longer one than the standard asks for: %v", err)
	}
	if _, err := spiffe.ParseWorkloadID(peer); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "spiffe://example.org", "https://example.org/x", "spiffe://Example.org/x", "spiffe://example.org/x/", "spiffe://example.org/../x", "spiffe://example.org:1/x"} {
		if _, err := spiffe.ParseWorkloadID(bad); reason(err) != spiffe.ReasonSpiffeIDMalformed {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

// ---------------------------------------------------------------------------
// The binding, and the vector Python wrote
// ---------------------------------------------------------------------------

type vector struct {
	Seed     string         `json:"ed25519Seed"`
	DID      string         `json:"did"`
	VM       string         `json:"verificationMethod"`
	Now      string         `json:"now"`
	Lifetime int64          `json:"lifetimeSeconds"`
	ID       string         `json:"credentialId"`
	SpiffeID string         `json:"spiffeId"`
	Binding  map[string]any `json:"binding"`
}

func loadVector(t *testing.T) vector {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "spiffe", "binding.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v vector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestTheBindingIsByteForByteThePythonOne(t *testing.T) {
	v := loadVector(t)
	seed, _ := base64.StdEncoding.DecodeString(v.Seed)
	at, _ := time.Parse(time.RFC3339, v.Now)
	b, err := spiffe.IssueBindingForID(v.DID, v.VM, ed25519.NewKeyFromSeed(seed), v.SpiffeID, spiffe.IssueOptions{
		Now: at, Lifetime: time.Duration(v.Lifetime) * time.Second, ID: v.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	ours, _ := signer.Canonicalize(b)
	theirs, _ := signer.Canonicalize(v.Binding)
	if string(ours) != string(theirs) {
		t.Fatalf("Go and Python bindings differ:\n go: %s\n py: %s", ours, theirs)
	}
	check := spiffe.VerifyBinding(v.Binding, spiffe.VerifyOptions{Now: at.Add(time.Hour)})
	if !check.Valid || check.DID != v.DID || check.SpiffeID != v.SpiffeID {
		t.Fatalf("the Python binding does not verify in Go: %+v", check)
	}
}

// The method a binding names is one of its agent's
// (test-vectors/spiffe/binding-methods.json, which every SDK reads).
func TestTheMethodABindingNames(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "spiffe", "binding-methods.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Now       string `json:"now"`
		PublicKey string `json:"publicKey"`
		Cases     []struct {
			Name    string         `json:"name"`
			Binding map[string]any `json:"binding"`
			Valid   bool           `json:"valid"`
			Reason  string         `json:"reason"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	_, key, err := signer.MultikeyDecode(v.PublicKey)
	if err != nil || len(v.Cases) < 12 {
		t.Fatalf("the vector is not the full one: %d cases, %v", len(v.Cases), err)
	}
	at, _ := time.Parse(time.RFC3339, v.Now)
	for _, c := range v.Cases {
		check := spiffe.VerifyBinding(c.Binding, spiffe.VerifyOptions{PublicKey: ed25519.PublicKey(key), Now: at})
		if check.Valid != c.Valid || check.Reason != c.Reason {
			t.Errorf("%s: valid=%v reason=%q, want %v %q", c.Name, check.Valid, check.Reason, c.Valid, c.Reason)
		}
	}
}

func roundTrip(m map[string]any) map[string]any {
	raw, _ := json.Marshal(m)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return out
}

func TestBindingRefusals(t *testing.T) {
	a, other := newAgent(t), newAgent(t)
	good := roundTrip(a.bind(t, peer, now))
	if c := spiffe.VerifyBinding(good, spiffe.VerifyOptions{Now: now}); !c.Valid {
		t.Fatalf("good binding: %+v", c)
	}
	mutate := func(f func(map[string]any)) map[string]any {
		b := roundTrip(good)
		f(b)
		return b
	}
	forged := roundTrip(other.bind(t, peer, now))
	forged["issuer"] = a.did
	forged["credentialSubject"].(map[string]any)["id"] = a.did
	forged["proof"].(map[string]any)["verificationMethod"] = a.vm

	cases := []struct {
		name string
		b    any
		opts spiffe.VerifyOptions
		want string
	}{
		{"signed by another key", forged, spiffe.VerifyOptions{Now: now}, spiffe.ReasonBindingSignature},
		{"another key handed in", good, spiffe.VerifyOptions{Now: now, PublicKey: other.key.Public().(ed25519.PublicKey)}, spiffe.ReasonBindingSignature},
		{"tampered SPIFFE ID", mutate(func(b map[string]any) { b["credentialSubject"].(map[string]any)["spiffeId"] = otherPeer }), spiffe.VerifyOptions{Now: now}, spiffe.ReasonBindingSignature},
		{"names another agent", mutate(func(b map[string]any) { b["credentialSubject"].(map[string]any)["id"] = other.did }), spiffe.VerifyOptions{Now: now}, spiffe.ReasonBindingWrongAgent},
		{"trust domain field", mutate(func(b map[string]any) { b["credentialSubject"].(map[string]any)["trustDomain"] = "evil.example" }), spiffe.VerifyOptions{Now: now}, spiffe.ReasonBindingMalformed},
		{"no type", mutate(func(b map[string]any) { b["type"] = []any{"VerifiableCredential"} }), spiffe.VerifyOptions{Now: now}, spiffe.ReasonBindingMalformed},
		{"proof of another DID", mutate(func(b map[string]any) { b["proof"].(map[string]any)["verificationMethod"] = other.vm }), spiffe.VerifyOptions{Now: now}, spiffe.ReasonBindingMalformed},
		{"no proof", mutate(func(b map[string]any) { delete(b, "proof") }), spiffe.VerifyOptions{Now: now}, spiffe.ReasonBindingMalformed},
		{"expired", good, spiffe.VerifyOptions{Now: now.Add(48 * time.Hour)}, spiffe.ReasonBindingExpired},
		{"not yet valid", good, spiffe.VerifyOptions{Now: now.Add(-time.Hour)}, spiffe.ReasonBindingNotYetValid},
		{"longer than the cap", good, spiffe.VerifyOptions{Now: now, MaxLifetime: time.Hour}, spiffe.ReasonBindingTooLong},
		{"trust domain not accepted", good, spiffe.VerifyOptions{Now: now, TrustDomains: []string{"other.org"}}, spiffe.ReasonTrustDomain},
		{"not an object", "nope", spiffe.VerifyOptions{Now: now}, spiffe.ReasonBindingMalformed},
	}
	for _, c := range cases {
		if got := spiffe.VerifyBinding(c.b, c.opts); got.Valid || got.Reason != c.want {
			t.Errorf("%s: got %+v, want %s", c.name, got, c.want)
		}
	}
}

func TestAnExpiredSVIDCannotBeBound(t *testing.T) {
	a := newAgent(t)
	id, _ := spiffe.ParseWorkloadID(peer)
	_, err := spiffe.IssueBinding(a.did, a.vm, a.key, spiffe.SVIDFacts{ID: id, NotAfter: now.Add(-time.Second)}, spiffe.IssueOptions{Now: now})
	if reason(err) != spiffe.ReasonSVIDExpired {
		t.Fatalf("got %v", err)
	}
	if _, err := spiffe.IssueBindingForID(a.did, a.vm, a.key, peer, spiffe.IssueOptions{Now: now, Lifetime: 31 * 24 * time.Hour}); err == nil {
		t.Fatal("a 31-day binding was made")
	}
}

// ---------------------------------------------------------------------------
// The guard option
// ---------------------------------------------------------------------------

func spiffeGuard(t *testing.T, issuer string, bindings []map[string]any, o spiffe.BindingsOptions) *signer.Guard {
	t.Helper()
	check, err := spiffe.NewBindings(bindings, o)
	if err != nil {
		t.Fatal(err)
	}
	return guardFor(t, issuer, signer.WithGuardPeerCheck(check))
}

func guardFor(t *testing.T, issuer string, options ...signer.GuardOption) *signer.Guard {
	t.Helper()
	return guardTrusting(t, map[string]any{"issuers": []any{issuer}}, options...)
}

func guardTrusting(t *testing.T, trust map[string]any, options ...signer.GuardOption) *signer.Guard {
	t.Helper()
	doc := map[string]any{
		"version": 1,
		"target":  "files",
		"trust":   trust,
		"checks":  map[string]any{"revocation": false},
		"rules":   []any{map[string]any{"did": "*", "allow": []any{map[string]any{"action": "*", "target": "*", "resource": "**"}}}},
	}
	raw, _ := json.Marshal(doc)
	p, err := policy.Parse(raw, filepath.Join(t.TempDir(), "test"), func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	g, err := p.Guard(append(options, signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)), signer.WithGuardLog(nil))...)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func callCredential(t *testing.T, a agent) map[string]any {
	t.Helper()
	s, err := signer.New(signer.Config{DID: a.did, Ed25519Seed: a.key.Seed(), DefaultExpirySeconds: 60, MLDSAPrivateKey: mldsaTestKey(t)})
	if err != nil {
		t.Fatal(err)
	}
	cred, err := s.Sign(signer.SignOptions{Intent: map[string]any{"action": "read", "target": "files", "resource": "reports/q3"}})
	if err != nil {
		t.Fatal(err)
	}
	return cred
}

func check(g *signer.Guard, cred map[string]any, peerID string, binding any) signer.GuardDecision {
	return g.Check(cred, signer.GuardCall{Action: "read", Resource: "reports/q3", PeerSpiffeID: peerID, SpiffeBinding: binding})
}

func TestTheGuardAcceptsOnlyTheBoundWorkload(t *testing.T) {
	a, other := newAgent(t), newAgent(t)
	live := time.Now()
	g := spiffeGuard(t, a.did, []map[string]any{a.bind(t, peer, live)}, spiffe.BindingsOptions{TrustDomains: []string{"example.org"}})

	cred := callCredential(t, a)
	if d := check(g, cred, otherPeer, nil); d.Allowed || d.Reason != signer.GuardReasonUntrustedIssuer || d.Detail != spiffe.DetailMismatch {
		t.Fatalf("wrong SPIFFE ID: %+v", d)
	}
	// The refusal did not use the credential up.
	if d := check(g, cred, peer, nil); !d.Allowed {
		t.Fatalf("bound workload: %+v", d)
	}
	cases := []struct {
		name, peer, want string
	}{
		{"no peer", "", spiffe.DetailNoPeer},
		{"malformed peer", "spiffe://example.org/../x", spiffe.DetailPeerMalformed},
		{"other trust domain", "spiffe://evil.example/ns/prod/sa/agent", spiffe.DetailTrustDomain},
	}
	for _, c := range cases {
		if d := check(g, callCredential(t, a), c.peer, nil); d.Allowed || d.Detail != c.want {
			t.Errorf("%s: %+v", c.name, d)
		}
	}
	// Another agent's credential from the bound workload: no binding.
	g2 := spiffeGuard(t, other.did, []map[string]any{a.bind(t, peer, live)}, spiffe.BindingsOptions{})
	if d := check(g2, callCredential(t, other), peer, nil); d.Allowed || d.Detail != spiffe.DetailNoBinding {
		t.Fatalf("replay from another agent's workload: %+v", d)
	}
}

func TestAnExpiredBindingAndPresentedBindings(t *testing.T) {
	a, other := newAgent(t), newAgent(t)
	stale := a.bind(t, peer, time.Now().Add(-48*time.Hour))
	g := spiffeGuard(t, a.did, []map[string]any{stale}, spiffe.BindingsOptions{})
	if d := check(g, callCredential(t, a), peer, nil); d.Detail != spiffe.DetailBindingInvalid {
		t.Fatalf("expired binding: %+v", d)
	}
	live := roundTrip(a.bind(t, peer, time.Now()))
	closed := spiffeGuard(t, a.did, nil, spiffe.BindingsOptions{})
	if d := check(closed, callCredential(t, a), peer, live); d.Detail != spiffe.DetailNoBinding {
		t.Fatalf("presented binding taken when not accepted: %+v", d)
	}
	open := spiffeGuard(t, a.did, nil, spiffe.BindingsOptions{AcceptPresented: true})
	if d := check(open, callCredential(t, a), peer, live); !d.Allowed {
		t.Fatalf("presented binding: %+v", d)
	}
	forged := roundTrip(other.bind(t, peer, time.Now()))
	forged["issuer"] = a.did
	forged["credentialSubject"].(map[string]any)["id"] = a.did
	forged["proof"].(map[string]any)["verificationMethod"] = a.vm
	if d := check(open, callCredential(t, a), peer, forged); d.Allowed || d.Detail != spiffe.DetailBindingInvalid {
		t.Fatalf("forged presented binding: %+v", d)
	}
	if _, err := spiffe.NewBindings([]map[string]any{forged}, spiffe.BindingsOptions{}); reason(err) != spiffe.ReasonBindingSignature {
		t.Fatalf("a forged binding was loaded: %v", err)
	}
}

// bindBoth is a binding with both proofs.
func (a agent) bindBoth(t *testing.T, id string, at time.Time, ml sign.PrivateKey) map[string]any {
	t.Helper()
	b, err := spiffe.IssueBindingForID(a.did, a.vm, a.key, id, spiffe.IssueOptions{
		Now: at, PostQuantum: signer.Bool(true), MLDSAPrivateKey: ml,
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// cutMLDSA is a two-proof binding with only its Ed25519 proof left, as a set.
func cutMLDSA(b map[string]any) map[string]any {
	out := roundTrip(b)
	out["proof"] = out["proof"].([]any)[0]
	return out
}

func TestABindingWithTwoProofs(t *testing.T) {
	a := newAgent(t)
	private := mldsaTestKey(t)
	public := private.Public().(sign.PublicKey)
	other := mldsaTestKey(t).Public().(sign.PublicKey)
	both := roundTrip(a.bindBoth(t, peer, now, private))
	alone := roundTrip(a.bind(t, peer, now))
	if set, _ := both["proof"].([]any); len(set) != 2 {
		t.Fatalf("not two proofs: %v", both["proof"])
	}
	no := signer.Bool(false)
	for _, c := range []struct {
		name    string
		binding map[string]any
		key     sign.PublicKey
		require *bool
		want    string
	}{
		{"both proofs", both, public, signer.Bool(true), ""},
		{"Ed25519 alone, post-quantum asked", alone, nil, signer.Bool(true), spiffe.ReasonBindingSignature},
		{"Ed25519 alone, a key given", alone, public, no, spiffe.ReasonBindingSignature},
		{"a set, no key, opted out", both, nil, no, ""},
		{"a set, no key, post-quantum asked", both, nil, signer.Bool(true), spiffe.ReasonBindingSignature},
		{"ML-DSA proof cut", cutMLDSA(both), public, signer.Bool(true), spiffe.ReasonBindingSignature},
		{"another ML-DSA key", both, other, signer.Bool(true), spiffe.ReasonBindingSignature},
	} {
		got := spiffe.VerifyBinding(c.binding, spiffe.VerifyOptions{Now: now, MLDSAPublicKey: c.key, RequirePostQuantum: c.require})
		if got.Reason != c.want || got.Valid != (c.want == "") {
			t.Errorf("%s: %+v", c.name, got)
		}
	}
	// An array with one member is no proof set.
	one := roundTrip(both)
	one["proof"] = one["proof"].([]any)[:1]
	if got := spiffe.VerifyBinding(one, spiffe.VerifyOptions{Now: now, RequirePostQuantum: no}); got.Reason != spiffe.ReasonBindingMalformed {
		t.Errorf("a set of one: %+v", got)
	}
	if _, err := spiffe.IssueBindingForID(a.did, a.vm, a.key, peer, spiffe.IssueOptions{PostQuantum: signer.Bool(true)}); err == nil {
		t.Error("a binding was made with no ML-DSA key")
	}
}

// For an agent that must sign with a post-quantum key too, a binding, kept or
// sent with the call, counts only with both proofs.
func TestAPresentedBindingUnderAPostQuantumRule(t *testing.T) {
	a := newAgent(t)
	private := mldsaTestKey(t)
	s, err := signer.New(signer.Config{DID: a.did, Ed25519Seed: a.key.Seed(), DefaultExpirySeconds: 60, MLDSAPrivateKey: private})
	if err != nil {
		t.Fatal(err)
	}
	ed, _ := s.PublicKeyMultikey()
	ml, err := s.PublicKeyMLDSAMultikey()
	if err != nil {
		t.Fatal(err)
	}
	trust := map[string]any{"keys": map[string]any{a.did: map[string]any{"ed25519": ed, "mldsa": ml}}}
	binding := a.bind(t, peer, time.Now())
	both := a.bindBoth(t, peer, time.Now(), private)
	wrong := a.bindBoth(t, peer, time.Now(), mldsaTestKey(t))
	for _, tc := range []struct {
		loaded []map[string]any
		sent   any
		detail string
	}{
		{nil, nil, spiffe.DetailNoBinding},
		{nil, roundTrip(binding), spiffe.DetailBindingInvalid},
		{[]map[string]any{binding}, nil, spiffe.DetailBindingInvalid},
		{nil, roundTrip(both), ""},
		{[]map[string]any{both}, nil, ""},
		{nil, cutMLDSA(both), spiffe.DetailBindingInvalid},
		{nil, roundTrip(wrong), spiffe.DetailBindingInvalid},
		{[]map[string]any{wrong}, nil, spiffe.DetailBindingInvalid},
	} {
		held, err := spiffe.NewBindings(tc.loaded, spiffe.BindingsOptions{AcceptPresented: true})
		if err != nil {
			t.Fatal(err)
		}
		g := guardTrusting(t, trust, signer.WithGuardPeerCheck(held))
		cred, err := s.SignPostQuantum(signer.SignOptions{Intent: map[string]any{"action": "read", "target": "files", "resource": "reports/q3"}})
		if err != nil {
			t.Fatal(err)
		}
		if d := check(g, cred, peer, tc.sent); d.Allowed != (tc.detail == "") || d.Detail != tc.detail {
			t.Errorf("sent %v: %+v", tc.sent != nil, d)
		}
	}
}

// The same for an agent whose DID document lists its post-quantum key: its call
// carries both proofs, so its bindings must too.
func TestAPresentedBindingAndAPostQuantumKeyInTheDocument(t *testing.T) {
	const did = "did:web:agent.example"
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	a := agent{did: did, vm: did + "#key-1", key: key}
	private := mldsaTestKey(t)
	s, err := signer.New(signer.Config{DID: did, Ed25519Seed: key.Seed(), DefaultExpirySeconds: 60, MLDSAPrivateKey: private})
	if err != nil {
		t.Fatal(err)
	}
	ed, _ := s.PublicKeyMultikey()
	ml, err := s.PublicKeyMLDSAMultikey()
	if err != nil {
		t.Fatal(err)
	}
	method := func(id, key string) any {
		return map[string]any{"id": id, "type": "Multikey", "controller": did, "publicKeyMultibase": key}
	}
	binding := a.bind(t, peer, time.Now())
	both := a.bindBoth(t, peer, time.Now(), private)
	for name, tc := range map[string]struct {
		listed []any
		sign   func(signer.SignOptions) (map[string]any, error)
		loaded []map[string]any
		sent   any
		detail string
	}{
		"both keys, a binding with the call": {
			[]any{s.VerificationMethodID(), s.MLDSAVerificationMethodID()}, s.SignPostQuantum, nil, roundTrip(binding), spiffe.DetailBindingInvalid,
		},
		"both keys, an Ed25519 binding the server has": {
			[]any{s.VerificationMethodID(), s.MLDSAVerificationMethodID()}, s.SignPostQuantum, []map[string]any{binding}, nil, spiffe.DetailBindingInvalid,
		},
		"both keys, two proofs the server has": {
			[]any{s.VerificationMethodID(), s.MLDSAVerificationMethodID()}, s.SignPostQuantum, []map[string]any{both}, nil, "",
		},
		"both keys, two proofs with the call": {
			[]any{s.VerificationMethodID(), s.MLDSAVerificationMethodID()}, s.SignPostQuantum, nil, roundTrip(both), "",
		},
		"one key, a binding with the call": {[]any{s.VerificationMethodID()}, s.Sign, nil, roundTrip(binding), ""},
	} {
		held, err := spiffe.NewBindings(tc.loaded, spiffe.BindingsOptions{AcceptPresented: true})
		if err != nil {
			t.Fatal(err)
		}
		g := guardFor(t, did, signer.WithGuardPeerCheck(held), signer.WithGuardDIDDocumentFetcher(func(string) (map[string]any, error) {
			return map[string]any{
				"id": did, "assertionMethod": tc.listed,
				"verificationMethod": []any{method(s.VerificationMethodID(), ed), method(s.MLDSAVerificationMethodID(), ml)},
			}, nil
		}))
		cred, err := tc.sign(signer.SignOptions{Intent: map[string]any{"action": "read", "target": "files", "resource": "reports/q3"}})
		if err != nil {
			t.Fatal(err)
		}
		if d := check(g, cred, peer, tc.sent); d.Allowed != (tc.detail == "") || d.Detail != tc.detail {
			t.Errorf("%s: %+v", name, d)
		}
	}
}

// ---------------------------------------------------------------------------
// A fake SPIFFE Workload API (the real gRPC protocol, over a Unix socket)
// ---------------------------------------------------------------------------

type fakeAPI struct {
	workload.UnimplementedSpiffeWorkloadAPIServer
	svid *workload.X509SVID
}

func (f *fakeAPI) FetchX509SVID(_ *workload.X509SVIDRequest, stream workload.SpiffeWorkloadAPI_FetchX509SVIDServer) error {
	if err := stream.Send(&workload.X509SVIDResponse{Svids: []*workload.X509SVID{f.svid}}); err != nil {
		return err
	}
	<-stream.Context().Done()
	return nil
}

func serve(t *testing.T, api *fakeAPI) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "spiffe")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "agent.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer()
	workload.RegisterSpiffeWorkloadAPIServer(server, api)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { server.Stop(); os.RemoveAll(dir) })
	return "unix://" + path
}

func pkcs8(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestFetchingFromTheWorkloadAPIAndBinding(t *testing.T) {
	ca := newAuthority(t, "example.org")
	live := time.Now()
	leaf, key := ca.svid(t, peer, live.Add(-time.Minute), live.Add(time.Hour))
	addr := serve(t, &fakeAPI{svid: &workload.X509SVID{SpiffeId: peer, X509Svid: leaf.Raw, X509SvidKey: pkcs8(t, key), Bundle: ca.cert.Raw}})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	facts, err := spiffe.FetchX509(ctx, addr, live)
	if err != nil || facts.ID.String() != peer {
		t.Fatalf("fetch: %v %+v", err, facts)
	}
	a := newAgent(t)
	b, err := spiffe.IssueBinding(a.did, a.vm, a.key, facts, spiffe.IssueOptions{Now: live})
	if err != nil {
		t.Fatal(err)
	}
	if c := spiffe.VerifyBinding(roundTrip(b), spiffe.VerifyOptions{Now: live}); !c.Valid {
		t.Fatalf("binding: %+v", c)
	}
}

func TestTheWorkloadAPIsBadSVIDsAreRefused(t *testing.T) {
	ca, rogue := newAuthority(t, "example.org"), newAuthority(t, "example.org")
	live := time.Now()
	expired, key := ca.svid(t, peer, live.Add(-2*time.Hour), live.Add(-time.Minute))
	forged, fkey := rogue.svid(t, peer, live.Add(-time.Minute), live.Add(time.Hour))
	for name, c := range map[string]struct {
		svid *workload.X509SVID
		want string
	}{
		"expired":           {&workload.X509SVID{SpiffeId: peer, X509Svid: expired.Raw, X509SvidKey: pkcs8(t, key), Bundle: ca.cert.Raw}, spiffe.ReasonSVIDExpired},
		"another authority": {&workload.X509SVID{SpiffeId: peer, X509Svid: forged.Raw, X509SvidKey: pkcs8(t, fkey), Bundle: ca.cert.Raw}, spiffe.ReasonSVIDUntrusted},
	} {
		addr := serve(t, &fakeAPI{svid: c.svid})
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, err := spiffe.FetchX509(ctx, addr, live)
		cancel()
		if reason(err) != c.want {
			t.Errorf("%s: got %v, want %s", name, err, c.want)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := spiffe.FetchX509(ctx, "unix:///nonexistent/agent.sock", live); reason(err) != spiffe.ReasonSVIDUnavailable {
		t.Errorf("no Workload API: %v", err)
	}
}

func TestTheDetailsAreThePythonOnes(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vouch", "identity", "spiffe.py"))
	if err != nil {
		t.Skip("the Python reference is not next to this module")
	}
	for _, d := range spiffe.Details {
		if !strings.Contains(string(raw), `"`+d+`"`) {
			t.Errorf("detail %q is not in the Python reference", d)
		}
	}
	for _, r := range []string{spiffe.ReasonSVIDExpired, spiffe.ReasonSVIDUntrusted, spiffe.ReasonTrustDomain, spiffe.ReasonBindingSignature, spiffe.ReasonBindingWrongAgent, spiffe.ReasonBindingTooLong} {
		if !strings.Contains(string(raw), `"`+r+`"`) {
			t.Errorf("reason %q is not in the Python reference", r)
		}
	}
}

func TestAFileOfBindingsIsReadAgainAtEveryCheck(t *testing.T) {
	a, b := newAgent(t), newAgent(t)
	live := time.Now()
	one, two := a.bind(t, peer, live), b.bind(t, otherPeer, live)
	file := filepath.Join(t.TempDir(), "bindings.json")
	write := func(v any) {
		t.Helper()
		raw, ok := v.(string)
		if !ok {
			made, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			raw = string(made)
		}
		if err := os.WriteFile(file, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := spiffe.LoadBindings(file, spiffe.BindingsOptions{}); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("no file: %v", err)
	}
	write("{")
	if _, err := spiffe.LoadBindings(file, spiffe.BindingsOptions{}); err == nil {
		t.Fatal("a broken file was taken")
	}
	write([]any{one})
	held, err := spiffe.LoadBindings(file, spiffe.BindingsOptions{TrustDomains: []string{"example.org"}})
	if err != nil {
		t.Fatal(err)
	}
	want := func(what, did, id, detail string) {
		t.Helper()
		if got := held.Refusal(did, id, nil, signer.PeerKeys{}, live); got != detail {
			t.Fatalf("%s: got %q, want %q", what, got, detail)
		}
	}
	want("bound", a.did, peer, "")
	want("not bound yet", b.did, otherPeer, spiffe.DetailNoBinding)
	write([]any{one, two})
	want("added", b.did, otherPeer, "")
	forged := b.bind(t, otherPeer, live)
	forged["credentialSubject"].(map[string]any)["spiffeId"] = peer
	var said bytes.Buffer
	log.SetOutput(&said)
	defer log.SetOutput(os.Stderr)
	for _, bad := range []any{"{", "3", "null", `"text"`} {
		write(one) // one alone is a file of bindings too
		want("one alone", a.did, peer, "")
		write(bad)
		said.Reset()
		for i := 0; i < 3; i++ {
			want("a file that cannot be used", a.did, peer, spiffe.DetailNoBinding)
		}
		if n := strings.Count(said.String(), "none in it counts"); n != 1 {
			t.Fatalf("%v: said %d times: %s", bad, n, said.String())
		}
	}
	// One that does not verify stops only itself, and the log names it, once.
	write([]any{forged, "junk", one, two})
	said.Reset()
	for i := 0; i < 3; i++ {
		want("beside a forged one", a.did, peer, "")
		want("beside a forged one", b.did, otherPeer, "")
		want("the forged one", b.did, peer, spiffe.DetailMismatch)
	}
	if n := strings.Count(said.String(), "does not count"); n != 2 || !strings.Contains(said.String(), "(number 1, by "+b.did+")") {
		t.Fatalf("said %d times: %s", n, said.String())
	}
	if _, err := spiffe.LoadBindings(file, spiffe.BindingsOptions{}); err == nil || reason(err) != spiffe.ReasonBindingSignature {
		t.Fatalf("a forged one at start: %v", err)
	}
	write("\ufeff[]")
	want("a file with a byte order mark", a.did, peer, spiffe.DetailNoBinding)
	// A pipe or a device in its place never keeps a call waiting.
	for _, swap := range []func() error{
		func() error { return syscall.Mkfifo(file, 0o600) },
		func() error { return os.Symlink("/dev/zero", file) },
		func() error { return os.Mkdir(file, 0o700) },
	} {
		if err := errors.Join(os.Remove(file), swap()); err != nil {
			t.Fatal(err)
		}
		want("not a file", a.did, peer, spiffe.DetailNoBinding)
		if err := os.Remove(file); err != nil {
			t.Fatal(err)
		}
		write([]any{one})
		want("a file again", a.did, peer, "")
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	want("no file", a.did, peer, spiffe.DetailNoBinding)
	if err := held.Add(two); err != nil {
		t.Fatal(err)
	}
	want("added in code", b.did, otherPeer, "")
}

// After a change of the file no key is asked for until its agent calls, and a
// new key may reach the owner's look-up a little later than the binding.
func TestAChangedFileAsksForNoKeyUntilTheAgentCalls(t *testing.T) {
	const did, another = "did:web:agent.example", "did:web:other.example"
	first, second, other := newAgent(t), newAgent(t), newAgent(t)
	first.did, first.vm, second.did, second.vm = did, did+"#key-1", did, did+"#key-1"
	other.did, other.vm = another, another+"#key-1"
	live := time.Now()
	var said bytes.Buffer
	log.SetOutput(&said)
	defer log.SetOutput(os.Stderr)
	var asked []string
	answer := first.key.Public().(ed25519.PublicKey)
	resolver := func(who string) (ed25519.PublicKey, error) {
		asked = append(asked, who)
		return answer, nil
	}
	file := filepath.Join(t.TempDir(), "bindings.json")
	write := func(all ...any) {
		t.Helper()
		raw, err := json.Marshal(all)
		if err = errors.Join(err, os.WriteFile(file, raw, 0o600)); err != nil {
			t.Fatal(err)
		}
	}
	write(first.bind(t, peer, live))
	held, err := spiffe.LoadBindings(file, spiffe.BindingsOptions{KeyResolver: resolver})
	if err != nil {
		t.Fatal(err)
	}
	want := func(what, detail string) {
		t.Helper()
		if got := held.Refusal(did, peer, nil, signer.PeerKeys{}, live); got != detail {
			t.Fatalf("%s: got %q, want %q", what, got, detail)
		}
	}
	want("bound", "")
	all := []any{second.bind(t, peer, live), other.bind(t, otherPeer, live)}
	for _, name := range []string{"a", "b", "c", "d", "e"} {
		all = append(all, second.bind(t, "spiffe://example.org/"+name, live))
	}
	write(all...)
	asked = nil
	want("the new key is not known yet", spiffe.DetailBindingInvalid)
	if len(asked) != 1 || asked[0] != did {
		t.Fatalf("asked for %v", asked)
	}
	if !strings.Contains(said.String(), spiffe.ReasonBindingSignature) {
		t.Fatalf("said %s", said.String())
	}
	answer = second.key.Public().(ed25519.PublicKey)
	want("the new key is known", "")
	// A binding that comes with a call and names another agent looks up nobody.
	asked = nil
	sent, err := spiffe.NewBindings(nil, spiffe.BindingsOptions{KeyResolver: resolver, AcceptPresented: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := sent.Refusal(did, otherPeer, other.bind(t, otherPeer, live), signer.PeerKeys{}, live); got != spiffe.DetailBindingInvalid || len(asked) != 0 {
		t.Fatalf("got %q, asked for %v", got, asked)
	}
}

// The answer for a did:key agent is the same whenever a look-up failed.
func TestADidKeyAgentAndALookUpThatFails(t *testing.T) {
	a, live := newAgent(t), time.Now()
	for _, atStart := range []bool{false, true} {
		down := atStart
		held, err := spiffe.NewBindings(nil, spiffe.BindingsOptions{KeyResolver: func(string) (ed25519.PublicKey, error) {
			if down {
				return nil, errors.New("timeout")
			}
			return nil, nil
		}})
		if err = errors.Join(err, held.Add(a.bind(t, peer, live))); err != nil {
			t.Fatal(err)
		}
		down = false
		for _, tc := range []struct {
			after  time.Duration
			detail string
		}{{0, ""}, {time.Minute, ""}, {6 * time.Minute, spiffe.DetailBindingInvalid}} {
			if got := held.Refusal(a.did, peer, nil, signer.PeerKeys{}, live.Add(tc.after)); got != tc.detail {
				t.Fatalf("down at the start: %v, after %s: %q", atStart, tc.after, got)
			}
			down = true
		}
	}
}

// An agent at a domain (did:web) is bound with the key its calls are checked
// with, and somebody else's signature under its name gives nobody a way in.
func TestAnAgentAtADomainIsBoundWithItsOwnKey(t *testing.T) {
	const did = "did:web:agent.example"
	own, thief := newAgent(t), newAgent(t)
	own.did, own.vm, thief.did, thief.vm = did, did+"#key-1", did, did+"#key-1"
	live := time.Now()
	binding, forged := own.bind(t, peer, live), thief.bind(t, otherPeer, live)
	file := filepath.Join(t.TempDir(), "bindings.json")
	write := func(bindings ...any) {
		t.Helper()
		raw, _ := json.Marshal(append([]any{}, bindings...))
		if err := os.WriteFile(file, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ask := func(from agent, o spiffe.BindingsOptions, peerID string, sent any) signer.GuardDecision {
		t.Helper()
		held, err := spiffe.LoadBindings(file, o)
		if err != nil {
			t.Fatal(err)
		}
		found := signer.WithGuardKeyResolver(func(string) (ed25519.PublicKey, error) {
			return from.key.Public().(ed25519.PublicKey), nil
		})
		return check(guardFor(t, did, signer.WithGuardPeerCheck(held), found), callCredential(t, from), peerID, sent)
	}
	for _, tc := range []struct {
		what   string
		from   agent
		peer   string
		file   []any
		sent   any
		detail string
	}{
		{"its own", own, peer, []any{binding}, nil, ""},
		{"another workspace", own, otherPeer, []any{binding}, nil, spiffe.DetailMismatch},
		{"beside a forged one", own, peer, []any{forged, binding}, nil, ""},
		{"the forged one", own, otherPeer, []any{forged, binding}, nil, spiffe.DetailMismatch},
		{"the forged one alone", own, otherPeer, []any{forged}, nil, spiffe.DetailBindingInvalid},
		{"after its key changed", thief, peer, []any{binding}, nil, spiffe.DetailBindingInvalid},
		{"sent with the call", own, peer, nil, binding, ""},
		{"a forged one sent with the call", own, otherPeer, nil, forged, spiffe.DetailBindingInvalid},
	} {
		write(tc.file...)
		d := ask(tc.from, spiffe.BindingsOptions{AcceptPresented: tc.sent != nil}, tc.peer, tc.sent)
		if d.Allowed != (tc.detail == "") || d.Detail != tc.detail {
			t.Errorf("%s: %+v", tc.what, d)
		}
	}
}

// While an agent's key cannot be looked up its bindings wait: what takes no key
// is checked first, the lookup is made again, and the log says it once.
func TestAWaitingBinding(t *testing.T) {
	const did = "did:web:agent.example"
	own, thief := newAgent(t), newAgent(t)
	own.did, own.vm, thief.did, thief.vm = did, did+"#key-1", did, did+"#key-1"
	live := time.Now()
	binding, forged := own.bind(t, peer, live), thief.bind(t, otherPeer, live)
	long := own.bind(t, peer, live)
	long["validUntil"] = "2099-01-01T00:00:00Z"
	for want, bad := range map[string]map[string]any{
		spiffe.ReasonBindingTooLong: long,
		spiffe.ReasonTrustDomain:    own.bind(t, "spiffe://example.com/billing", live),
	} {
		o := spiffe.BindingsOptions{TrustDomains: []string{"example.org"}}
		if _, err := spiffe.NewBindings([]map[string]any{bad}, o); reason(err) != want {
			t.Errorf("want %s, got %v", want, err)
		}
	}
	var said bytes.Buffer
	log.SetOutput(&said)
	defer log.SetOutput(os.Stderr)
	want := func(what string, b *spiffe.Bindings, id string, key any, detail string) {
		t.Helper()
		public, _ := key.(ed25519.PublicKey)
		if got := b.Refusal(did, id, nil, signer.PeerKeys{Ed25519: public}, live); got != detail {
			t.Fatalf("%s: got %q, want %q", what, got, detail)
		}
	}
	down, asked := true, 0
	resolver := func(string) (ed25519.PublicKey, error) {
		asked++
		if down {
			return nil, errors.New("timeout")
		}
		return own.key.Public().(ed25519.PublicKey), nil
	}
	file := filepath.Join(t.TempDir(), "bindings.json")
	raw, _ := json.Marshal([]any{binding})
	if err := os.WriteFile(file, []byte("[]"), 0o600); err != nil {
		t.Fatal(err)
	}
	held, err := spiffe.LoadBindings(file, spiffe.BindingsOptions{KeyResolver: resolver})
	if err = errors.Join(err, os.WriteFile(file, raw, 0o600)); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		want("while it is down", held, peer, nil, spiffe.DetailBindingInvalid)
	}
	if n := strings.Count(said.String(), spiffe.ReasonBindingKey); n != 1 {
		t.Fatalf("said %d times: %s", n, said.String())
	}
	down = false
	want("up again", held, peer, nil, "")
	before := asked
	want("its answer is kept", held, peer, nil, "")
	if asked != before {
		t.Fatal("it was asked again")
	}
	// For five minutes. Then it is asked again, and with no key the binding
	// does not count.
	down = true
	for _, tc := range []struct {
		after  time.Duration
		detail string
	}{{4 * time.Minute, ""}, {6 * time.Minute, spiffe.DetailBindingInvalid}, {4 * time.Minute, spiffe.DetailBindingInvalid}} {
		if got := held.Refusal(did, peer, nil, signer.PeerKeys{}, live.Add(tc.after)); got != tc.detail {
			t.Fatalf("after %s: %q", tc.after, got)
		}
	}
	// One look-up for a call, however many bindings the agent has, and one
	// line in the log for each reason.
	raw, _ = json.Marshal([]any{binding, forged, own.bind(t, "spiffe://example.org/third", live)})
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	said.Reset()
	for _, down = range []bool{true, false} {
		want("three bindings", held, "spiffe://example.org/none", nil,
			map[bool]string{true: spiffe.DetailBindingInvalid, false: spiffe.DetailMismatch}[down])
		asked = 0
		want("three bindings, again", held, otherPeer, nil,
			map[bool]string{true: spiffe.DetailBindingInvalid, false: spiffe.DetailMismatch}[down])
		if asked != 1 {
			t.Fatalf("asked %d times for one call", asked)
		}
	}
	for _, why := range []string{spiffe.ReasonBindingKey, spiffe.ReasonBindingSignature} {
		if n := strings.Count(said.String(), why+" ("+otherPeer); n != 1 {
			t.Fatalf("%s: said %d times: %s", why, n, said.String())
		}
	}
	// The resolver is asked in place of the key the call was checked with.
	theirs, err := spiffe.NewBindings([]map[string]any{thief.bind(t, peer, live)}, spiffe.BindingsOptions{})
	if err != nil {
		t.Fatal(err)
	}
	want("the call's key", theirs, peer, thief.key.Public(), "")
	theirs, err = spiffe.NewBindings(nil, spiffe.BindingsOptions{KeyResolver: resolver})
	if err != nil {
		t.Fatal(err)
	}
	if err = theirs.Add(thief.bind(t, peer, live)); err == nil {
		t.Fatal("a binding signed with another key than the resolver's was taken")
	}
	said.Reset()
	waits, err := spiffe.NewBindings([]map[string]any{forged}, spiffe.BindingsOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		want("forged", waits, otherPeer, own.key.Public(), spiffe.DetailBindingInvalid)
	}
	if n := strings.Count(said.String(), "vouch bind again"); n != 1 || !strings.Contains(said.String(), otherPeer+", by "+did) {
		t.Fatalf("said %d times: %s", n, said.String())
	}
}

func TestAGuardThatChecksNoWorkspaceRefusesACallThatNamesOne(t *testing.T) {
	a := newAgent(t)
	unchecked := guardFor(t, a.did)
	cred := callCredential(t, a)
	for _, call := range []signer.GuardCall{
		{Action: "read", Resource: "reports/q3", PeerSpiffeID: peer},
		{Action: "read", Resource: "reports/q3", PeerRead: true},
	} {
		d := unchecked.Check(cred, call)
		if d.Allowed || d.Reason != signer.GuardReasonUntrustedIssuer || d.Detail != signer.GuardDetailNoWorkspaceCheck {
			t.Fatalf("%+v: %+v", call, d)
		}
	}
	if d := check(unchecked, cred, "", nil); !d.Allowed {
		t.Fatalf("a call that names none: %+v", d)
	}
}
