package spiffe_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
	"github.com/vouch-protocol/vouch/go-sidecar/spiffe"
)

// svidWith makes a leaf under the authority with the given URI SANs. isCA makes
// the leaf a CA certificate (an SVID may not be one).
func (a authority) svidWith(t *testing.T, uris []string, isCA bool) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	var list []*url.URL
	for _, text := range uris {
		u, _ := url.Parse(text)
		list = append(list, u)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{Organization: []string{"SPIRE"}},
		NotBefore:             time.Now().Add(-5 * time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		URIs:                  list,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.cert, &key.PublicKey, a.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}, cert
}

// seen is what a handler saw of one request.
type seen struct {
	peer string
	err  error
	d    signer.GuardDecision
}

// tlsFixture runs an https server that asks for client certificates with the
// given mode and trusts the given authorities for them. Each request is run
// through PeerFromRequest and the guard.
type tlsFixture struct {
	srv   *httptest.Server
	got   chan seen
	guard *signer.Guard
	agent agent
	opts  spiffe.PeerOptions
}

func newTLSFixture(t *testing.T, mode tls.ClientAuthType, trusted ...authority) *tlsFixture {
	t.Helper()
	serverCA := newAuthority(t, "servers.example")
	serverCert, _ := serverCA.svidWith(t, []string{"spiffe://servers.example/web"}, false)
	pool := x509.NewCertPool()
	for _, a := range trusted {
		pool.AddCert(a.cert)
	}
	a := newAgent(t)
	f := &tlsFixture{
		got:   make(chan seen, 8),
		agent: a,
		opts:  spiffe.PeerOptions{TrustDomains: []string{"example.org"}},
	}
	f.guard = spiffeGuard(t, a.did, []map[string]any{a.bind(t, peer, time.Now())}, spiffe.BindingsOptions{TrustDomains: []string{"example.org"}})
	f.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, err := spiffe.PeerFromRequest(r, f.opts)
		// A caller (or a header) that sets a peer by hand is overwritten.
		call := signer.GuardCall{Action: "read", Resource: "reports/q3", PeerSpiffeID: r.Header.Get("X-Spiffe-Id")}
		call = spiffe.CallFromRequest(r, call, f.opts)
		f.got <- seen{peer: id, err: err, d: f.guard.Check(callCredential(t, a), call)}
	}))
	f.srv.TLS = &tls.Config{Certificates: []tls.Certificate{serverCert}, ClientAuth: mode, ClientCAs: pool}
	f.srv.StartTLS()
	t.Cleanup(f.srv.Close)
	return f
}

func (f *tlsFixture) request(t *testing.T, client *tls.Certificate, headers map[string]string) (seen, error) {
	t.Helper()
	cfg := &tls.Config{InsecureSkipVerify: true} // the test server's own certificate
	if client != nil {
		cfg.Certificates = []tls.Certificate{*client}
	}
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}, Timeout: 5 * time.Second}
	req, _ := http.NewRequest("GET", f.srv.URL+"/charge", nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		return seen{}, err
	}
	resp.Body.Close()
	select {
	case s := <-f.got:
		return s, nil
	case <-time.After(5 * time.Second):
		t.Fatal("the handler never ran")
		return seen{}, nil
	}
}

func TestPeerFromRequestReadsAVerifiedCertificate(t *testing.T) {
	ca := newAuthority(t, "example.org")
	f := newTLSFixture(t, tls.VerifyClientCertIfGiven, ca)
	cert, _ := ca.svidWith(t, []string{peer}, false)
	s, err := f.request(t, &cert, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s.err != nil || s.peer != peer {
		t.Fatalf("verified peer: %q %v", s.peer, s.err)
	}
	if !s.d.Allowed {
		t.Fatalf("the bound workload over verified TLS: %+v", s.d)
	}
}

func TestACertificateTheTLSLayerDidNotVerifyIsNeverRead(t *testing.T) {
	ca := newAuthority(t, "example.org")
	rogue := newAuthority(t, "example.org")
	// The server asks for a certificate but verifies none (RequestClientCert):
	// the rogue CA's certificate names the right workload and arrives in
	// PeerCertificates, but VerifiedChains is empty.
	f := newTLSFixture(t, tls.RequestClientCert, ca)
	cert, _ := rogue.svidWith(t, []string{peer}, false)
	s, err := f.request(t, &cert, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s.peer != "" || spiffe.ReasonOf(s.err) != spiffe.ReasonSVIDUntrusted {
		t.Fatalf("unverified certificate: %q %v", s.peer, s.err)
	}
	if s.d.Allowed || s.d.Reason != signer.GuardReasonUntrustedIssuer || s.d.Detail != spiffe.DetailNoPeer {
		t.Fatalf("the guard: %+v", s.d)
	}
	// With verification on, the same certificate does not even complete the handshake.
	strict := newTLSFixture(t, tls.VerifyClientCertIfGiven, ca)
	if _, err := strict.request(t, &cert, nil); err == nil {
		t.Fatal("a certificate from an untrusted CA was accepted")
	}
}

func TestTwoSPIFFESANsAWrongTrustDomainAndACALeafAreRefused(t *testing.T) {
	ca := newAuthority(t, "example.org")
	f := newTLSFixture(t, tls.VerifyClientCertIfGiven, ca)
	cases := []struct {
		name   string
		uris   []string
		isCA   bool
		reason string
	}{
		{"two SANs", []string{peer, otherPeer}, false, spiffe.ReasonSVIDMalformed},
		{"no SPIFFE SAN", nil, false, spiffe.ReasonSVIDMalformed},
		{"a path-less ID", []string{"spiffe://example.org"}, false, spiffe.ReasonSVIDMalformed},
		{"a CA leaf", []string{peer}, true, spiffe.ReasonSVIDMalformed},
		{"a trust domain not listed", []string{"spiffe://evil.org/ns/prod/sa/agent"}, false, spiffe.ReasonTrustDomain},
	}
	for _, c := range cases {
		cert, _ := ca.svidWith(t, c.uris, c.isCA)
		s, err := f.request(t, &cert, nil)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if s.peer != "" || spiffe.ReasonOf(s.err) != c.reason {
			t.Errorf("%s: %q %v", c.name, s.peer, s.err)
		}
		if s.d.Allowed || s.d.Detail != spiffe.DetailNoPeer {
			t.Errorf("%s: guard %+v", c.name, s.d)
		}
	}
}

func TestNoClientCertificateAndASpoofedHeaderGiveNoPeer(t *testing.T) {
	ca := newAuthority(t, "example.org")
	f := newTLSFixture(t, tls.VerifyClientCertIfGiven, ca)
	spoof := map[string]string{
		"X-Forwarded-Client-Cert": "URI=" + peer,
		"X-Spiffe-Id":             peer,
		"X-Client-Cert":           peer,
	}
	s, err := f.request(t, nil, spoof)
	if err != nil {
		t.Fatal(err)
	}
	if s.peer != "" || spiffe.ReasonOf(s.err) != spiffe.ReasonSVIDUntrusted {
		t.Fatalf("no certificate: %q %v", s.peer, s.err)
	}
	if s.d.Allowed || s.d.Detail != spiffe.DetailNoPeer {
		t.Fatalf("a header stood in for the certificate: %+v", s.d)
	}
}

func TestNoTLSAndAnEmptyTrustDomainListGiveNoPeer(t *testing.T) {
	plain := httptest.NewRequest("GET", "http://svc.example/charge", nil)
	plain.Header.Set("X-Forwarded-Client-Cert", "URI="+peer)
	plain.Header.Set("X-Spiffe-Id", peer)
	opts := spiffe.PeerOptions{TrustDomains: []string{"example.org"}}
	if id, err := spiffe.PeerFromRequest(plain, opts); id != "" || spiffe.ReasonOf(err) != spiffe.ReasonSVIDUnavailable {
		t.Fatalf("no TLS: %q %v", id, err)
	}
	if id, err := spiffe.PeerFromRequest(nil, opts); id != "" || err == nil {
		t.Fatalf("nil request: %q %v", id, err)
	}
	// A hand-set peer is replaced by what the connection says: nothing.
	call := spiffe.CallFromRequest(plain, signer.GuardCall{Action: "read", PeerSpiffeID: peer}, opts)
	if call.PeerSpiffeID != "" {
		t.Fatalf("the hand-set peer survived: %q", call.PeerSpiffeID)
	}
	// An unfinished handshake, and a chain that was not verified, give no ID.
	fake := httptest.NewRequest("GET", "https://svc.example/charge", nil)
	fake.TLS = &tls.ConnectionState{HandshakeComplete: false}
	if id, err := spiffe.PeerFromRequest(fake, opts); id != "" || err == nil {
		t.Fatalf("incomplete handshake: %q %v", id, err)
	}
	ca := newAuthority(t, "example.org")
	_, leaf := ca.svidWith(t, []string{peer}, false)
	fake.TLS = &tls.ConnectionState{HandshakeComplete: true, PeerCertificates: []*x509.Certificate{leaf}}
	if id, err := spiffe.PeerFromRequest(fake, opts); id != "" || spiffe.ReasonOf(err) != spiffe.ReasonSVIDUntrusted {
		t.Fatalf("presented but unverified: %q %v", id, err)
	}
	// The verified chain must start with the certificate the client presented.
	_, other := ca.svidWith(t, []string{otherPeer}, false)
	fake.TLS = &tls.ConnectionState{
		HandshakeComplete: true,
		PeerCertificates:  []*x509.Certificate{other},
		VerifiedChains:    [][]*x509.Certificate{{leaf, ca.cert}},
	}
	if id, err := spiffe.PeerFromRequest(fake, opts); id != "" || err == nil {
		t.Fatalf("chain and presented certificate differ: %q %v", id, err)
	}
	fake.TLS = &tls.ConnectionState{
		HandshakeComplete: true,
		PeerCertificates:  []*x509.Certificate{leaf},
		VerifiedChains:    [][]*x509.Certificate{{leaf, ca.cert}},
	}
	if id, err := spiffe.PeerFromRequest(fake, spiffe.PeerOptions{}); id != "" || spiffe.ReasonOf(err) != spiffe.ReasonTrustDomain {
		t.Fatalf("no trust domains listed: %q %v", id, err)
	}
	if id, err := spiffe.PeerFromRequest(fake, opts); id != peer || err != nil {
		t.Fatalf("a verified chain: %q %v", id, err)
	}
	// The second look: the chain is checked against the bundle given.
	withBundle := spiffe.PeerOptions{TrustDomains: []string{"example.org"}, Bundles: newAuthority(t, "example.org").bundle()}
	if id, err := spiffe.PeerFromRequest(fake, withBundle); id != "" || spiffe.ReasonOf(err) != spiffe.ReasonSVIDUntrusted {
		t.Fatalf("a chain outside the bundle: %q %v", id, err)
	}
	withBundle.Bundles = ca.bundle()
	if id, err := spiffe.PeerFromRequest(fake, withBundle); id != peer || err != nil {
		t.Fatalf("a chain inside the bundle: %q %v", id, err)
	}
}
