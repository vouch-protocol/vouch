package spiffe_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"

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
	peer  *spiffe.PeerReader
}

// The reader's bundle is the first authority's (the example.org one); the TLS
// layer trusts all of them, as a server with a federated CA pool would.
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
	}
	reader, err := spiffe.NewPeerReader(spiffe.PeerOptions{TrustDomains: []string{"example.org"}, Bundles: trusted[0].bundle()})
	if err != nil {
		t.Fatal(err)
	}
	f.peer = reader
	f.guard = spiffeGuard(t, a.did, []map[string]any{a.bind(t, peer, time.Now())}, spiffe.BindingsOptions{TrustDomains: []string{"example.org"}})
	f.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, err := f.peer.PeerFromRequest(r)
		// A caller (or a header) that sets a peer by hand is overwritten.
		call := signer.GuardCall{Action: "read", Resource: "reports/q3", PeerSpiffeID: r.Header.Get("X-Spiffe-Id")}
		call = f.peer.CallFromRequest(r, call)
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

func TestACertificateThatDoesNotChainToTheBundleIsNeverRead(t *testing.T) {
	ca := newAuthority(t, "example.org")
	rogue := newAuthority(t, "example.org")
	// The server asks for a certificate but verifies none (RequestClientCert):
	// the rogue CA's certificate names the right workload and arrives in
	// PeerCertificates, but it does not chain to the example.org bundle.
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
	if s.peer != "" || spiffe.ReasonOf(s.err) != spiffe.ReasonSVIDUnavailable {
		t.Fatalf("no certificate: %q %v", s.peer, s.err)
	}
	if s.d.Allowed || s.d.Detail != spiffe.DetailNoPeer {
		t.Fatalf("a header stood in for the certificate: %+v", s.d)
	}
}

func readerFor(t *testing.T, a authority, domains ...string) *spiffe.PeerReader {
	t.Helper()
	r, err := spiffe.NewPeerReader(spiffe.PeerOptions{TrustDomains: domains, Bundles: a.bundle()})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestNoTLSAndMalformedStatesGiveNoPeer(t *testing.T) {
	ca := newAuthority(t, "example.org")
	reader := readerFor(t, ca, "example.org")
	plain := httptest.NewRequest("GET", "http://svc.example/charge", nil)
	plain.Header.Set("X-Forwarded-Client-Cert", "URI="+peer)
	plain.Header.Set("X-Spiffe-Id", peer)
	if id, err := reader.PeerFromRequest(plain); id != "" || spiffe.ReasonOf(err) != spiffe.ReasonSVIDUnavailable {
		t.Fatalf("no TLS: %q %v", id, err)
	}
	if id, err := reader.PeerFromRequest(nil); id != "" || err == nil {
		t.Fatalf("nil request: %q %v", id, err)
	}
	// A hand-set peer is replaced by what the connection says: nothing.
	call := reader.CallFromRequest(plain, signer.GuardCall{Action: "read", PeerSpiffeID: peer})
	if call.PeerSpiffeID != "" {
		t.Fatalf("the hand-set peer survived: %q", call.PeerSpiffeID)
	}
	fake := httptest.NewRequest("GET", "https://svc.example/charge", nil)
	fake.TLS = &tls.ConnectionState{HandshakeComplete: false}
	if id, err := reader.PeerFromRequest(fake); id != "" || err == nil {
		t.Fatalf("incomplete handshake: %q %v", id, err)
	}
	fake.TLS = &tls.ConnectionState{HandshakeComplete: true}
	if id, err := reader.PeerFromRequest(fake); id != "" || spiffe.ReasonOf(err) != spiffe.ReasonSVIDUnavailable {
		t.Fatalf("no client certificate: %q %v", id, err)
	}
	// PeerID gives the same reason as Python and TypeScript for no certificate.
	if id, err := spiffe.PeerID(tls.ConnectionState{HandshakeComplete: true}, ca.bundle(), time.Now()); id != "" || spiffe.ReasonOf(err) != spiffe.ReasonSVIDUnavailable {
		t.Fatalf("PeerID with no client certificate: %q %v", id, err)
	}
	_, leaf := ca.svidWith(t, []string{peer}, false)
	fake.TLS = &tls.ConnectionState{HandshakeComplete: true, PeerCertificates: []*x509.Certificate{leaf}}
	if id, err := reader.PeerFromRequest(fake); id != peer || err != nil {
		t.Fatalf("a chain to the bundle: %q %v", id, err)
	}
	// A trust domain that is not listed is refused, even with a good chain.
	_, evil := ca.svidWith(t, []string{"spiffe://evil.org/ns/prod/sa/agent"}, false)
	fake.TLS = &tls.ConnectionState{HandshakeComplete: true, PeerCertificates: []*x509.Certificate{evil}}
	if id, err := reader.PeerFromRequest(fake); id != "" || err == nil {
		t.Fatalf("a trust domain without a bundle: %q %v", id, err)
	}
}

func TestAReaderWithoutABundleRefusesToBuild(t *testing.T) {
	ca := newAuthority(t, "example.org")
	other := newAuthority(t, "other.org")
	cases := []struct {
		name string
		opts spiffe.PeerOptions
	}{
		{"no bundles", spiffe.PeerOptions{TrustDomains: []string{"example.org"}}},
		{"no trust domains", spiffe.PeerOptions{Bundles: ca.bundle()}},
		{"a domain with no bundle", spiffe.PeerOptions{TrustDomains: []string{"example.org", "partner.example"}, Bundles: ca.bundle()}},
		{"a bad domain name", spiffe.PeerOptions{TrustDomains: []string{"Not A Domain"}, Bundles: ca.bundle()}},
		{"the wrong domain's bundle", spiffe.PeerOptions{TrustDomains: []string{"example.org"}, Bundles: other.bundle()}},
	}
	for _, c := range cases {
		if r, err := spiffe.NewPeerReader(c.opts); err == nil || r != nil {
			t.Errorf("%s: built a reader (%v)", c.name, err)
		}
	}
}

func TestAFederatedCAServerTrustsCannotMintAnotherDomainsIDs(t *testing.T) {
	ca := newAuthority(t, "example.org")
	partner := newAuthority(t, "partner.example")
	// The server trusts both CAs for TLS; the partner CA mints an example.org ID.
	f := newTLSFixture(t, tls.VerifyClientCertIfGiven, ca, partner)
	cert, _ := partner.svidWith(t, []string{peer}, false)
	s, err := f.request(t, &cert, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s.peer != "" || spiffe.ReasonOf(s.err) != spiffe.ReasonSVIDUntrusted {
		t.Fatalf("a partner CA minted %q (%v)", s.peer, s.err)
	}
	if s.d.Allowed || s.d.Detail != spiffe.DetailNoPeer {
		t.Fatalf("the guard: %+v", s.d)
	}
	// The partner's own IDs are accepted when its bundle is the one listed for it.
	set := x509bundle.NewSet(ca.bundle(), partner.bundle())
	reader, err := spiffe.NewPeerReader(spiffe.PeerOptions{TrustDomains: []string{"example.org", "partner.example"}, Bundles: set})
	if err != nil {
		t.Fatal(err)
	}
	f.peer = reader
	own, _ := partner.svidWith(t, []string{"spiffe://partner.example/ns/prod/sa/agent"}, false)
	if s, err := f.request(t, &own, nil); err != nil || s.err != nil || s.peer != "spiffe://partner.example/ns/prod/sa/agent" {
		t.Fatalf("the partner's own ID: %+v %v", s, err)
	}
	if s, err := f.request(t, &cert, nil); err != nil || s.peer != "" {
		t.Fatalf("the partner CA must still not mint example.org IDs: %+v %v", s, err)
	}
}

func writeSVID(t *testing.T, a authority, id string) *x509svid.SVID {
	t.Helper()
	cert, leaf := a.svidWith(t, []string{id}, false)
	key, _ := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})
	svid, err := x509svid.Parse(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return svid
}

// go-spiffe's own mTLS server configuration verifies the client in its
// callback and asks crypto/tls for RequireAnyClientCert, so r.TLS.VerifiedChains
// is empty. The reader must still read the peer, by verifying the presented
// certificates against the bundle itself.
func TestTheGoSpiffeMTLSServerConfig(t *testing.T) {
	ca := newAuthority(t, "example.org")
	rogue := newAuthority(t, "example.org")
	a := newAgent(t)
	reader := readerFor(t, ca, "example.org")
	got := make(chan seen, 4)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, err := reader.PeerFromRequest(r)
		call := reader.CallFromRequest(r, signer.GuardCall{Action: "read", Resource: "reports/q3"})
		g := spiffeGuard(t, a.did, []map[string]any{a.bind(t, peer, time.Now())}, spiffe.BindingsOptions{TrustDomains: []string{"example.org"}})
		got <- seen{peer: id, err: err, d: g.Check(callCredential(t, a), call)}
		if len(r.TLS.VerifiedChains) != 0 {
			t.Errorf("expected go-spiffe's config to leave VerifiedChains empty, got %d", len(r.TLS.VerifiedChains))
		}
	}))
	srv.TLS = tlsconfig.MTLSServerConfig(writeSVID(t, newAuthority(t, "servers.example"), "spiffe://servers.example/web"), ca.bundle(), tlsconfig.AuthorizeAny())
	srv.StartTLS()
	defer srv.Close()

	do := func(cert tls.Certificate) error {
		c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{Certificates: []tls.Certificate{cert}, InsecureSkipVerify: true}}, Timeout: 5 * time.Second}
		resp, err := c.Get(srv.URL)
		if err == nil {
			resp.Body.Close()
		}
		return err
	}
	good, _ := ca.svidWith(t, []string{peer}, false)
	if err := do(good); err != nil {
		t.Fatal(err)
	}
	s := <-got
	if s.err != nil || s.peer != peer || !s.d.Allowed {
		t.Fatalf("a go-spiffe verified peer: %q %v %+v", s.peer, s.err, s.d)
	}
	// A certificate from another CA never gets through go-spiffe's own check.
	bad, _ := rogue.svidWith(t, []string{peer}, false)
	if err := do(bad); err == nil {
		select {
		case s := <-got:
			if s.peer != "" {
				t.Fatalf("a rogue CA's certificate was read: %+v", s)
			}
		default:
		}
	}
}
