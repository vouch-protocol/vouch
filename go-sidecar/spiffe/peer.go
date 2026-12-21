package spiffe

import (
	"net/http"
	"time"

	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// PeerOptions turn on reading the mTLS peer's SPIFFE ID from an HTTP request.
type PeerOptions struct {
	// TrustDomains are the only trust domains accepted, for example
	// []string{"example.org"}. Required: an empty list accepts no peer.
	TrustDomains []string
	// Bundles holds the X.509 authorities of each accepted trust domain
	// (for example a go-spiffe x509bundle.Set). Required, and it must hold at
	// least one authority for every trust domain in TrustDomains.
	Bundles x509bundle.Source
	// Now is the clock for the certificate windows (default time.Now).
	Now func() time.Time
}

// PeerReader reads the SPIFFE ID of the mTLS client on an HTTP request.
type PeerReader struct {
	trust   map[string]bool
	bundles x509bundle.Source
	now     func() time.Time
}

// NewPeerReader checks the options and builds a PeerReader. It refuses to
// build without a trust domain, a bundle source, and at least one authority
// for every trust domain listed.
func NewPeerReader(opts PeerOptions) (*PeerReader, error) {
	if opts.Bundles == nil {
		return nil, refuse(ReasonSVIDUntrusted)
	}
	trust := make(map[string]bool, len(opts.TrustDomains))
	for _, name := range opts.TrustDomains {
		td, err := spiffeid.TrustDomainFromString(name)
		if err != nil {
			return nil, refuse(ReasonTrustDomain)
		}
		bundle, err := opts.Bundles.GetX509BundleForTrustDomain(td)
		if err != nil || bundle == nil || len(bundle.X509Authorities()) == 0 {
			return nil, refuse(ReasonTrustDomain)
		}
		trust[td.Name()] = true
	}
	if len(trust) == 0 {
		return nil, refuse(ReasonTrustDomain)
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	return &PeerReader{trust: trust, bundles: opts.Bundles, now: now}, nil
}

// PeerFromRequest returns the SPIFFE ID of the client on an HTTP request.
//
// It takes the certificates the client presented in the TLS handshake
// (r.TLS.PeerCertificates) and checks them itself with go-spiffe's
// x509svid.Verify against the bundle of the trust domain the leaf names. So it
// works with a server that verifies client certificates in crypto/tls
// (tls.RequireAndVerifyClientCert, VerifyClientCertIfGiven), with go-spiffe's
// tlsconfig.MTLSServerConfig (which verifies in its own callback and leaves
// r.TLS.VerifiedChains empty), and with tls.RequestClientCert. The client's
// proof that it holds the key is the TLS handshake itself.
//
// Refusals, each with a fixed reason code (ReasonOf):
//
//   - r.TLS must be a completed handshake with a client certificate.
//   - The leaf has exactly one URI SAN, a workload SPIFFE ID, is no CA, and its
//     key signs (X509SVIDFacts).
//   - It chains to an authority of its own trust domain, so a certificate
//     authority of another domain (a federated partner, say) cannot mint IDs for it.
//   - That trust domain is one of the PeerOptions.TrustDomains.
//   - A header (X-Forwarded-Client-Cert and the like) is never read.
func (p *PeerReader) PeerFromRequest(r *http.Request) (string, error) {
	if r == nil || r.TLS == nil || !r.TLS.HandshakeComplete {
		return "", refuse(ReasonSVIDUnavailable)
	}
	if len(r.TLS.PeerCertificates) == 0 {
		return "", refuse(ReasonSVIDUnavailable)
	}
	facts, err := X509SVIDFacts(r.TLS.PeerCertificates, p.bundles, spiffeid.TrustDomain{}, p.now())
	if err != nil {
		return "", err
	}
	if !p.trust[facts.ID.TrustDomain().Name()] {
		return "", refuse(ReasonTrustDomain)
	}
	return facts.ID.String(), nil
}

// CallFromRequest returns call with PeerSpiffeID set to the SPIFFE ID of the
// request's mTLS peer (PeerFromRequest), or to "" when there is none. Whatever
// PeerSpiffeID the caller put on call is replaced, so a value taken from a
// header or the body can never stand in for the certificate. A guard built
// with WithGuardPeerCheck then refuses a call with no peer, and one built
// without it refuses every call.
func (p *PeerReader) CallFromRequest(r *http.Request, call signer.GuardCall) signer.GuardCall {
	id, err := p.PeerFromRequest(r)
	if err != nil {
		id = ""
	}
	call.PeerSpiffeID = id
	call.PeerRead = true
	return call
}
