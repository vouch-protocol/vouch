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
	// Bundles, when set, makes the check verify the chain here as well, against
	// the trust domain's X.509 authorities. The TLS layer has already verified
	// it (that is a precondition); this is a second look.
	Bundles x509bundle.Source
	// Now is the clock for the certificate windows (default time.Now).
	Now func() time.Time
}

// PeerFromRequest returns the SPIFFE ID of the client on an HTTP request, read
// from the certificate the TLS layer verified (r.TLS.VerifiedChains).
//
// The server's tls.Config must ask for and verify client certificates against
// the SPIFFE trust bundle (tls.RequireAndVerifyClientCert or
// tls.VerifyClientCertIfGiven, with ClientCAs, or go-spiffe's
// tlsconfig.MTLSServerConfig). The rules, all refusals:
//
//   - r.TLS must be set and r.TLS.VerifiedChains must hold a chain. A
//     certificate the client only presented (PeerCertificates, as under
//     tls.RequestClientCert) was not verified and is never read.
//   - The leaf has exactly one URI SAN, a workload SPIFFE ID, is no CA, and
//     its key signs (X509SVIDFacts).
//   - Its trust domain is one of opts.TrustDomains.
//   - A header (X-Forwarded-Client-Cert and the like) is never read.
//
// The returned error carries a fixed reason code (ReasonOf).
func PeerFromRequest(r *http.Request, opts PeerOptions) (string, error) {
	if r == nil || r.TLS == nil || !r.TLS.HandshakeComplete {
		return "", refuse(ReasonSVIDUnavailable)
	}
	if len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		return "", refuse(ReasonSVIDUntrusted)
	}
	accepted := make(map[string]bool, len(opts.TrustDomains))
	for _, td := range opts.TrustDomains {
		if td != "" {
			accepted[td] = true
		}
	}
	if len(accepted) == 0 {
		return "", refuse(ReasonTrustDomain)
	}
	chain := r.TLS.VerifiedChains[0]
	// The verified chain starts with the certificate the client presented.
	if len(r.TLS.PeerCertificates) == 0 || !r.TLS.PeerCertificates[0].Equal(chain[0]) {
		return "", refuse(ReasonSVIDUntrusted)
	}
	now := time.Now()
	if opts.Now != nil {
		now = opts.Now()
	}
	facts, err := X509SVIDFacts(chain, opts.Bundles, spiffeid.TrustDomain{}, now)
	if err != nil {
		return "", err
	}
	if !accepted[facts.ID.TrustDomain().Name()] {
		return "", refuse(ReasonTrustDomain)
	}
	return facts.ID.String(), nil
}

// CallFromRequest returns call with PeerSpiffeID set to the SPIFFE ID of the
// request's mTLS peer (PeerFromRequest), or to "" when there is none. Whatever
// PeerSpiffeID the caller put on call is replaced, so a value taken from a
// header or the body can never stand in for the certificate. A guard built
// with WithGuardPeerCheck then refuses a call with no peer.
func CallFromRequest(r *http.Request, call signer.GuardCall, opts PeerOptions) signer.GuardCall {
	id, err := PeerFromRequest(r, opts)
	if err != nil {
		id = ""
	}
	call.PeerSpiffeID = id
	return call
}
