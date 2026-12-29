package spiffe

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

func derOf(t *testing.T, text string) []byte {
	t.Helper()
	block, _ := pem.Decode([]byte(text))
	if block == nil {
		t.Fatal("a vector certificate is not PEM")
	}
	return block.Bytes
}

// subjectOf reads the subject name of a certificate that Go's x509 package
// cannot load, such as one with a compressed P-256 key.
func subjectOf(t *testing.T, der []byte) []byte {
	t.Helper()
	var outer struct {
		TBS asn1.RawValue
		Alg asn1.RawValue
		Sig asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &outer); err != nil {
		t.Fatal(err)
	}
	var fields []asn1.RawValue
	for rest := outer.TBS.Bytes; len(rest) > 0; {
		var field asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &field); err != nil {
			t.Fatal(err)
		}
		fields = append(fields, field)
	}
	// version [0], serial, signature algorithm, issuer, validity, subject
	return fields[5].FullBytes
}

// The shared certificate vectors: every SDK reads the same ID, or the same
// reason and the same words.
func TestCertificatesAsTheVectorSays(t *testing.T) {
	for _, file := range []string{"peer-certificates.json", "svid-certificates.json"} {
		raw, err := os.ReadFile("../../test-vectors/spiffe/" + file)
		if err != nil {
			t.Fatal(err)
		}
		var vector struct {
			Now     time.Time           `json:"now"`
			Bundles map[string][]string `json:"bundles"`
			Cases   []struct {
				Name     string   `json:"name"`
				Chain    []string `json:"chain"`
				SpiffeID string   `json:"spiffeId"`
				Reason   string   `json:"reason"`
				Detail   string   `json:"detail"`
			} `json:"cases"`
		}
		if err := json.Unmarshal(raw, &vector); err != nil {
			t.Fatal(err)
		}
		set := x509bundle.NewSet()
		var domains []string
		// Go's x509 package cannot load some certificates (a compressed P-256
		// key, for one), so they never reach a Go server: not in a bundle, and
		// not from a TLS handshake. The cases that need them are not Go's.
		var unloadable [][]byte
		for domain, certs := range vector.Bundles {
			bundle := x509bundle.New(spiffeid.RequireTrustDomainFromString(domain))
			for _, text := range certs {
				cert, err := x509.ParseCertificate(derOf(t, text))
				if err != nil {
					unloadable = append(unloadable, subjectOf(t, derOf(t, text)))
					continue
				}
				bundle.AddX509Authority(cert)
			}
			set.Add(bundle)
			domains = append(domains, domain)
		}
		reader, err := NewPeerReader(PeerOptions{TrustDomains: domains, Bundles: set, Now: func() time.Time { return vector.Now }})
		if err != nil {
			t.Fatal(err)
		}
	cases:
		for _, one := range vector.Cases {
			state := &tls.ConnectionState{HandshakeComplete: true}
			for _, text := range one.Chain {
				cert, err := x509.ParseCertificate(derOf(t, text))
				if err != nil {
					continue cases
				}
				state.PeerCertificates = append(state.PeerCertificates, cert)
			}
			for _, subject := range unloadable {
				if bytes.Equal(state.PeerCertificates[0].RawIssuer, subject) {
					continue cases
				}
			}
			got, err := reader.PeerFromRequest(&http.Request{TLS: state})
			var refusal *Error
			detail := ""
			if errors.As(err, &refusal) {
				got, detail = refusal.Reason, refusal.Detail
			}
			if want := one.SpiffeID + one.Reason; got != want || detail != one.Detail {
				t.Errorf("%s, %s: got %q %q, want %q %q", file, one.Name, got, detail, want, one.Detail)
			}
		}
	}
}
