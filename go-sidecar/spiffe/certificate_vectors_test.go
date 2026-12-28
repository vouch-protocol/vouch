package spiffe

import (
	"crypto/tls"
	"crypto/x509"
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

func certificateOf(t *testing.T, text string) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode([]byte(text))
	if block == nil {
		t.Fatal("a vector certificate is not PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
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
		for domain, certs := range vector.Bundles {
			bundle := x509bundle.New(spiffeid.RequireTrustDomainFromString(domain))
			for _, text := range certs {
				bundle.AddX509Authority(certificateOf(t, text))
			}
			set.Add(bundle)
			domains = append(domains, domain)
		}
		reader, err := NewPeerReader(PeerOptions{TrustDomains: domains, Bundles: set, Now: func() time.Time { return vector.Now }})
		if err != nil {
			t.Fatal(err)
		}
		for _, one := range vector.Cases {
			state := &tls.ConnectionState{HandshakeComplete: true}
			for _, text := range one.Chain {
				state.PeerCertificates = append(state.PeerCertificates, certificateOf(t, text))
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
