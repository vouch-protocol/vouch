package spiffe_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
	"github.com/vouch-protocol/vouch/go-sidecar/spiffe"
)

// SPIFFE IDs and bindings against the shared vectors at
// test-vectors/spiffe/bindings.json, which the Python SDK made.

type bindingsVector struct {
	IDs []struct {
		vectorName
		ID          any     `json:"id"`
		TrustDomain *string `json:"trustDomain"`
		Path        *string `json:"path"`
	} `json:"ids"`
	Drafts []struct {
		vectorName
		DID          string         `json:"did"`
		SpiffeID     string         `json:"spiffeId"`
		Now          time.Time      `json:"now"`
		ValidSeconds int64          `json:"validSeconds"`
		CredentialID string         `json:"credentialId"`
		Draft        map[string]any `json:"draft"`
		Reason       string         `json:"reason"`
	} `json:"drafts"`
	Checks []struct {
		vectorName
		Binding            any       `json:"binding"`
		PublicKey          string    `json:"publicKey"`
		TrustDomains       []string  `json:"trustDomains"`
		Now                time.Time `json:"now"`
		ClockSkewSeconds   int64     `json:"clockSkewSeconds"`
		MaxLifetimeSeconds int64     `json:"maxLifetimeSeconds"`
		CheckWindow        bool      `json:"checkWindow"`
		MLDSAPublicKey     *string   `json:"mldsaPublicKey"`
		RequirePostQuantum bool      `json:"requirePostQuantum"`
		Expect             struct {
			Valid      bool      `json:"valid"`
			Reason     string    `json:"reason"`
			DID        string    `json:"did"`
			SpiffeID   string    `json:"spiffeId"`
			ValidUntil time.Time `json:"validUntil"`
		} `json:"expect"`
	} `json:"checks"`
	Files []struct {
		vectorName
		File         map[string]string   `json:"file"`
		TrustDomains []string            `json:"trustDomains"`
		Usable       bool                `json:"usable"`
		Bound        map[string][]string `json:"bound"`
		Wrong        []struct {
			Number int    `json:"number"`
			Reason string `json:"reason"`
		} `json:"wrong"`
	} `json:"files"`
}

type vectorName struct {
	Name      string   `json:"name"`
	Languages []string `json:"languages"`
	Why       string   `json:"why"`
}

// run runs a case, or says why it is left out.
func (n vectorName) run(t *testing.T, body func(t *testing.T)) {
	t.Run(n.Name, func(t *testing.T) {
		if n.Languages != nil && !strings.Contains(strings.Join(n.Languages, " ")+" ", "go ") {
			t.Skip(n.Why)
		}
		body(t)
	})
}

func readBindingsVector(t *testing.T) bindingsVector {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "spiffe", "bindings.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector bindingsVector
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	if len(vector.IDs) == 0 || len(vector.Drafts) == 0 || len(vector.Checks) == 0 || len(vector.Files) == 0 {
		t.Fatal("the vector has no cases")
	}
	return vector
}

func TestSpiffeIDVector(t *testing.T) {
	for _, given := range readBindingsVector(t).IDs {
		given.run(t, func(t *testing.T) {
			text, isText := given.ID.(string)
			if !isText {
				t.Skip("a SPIFFE ID is always text here")
			}
			// This SDK reads only IDs that name a workload.
			wanted := given.TrustDomain != nil && *given.Path != ""
			id, err := spiffe.ParseWorkloadID(text)
			if (err == nil) != wanted {
				t.Fatalf("got %v, %v", id, err)
			}
			if wanted && (id.TrustDomain().Name() != *given.TrustDomain || id.Path() != *given.Path) {
				t.Errorf("got %s", id)
			}
		})
	}
}

func TestBindingDraftVector(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	for _, given := range readBindingsVector(t).Drafts {
		given.run(t, func(t *testing.T) {
			made, err := spiffe.IssueBindingForID(given.DID, signer.SignerVerificationMethod(given.DID), key, given.SpiffeID, spiffe.IssueOptions{
				Lifetime: time.Duration(given.ValidSeconds) * time.Second,
				Now:      given.Now,
				ID:       given.CredentialID,
			})
			if given.Draft == nil {
				if err == nil || spiffe.ReasonOf(err) != given.Reason {
					t.Errorf("got %v, want %q", err, given.Reason)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			delete(made, "proof")
			if !reflect.DeepEqual(made, given.Draft) {
				t.Errorf("\n got %v\nwant %v", made, given.Draft)
			}
		})
	}
}

func TestBindingCheckVector(t *testing.T) {
	for _, given := range readBindingsVector(t).Checks {
		given.run(t, func(t *testing.T) {
			options := spiffe.VerifyOptions{
				TrustDomains: given.TrustDomains,
				Now:          given.Now,
				ClockSkew:    time.Duration(given.ClockSkewSeconds) * time.Second,
				MaxLifetime:  time.Duration(given.MaxLifetimeSeconds) * time.Second,
				SkipWindow:   !given.CheckWindow,
			}
			if given.PublicKey != "" {
				_, raw, err := signer.MultikeyDecode(given.PublicKey)
				if err != nil {
					raw = []byte(given.PublicKey) // it is no key
				}
				options.PublicKey = raw
			}
			options.RequirePostQuantum = signer.Bool(given.RequirePostQuantum)
			if given.MLDSAPublicKey != nil {
				_, raw, err := signer.MultikeyDecode(*given.MLDSAPublicKey)
				if err != nil {
					t.Fatal(err)
				}
				if options.MLDSAPublicKey, err = signer.ParseMLDSAPublicKey(raw); err != nil {
					t.Fatal(err)
				}
			}
			got, want := spiffe.VerifyBinding(given.Binding, options), given.Expect
			if got.Valid != want.Valid || got.Reason != want.Reason || got.DID != want.DID || got.SpiffeID != want.SpiffeID ||
				!got.ValidUntil.Equal(want.ValidUntil) {
				t.Errorf("\n got %+v\nwant %+v", got, want)
			}
		})
	}
}

func TestBindingsFileVector(t *testing.T) {
	said := regexp.MustCompile(`does not count: (\w+) \(number (\d+)`)
	var lines bytes.Buffer
	log.SetOutput(&lines)
	defer log.SetOutput(os.Stderr)
	now := time.Date(2026, 12, 1, 10, 1, 0, 0, time.UTC)
	for _, given := range readBindingsVector(t).Files {
		given.run(t, func(t *testing.T) {
			held := []byte(given.File["text"])
			if b64, ok := given.File["b64"]; ok {
				var err error
				if held, err = base64.StdEncoding.DecodeString(b64); err != nil {
					t.Fatal(err)
				}
			}
			path := filepath.Join(t.TempDir(), "bindings.json")
			write := func(content []byte) {
				if err := os.WriteFile(path, content, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			options := spiffe.BindingsOptions{TrustDomains: given.TrustDomains}

			// A server does not start with a file that it cannot use as a whole.
			write(held)
			_, err := spiffe.LoadBindings(path, options)
			if (err == nil) != (given.Usable && len(given.Wrong) == 0) {
				t.Errorf("at the start: %v", err)
			}
			if len(given.Wrong) > 0 && spiffe.ReasonOf(err) != given.Wrong[0].Reason {
				t.Errorf("at the start: got %v, want %s", err, given.Wrong[0].Reason)
			}

			// While it runs, the bindings that are fine go on counting.
			write([]byte("[]"))
			running, err := spiffe.LoadBindings(path, options)
			if err != nil {
				t.Fatal(err)
			}
			write(held)
			lines.Reset()
			domain := "example.org"
			if given.TrustDomains != nil {
				domain = given.TrustDomains[0]
			}
			if detail := running.Refusal("did:web:nobody.example", "spiffe://"+domain+"/x", nil, signer.PeerKeys{}, now); detail != spiffe.DetailNoBinding {
				t.Errorf("somebody who is not in the file: %q", detail)
			}
			var wrong []string
			for _, found := range said.FindAllStringSubmatch(lines.String(), -1) {
				wrong = append(wrong, found[1]+" "+found[2])
			}
			var wanted []string
			for _, one := range given.Wrong {
				wanted = append(wanted, fmt.Sprintf("%s %d", one.Reason, one.Number))
			}
			if !reflect.DeepEqual(wrong, wanted) {
				t.Errorf("got %v, want %v", wrong, wanted)
			}
			for did, ids := range given.Bound {
				for _, id := range ids {
					if !counts(running, did, id, now) {
						t.Errorf("%s is not bound to %s", did, id)
					}
				}
			}
		})
	}
}

// counts reports whether did is bound to id at some time around now. For an
// agent that is no did:key, whose key is known only when it calls, it reports
// whether a binding of it is kept.
func counts(bindings *spiffe.Bindings, did, id string, now time.Time) bool {
	for _, moment := range []time.Time{now, now.Add(-90 * time.Minute), now.Add(3 * time.Hour)} {
		detail := bindings.Refusal(did, id, nil, signer.PeerKeys{}, moment)
		if detail == "" || (!signer.IsDIDKey(did) && detail == spiffe.DetailBindingInvalid) {
			return true
		}
	}
	return false
}
