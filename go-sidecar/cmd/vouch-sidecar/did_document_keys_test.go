package main

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// Every proof the sidecar makes must be checkable with its own DID document, in
// hybrid mode or not, with an SLH-DSA key as well.
func TestEverySigningKeyIsInTheDIDDocument(t *testing.T) {
	_, slh, err := signer.GenerateSLHDSA128KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	for name, secret := range map[string][]byte{"ML-DSA-44": nil, "with SLH-DSA": slh} {
		for _, hybrid := range []bool{false, true} {
			s, err := signer.New(signer.Config{DID: testDID, Ed25519Seed: seedOf(9), SLHDSA128SecretKey: secret, MLDSAPrivateKey: testMLDSAKey(t)})
			if err != nil {
				t.Fatal(err)
			}
			h := localHandler(t, s, serverConfig{hybrid: hybrid, keySource: keyEphemeral})
			doc := decode(t, do(t, h, http.MethodGet, "/.well-known/did.json", ""))
			listed := map[string]bool{}
			for _, method := range doc["verificationMethod"].([]any) {
				listed[method.(map[string]any)["id"].(string)] = true
			}
			signed := do(t, h, http.MethodPost, "/sign/hybrid", goodIntent)
			var credential map[string]any
			if err := json.Unmarshal(signed.Body.Bytes(), &credential); err != nil || signed.Code != http.StatusOK {
				t.Fatal(name, hybrid, signed.Code, signed.Body)
			}
			proofs, _ := credential["proof"].([]any)
			want := 2
			if secret != nil {
				want = 3
			}
			if len(proofs) != want {
				t.Fatal(name, hybrid, "proofs", len(proofs))
			}
			for _, proof := range proofs {
				if method := proof.(map[string]any)["verificationMethod"].(string); !listed[method] {
					t.Error(name, hybrid, "signed with a key the DID document does not list:", method)
				}
			}
			options := []signer.VerifyOption{
				signer.WithDIDDocumentFetcher(func(string) (map[string]any, error) { return doc, nil }),
				signer.WithRequirePostQuantum(true),
				signer.WithoutReplayStore(),
			}
			if outcome, err := signer.VerifyWithOutcome(credential, options...); err != nil || !outcome.Valid {
				t.Error(name, hybrid, "must verify against the served document:", outcome.Reason, err)
			}
		}
	}
}
