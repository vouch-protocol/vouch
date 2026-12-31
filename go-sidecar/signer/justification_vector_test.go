package signer

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type justificationVector struct {
	DID                string `json:"did"`
	VerificationMethod string `json:"verification_method"`
	Seed               []byte `json:"seed_b64"`
	PublicKey          []byte `json:"public_key_b64"`
	MLDSAPublicKey     []byte `json:"mldsa_public_key_b64"`
	MLDSASecretKey     []byte `json:"mldsa_secret_key_b64"`
	SignedAt           string `json:"signed_at"`
	Sign               []struct {
		Name           string         `json:"name"`
		Intent         map[string]any `json:"intent"`
		Justification  map[string]any `json:"justification"`
		ExpectedReason *string        `json:"expected_reason"`
		ExpectedDigest *string        `json:"expected_digest"`
	} `json:"sign"`
	Verify []struct {
		Name           string         `json:"name"`
		Credential     map[string]any `json:"credential"`
		Justification  map[string]any `json:"justification"`
		Records        map[string]any `json:"records"`
		ExpectedReason *string        `json:"expected_reason"`
	} `json:"verify"`
}

func loadJustificationVector(t *testing.T) justificationVector {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "justification", "vector.json"))
	if err != nil {
		t.Fatalf("read vector: %v", err)
	}
	var v justificationVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("decode vector: %v", err)
	}
	if len(v.Sign) == 0 || len(v.Verify) == 0 {
		t.Fatal("the vector has no cases")
	}
	return v
}

// A justification is signed only for the action it names.
func TestSigningMatchesTheSharedJustificationVector(t *testing.T) {
	v := loadJustificationVector(t)
	key := ed25519.NewKeyFromSeed(v.Seed)
	secret, err := ParseMLDSAPrivateKey(v.MLDSASecretKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range v.Sign {
		t.Run(c.Name, func(t *testing.T) {
			signed, err := SignReasonedAction(key, v.DID, v.VerificationMethod, c.Intent, c.Justification,
				v.SignedAt, "urn:uuid:1", SignReasonedActionOptions{
					IncludeReasoning: true, MLDSAKey: secret, PostQuantum: Bool(true),
				})
			if c.ExpectedReason != nil {
				if *c.ExpectedReason != ReasonJustificationIntentMismatch {
					t.Fatalf("the vector expects %q", *c.ExpectedReason)
				}
				if err == nil || !strings.HasPrefix(err.Error(), *c.ExpectedReason) {
					t.Fatalf("got %v, want an error that starts with %q", err, *c.ExpectedReason)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			commitment, _ := justificationBlock(signed)["commitment"].(map[string]any)
			if got := str(commitment["digest"]); got != *c.ExpectedDigest {
				t.Fatalf("digest %s, want %s", got, *c.ExpectedDigest)
			}
		})
	}
}

// A justification is accepted only for the action it names.
func TestVerifyingMatchesTheSharedJustificationVector(t *testing.T) {
	v := loadJustificationVector(t)
	public, err := ParseMLDSAPublicKey(v.MLDSAPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	opts := RecordCheckOptions{MLDSAKey: public, RequirePostQuantum: Bool(true)}
	for _, c := range v.Verify {
		t.Run(c.Name, func(t *testing.T) {
			want := ""
			if c.ExpectedReason != nil {
				want = *c.ExpectedReason
			}
			check, err := CheckReasonedActionAt(c.Credential, ed25519.PublicKey(v.PublicKey), nil, false, v.SignedAt, 30, opts)
			if err != nil {
				t.Fatal(err)
			}
			// The signature is good in every case.
			if check != "" && check != want {
				t.Fatalf("the credential is refused: %s", check)
			}
			subject, _ := c.Credential["credentialSubject"].(map[string]any)
			got := VerifyJustification(c.Justification, subject, func(ref string) any { return c.Records[ref] })
			if got != want {
				t.Fatalf("got %q, want %q", got, want)
			}
		})
	}
}
