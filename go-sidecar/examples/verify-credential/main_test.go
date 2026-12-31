package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// writeFixture signs a credential with both proofs (the default), or with
// the Ed25519 proof alone when classical, and returns its file, the issuer's
// DID and ML-DSA Multikey, and its bytes.
func writeFixture(t *testing.T, classical bool) (string, string, string, []byte) {
	t.Helper()

	identity, err := signer.GenerateIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	_, mldsa, err := signer.GenerateMLDSAKey(signer.AlgorithmMLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := signer.New(signer.Config{
		DID:             identity.DID,
		Ed25519Seed:     identity.Seed,
		MLDSAPrivateKey: mldsa,
	})
	if err != nil {
		t.Fatal(err)
	}
	mldsaMultikey, err := issuer.PublicKeyMLDSAMultikey()
	if err != nil {
		t.Fatal(err)
	}

	credential, err := issuer.Sign(signer.SignOptions{
		Action:       "read",
		Target:       "reports-api",
		Resource:     "reports/q3",
		ValidSeconds: 60,
		PostQuantum:  signer.Bool(!classical),
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(credential)
	if err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(t.TempDir(), "credential.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path, issuer.DID(), mldsaMultikey, raw
}

func TestVerifyCredentialAcceptsFixtureAndRefusesTampering(t *testing.T) {
	path, issuer, mldsa, raw := writeFixture(t, false)
	readRaw, credential, err := loadCredential(path)
	if err != nil {
		t.Fatal(err)
	}

	valid, reason, err := verifyCredential(readRaw, credential, issuer, mldsa)
	if err != nil || !valid || reason != "" {
		t.Fatalf("valid credential: valid=%v reason=%q err=%v", valid, reason, err)
	}

	tampered := bytes.Replace(raw, []byte("reports/q3"), []byte("reports/q4"), 1)
	if bytes.Equal(raw, tampered) {
		t.Fatal("test fixture was not changed")
	}
	var tamperedCredential map[string]any
	if err := json.Unmarshal(tampered, &tamperedCredential); err != nil {
		t.Fatal(err)
	}
	valid, reason, err = verifyCredential(tampered, tamperedCredential, issuer, mldsa)
	if err != nil {
		t.Fatalf("tampered credential returned an error: %v", err)
	}
	if valid || reason == "" {
		t.Fatalf("tampered credential: valid=%v reason=%q, want refusal reason", valid, reason)
	}
}

func TestLoadCredentialRejectsTrailingJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "credential.json")
	if err := os.WriteFile(path, []byte(`{} {}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadCredential(path); err == nil {
		t.Fatal("loadCredential accepted trailing JSON")
	}
}

// Without the issuer's ML-DSA key a dual-proof credential cannot be checked,
// and an Ed25519-only credential is refused by default.
func TestVerifyCredentialNeedsThePostQuantumProof(t *testing.T) {
	path, issuer, _, _ := writeFixture(t, false)
	raw, credential, err := loadCredential(path)
	if err != nil {
		t.Fatal(err)
	}
	if valid, reason, err := verifyCredential(raw, credential, issuer, ""); valid || (reason == "" && err == nil) {
		t.Fatalf("a dual-proof credential passed without the ML-DSA key: %q %v", reason, err)
	}
	path, issuer, mldsa, _ := writeFixture(t, true)
	raw, credential, err = loadCredential(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"", mldsa} {
		if valid, reason, _ := verifyCredential(raw, credential, issuer, key); valid || reason == "" {
			t.Fatalf("an Ed25519-only credential passed (ML-DSA key given: %v)", key != "")
		}
	}
}
