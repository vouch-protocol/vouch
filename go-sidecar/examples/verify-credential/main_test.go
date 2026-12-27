package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

func writeFixture(t *testing.T) (string, string, []byte) {
	t.Helper()

	identity, err := signer.GenerateIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := signer.New(signer.Config{
		DID:         identity.DID,
		Ed25519Seed: identity.Seed,
	})
	if err != nil {
		t.Fatal(err)
	}

	credential, err := issuer.Sign(signer.SignOptions{
		Action:       "read",
		Target:       "reports-api",
		Resource:     "reports/q3",
		ValidSeconds: 60,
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
	return path, issuer.DID(), raw
}

func TestVerifyCredentialAcceptsFixtureAndRefusesTampering(t *testing.T) {
	path, issuer, raw := writeFixture(t)
	readRaw, credential, err := loadCredential(path)
	if err != nil {
		t.Fatal(err)
	}

	valid, reason, err := verifyCredential(readRaw, credential, issuer)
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
	valid, reason, err = verifyCredential(tampered, tamperedCredential, issuer)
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
