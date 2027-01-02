package signer_test

import (
	"bytes"
	"crypto/mlkem"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// TestStandardSign verifies that a non-sensitive sign request produces
// a valid composite JWS token.
func TestStandardSign(t *testing.T) {
	s := newTestSigner(t)

	req := signer.SignRequest{
		Payload:   map[string]any{"action": "read_email", "scope": "inbox"},
		Sensitive: false,
	}

	out, err := s.SignToken(req)
	if err != nil {
		t.Fatalf("Sign() failed: %v", err)
	}

	var token signer.VouchToken
	if err := json.Unmarshal(out, &token); err != nil {
		t.Fatalf("output is not a VouchToken: %v", err)
	}

	if token.Mode != "standard" {
		t.Errorf("expected mode 'standard', got %q", token.Mode)
	}
	if token.Token == "" {
		t.Error("token is empty")
	}
}

// TestSensitiveSign_RoundTrip verifies the full sensitive flow:
// Sign -> JWE Vault -> Decrypt -> Verify composite JWS -> Extract claims.
func TestSensitiveSign_RoundTrip(t *testing.T) {
	s := newTestSigner(t)

	// Generate recipient KEM keypair
	recipientDK, recipientPubB64, err := signer.GenerateTestKEMKeyPair()
	if err != nil {
		t.Fatalf("GenerateKEMKeyPair() failed: %v", err)
	}

	req := signer.SignRequest{
		Payload:               map[string]any{"action": "transfer_funds", "amount": 50000},
		Sensitive:             true,
		RecipientKEMPublicKey: recipientPubB64,
		ExpirySeconds:         60,
	}

	out, err := s.SignToken(req)
	if err != nil {
		t.Fatalf("Sign() failed: %v", err)
	}

	// Parse as SensitiveVault
	var vault signer.SensitiveVault
	if err := json.Unmarshal(out, &vault); err != nil {
		t.Fatalf("output is not a SensitiveVault: %v", err)
	}

	if vault.Mode != "sensitive" {
		t.Errorf("expected mode 'sensitive', got %q", vault.Mode)
	}
	if vault.Algorithm != "ML-KEM-768" {
		t.Errorf("expected alg 'ML-KEM-768', got %q", vault.Algorithm)
	}
	if vault.Encryption != "A256GCM" {
		t.Errorf("expected enc 'A256GCM', got %q", vault.Encryption)
	}

	// Decrypt the vault
	jwsData, err := signer.DecryptVault(&vault, recipientDK)
	if err != nil {
		t.Fatalf("DecryptVault() failed: %v", err)
	}

	// Verify the composite JWS
	claims, err := signer.VerifyCompositeJWS(jwsData, s.Ed25519Public(), s.TokenMLDSA65Public())
	if err != nil {
		t.Fatalf("VerifyCompositeJWS() failed: %v", err)
	}

	// Validate claims
	if claims.ISS != "did:web:test-agent.example.com" {
		t.Errorf("expected iss 'did:web:test-agent.example.com', got %q", claims.ISS)
	}

	vouch, ok := claims.Vouch["payload"].(map[string]any)
	if !ok {
		t.Fatal("missing vouch.payload")
	}
	if vouch["action"] != "transfer_funds" {
		t.Errorf("expected action 'transfer_funds', got %v", vouch["action"])
	}
}

// TestSensitiveSign_MissingRecipientKey ensures an error when no
// recipient key is provided with sensitive=true.
func TestSensitiveSign_MissingRecipientKey(t *testing.T) {
	s := newTestSigner(t)

	req := signer.SignRequest{
		Payload:   map[string]any{"action": "delete_all"},
		Sensitive: true,
		// RecipientKEMPublicKey intentionally omitted
	}

	_, err := s.SignToken(req)
	if err == nil {
		t.Fatal("expected error for missing recipient key, got nil")
	}
}

// TestDecryptVault_WrongKey verifies decryption fails with wrong key.
func TestDecryptVault_WrongKey(t *testing.T) {
	s := newTestSigner(t)

	// Intended recipient
	_, recipientPubB64, err := signer.GenerateTestKEMKeyPair()
	if err != nil {
		t.Fatalf("GenerateKEMKeyPair() failed: %v", err)
	}

	// Attacker's key
	attackerDK, _, err := signer.GenerateTestKEMKeyPair()
	if err != nil {
		t.Fatalf("GenerateKEMKeyPair() failed: %v", err)
	}

	req := signer.SignRequest{
		Payload:               map[string]any{"action": "confidential_briefing"},
		Sensitive:             true,
		RecipientKEMPublicKey: recipientPubB64,
	}

	out, err := s.SignToken(req)
	if err != nil {
		t.Fatalf("Sign() failed: %v", err)
	}

	var vault signer.SensitiveVault
	if err := json.Unmarshal(out, &vault); err != nil {
		t.Fatalf("output is not a SensitiveVault: %v", err)
	}

	// Attempt decryption with attacker's key -- must fail
	_, err = signer.DecryptVault(&vault, attackerDK)
	if err == nil {
		t.Fatal("expected decryption to fail with wrong key, but it succeeded")
	}
}

// TestDecryptVault_RejectsMalformedNonceLength verifies that a vault whose
// nonce is not the GCM nonce size returns an error rather than panicking
// inside cipher.AEAD.Open. The KEM ciphertext stays valid so the call
// reaches the nonce check with only the nonce changed.
func TestDecryptVault_RejectsMalformedNonceLength(t *testing.T) {
	cases := []struct {
		name  string
		nonce []byte
	}{
		{"empty", []byte{}},
		{"one byte", bytes.Repeat([]byte{0x33}, 1)},
		{"short", bytes.Repeat([]byte{0x11}, 11)},
		{"oversized", bytes.Repeat([]byte{0x22}, 13)},
		{"full block", bytes.Repeat([]byte{0x44}, 16)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			vault, recipientDK := newSensitiveVault(t)
			vault.Nonce = base64.RawURLEncoding.EncodeToString(tc.nonce)

			_, err := signer.DecryptVault(vault, recipientDK)
			if err == nil {
				t.Fatalf("DecryptVault() with a %d-byte nonce succeeded, want an error", len(tc.nonce))
			}
			if !strings.Contains(err.Error(), "nonce") {
				t.Errorf("error should name the nonce, got: %v", err)
			}
		})
	}
}

// TestDecryptVault_StandardNonceStillDecrypts is the control for the test
// above: a vault produced by SignToken has the standard 12-byte GCM nonce
// and must keep decrypting to the composite JWS.
func TestDecryptVault_StandardNonceStillDecrypts(t *testing.T) {
	vault, recipientDK := newSensitiveVault(t)

	nonce, err := base64.RawURLEncoding.DecodeString(vault.Nonce)
	if err != nil {
		t.Fatalf("vault nonce is not base64url: %v", err)
	}
	if len(nonce) != 12 {
		t.Fatalf("vault nonce is %d bytes, want the standard 12-byte GCM nonce", len(nonce))
	}

	plaintext, err := signer.DecryptVault(vault, recipientDK)
	if err != nil {
		t.Fatalf("DecryptVault() failed for a valid vault: %v", err)
	}
	if !json.Valid(plaintext) {
		t.Errorf("decrypted payload is not JSON: %q", plaintext)
	}
}

// TestDecryptVault_TamperedNonceFailsCleanly checks that a correctly sized
// but modified nonce still fails authentication with an error, not a panic.
func TestDecryptVault_TamperedNonceFailsCleanly(t *testing.T) {
	vault, recipientDK := newSensitiveVault(t)

	nonce, err := base64.RawURLEncoding.DecodeString(vault.Nonce)
	if err != nil {
		t.Fatalf("vault nonce is not base64url: %v", err)
	}
	nonce[0] ^= 0xff
	vault.Nonce = base64.RawURLEncoding.EncodeToString(nonce)

	if _, err := signer.DecryptVault(vault, recipientDK); err == nil {
		t.Fatal("DecryptVault() accepted a tampered nonce")
	}
}

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

// newSensitiveVault signs a payload in sensitive mode and returns the
// resulting vault together with the recipient's decapsulation key.
func newSensitiveVault(t *testing.T) (*signer.SensitiveVault, *mlkem.DecapsulationKey768) {
	t.Helper()

	s := newTestSigner(t)
	recipientDK, recipientPubB64, err := signer.GenerateTestKEMKeyPair()
	if err != nil {
		t.Fatalf("GenerateKEMKeyPair() failed: %v", err)
	}

	out, err := s.SignToken(signer.SignRequest{
		Payload:               map[string]any{"action": "read_email", "scope": "inbox"},
		Sensitive:             true,
		RecipientKEMPublicKey: recipientPubB64,
	})
	if err != nil {
		t.Fatalf("SignToken() failed: %v", err)
	}

	var vault signer.SensitiveVault
	if err := json.Unmarshal(out, &vault); err != nil {
		t.Fatalf("output is not a SensitiveVault: %v", err)
	}
	return &vault, recipientDK
}

func newTestSigner(t *testing.T) *signer.TestSigner {
	t.Helper()
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i) // deterministic test seed
	}

	s, err := signer.NewTestSigner(signer.Config{
		DID:                  "did:web:test-agent.example.com",
		Ed25519Seed:          seed,
		DefaultExpirySeconds: 300,
	})
	if err != nil {
		t.Fatalf("NewTestSigner() failed: %v", err)
	}
	return s
}
