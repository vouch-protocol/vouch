package signer

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

// The forms a secret could take in printed text.
func secretForms(secret []byte) []string {
	return []string{base64.StdEncoding.EncodeToString(secret), base64.RawURLEncoding.EncodeToString(secret),
		fmt.Sprintf("%x", secret), strings.Trim(fmt.Sprint(secret[:8]), "[]")}
}

func assertNothingSecret(t *testing.T, value any, secrets ...[]byte) {
	t.Helper()
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x", "%d", "%q"} {
		text := fmt.Sprintf(verb, value) + fmt.Sprintf(verb, []any{value}) +
			fmt.Sprintf(verb, struct{ Held any }{value}) + logged(value)
		for _, secret := range secrets {
			for _, form := range secretForms(secret) {
				if strings.Contains(text, form) {
					t.Fatalf("%s prints a secret: %s", verb, text)
				}
			}
		}
	}
}

// What slog's JSON and text handlers write for value.
func logged(value any) string {
	var out bytes.Buffer
	slog.New(slog.NewJSONHandler(&out, nil)).Info("x", "value", value)
	slog.New(slog.NewTextHandler(&out, nil)).Info("x", "value", value)
	return out.String()
}

// Printing an identity or a signer shows its DID and public key, and no
// secret key, whatever the verb.
func TestPrintingAnIdentityShowsNoSecretKey(t *testing.T) {
	made, err := GenerateIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	_, postQuantum, err := GenerateMLDSAKey(AlgorithmMLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	agent, err := LoadAgentIdentity(Config{DID: made.DID, Ed25519Seed: made.Seed, MLDSAPrivateKey: postQuantum})
	if err != nil {
		t.Fatal(err)
	}
	s := agent.Signer()
	if s.mldsaPrivate == nil {
		t.Fatal("a new identity holds its ML-DSA key")
	}
	mldsa, err := s.mldsaPrivate.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	seed := s.ed25519Private.Seed()
	assertNothingSecret(t, agent, seed, mldsa)
	assertNothingSecret(t, s, seed, mldsa)
	for _, text := range []string{fmt.Sprint(agent), fmt.Sprint(s)} {
		if !strings.Contains(text, agent.DID()) || !strings.Contains(text, base64.StdEncoding.EncodeToString(agent.PublicKey())) {
			t.Fatalf("the printed form does not say whose it is: %s", text)
		}
	}

	assertNothingSecret(t, made, made.Seed)
	assertNothingSecret(t, *made, made.Seed)
	if !strings.Contains(fmt.Sprint(made), made.DID) {
		t.Fatalf("the printed identity does not name its DID: %v", made)
	}
	text, err := json.Marshal(made)
	if err != nil {
		t.Fatal(err)
	}
	assertNothingSecret(t, string(text), made.Seed)

	shares, err := SplitIdentity(made.Seed, 2, 3)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := RecoverIdentity(shares[:2], made.DID)
	if err != nil {
		t.Fatal(err)
	}
	assertNothingSecret(t, rec, rec.Seed)
	assertNothingSecret(t, *rec, rec.Seed)
	recText, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	assertNothingSecret(t, string(recText), rec.Seed)
	if !strings.Contains(fmt.Sprint(rec), made.DID) {
		t.Fatalf("the printed recovered identity does not name its DID: %v", rec)
	}

	// A Config holds the seed and the ML-DSA key it opens.
	cfg := Config{DID: made.DID, Ed25519Seed: made.Seed, MLDSAPrivateKey: postQuantum}
	assertNothingSecret(t, cfg, made.Seed, mldsa)
	assertNothingSecret(t, &cfg, made.Seed, mldsa)
	if !strings.Contains(fmt.Sprint(cfg), made.DID) {
		t.Fatalf("the printed Config does not name its DID: %v", cfg)
	}
}
