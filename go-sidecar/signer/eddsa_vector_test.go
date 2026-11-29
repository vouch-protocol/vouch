package signer

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// The Go side of test-vectors/data-integrity-eddsa-jcs-2022: reproduce the
// proofValue exactly from the seed, the unsigned credential, the verification
// method and created, and verify the signed credential with the public key.
type eddsaVector struct {
	Ed25519 struct {
		SeedB64      string `json:"seed_b64"`
		PublicKeyB64 string `json:"public_key_b64"`
	} `json:"ed25519"`
	VerificationMethod string         `json:"verificationMethod"`
	Created            string         `json:"created"`
	Unsigned           map[string]any `json:"unsigned_credential"`
	Signed             map[string]any `json:"signed_credential"`
	ProofValue         string         `json:"proofValue"`
}

func loadEddsaVector(t *testing.T) eddsaVector {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "data-integrity-eddsa-jcs-2022", "vector.json"))
	if err != nil {
		t.Fatalf("read vector: %v", err)
	}
	var v eddsaVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parse vector: %v", err)
	}
	return v
}

func TestEddsaVectorReproducesProofValue(t *testing.T) {
	v := loadEddsaVector(t)
	seed, err := base64.StdEncoding.DecodeString(v.Ed25519.SeedB64)
	if err != nil || len(seed) != ed25519.SeedSize {
		t.Fatalf("seed: %v", err)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub, _ := base64.StdEncoding.DecodeString(v.Ed25519.PublicKeyB64)
	if !priv.Public().(ed25519.PublicKey).Equal(ed25519.PublicKey(pub)) {
		t.Fatal("the seed does not give the published public key")
	}
	created, err := ParseProtocolTime(v.Created)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := BuildDataIntegrityProof(v.Unsigned, BuildProofOptions{
		PrivateKey: priv, VerificationMethod: v.VerificationMethod, Created: created,
	})
	if err != nil {
		t.Fatal(err)
	}
	if proof.ProofValue != v.ProofValue {
		t.Fatalf("proofValue %s, want %s", proof.ProofValue, v.ProofValue)
	}
	signedProof, _ := v.Signed["proof"].(map[string]any)
	if signedProof["proofValue"] != v.ProofValue {
		t.Fatal("the vector's signed credential carries another proofValue")
	}
}

func TestEddsaVectorVerifies(t *testing.T) {
	v := loadEddsaVector(t)
	pub, _ := base64.StdEncoding.DecodeString(v.Ed25519.PublicKeyB64)
	ok, err := VerifyDataIntegrityProof(v.Signed, pub)
	if err != nil || !ok {
		t.Fatalf("signed credential does not verify: %v %v", ok, err)
	}
	// The full verifier, inside the credential's window, with the key supplied
	// for its did:web issuer.
	from := asString(v.Signed["validFrom"])
	if ok, _, err := VerifyWith(v.Signed, WithPublicKey(pub), WithNow(from), WithoutReplayStore()); !ok || err != nil {
		t.Fatalf("full verify: %v %v", ok, err)
	}
	// Any field changed after signing is refused.
	for _, edit := range []func(map[string]any){
		func(c map[string]any) { c["issuer"] = "did:web:other.example.com" },
		func(c map[string]any) { c["validUntil"] = "2099-01-01T00:00:00Z" },
		func(c map[string]any) { c["proof"].(map[string]any)["created"] = "2026-04-26T10:00:01Z" },
		func(c map[string]any) {
			c["proof"].(map[string]any)["verificationMethod"] = "did:web:test.example.com#key-2"
		},
	} {
		tampered := deepCopy(t, v.Signed)
		edit(tampered)
		if ok, _ := VerifyDataIntegrityProof(tampered, pub); ok {
			t.Fatal("a tampered credential verified")
		}
	}
}
