package robotics

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"

	"github.com/cloudflare/circl/sign"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// About one ML-DSA-44 key in 256 begins with the byte '{', which a key map
// also begins with. Such a key must still verify its credentials, whether it
// is given as raw bytes, as the circl key, as a Multikey string or in a
// {did: multikey} map, and a tampered credential must still fail.
func TestAKeyWhoseFirstByteIsABraceVerifies(t *testing.T) {
	var priv sign.PrivateKey
	var raw []byte
	for i := 0; i < 5000 && priv == nil; i++ {
		pub, candidate, err := mldsa44.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		bytes, err := pub.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		if bytes[0] == '{' {
			priv, raw = candidate, bytes
		}
	}
	if priv == nil {
		t.Fatal("no ML-DSA-44 key starting with '{' in 5000 tries")
	}
	if len(raw) != mldsa44.PublicKeySize {
		t.Fatalf("raw key is %d bytes", len(raw))
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	did := "did:web:robot.example.com"
	s, err := signer.New(signer.Config{DID: did, Ed25519Seed: seed, MLDSAPrivateKey: priv})
	if err != nil {
		t.Fatal(err)
	}
	multikey, err := s.PublicKeyMLDSAMultikey()
	if err != nil {
		t.Fatal(err)
	}
	signed, err := SignRobotPostQuantum(map[string]any{
		"@context":          []any{vcContextV2, vouchContextV1},
		"type":              []any{"VerifiableCredential", RobotIdentityType},
		"issuer":            did,
		"validFrom":         "2026-01-01T00:00:00Z",
		"credentialSubject": map[string]any{"id": did, "serial": "SN-000001"},
	}, s)
	if err != nil {
		t.Fatal(err)
	}
	keys := kd(signed, s.PublicKeyEd25519())
	for name, key := range map[string]any{
		"raw bytes":  raw,
		"circl key":  s.PublicKeyMLDSA(),
		"multikey":   multikey,
		"map of did": map[string]string{did: multikey},
	} {
		if !VerifyRobotCredential(signed, keys, VerifyRobotCredentialOptions{MldsaPublicKey: key}) {
			t.Errorf("%s: a credential under a key starting with '{' did not verify", name)
		}
	}
	signed["credentialSubject"].(map[string]any)["serial"] = "SN-999999"
	for name, key := range map[string]any{"raw bytes": raw, "multikey": multikey} {
		if VerifyRobotCredential(signed, keys, VerifyRobotCredentialOptions{MldsaPublicKey: key}) {
			t.Errorf("%s: a tampered credential verified", name)
		}
	}
}
