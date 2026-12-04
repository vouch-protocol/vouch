package robotics

import (
	"crypto/ed25519"
	"encoding/base64"
	"testing"
)

// An approver key is read as the reference reads one: a JWK must name kty OKP
// and crv Ed25519 with a well-formed x, and a weak key is refused in any form.
func TestApproverKeysAreReadStrictly(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = 7
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	x := base64.RawURLEncoding.EncodeToString(pub)
	good := map[string]any{"kty": "OKP", "crv": "Ed25519", "x": x}
	if got, ok := coerceEd25519(good); !ok || !got.Equal(pub) {
		t.Fatalf("a well-formed JWK was not read: %v %v", got, ok)
	}
	if got, ok := coerceEd25519(pub); !ok || !got.Equal(pub) {
		t.Fatalf("a raw key was not read: %v %v", got, ok)
	}
	weak := make([]byte, ed25519.PublicKeySize) // the identity point, small order
	for name, entry := range map[string]any{
		"no kty or crv":      map[string]any{"x": x},
		"other curve":        map[string]any{"kty": "OKP", "crv": "X25519", "x": x},
		"over-padded x":      map[string]any{"kty": "OKP", "crv": "Ed25519", "x": x + "==="},
		"white space in x":   map[string]any{"kty": "OKP", "crv": "Ed25519", "x": x + "\n"},
		"small-order raw":    ed25519.PublicKey(weak),
		"small-order in jwk": map[string]any{"kty": "OKP", "crv": "Ed25519", "x": base64.RawURLEncoding.EncodeToString(weak)},
		"short raw":          []byte{1, 2, 3},
		"a number":           5,
	} {
		if _, ok := coerceEd25519(entry); ok {
			t.Errorf("%s: read as a key", name)
		}
	}
}
