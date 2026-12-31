package spiffe_test

import (
	"testing"

	"github.com/cloudflare/circl/sign"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// mldsaTestKey is a fresh ML-DSA-44 private key for a test signer. A signer
// never makes one up for itself.
func mldsaTestKey(t testing.TB) sign.PrivateKey {
	t.Helper()
	_, private, err := signer.GenerateMLDSAKey(signer.AlgorithmMLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	return private
}
