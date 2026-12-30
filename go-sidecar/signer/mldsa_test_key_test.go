package signer

import (
	"testing"

	"github.com/cloudflare/circl/sign"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/pqdefault"
)

// testMLDSAKey is a fresh ML-DSA-44 private key for a test signer. A signer
// never makes one up for itself.
func testMLDSAKey(t testing.TB) sign.PrivateKey {
	t.Helper()
	_, private, err := GenerateMLDSAKey(AlgorithmMLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	return private
}

// realPQDefaults runs the rest of a test with the real post-quantum defaults
// (TestMain turns them off for the older tests).
func realPQDefaults(t testing.TB) {
	t.Helper()
	before := pqdefault.Classical
	pqdefault.Classical = false
	t.Cleanup(func() { pqdefault.Classical = before })
}
