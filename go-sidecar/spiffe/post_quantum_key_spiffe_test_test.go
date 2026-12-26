package spiffe_test

import (
	"crypto/rand"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
)

// testMLDSA44 is a post-quantum key for a signer a test makes: New makes none.
func testMLDSA44() *mldsa44.PrivateKey {
	_, key, err := mldsa44.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return key
}
