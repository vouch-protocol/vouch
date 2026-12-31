package signer

import (
	"crypto/ed25519"
	"crypto/mlkem"
	"testing"

	"github.com/cloudflare/circl/sign"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// TestSigner wraps a Signer and exposes public keys for test verification.
type TestSigner struct {
	*Signer
}

// NewTestSigner creates a Signer and returns it wrapped for testing.
func NewTestSigner(cfg Config) (*TestSigner, error) {
	s, err := New(cfg)
	if err != nil {
		return nil, err
	}
	return &TestSigner{Signer: s}, nil
}

// Ed25519Public returns the classical public key for test verification.
func (ts *TestSigner) Ed25519Public() ed25519.PublicKey {
	return ts.Signer.ed25519Public
}

// TokenMLDSA65Public returns the post-quantum public key for test verification.
func (ts *TestSigner) TokenMLDSA65Public() *mldsa65.PublicKey {
	return ts.Signer.tokenPublic
}

// GenerateTestKEMKeyPair is a test-accessible wrapper for GenerateKEMKeyPair.
func GenerateTestKEMKeyPair() (*mlkem.DecapsulationKey768, string, error) {
	return GenerateKEMKeyPair()
}

// ShownResource is shownResource, for the shared vector's test.
var ShownResource = shownResource

// MLDSATestKey is a fresh ML-DSA-44 private key for a test signer.
func MLDSATestKey(t testing.TB) sign.PrivateKey { return testMLDSAKey(t) }

// CheckWithLastCheck is Check with the last check a governor gives the guard
// (InputLevels, TaskGrantGuard): it sees the would-be yes and may refuse.
func CheckWithLastCheck(g *Guard, credential any, call GuardCall, last func(GuardDecision) *GuardDecision) GuardDecision {
	call.then = last
	return g.Check(credential, call)
}

// GuardDenyLines points the guard's default log at write, and gives back the
// function that says every count not said yet.
func GuardDenyLines(g *Guard, write func(string)) (flush func()) {
	g.denyLines.write = write
	return g.denyLines.flush
}

// RealPQDefaults is realPQDefaults for the tests in package signer_test.
var RealPQDefaults = realPQDefaults
