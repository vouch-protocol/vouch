package signer

import "github.com/cloudflare/circl/sign/mldsa/mldsa44"

// verifyAnyDidKey is Verify for tests about other rules: the caller vouches
// for the did:key issuer (the pin rule has its own tests).
func verifyAnyDidKey(credential map[string]any, publicKey []byte, skew int64, ml ...*mldsa44.PublicKey) (bool, *CredentialPassport, error) {
	cfg := verifyConfig{publicKey: publicKey, skew: skew, noDidKeyPin: true}
	WithMLDSA44PublicKey(optionalMLDSA44(ml))(&cfg)
	ok, passport, _, err := verifyCredentialCfg(credential, cfg)
	return ok, passport, err
}

// verifyCredentialAnyDidKey is VerifyCredential for the same tests.
func verifyCredentialAnyDidKey(credential map[string]any, publicKey []byte, nowISO string, skew int64) (bool, *CredentialPassport, error) {
	if nowISO == "" {
		return VerifyCredential(credential, publicKey, nowISO, skew)
	}
	cfg := verifyConfig{publicKey: publicKey, now: nowISO, skew: skew, noDidKeyPin: true}
	ok, passport, _, err := verifyCredentialCfg(credential, cfg)
	return ok, passport, err
}

// namedRoots names roots as trusted roots, or names none at all when the
// list is empty (an explicitly empty list trusts no starting point).
func namedRoots(roots []string) VerifyOption {
	if len(roots) == 0 {
		return func(*verifyConfig) {}
	}
	return WithTrustedRoots(roots...)
}
