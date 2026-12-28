package signer

// ML-DSA keys of every level (FIPS 204).
//
// One identity holds one ML-DSA key, in the #key-2 slot, at one of three
// levels: ML-DSA-44 (the default), ML-DSA-65 or ML-DSA-87. A key is a CIRCL
// sign.PrivateKey or sign.PublicKey (*mldsa44, *mldsa65 or *mldsa87), so its
// level travels with it. The proof it signs uses that level's cryptosuite:
// mldsa44-jcs-2024, mldsa65-jcs-2024 or mldsa87-jcs-2024. A proof is checked
// only with a key of its own level.
//
// ML-DSA-87 is built and tested but switched off: the W3C draft does not
// define mldsa87-jcs-2024 yet, so the core refuses to sign or check it with
// ReasonSuiteNotDefined.

import (
	"errors"

	"github.com/cloudflare/circl/sign"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

// The ML-DSA levels, by their FIPS 204 names.
const (
	AlgorithmMLDSA44 = "ML-DSA-44"
	AlgorithmMLDSA65 = "ML-DSA-65"
	AlgorithmMLDSA87 = "ML-DSA-87"
)

// The ML-DSA cryptosuites at the levels above 44 (CryptosuiteMLDSA44Jcs2024
// is the default level's).
const (
	// CryptosuiteMLDSA65Jcs2024 is ML-DSA-65 over JCS, with SHA-384, as the
	// W3C Quantum-Resistant Cryptosuites draft defines it.
	CryptosuiteMLDSA65Jcs2024 = "mldsa65-jcs-2024"

	// CryptosuiteMLDSA87Jcs2024 is ML-DSA-87 over JCS, with SHA-512. The W3C
	// draft does not define it yet, so it is refused with
	// ReasonSuiteNotDefined.
	CryptosuiteMLDSA87Jcs2024 = "mldsa87-jcs-2024"

	// ReasonSuiteNotDefined is why mldsa87-jcs-2024 is refused, when signing,
	// when verifying and when it is named as a required suite.
	ReasonSuiteNotDefined = "a proof uses mldsa87-jcs-2024, which the W3C draft does not define yet"
)

// mldsaSchemes are the ML-DSA levels, lowest first.
var mldsaSchemes = []sign.Scheme{mldsa44.Scheme(), mldsa65.Scheme(), mldsa87.Scheme()}

// errNotMLDSAPublic is the core's words for a public key of no ML-DSA level.
var errNotMLDSAPublic = errors.New("the ML-DSA public key given is not an ML-DSA-44, ML-DSA-65 or ML-DSA-87 key")

// errNotMLDSASecret is the same for a secret key.
var errNotMLDSASecret = errors.New("the ML-DSA secret key is not an ML-DSA-44, ML-DSA-65 or ML-DSA-87 key")

// GenerateMLDSAKey makes an ML-DSA key pair of a level: AlgorithmMLDSA44
// (also for ""), AlgorithmMLDSA65 or AlgorithmMLDSA87.
func GenerateMLDSAKey(level string) (sign.PublicKey, sign.PrivateKey, error) {
	if level == "" {
		level = AlgorithmMLDSA44
	}
	for _, scheme := range mldsaSchemes {
		if scheme.Name() == level {
			return scheme.GenerateKey()
		}
	}
	return nil, nil, errors.New(`the ML-DSA level is "ML-DSA-44", "ML-DSA-65" or "ML-DSA-87"`)
}

// ParseMLDSAPublicKey reads a raw ML-DSA public key. Its length says its
// level (1312, 1952 or 2592 bytes).
func ParseMLDSAPublicKey(raw []byte) (sign.PublicKey, error) {
	for _, scheme := range mldsaSchemes {
		if len(raw) == scheme.PublicKeySize() {
			return scheme.UnmarshalBinaryPublicKey(raw)
		}
	}
	return nil, errNotMLDSAPublic
}

// ParseMLDSAPrivateKey reads a raw ML-DSA secret key (the packed FIPS 204
// form). Its length says its level (2560, 4032 or 4896 bytes).
func ParseMLDSAPrivateKey(raw []byte) (sign.PrivateKey, error) {
	for _, scheme := range mldsaSchemes {
		if len(raw) == scheme.PrivateKeySize() {
			return scheme.UnmarshalBinaryPrivateKey(raw)
		}
	}
	return nil, errNotMLDSASecret
}

// MLDSACryptosuite is the cryptosuite an ML-DSA key of this level signs:
// mldsa44-jcs-2024, mldsa65-jcs-2024 or mldsa87-jcs-2024. "" for another
// name.
func MLDSACryptosuite(level string) string {
	switch level {
	case AlgorithmMLDSA44:
		return CryptosuiteMLDSA44Jcs2024
	case AlgorithmMLDSA65:
		return CryptosuiteMLDSA65Jcs2024
	case AlgorithmMLDSA87:
		return CryptosuiteMLDSA87Jcs2024
	}
	return ""
}

// isMLDSALevel reports whether name is one of the three ML-DSA levels.
func isMLDSALevel(name string) bool {
	return name == AlgorithmMLDSA44 || name == AlgorithmMLDSA65 || name == AlgorithmMLDSA87
}

// isMLDSASuite reports whether suite is an ML-DSA cryptosuite of any level
// (the pre-alignment mldsa44-jcs-2026 too).
func isMLDSASuite(suite string) bool {
	switch suite {
	case CryptosuiteMLDSA44Jcs2024, CryptosuiteMLDSA44JcsLegacy, CryptosuiteMLDSA65Jcs2024, CryptosuiteMLDSA87Jcs2024:
		return true
	}
	return false
}

// mldsaLevel is the level of an ML-DSA key ("" for nil or another scheme).
func mldsaLevel(key interface{ Scheme() sign.Scheme }) string {
	if isNilValue(key) {
		return ""
	}
	if name := key.Scheme().Name(); isMLDSALevel(name) {
		return name
	}
	return ""
}

// mldsaPublicBytes is the raw form of an ML-DSA public key, nil for a nil
// key (a typed nil too) or a key of another scheme.
func mldsaPublicBytes(key sign.PublicKey) []byte {
	if mldsaLevel(key) == "" {
		return nil
	}
	raw, err := key.MarshalBinary()
	if err != nil {
		return nil
	}
	return raw
}

// mldsaPublicOf is the public key of an ML-DSA private key (nil for nil).
func mldsaPublicOf(key sign.PrivateKey) sign.PublicKey {
	if mldsaLevel(key) == "" {
		return nil
	}
	public, _ := key.Public().(sign.PublicKey)
	return public
}
