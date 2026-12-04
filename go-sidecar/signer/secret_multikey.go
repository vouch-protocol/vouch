package signer

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
)

// mldsa44SecretKeySize is the size of an ML-DSA-44 secret key in its packed
// form (FIPS 204), the form a key file carries.
const mldsa44SecretKeySize = 2560

// EncodeSecretMultikey encodes a private key as a secretKeyMultibase value:
// the ed25519-priv (0x1300) or mldsa-44-priv (0x1317) multicodec, then the
// key, in z-prefixed base58btc. An Ed25519 key is its 32-byte seed; an
// ML-DSA-44 key is its 2560-byte packed secret key. An SLH-DSA-SHA2-128s key
// (64 bytes, slhdsa-sha2-128s-priv 0x131d) is written in u-prefixed
// base64url, as the W3C Quantum-Resistant Cryptosuites draft writes it.
func EncodeSecretMultikey(algorithm string, rawKey []byte) (string, error) {
	var prefix []byte
	switch {
	case algorithm == AlgorithmSLHDSA128 && len(rawKey) == SLHDSA128SecretKeySize:
		buf := append(append([]byte{}, SLHDSA128PrivPrefix...), rawKey...)
		defer clear(buf)
		return "u" + base64.RawURLEncoding.EncodeToString(buf), nil
	case algorithm == "Ed25519" && len(rawKey) == 32:
		prefix = Ed25519PrivPrefix
	case algorithm == "ML-DSA-44" && len(rawKey) == mldsa44SecretKeySize:
		prefix = MLDSA44PrivPrefix
	default:
		return "", fmt.Errorf("cannot encode a %d-byte %s secret key", len(rawKey), algorithm)
	}
	return "z" + b58Encode(append(append([]byte{}, prefix...), rawKey...)), nil
}

// decodeSLHDSA128Secret reads the SLH-DSA-SHA2-128s secret key in a
// u-prefixed (base64url) secretKeyMultibase body: the only secret key with
// this spelling.
func decodeSLHDSA128Secret(body string) (string, []byte, error) {
	if len(body) > 4*SLHDSA128SecretKeySize {
		return "", nil, errors.New("secretKeyMultibase is too long")
	}
	if len(body) < 3 {
		return "", nil, errors.New("secretKeyMultibase is not base64url")
	}
	decoded, err := decodeBase64URLStrict(body)
	if err != nil {
		// A character outside the alphabet, or a spelling a strict decoder
		// would not write.
		if _, lax := base64.RawURLEncoding.DecodeString(body); lax != nil {
			return "", nil, errors.New("secretKeyMultibase is not base64url")
		}
		return "", nil, errors.New("secretKeyMultibase is not canonical base64url")
	}
	switch {
	case bytes.HasPrefix(decoded, SLHDSA128PubPrefix):
		return "", nil, errors.New("secretKeyMultibase carries a public key, not a secret key")
	case !bytes.HasPrefix(decoded, SLHDSA128PrivPrefix):
		return "", nil, errors.New("secretKeyMultibase carries an unknown key type")
	}
	secret := decoded[len(SLHDSA128PrivPrefix):]
	if len(secret) != SLHDSA128SecretKeySize {
		return "", nil, fmt.Errorf("an %s secret key is %d bytes, this one is %d", AlgorithmSLHDSA128, SLHDSA128SecretKeySize, len(secret))
	}
	return AlgorithmSLHDSA128, secret, nil
}

// DecodeSecretMultikey reads a secretKeyMultibase value. It returns the
// algorithm ("Ed25519", "ML-DSA-44" or "SLH-DSA-SHA2-128s") and the raw key,
// and refuses a public key, an unknown codec, and a key of the wrong size.
func DecodeSecretMultikey(value string) (algorithm string, rawKey []byte, err error) {
	if len(value) > 0 && value[0] == 'u' {
		return decodeSLHDSA128Secret(value[1:])
	}
	if len(value) == 0 || value[0] != 'z' {
		return "", nil, errors.New("secretKeyMultibase must use base58btc encoding (z-prefix), or base64url (u-prefix) for an SLH-DSA key")
	}
	decoded, err := b58Decode(value[1:])
	if err != nil {
		return "", nil, errors.New("secretKeyMultibase is not base58btc")
	}
	switch {
	case bytes.HasPrefix(decoded, Ed25519PrivPrefix):
		body := decoded[len(Ed25519PrivPrefix):]
		if len(body) != 32 {
			return "", nil, fmt.Errorf("an Ed25519 secret key is 32 bytes, this one is %d", len(body))
		}
		return "Ed25519", body, nil
	case bytes.HasPrefix(decoded, MLDSA44PrivPrefix):
		body := decoded[len(MLDSA44PrivPrefix):]
		if len(body) != mldsa44SecretKeySize {
			return "", nil, fmt.Errorf("an ML-DSA-44 secret key is %d bytes, this one is %d", mldsa44SecretKeySize, len(body))
		}
		return "ML-DSA-44", body, nil
	case bytes.HasPrefix(decoded, Ed25519PubPrefix), bytes.HasPrefix(decoded, MLDSA44PubPrefix):
		return "", nil, errors.New("secretKeyMultibase carries a public key, not a secret key")
	case bytes.HasPrefix(decoded, SLHDSA128PrivPrefix):
		return "", nil, errors.New("an SLH-DSA secretKeyMultibase is base64url (u-prefix)")
	}
	return "", nil, errors.New("secretKeyMultibase carries an unknown key type")
}
