package signer

import (
	"bytes"
	"errors"
	"fmt"
)

// mldsa44SecretKeySize is the size of an ML-DSA-44 secret key in its packed
// form (FIPS 204), the form a key file carries.
const mldsa44SecretKeySize = 2560

// EncodeSecretMultikey encodes a private key as a secretKeyMultibase value:
// the ed25519-priv (0x1300) or mldsa-44-priv (0x1317) multicodec, then the
// key, in z-prefixed base58btc. An Ed25519 key is its 32-byte seed; an
// ML-DSA-44 key is its 2560-byte packed secret key.
func EncodeSecretMultikey(algorithm string, rawKey []byte) (string, error) {
	var prefix []byte
	switch {
	case algorithm == "Ed25519" && len(rawKey) == 32:
		prefix = Ed25519PrivPrefix
	case algorithm == "ML-DSA-44" && len(rawKey) == mldsa44SecretKeySize:
		prefix = MLDSA44PrivPrefix
	default:
		return "", fmt.Errorf("cannot encode a %d-byte %s secret key", len(rawKey), algorithm)
	}
	return "z" + b58Encode(append(append([]byte{}, prefix...), rawKey...)), nil
}

// DecodeSecretMultikey reads a secretKeyMultibase value. It returns the
// algorithm ("Ed25519" or "ML-DSA-44") and the raw key, and refuses a public
// key, an unknown codec, and a key of the wrong size.
func DecodeSecretMultikey(value string) (algorithm string, rawKey []byte, err error) {
	if len(value) == 0 || value[0] != 'z' {
		return "", nil, errors.New("secretKeyMultibase must use base58btc encoding (z-prefix)")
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
	}
	return "", nil, errors.New("secretKeyMultibase carries an unknown key type")
}
