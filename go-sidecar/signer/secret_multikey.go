package signer

import (
	"encoding/base64"
	"errors"
)

// mldsa44SecretKeySize is the size of an ML-DSA-44 secret key in its packed
// form (FIPS 204), the form a key file carries.
const mldsa44SecretKeySize = 2560

// EncodeSecretMultikey encodes a private key as a secretKeyMultibase value:
// the ed25519-priv (0x1300) or mldsa-44-priv (0x1317) multicodec, then the
// key, in z-prefixed base58btc. An Ed25519 key is its 32-byte seed; an
// ML-DSA-44 key is its 2560-byte packed secret key. An SLH-DSA-SHA2-128s key
// (64 bytes, slhdsa-sha2-128s-priv 0x131d) is written in u-prefixed
// base64url, as the W3C Quantum-Resistant Cryptosuites draft writes it. The
// rule is the core's (proof rules "secretMultikeyEncode"); the key goes in
// as a secret and the request is wiped after the call.
func EncodeSecretMultikey(algorithm string, rawKey []byte) (string, error) {
	answer, err := proofRules("secretMultikeyEncode",
		map[string]any{"algorithm": algorithm},
		map[string][]byte{"secretKey": rawKey})
	if err != nil {
		return "", err
	}
	text, _ := answer["secretKeyMultibase"].(string)
	if text == "" {
		return "", errors.New("the core gave no secretKeyMultibase")
	}
	return text, nil
}

// DecodeSecretMultikey reads a secretKeyMultibase value. It returns the
// algorithm ("Ed25519", "ML-DSA-44" or "SLH-DSA-SHA2-128s") and the raw key,
// and refuses a public key, an unknown codec, and a key of the wrong size,
// with the reference's texts (proof rules "secretMultikeyDecode").
func DecodeSecretMultikey(value string) (algorithm string, rawKey []byte, err error) {
	answer, err := proofRules("secretMultikeyDecode",
		map[string]any{"secretKeyMultibase": value}, nil)
	if err != nil {
		return "", nil, err
	}
	algorithm, _ = answer["algorithm"].(string)
	encoded, _ := answer["secretKey"].(string)
	rawKey, err = base64.StdEncoding.DecodeString(encoded)
	if err != nil || algorithm == "" {
		return "", nil, errors.New("the core gave no secret key")
	}
	return algorithm, rawKey, nil
}
