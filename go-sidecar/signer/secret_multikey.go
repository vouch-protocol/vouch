package signer

import (
	"encoding/base64"
	"errors"
)

// EncodeSecretMultikey encodes a private key as a secretKeyMultibase value:
// the multicodec code, then the key. An Ed25519 key (ed25519-priv 0x1300) is
// its 32-byte seed, in z-prefixed base58btc. An ML-DSA key is its packed
// secret key (mldsa-44/65/87-priv 0x1317/0x1318/0x1319; algorithm
// "ML-DSA-44", "ML-DSA-65" or "ML-DSA-87") and an SLH-DSA-SHA2-128s key is 64
// bytes (slhdsa-sha2-128s-priv 0x131d), both in u-prefixed base64url, as the
// W3C Quantum-Resistant Cryptosuites draft writes them. The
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
// algorithm ("Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87" or
// "SLH-DSA-SHA2-128s") and the raw key,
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
