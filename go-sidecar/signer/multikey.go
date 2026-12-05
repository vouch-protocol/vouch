// Multikey encoding for verification methods.
//
// Mirrors vouch/multikey.py and typescript/src/multikey.ts. Per
// Controlled Identifiers specification, public keys in DID Documents are
// encoded as a Multikey:
//
//	publicKeyMultibase = base58btc( multicodec_prefix || raw_public_key_bytes )
//
// The leading 'z' character indicates base58btc encoding. Cross-implementation
// interop with the Python and TypeScript modules is REQUIRED.
//
// Supported algorithms (Specification §13.5), with their multicodec codes
// from the multicodec table:
//
//	Ed25519            ed25519-pub           0xed    (32-byte key)
//	ML-DSA-44          mldsa-44-pub          0x1210  (1312-byte key)
//	SLH-DSA-SHA2-128s  slhdsa-sha2-128s-pub  0x1220  (32-byte key)
//
// An SLH-DSA-SHA2-128s key is written the way the W3C Quantum-Resistant
// Cryptosuites draft writes it: base64url without padding, with a leading
// 'u'. Each algorithm has one spelling: an Ed25519 or ML-DSA-44 key under
// 'u', or an SLH-DSA key under 'z', is refused.
//
// Only public-key codes decode as keys. The private-key codes (ed25519-priv
// 0x1300, mldsa-44-priv 0x1317, slhdsa-sha2-128s-priv 0x131d) are recognised
// only so they can be refused.

package signer

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
)

// Multicodec codes.
const (
	MulticodecEd25519Pub  = 0xed
	MulticodecEd25519Priv = 0x1300
	MulticodecMLDSA44Pub  = 0x1210
	MulticodecMLDSA44Priv = 0x1317

	MulticodecSLHDSA128Pub  = 0x1220
	MulticodecSLHDSA128Priv = 0x131d
)

// AlgorithmSLHDSA128 is the algorithm name of an SLH-DSA-SHA2-128s key, as
// MultikeyDecode reports it.
const AlgorithmSLHDSA128 = "SLH-DSA-SHA2-128s"

// Multicodec prefixes: the unsigned-varint encoding of each code.
var (
	Ed25519PubPrefix  = binary.AppendUvarint(nil, MulticodecEd25519Pub)
	Ed25519PrivPrefix = binary.AppendUvarint(nil, MulticodecEd25519Priv)
	MLDSA44PubPrefix  = binary.AppendUvarint(nil, MulticodecMLDSA44Pub)
	MLDSA44PrivPrefix = binary.AppendUvarint(nil, MulticodecMLDSA44Priv)

	SLHDSA128PubPrefix  = binary.AppendUvarint(nil, MulticodecSLHDSA128Pub)
	SLHDSA128PrivPrefix = binary.AppendUvarint(nil, MulticodecSLHDSA128Priv)
)

const b58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

// Exact raw key sizes per algorithm.
const (
	ed25519PublicKeySize = 32
	mldsa44PublicKeySize = 1312
)

// EncodeEd25519Public encodes a 32-byte Ed25519 public key as a Multikey
// string (z-prefixed base58btc).
func EncodeEd25519Public(rawKey []byte) (string, error) {
	if len(rawKey) != 32 {
		return "", fmt.Errorf("Ed25519 public key must be 32 bytes, got %d", len(rawKey))
	}
	buf := append([]byte{}, Ed25519PubPrefix...)
	buf = append(buf, rawKey...)
	return "z" + b58Encode(buf), nil
}

// EncodeMLDSA44Public encodes a 1312-byte ML-DSA-44 public key as a Multikey
// string. Used in the hybrid post-quantum profile (Specification §13.2).
func EncodeMLDSA44Public(rawKey []byte) (string, error) {
	if len(rawKey) != 1312 {
		return "", fmt.Errorf("ML-DSA-44 public key must be 1312 bytes, got %d", len(rawKey))
	}
	buf := append([]byte{}, MLDSA44PubPrefix...)
	buf = append(buf, rawKey...)
	return "z" + b58Encode(buf), nil
}

// EncodeSLHDSA128Public encodes a 32-byte SLH-DSA-SHA2-128s public key as a
// Multikey string: "u" plus base64url without padding, as the W3C
// Quantum-Resistant Cryptosuites draft writes it.
func EncodeSLHDSA128Public(rawKey []byte) (string, error) {
	if len(rawKey) != SLHDSA128PublicKeySize {
		return "", fmt.Errorf("SLH-DSA-SHA2-128s public key must be 32 bytes, got %d", len(rawKey))
	}
	buf := append([]byte{}, SLHDSA128PubPrefix...)
	buf = append(buf, rawKey...)
	return "u" + base64.RawURLEncoding.EncodeToString(buf), nil
}

// decodeSLHDSA128Multikey reads the key in a u-prefixed (base64url) Multikey
// body. Only an SLH-DSA-SHA2-128s public key has this spelling.
func decodeSLHDSA128Multikey(body string) (string, []byte, error) {
	notOne := errors.New("a base64url Multikey must be an SLH-DSA-SHA2-128s public key")
	if len(body) != base64.RawURLEncoding.EncodedLen(len(SLHDSA128PubPrefix)+SLHDSA128PublicKeySize) {
		return "", nil, notOne
	}
	decoded, err := decodeBase64URLStrict(body)
	if err != nil {
		return "", nil, errors.New("Multikey is not canonical base64url")
	}
	switch {
	case bytes.HasPrefix(decoded, SLHDSA128PrivPrefix):
		return "", nil, errors.New("Multikey carries a private-key codec, not a public key")
	case bytes.HasPrefix(decoded, SLHDSA128PubPrefix):
		return AlgorithmSLHDSA128, decoded[len(SLHDSA128PubPrefix):], nil
	}
	return "", nil, notOne
}

// MultikeyDecode decodes a public-key Multikey string into the algorithm name
// and the raw key bytes. Only public-key codecs decode (a private-key codec is
// refused), the key length must be exact for its algorithm (Ed25519 32 bytes,
// ML-DSA-44 1312 bytes, SLH-DSA-SHA2-128s 32 bytes), and an Ed25519 key must
// be a canonical point that is not of small order (CheckEd25519PublicKey). An
// SLH-DSA-SHA2-128s key is base64url ("u"); the other two are base58btc
// ("z").
func MultikeyDecode(multikey string) (algorithm string, rawKey []byte, err error) {
	if len(multikey) > 0 && multikey[0] == 'u' {
		return decodeSLHDSA128Multikey(multikey[1:])
	}
	if len(multikey) == 0 || multikey[0] != 'z' {
		return "", nil, errors.New("Multikey must use base58btc encoding (z-prefix), or base64url (u-prefix) for SLH-DSA")
	}
	decoded, err := b58Decode(multikey[1:])
	if err != nil {
		return "", nil, err
	}
	switch {
	case bytes.HasPrefix(decoded, Ed25519PubPrefix):
		body := decoded[len(Ed25519PubPrefix):]
		if len(body) != ed25519PublicKeySize {
			return "", nil, fmt.Errorf("Ed25519 Multikey must carry 32 bytes, got %d", len(body))
		}
		if err := CheckEd25519PublicKey(body); err != nil {
			return "", nil, fmt.Errorf("Ed25519 Multikey: %w", err)
		}
		return "Ed25519", body, nil
	case bytes.HasPrefix(decoded, MLDSA44PubPrefix):
		body := decoded[len(MLDSA44PubPrefix):]
		if len(body) != mldsa44PublicKeySize {
			return "", nil, fmt.Errorf("ML-DSA-44 Multikey must carry 1312 bytes, got %d", len(body))
		}
		return "ML-DSA-44", body, nil
	case bytes.HasPrefix(decoded, Ed25519PrivPrefix), bytes.HasPrefix(decoded, MLDSA44PrivPrefix),
		bytes.HasPrefix(decoded, SLHDSA128PrivPrefix):
		return "", nil, errors.New("Multikey carries a private-key codec, not a public key")
	case bytes.HasPrefix(decoded, SLHDSA128PubPrefix):
		return "", nil, errors.New("an SLH-DSA-SHA2-128s Multikey is base64url (u-prefix)")
	}
	if len(decoded) < 2 {
		return "", nil, errors.New("Multikey too short")
	}
	return "", nil, fmt.Errorf("unknown multicodec prefix: %02x%02x", decoded[0], decoded[1])
}

// retiredMLDSA44PubPrefix is the ML-DSA-44 public-key code (0x1207, as a
// varint) this package wrote before it moved to the registered mldsa-44-pub
// code. It is never decoded as a key.
var retiredMLDSA44PubPrefix = binary.AppendUvarint(nil, 0x1207)

// CurrentMLDSA44Multikey returns a saved ML-DSA-44 public key written under
// the current multicodec. Identity files saved before the move to the
// registered code hold the key under the retired code; only identity-file
// readers call this (the row was already checked and opened under the text it
// was saved with), matching the Python reference's reader. A key written under
// the retired code is refused everywhere else. Any other input is returned
// unchanged.
func CurrentMLDSA44Multikey(publicKey string) string {
	if len(publicKey) == 0 || publicKey[0] != 'z' {
		return publicKey
	}
	raw, err := b58Decode(publicKey[1:])
	if err != nil || !bytes.HasPrefix(raw, retiredMLDSA44PubPrefix) ||
		len(raw) != len(retiredMLDSA44PubPrefix)+mldsa44PublicKeySize {
		return publicKey
	}
	current, err := EncodeMLDSA44Public(raw[len(retiredMLDSA44PubPrefix):])
	if err != nil {
		return publicKey
	}
	return current
}

// MultikeyAlgorithm returns the algorithm name encoded in a Multikey
// without exposing raw key bytes.
func MultikeyAlgorithm(multikey string) (string, error) {
	alg, _, err := MultikeyDecode(multikey)
	return alg, err
}

// ---------------------------------------------------------------------------
// base58btc primitive (vendored to avoid dependencies)
// ---------------------------------------------------------------------------

func b58Encode(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	nZero := 0
	for _, b := range data {
		if b == 0 {
			nZero++
		} else {
			break
		}
	}
	num := new(big.Int).SetBytes(data)
	div := big.NewInt(58)
	mod := new(big.Int)
	encoded := make([]byte, 0, len(data)*2)
	for num.Sign() > 0 {
		num.DivMod(num, div, mod)
		encoded = append(encoded, b58Alphabet[mod.Int64()])
	}
	// Reverse and prepend leading zeros.
	for i, j := 0, len(encoded)-1; i < j; i, j = i+1, j-1 {
		encoded[i], encoded[j] = encoded[j], encoded[i]
	}
	prefix := make([]byte, nZero)
	for i := range prefix {
		prefix[i] = '1'
	}
	return string(append(prefix, encoded...))
}

// MaxBase58Len is the longest base58 input decoded, matching the Rust core's
// MAX_BASE58_LEN. Decoding cost grows with the square of the length, so a
// longer string is refused before any work is done.
const MaxBase58Len = 8192

// b58Index maps an ASCII byte to its base58 digit, or -1.
var b58Index = func() [256]int8 {
	var t [256]int8
	for i := range t {
		t[i] = -1
	}
	for i := 0; i < len(b58Alphabet); i++ {
		t[b58Alphabet[i]] = int8(i)
	}
	return t
}()

func b58Decode(s string) ([]byte, error) {
	if len(s) > MaxBase58Len {
		return nil, fmt.Errorf("base58 input too long: %d > %d", len(s), MaxBase58Len)
	}
	if len(s) == 0 {
		return []byte{}, nil
	}
	nZero := 0
	for nZero < len(s) && s[nZero] == '1' {
		nZero++
	}
	num := big.NewInt(0)
	base := big.NewInt(58)
	digit := new(big.Int)
	for i := 0; i < len(s); i++ {
		idx := b58Index[s[i]]
		if idx < 0 {
			return nil, fmt.Errorf("invalid base58 character at offset %d", i)
		}
		num.Mul(num, base)
		num.Add(num, digit.SetInt64(int64(idx)))
	}
	body := num.Bytes()
	out := make([]byte, nZero+len(body))
	copy(out[nZero:], body)
	return out, nil
}
