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
	"encoding/binary"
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

// Exact raw key sizes per algorithm.
const (
	mldsa44PublicKeySize = 1312
)

// multikeyEncode writes a raw public key as a Multikey through the core.
func multikeyEncode(algorithm string, rawKey []byte) (string, error) {
	answer, err := proofRules("multikeyEncode", map[string]any{
		"algorithm": algorithm, "publicKey": b64std(rawKey),
	}, nil)
	if err != nil {
		return "", err
	}
	mk, _ := answer["multikey"].(string)
	return mk, nil
}

// EncodeEd25519Public encodes a 32-byte Ed25519 public key as a Multikey
// string (z-prefixed base58btc).
func EncodeEd25519Public(rawKey []byte) (string, error) {
	return multikeyEncode("Ed25519", rawKey)
}

// EncodeMLDSA44Public encodes a 1312-byte ML-DSA-44 public key as a Multikey
// string. Used in the hybrid post-quantum profile (Specification §13.2).
func EncodeMLDSA44Public(rawKey []byte) (string, error) {
	return multikeyEncode("ML-DSA-44", rawKey)
}

// EncodeSLHDSA128Public encodes a 32-byte SLH-DSA-SHA2-128s public key as a
// Multikey string: "u" plus base64url without padding, as the W3C
// Quantum-Resistant Cryptosuites draft writes it.
func EncodeSLHDSA128Public(rawKey []byte) (string, error) {
	return multikeyEncode(AlgorithmSLHDSA128, rawKey)
}

// MultikeyDecode decodes a public-key Multikey string into the algorithm name
// and the raw key bytes, with the core's rules (vouch_proof_rules
// "multikeyDecode"): only public-key codecs decode (a private-key codec is
// refused), the key length must be exact for its algorithm (Ed25519 32 bytes,
// ML-DSA-44 1312 bytes, SLH-DSA-SHA2-128s 32 bytes), and an Ed25519 key must
// be a canonical point that is not of small order. An SLH-DSA-SHA2-128s key
// is base64url ("u"); the other two are base58btc ("z").
func MultikeyDecode(multikey string) (algorithm string, rawKey []byte, err error) {
	answer, err := proofRules("multikeyDecode", map[string]any{"multikey": multikey}, nil)
	if err != nil {
		return "", nil, err
	}
	algorithm, _ = answer["algorithm"].(string)
	rawKey, err = bytesField(answer, "publicKey")
	if err != nil {
		return "", nil, err
	}
	return algorithm, rawKey, nil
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
// base58btc, through the core (vouch_proof_rules base58Encode / base58Decode)
// ---------------------------------------------------------------------------

// MaxBase58Len is the longest base58 input decoded, the Rust core's
// MAX_BASE58_LEN. Decoding cost grows with the square of the length, so a
// longer string is refused before any work is done.
const MaxBase58Len = 8192

// b58Encode writes bytes as base58btc (no multibase prefix).
func b58Encode(data []byte) string {
	answer, err := proofRules("base58Encode", map[string]any{"bytes": b64std(data)}, nil)
	if err != nil {
		return ""
	}
	text, _ := answer["text"].(string)
	return text
}

// b58Decode reads base58btc text (no multibase prefix), with the reference's
// refusals (too long, a character outside the alphabet).
func b58Decode(s string) ([]byte, error) {
	answer, err := proofRules("base58Decode", map[string]any{"text": s}, nil)
	if err != nil {
		return nil, err
	}
	return bytesField(answer, "bytes")
}
