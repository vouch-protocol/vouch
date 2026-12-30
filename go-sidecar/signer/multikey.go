// Multikey encoding for verification methods.
//
// Mirrors vouch/multikey.py and typescript/src/multikey.ts. Per
// Controlled Identifiers specification, public keys in DID Documents are
// encoded as a Multikey: a multibase prefix, then the multicodec code and
// the raw public key. Cross-implementation interop with the Python and
// TypeScript modules is REQUIRED.
//
// Supported algorithms (Specification §13.5), with their multicodec codes
// from the multicodec table:
//
//	Ed25519            ed25519-pub           0xed    (32-byte key)
//	ML-DSA-44          mldsa-44-pub          0x1210  (1312-byte key)
//	ML-DSA-65          mldsa-65-pub          0x1211  (1952-byte key)
//	ML-DSA-87          mldsa-87-pub          0x1212  (2592-byte key)
//	SLH-DSA-SHA2-128s  slhdsa-sha2-128s-pub  0x1220  (32-byte key)
//
// An Ed25519 key is base58btc, with a leading 'z'. The post-quantum keys
// (ML-DSA at every level, SLH-DSA) are written the way the W3C
// Quantum-Resistant Cryptosuites draft writes them: base64url without
// padding, with a leading 'u'. Each algorithm has one spelling: an Ed25519
// key under 'u' is refused, and a post-quantum key under 'z' is refused with
// ReasonPQKeyNotBase64URL.
//
// Only public-key codes decode as keys. The private-key codes (ed25519-priv
// 0x1300, mldsa-44/65/87-priv 0x1317/0x1318/0x1319, slhdsa-sha2-128s-priv
// 0x131d) are recognised only so they can be refused.

package signer

import (
	"encoding/binary"
)

// Multicodec codes.
const (
	MulticodecEd25519Pub  = 0xed
	MulticodecEd25519Priv = 0x1300
	MulticodecMLDSA44Pub  = 0x1210
	MulticodecMLDSA44Priv = 0x1317
	MulticodecMLDSA65Pub  = 0x1211
	MulticodecMLDSA65Priv = 0x1318
	MulticodecMLDSA87Pub  = 0x1212
	MulticodecMLDSA87Priv = 0x1319

	MulticodecSLHDSA128Pub  = 0x1220
	MulticodecSLHDSA128Priv = 0x131d
)

// AlgorithmSLHDSA128 is the algorithm name of an SLH-DSA-SHA2-128s key, as
// MultikeyDecode reports it.
const AlgorithmSLHDSA128 = "SLH-DSA-SHA2-128s"

// ReasonPQKeyNotBase64URL is the refusal of an ML-DSA or SLH-DSA key written
// in base58btc ("z"): they are written in base64url ("u"), as the W3C draft
// writes them, with no fallback.
const ReasonPQKeyNotBase64URL = "ML-DSA and SLH-DSA keys are now written in base64url (u), as in the W3C draft"

// Multicodec prefixes: the unsigned-varint encoding of each code.
var (
	Ed25519PubPrefix  = binary.AppendUvarint(nil, MulticodecEd25519Pub)
	Ed25519PrivPrefix = binary.AppendUvarint(nil, MulticodecEd25519Priv)
	MLDSA44PubPrefix  = binary.AppendUvarint(nil, MulticodecMLDSA44Pub)
	MLDSA44PrivPrefix = binary.AppendUvarint(nil, MulticodecMLDSA44Priv)
	MLDSA65PubPrefix  = binary.AppendUvarint(nil, MulticodecMLDSA65Pub)
	MLDSA65PrivPrefix = binary.AppendUvarint(nil, MulticodecMLDSA65Priv)
	MLDSA87PubPrefix  = binary.AppendUvarint(nil, MulticodecMLDSA87Pub)
	MLDSA87PrivPrefix = binary.AppendUvarint(nil, MulticodecMLDSA87Priv)

	SLHDSA128PubPrefix  = binary.AppendUvarint(nil, MulticodecSLHDSA128Pub)
	SLHDSA128PrivPrefix = binary.AppendUvarint(nil, MulticodecSLHDSA128Priv)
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

// EncodeMLDSAPublic encodes a raw ML-DSA public key as a Multikey string:
// "u" plus base64url, with the multicodec code of its level, which its
// length says (1312, 1952 or 2592 bytes). Used in the post-quantum profile
// (Specification §13.2).
func EncodeMLDSAPublic(rawKey []byte) (string, error) {
	key, err := ParseMLDSAPublicKey(rawKey)
	if err != nil {
		return "", err
	}
	return multikeyEncode(key.Scheme().Name(), rawKey)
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
// ML-DSA-44 1312, ML-DSA-65 1952 and ML-DSA-87 2592 bytes, SLH-DSA-SHA2-128s
// 32 bytes), and an Ed25519 key must be a canonical point that is not of
// small order. An Ed25519 key is base58btc ("z"); the post-quantum keys are
// base64url ("u"), and one in base58btc is refused with
// ReasonPQKeyNotBase64URL.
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
