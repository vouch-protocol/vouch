// Helpers the did:webvh tests use to build logs (the entry hashes and the
// SCID) and malleable signatures. The checks themselves run in the core.

package signer

import (
	"crypto/sha256"
	"math/big"
)

// The proof members a log entry's proof carries.
const (
	webvhProofType    = "DataIntegrityProof"
	webvhProofPurpose = "assertionMethod"
)

// webvhMultihash is a SHA-256 multihash (0x12 0x20 + digest) in base58btc.
func webvhMultihash(data []byte) string {
	sum := sha256.Sum256(data)
	return b58Encode(append([]byte{0x12, 0x20}, sum[:]...))
}

// webvhJCSHash is the multihash of a value's JCS form.
func webvhJCSHash(value any) (string, error) {
	canonical, err := Canonicalize(value)
	if err != nil {
		return "", err
	}
	return webvhMultihash(canonical), nil
}

// isSHA256Multihash reports whether text is a canonical SHA-256 multihash.
func isSHA256Multihash(text string) bool {
	raw, err := b58Decode(text)
	return err == nil && len(raw) == 34 && raw[0] == 0x12 && raw[1] == 0x20 && b58Encode(raw) == text
}

// ed25519GroupOrder is L, for building signatures whose S is not below it.
var ed25519GroupOrder, _ = new(big.Int).SetString(
	"7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)

func reverseBytes(b []byte) []byte {
	out := make([]byte, len(b))
	for i := range b {
		out[len(b)-1-i] = b[i]
	}
	return out
}
