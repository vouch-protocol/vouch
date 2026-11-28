package signer

import (
	"bytes"
	"crypto/sha3"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
)

// MLDSA44KeyPairMatches checks that an ML-DSA-44 private key belongs to a
// public key: the private key must carry the public key's seed (rho, bytes
// 0..31) and hash (tr, bytes 64..127, SHAKE-256 of the public key), and a
// probe it signs must verify under the public key. tr is used only when
// signing, so deriving the public key alone misses damage there. One probe
// cannot catch every change to the rest of the key (t0); the check values and
// encryption around saved keys guard those bytes. The reference reader checks
// the same way.
func MLDSA44KeyPairMatches(private *mldsa44.PrivateKey, public []byte) bool {
	var stated mldsa44.PublicKey
	if private == nil || stated.UnmarshalBinary(public) != nil {
		return false
	}
	raw, err := private.MarshalBinary()
	if err != nil || len(raw) < 128 || !bytes.Equal(raw[:32], public[:32]) ||
		!bytes.Equal(raw[64:128], sha3.SumSHAKE256(public, 64)) {
		return false
	}
	probe := []byte("vouch-protocol key check")
	signature := make([]byte, mldsa44.SignatureSize)
	if mldsa44.SignTo(private, probe, nil, false, signature) != nil {
		return false
	}
	return mldsa44.Verify(&stated, probe, nil, signature)
}
