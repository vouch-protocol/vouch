package signer

import (
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
)

// MLDSA44KeyPairMatches reports whether private signs what public verifies.
// Deriving the public key from the private key is not enough: part of the
// private key (the hash of the public key it carries) is used only when
// signing, so damage there shows up only as signatures that do not verify. The
// reference reader checks the same way.
func MLDSA44KeyPairMatches(private *mldsa44.PrivateKey, public []byte) bool {
	var stated mldsa44.PublicKey
	if private == nil || stated.UnmarshalBinary(public) != nil {
		return false
	}
	probe := []byte("vouch-protocol key check")
	signature := make([]byte, mldsa44.SignatureSize)
	if mldsa44.SignTo(private, probe, nil, false, signature) != nil {
		return false
	}
	return mldsa44.Verify(&stated, probe, nil, signature)
}
