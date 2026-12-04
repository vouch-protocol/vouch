package signer

// Checking that an ML-DSA-44 private key belongs to a public key (FIPS 204).
//
// The check runs in the Rust core (vouch_proof_rules "mldsa44KeysMatch"), the
// same code every Vouch Protocol SDK calls: it recomputes what key generation
// would have made from the private key's own parts (t = A·s1 + s2 split into
// t1 and t0) and compares rho and t1 with the public key, tr with SHAKE256 of
// the public key, and t0 with the saved t0. No signature is made, so the
// answer never changes between runs. The private key is spliced into the
// request and wiped after the call, and the core wipes its copy.

const (
	// MLDSA44PublicKeyBytes and MLDSA44SecretKeyBytes are the sizes of the
	// raw FIPS 204 encodings.
	MLDSA44PublicKeyBytes = 32 + 4*320
	MLDSA44SecretKeyBytes = 32 + 32 + 64 + (4+4)*96 + 4*416
)

// MLDSA44KeysMatch reports whether secretKey is the ML-DSA-44 private key of
// publicKey. Both are the raw FIPS 204 encodings. It is false for any length,
// range or value that key generation could not have produced.
func MLDSA44KeysMatch(publicKey, secretKey []byte) bool {
	if len(publicKey) != MLDSA44PublicKeyBytes || len(secretKey) != MLDSA44SecretKeyBytes {
		return false
	}
	answer, err := proofRules("mldsa44KeysMatch", map[string]any{
		"publicKey": b64std(publicKey),
	}, map[string][]byte{"secretKey": secretKey})
	if err != nil {
		return false
	}
	match, _ := answer["match"].(bool)
	return match
}
