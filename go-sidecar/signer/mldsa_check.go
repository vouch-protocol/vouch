package signer

// Checking that an ML-DSA private key belongs to a public key (FIPS 204), at
// any level.
//
// The check runs in the Rust core (vouch_proof_rules "mldsaKeysMatch"), the
// same code every Vouch Protocol SDK calls: it recomputes what key generation
// would have made from the private key's own parts (t = A·s1 + s2 split into
// t1 and t0) and compares rho and t1 with the public key, tr with SHAKE256 of
// the public key, and t0 with the saved t0. No signature is made, so the
// answer never changes between runs. The private key is spliced into the
// request and wiped after the call, and the core wipes its copy.

const (
	// MLDSA44PublicKeyBytes and MLDSA44SecretKeyBytes are the sizes of the
	// raw FIPS 204 encodings at the default level.
	MLDSA44PublicKeyBytes = 32 + 4*320
	MLDSA44SecretKeyBytes = 32 + 32 + 64 + (4+4)*96 + 4*416
)

// MLDSAKeysMatch reports whether secretKey is the ML-DSA private key of
// publicKey, at the level the public key's length says. Both are the raw
// FIPS 204 encodings. It is false for any length, range or value that key
// generation could not have produced, and for two keys of different levels.
func MLDSAKeysMatch(publicKey, secretKey []byte) bool {
	public, err := ParseMLDSAPublicKey(publicKey)
	if err != nil || len(secretKey) != public.Scheme().PrivateKeySize() {
		return false
	}
	answer, err := proofRules("mldsaKeysMatch", map[string]any{
		"publicKey": b64std(publicKey),
	}, map[string][]byte{"secretKey": secretKey})
	if err != nil {
		return false
	}
	match, _ := answer["match"].(bool)
	return match
}
