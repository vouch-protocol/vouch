package signer

// The v1.6.x composite proof, for refusal tests only.
//
// The composite proof is one proof object with the cryptosuite
// hybrid-eddsa-mldsa44-jcs-2026, whose proofValue is "z" plus the base58btc
// encoding of an Ed25519 signature followed by an ML-DSA-44 signature, both
// over the pre-alignment 32-byte digest. Every verifier refuses it as of 4.0
// and the SDK does not build it. The tests still need a composite credential
// whose two signatures are valid, to show that it is refused for its
// cryptosuite and not for a bad signature.

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
)

const compositeCryptosuite = "hybrid-eddsa-mldsa44-jcs-2026"

func buildCompositeProofForTest(
	t *testing.T,
	credential map[string]any,
	edPriv ed25519.PrivateKey,
	mlPriv *mldsa44.PrivateKey,
	verificationMethod string,
) map[string]any {
	t.Helper()
	proof := map[string]any{
		"type":               ProofTypeDataIntegrity,
		"cryptosuite":        compositeCryptosuite,
		"created":            formatISO8601(time.Now().UTC()),
		"verificationMethod": verificationMethod,
		"proofPurpose":       "assertionMethod",
	}
	digest, err := LegacyProofDigest(unsecuredDocument(credential), proof)
	if err != nil {
		t.Fatal(err)
	}
	mlSig, err := mlPriv.Sign(rand.Reader, digest, crypto.Hash(0))
	if err != nil {
		t.Fatal(err)
	}
	combined := append(ed25519.Sign(edPriv, digest), mlSig...)
	proof["proofValue"] = "z" + b58Encode(combined)
	return proof
}
