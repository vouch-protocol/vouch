// Post-quantum credentials as a Data Integrity proof set.
//
// The credential carries a `proof` ARRAY of independent proofs: exactly one
// `eddsa-jcs-2022` proof, and one proof for each post-quantum suite the issuer
// signs with, `mldsa44-jcs-2024` (ML-DSA-44, FIPS 204) and/or
// `slhdsa128-jcs-2024` (SLH-DSA-SHA2-128s, FIPS 205). Each proof is computed
// over the same unsecured document with only its own proof configuration, and
// each verifies on its own, so a verifier that understands only some of the
// cryptosuites can still check those proofs. The Ed25519 proof is always
// required.
//
// One pre-alignment identifier is accepted on verification and never emitted:
// `mldsa44-jcs-2026`. The v1.6.x composite proof
// (`hybrid-eddsa-mldsa44-jcs-2026`, one proofValue holding both signatures)
// is refused by every verifier as of 4.0, and nothing here builds or reads
// it. Issue such credentials again as a proof set.
//
// Encodings differ by cryptosuite and are not interchangeable:
//   - eddsa-jcs-2022 proofValue is "z" + base58btc(signature).
//   - mldsa44-jcs-2024 and slhdsa128-jcs-2024 proofValues are
//     "u" + base64url-nopad(signature), the only form accepted for a
//     post-quantum member.
//
// SLH-DSA runs on the Rust core (internal/core); ML-DSA-44 uses CIRCL.
//
// DID Document layout:
//
//	verificationMethod[]:
//	 - id: did:..#key-1, type: Multikey, publicKeyMultibase: z<Ed25519>
//	 - id: did:..#key-2, type: Multikey, publicKeyMultibase: z<ML-DSA-44>
//	 - id: did:..#key-3, type: Multikey, publicKeyMultibase: u<SLH-DSA-SHA2-128s>
//
// The Ed25519 proof's verificationMethod points at the #key-1 entry, the
// ML-DSA-44 proof's at #key-2 and the SLH-DSA proof's at #key-3.

package signer

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
)

const (
	// CryptosuiteMLDSA44Jcs2024 is the Quantum-Resistant Cryptosuites
	// identifier for ML-DSA-44 over JCS. This is the identifier emitted for
	// the post-quantum half of a dual proof.
	CryptosuiteMLDSA44Jcs2024 = "mldsa44-jcs-2024"

	// CryptosuiteMLDSA44JcsLegacy is the pre-alignment ML-DSA-44 identifier.
	// Accepted on verification only; never emitted.
	CryptosuiteMLDSA44JcsLegacy = "mldsa44-jcs-2026"

	// CryptosuiteSLHDSA128Jcs2024 is the Quantum-Resistant Cryptosuites
	// identifier for SLH-DSA-SHA2-128s (FIPS 205) over JCS.
	CryptosuiteSLHDSA128Jcs2024 = "slhdsa128-jcs-2024"

	// ReasonUnsupportedCryptosuite is why a proof whose cryptosuite no
	// verifier accepts is refused. The v1.6.x composite
	// hybrid-eddsa-mldsa44-jcs-2026 proof gets this answer.
	ReasonUnsupportedCryptosuite = "a proof uses an unsupported cryptosuite"

	// ReasonRequiredSuiteMissing is why a credential whose proofs lack a
	// cryptosuite the verifier requires is refused.
	ReasonRequiredSuiteMissing = "the credential's proofs do not include a required cryptosuite"

	mldsa44SignatureSize = 2420

	// SLH-DSA-SHA2-128s sizes (FIPS 205).
	SLHDSA128PublicKeySize = 32
	SLHDSA128SecretKeySize = 64
	SLHDSA128SignatureSize = 7856
)

// ProofSetSuites lists the cryptosuites a proof set can carry, in the order
// they are written.
var ProofSetSuites = []string{CryptosuiteEddsaJcs2022, CryptosuiteMLDSA44Jcs2024, CryptosuiteSLHDSA128Jcs2024}

// GenerateSLHDSA128KeyPair makes a fresh SLH-DSA-SHA2-128s key pair: a
// 32-byte public key and a 64-byte secret key (which holds the public key,
// its last 32 bytes).
func GenerateSLHDSA128KeyPair() (public, secret []byte, err error) {
	answer, err := core.Slhdsa128Generate()
	if err != nil {
		return nil, nil, err
	}
	var made struct {
		PublicKey string `json:"publicKey"`
		SecretKey string `json:"secretKey"`
	}
	if err := core.Into(answer, &made); err != nil {
		return nil, nil, err
	}
	if public, err = base64.StdEncoding.DecodeString(made.PublicKey); err != nil {
		return nil, nil, err
	}
	if secret, err = base64.StdEncoding.DecodeString(made.SecretKey); err != nil {
		return nil, nil, err
	}
	return public, secret, nil
}

// SLHDSA128PublicKey is the 32-byte public key of an SLH-DSA-SHA2-128s
// secret key. It fails when the secret key is not 64 bytes or does not hold
// the public key that belongs to it.
func SLHDSA128PublicKey(secret []byte) ([]byte, error) {
	answer, err := core.Slhdsa128PublicKey(secret)
	if err != nil {
		return nil, err
	}
	var got struct {
		PublicKey string `json:"publicKey"`
	}
	if err := core.Into(answer, &got); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(got.PublicKey)
}

// SLHDSA128Sign signs message with SLH-DSA-SHA2-128s (pure, empty context,
// hedged) and returns the 7856-byte signature.
func SLHDSA128Sign(secret, message []byte) ([]byte, error) {
	answer, err := core.Slhdsa128Sign(secret, message)
	if err != nil {
		return nil, err
	}
	var got struct {
		Signature string `json:"signature"`
	}
	if err := core.Into(answer, &got); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(got.Signature)
}

// SLHDSA128Verify reports whether signature is the SLH-DSA-SHA2-128s
// signature of message under public. A key or a signature of the wrong
// length is false.
func SLHDSA128Verify(public, message, signature []byte) bool {
	answer, err := core.Slhdsa128Verify(public, message, signature)
	if err != nil {
		return false
	}
	var got struct {
		Valid bool `json:"valid"`
	}
	return core.Into(answer, &got) == nil && got.Valid
}

// BuildDualProofOptions configures BuildDualProof, BuildProofSet and SignDual.
type BuildDualProofOptions struct {
	Ed25519PrivateKey ed25519.PrivateKey
	// MLDSA44PrivateKey adds an mldsa44-jcs-2024 proof.
	MLDSA44PrivateKey *mldsa44.PrivateKey
	// SLHDSA128SecretKey (64 bytes) adds an slhdsa128-jcs-2024 proof.
	SLHDSA128SecretKey []byte

	// Ed25519VerificationMethod points to the Ed25519 entry in the DID
	// Document (conventionally the #key-1 slot).
	Ed25519VerificationMethod string

	// MLDSA44VerificationMethod points to the ML-DSA-44 entry. When empty it
	// is derived from Ed25519VerificationMethod via
	// HybridVerificationMethodPair (the #key-2 slot on the same DID).
	MLDSA44VerificationMethod string

	// SLHDSA128VerificationMethod points to the SLH-DSA entry. When empty it
	// is the #key-3 slot on the same DID (SLHDSA128VerificationMethodFor).
	SLHDSA128VerificationMethod string

	ProofPurpose string // defaults to "assertionMethod"
	Created      time.Time
}

// BuildDualProof builds the two-proof set for a credential: an eddsa-jcs-2022
// proof and an mldsa44-jcs-2024 proof, each over the same unsecured document
// with its own proof configuration. The caller attaches the returned slice as
// the credential's "proof", or uses SignDual. With an SLH-DSA key in opts the
// set gets a third proof (BuildProofSet).
func BuildDualProof(credential map[string]any, opts BuildDualProofOptions) ([]any, error) {
	if opts.MLDSA44PrivateKey == nil {
		return nil, errors.New("MLDSA44PrivateKey is required")
	}
	return BuildProofSet(credential, opts)
}

// BuildProofSet builds a proof set for a credential: the eddsa-jcs-2022 proof
// first, then an mldsa44-jcs-2024 proof and an slhdsa128-jcs-2024 proof for
// each post-quantum key in opts, each over the same unsecured document with
// its own proof configuration. At least one post-quantum key is required.
func BuildProofSet(credential map[string]any, opts BuildDualProofOptions) ([]any, error) {
	if opts.Ed25519PrivateKey == nil {
		return nil, errors.New("Ed25519PrivateKey is required")
	}
	if opts.MLDSA44PrivateKey == nil && opts.SLHDSA128SecretKey == nil {
		return nil, errors.New("a proof set needs at least one post-quantum key")
	}
	if opts.Ed25519VerificationMethod == "" {
		return nil, errors.New("Ed25519VerificationMethod is required")
	}

	mldsaVM := opts.MLDSA44VerificationMethod
	if mldsaVM == "" {
		_, mldsaVM = HybridVerificationMethodPair(opts.Ed25519VerificationMethod)
	}
	slhVM := opts.SLHDSA128VerificationMethod
	if slhVM == "" {
		slhVM = SLHDSA128VerificationMethodFor(opts.Ed25519VerificationMethod)
	}

	purpose := opts.ProofPurpose
	if purpose == "" {
		purpose = "assertionMethod"
	}
	created := opts.Created
	if created.IsZero() {
		created = time.Now().UTC()
	}

	base := unsecuredDocument(credential)

	edProof, err := BuildDataIntegrityProof(base, BuildProofOptions{
		PrivateKey:         opts.Ed25519PrivateKey,
		VerificationMethod: opts.Ed25519VerificationMethod,
		ProofPurpose:       purpose,
		Created:            created,
	})
	if err != nil {
		return nil, fmt.Errorf("build eddsa-jcs-2022 proof: %w", err)
	}

	proofs := []any{proofToMap(edProof)}
	unsigned := func(cryptosuite, verificationMethod string) map[string]any {
		return map[string]any{
			"type":               ProofTypeDataIntegrity,
			"cryptosuite":        cryptosuite,
			"created":            formatISO8601(created),
			"verificationMethod": verificationMethod,
			"proofPurpose":       purpose,
		}
	}

	if opts.MLDSA44PrivateKey != nil {
		mlProof := unsigned(CryptosuiteMLDSA44Jcs2024, mldsaVM)
		signingInput, err := HashData(base, mlProof)
		if err != nil {
			return nil, err
		}
		// crypto.Hash(0) tells CIRCL the message is unhashed; ML-DSA itself
		// internally hashes. We pass the 64-byte signing input as the message.
		mlSig, err := opts.MLDSA44PrivateKey.Sign(rand.Reader, signingInput, crypto.Hash(0))
		if err != nil {
			return nil, fmt.Errorf("ML-DSA-44 sign: %w", err)
		}
		if len(mlSig) != mldsa44SignatureSize {
			return nil, fmt.Errorf("unexpected ML-DSA-44 sig size %d", len(mlSig))
		}
		mlProof["proofValue"] = "u" + base64.RawURLEncoding.EncodeToString(mlSig)
		proofs = append(proofs, mlProof)
	}

	if opts.SLHDSA128SecretKey != nil {
		slhProof := unsigned(CryptosuiteSLHDSA128Jcs2024, slhVM)
		signingInput, err := HashData(base, slhProof)
		if err != nil {
			return nil, err
		}
		slhSig, err := SLHDSA128Sign(opts.SLHDSA128SecretKey, signingInput)
		if err != nil {
			return nil, fmt.Errorf("SLH-DSA sign: %w", err)
		}
		if len(slhSig) != SLHDSA128SignatureSize {
			return nil, fmt.Errorf("unexpected SLH-DSA sig size %d", len(slhSig))
		}
		slhProof["proofValue"] = "u" + base64.RawURLEncoding.EncodeToString(slhSig)
		proofs = append(proofs, slhProof)
	}

	return proofs, nil
}

// SignDual builds the two-proof set and returns the credential with "proof"
// set to it. Any existing proof on the input is replaced.
func SignDual(credential map[string]any, opts BuildDualProofOptions) (map[string]any, error) {
	proof, err := BuildDualProof(credential, opts)
	if err != nil {
		return nil, err
	}
	signed := unsecuredDocument(credential)
	signed["proof"] = proof
	return signed, nil
}

// SignProofSet builds a proof set (BuildProofSet) and returns the credential
// with "proof" set to it. Any existing proof on the input is replaced.
func SignProofSet(credential map[string]any, opts BuildDualProofOptions) (map[string]any, error) {
	proof, err := BuildProofSet(credential, opts)
	if err != nil {
		return nil, err
	}
	signed := unsecuredDocument(credential)
	signed["proof"] = proof
	return signed, nil
}

// seenSuites says which members of a proof set verified.
type seenSuites struct{ eddsa, mldsa44, slhdsa128 bool }

// verifyMembers checks every member of a proof set. ok is false when the
// array is not a proof set, a member did not verify, or its key is not known.
func verifyMembers(
	credential map[string]any,
	ed25519Public ed25519.PublicKey,
	mldsa44Public *mldsa44.PublicKey,
	slhdsa128Public []byte,
) (seen seenSuites, ok bool, err error) {
	proofs, isSet := proofSet(credential["proof"])
	if !isSet {
		return seen, false, errors.New("dual proof requires a proof array of proof objects")
	}
	// The array must be a proof set and nothing else: exactly one
	// eddsa-jcs-2022 proof, at least one post-quantum proof, at most one of
	// each post-quantum suite, and no member of any other suite (the v1.6.x
	// composite included). Anything else is refused before a signature is
	// checked, so no member is ever left out of the answer.
	if len(ProofSuites(credential)) < 2 {
		return seen, false, nil
	}
	base := unsecuredDocument(credential)

	// Every proof in the set must verify.
	for _, p := range proofs {
		switch cs, _ := p["cryptosuite"].(string); cs {
		case CryptosuiteEddsaJcs2022:
			candidate := copyMap(base)
			candidate["proof"] = p
			verified, err := VerifyDataIntegrityProof(candidate, ed25519Public)
			if err != nil {
				return seen, false, err
			}
			if !verified {
				return seen, false, nil
			}
			seen.eddsa = true
		case CryptosuiteMLDSA44Jcs2024, CryptosuiteMLDSA44JcsLegacy:
			// A post-quantum member with no key to check it with fails the
			// set: a proof this verifier knows is never skipped.
			if mldsa44Public == nil {
				return seen, false, nil
			}
			verified, err := verifyMLDSA44Proof(base, p, mldsa44Public)
			if err != nil {
				return seen, false, err
			}
			if !verified {
				return seen, false, nil
			}
			seen.mldsa44 = true
		case CryptosuiteSLHDSA128Jcs2024:
			if slhdsa128Public == nil {
				return seen, false, nil
			}
			verified, err := verifySLHDSA128Proof(base, p, slhdsa128Public)
			if err != nil {
				return seen, false, err
			}
			if !verified {
				return seen, false, nil
			}
			seen.slhdsa128 = true
		}
	}
	return seen, true, nil
}

// VerifyDualProof verifies a proof set: both the Ed25519 and the ML-DSA-44
// proof in the array MUST validate. Returns true only when the array is a
// proof set of those two proofs and both are valid. A set that also carries an SLH-DSA proof fails here, because
// this call has no key to check it with; use VerifyProofSet for one.
func VerifyDualProof(
	credential map[string]any,
	ed25519Public ed25519.PublicKey,
	mldsa44Public *mldsa44.PublicKey,
) (bool, error) {
	if mldsa44Public == nil {
		if _, isSet := proofSet(credential["proof"]); isSet {
			return false, ErrMissingMLDSA44Key
		}
	}
	seen, ok, err := verifyMembers(credential, ed25519Public, mldsa44Public, nil)
	if err != nil {
		return false, err
	}
	return ok && seen.eddsa && seen.mldsa44, nil
}

// VerifyProofSet verifies a proof set with the issuer's keys: the Ed25519
// proof and every post-quantum proof in the array MUST validate. Returns
// true only when the array is a proof set and every proof in it verified. A
// post-quantum proof whose key is nil fails the set.
//
// The array must be a proof set: exactly one eddsa-jcs-2022 proof, at least
// one post-quantum proof, and at most one proof of each post-quantum suite.
// A member of any other cryptosuite (the v1.6.x composite included), a
// missing or second eddsa-jcs-2022 proof, or two proofs of one post-quantum
// suite makes the answer false.
func VerifyProofSet(
	credential map[string]any,
	ed25519Public ed25519.PublicKey,
	mldsa44Public *mldsa44.PublicKey,
	slhdsa128Public []byte,
) (bool, error) {
	seen, ok, err := verifyMembers(credential, ed25519Public, mldsa44Public, slhdsa128Public)
	if err != nil {
		return false, err
	}
	return ok && seen.eddsa && (seen.mldsa44 || seen.slhdsa128), nil
}

// ProofSuites lists the cryptosuites of a credential's proof as a verifier
// counts them: one eddsa-jcs-2022 proof object is that one suite; a proof set
// (exactly one eddsa-jcs-2022 proof, at least one post-quantum proof, at most
// one of each) is its members' suites, in the order of ProofSetSuites;
// anything else is none.
func ProofSuites(credential map[string]any) []string {
	if single, isObject := credential["proof"].(map[string]any); isObject {
		if cs, _ := single["cryptosuite"].(string); cs == CryptosuiteEddsaJcs2022 {
			return []string{CryptosuiteEddsaJcs2022}
		}
		return nil
	}
	proofs, isSet := proofSet(credential["proof"])
	if !isSet {
		return nil
	}
	found := map[string]bool{}
	for _, p := range proofs {
		cs, _ := p["cryptosuite"].(string)
		if cs == CryptosuiteMLDSA44JcsLegacy {
			cs = CryptosuiteMLDSA44Jcs2024
		}
		known := false
		for _, suite := range ProofSetSuites {
			known = known || suite == cs
		}
		if !known || found[cs] {
			return nil
		}
		found[cs] = true
	}
	if !found[CryptosuiteEddsaJcs2022] || len(found) < 2 {
		return nil
	}
	var out []string
	for _, suite := range ProofSetSuites {
		if found[suite] {
			out = append(out, suite)
		}
	}
	return out
}

// verifySLHDSA128Proof checks a single slhdsa128-jcs-2024 proof against the
// unsecured document. The proofValue is base64url-nopad ("u"), exactly 7856
// bytes, over the 64-byte signing input.
func verifySLHDSA128Proof(base map[string]any, proof map[string]any, public []byte) (bool, error) {
	if len(public) != SLHDSA128PublicKeySize {
		return false, fmt.Errorf("SLH-DSA-SHA2-128s public key must be %d bytes", SLHDSA128PublicKeySize)
	}
	if t, _ := proof["type"].(string); t != ProofTypeDataIntegrity {
		return false, fmt.Errorf("unexpected proof type: %v", proof["type"])
	}
	signature, err := decodeSLHDSA128ProofValue(proof["proofValue"])
	if err != nil {
		return false, err
	}
	unsigned := copyMap(proof)
	delete(unsigned, "proofValue")
	signingInput, err := HashData(base, unsigned)
	if err != nil {
		return false, err
	}
	return SLHDSA128Verify(public, signingInput, signature), nil
}

// decodeSLHDSA128ProofValue decodes an SLH-DSA-SHA2-128s proofValue to
// exactly 7856 bytes: multibase base64url without padding ("u"), decoded
// strictly, so each signature has exactly one spelling.
func decodeSLHDSA128ProofValue(raw any) ([]byte, error) {
	pv, _ := raw.(string)
	if pv == "" {
		return nil, errors.New("slh-dsa proof missing proofValue")
	}
	if pv[0] != 'u' {
		return nil, errors.New("SLH-DSA proofValue must be multibase base64url (u)")
	}
	// Nothing longer than a signature is decoded.
	if len(pv) > 1+base64.RawURLEncoding.EncodedLen(SLHDSA128SignatureSize) {
		return nil, fmt.Errorf("SLH-DSA proofValue must decode to %d bytes", SLHDSA128SignatureSize)
	}
	signature, err := decodeBase64URLStrict(pv[1:])
	if err != nil {
		return nil, fmt.Errorf("decode proofValue: %w", err)
	}
	if len(signature) != SLHDSA128SignatureSize {
		return nil, fmt.Errorf("SLH-DSA proofValue must decode to %d bytes, got %d", SLHDSA128SignatureSize, len(signature))
	}
	return signature, nil
}

// ErrMissingMLDSA44Key is returned when a credential carries an ML-DSA-44
// proof but no ML-DSA-44 public key was supplied to check it with. Verification
// reports this rather than passing on the strength of the Ed25519 proof alone.
var ErrMissingMLDSA44Key = errors.New(
	"vouch: credential carries an ML-DSA-44 proof but no ML-DSA-44 public key was supplied",
)

// verifyMLDSA44Proof checks a single mldsa44-jcs proof against the unsecured
// document. The proofValue is base64url-nopad ("u"); the aligned 64-byte
// signing input and the pre-alignment 32-byte digest are both accepted.
func verifyMLDSA44Proof(
	base map[string]any,
	proof map[string]any,
	mldsa44Public *mldsa44.PublicKey,
) (bool, error) {
	if mldsa44Public == nil {
		return false, ErrMissingMLDSA44Key
	}
	if t, _ := proof["type"].(string); t != ProofTypeDataIntegrity {
		return false, fmt.Errorf("unexpected proof type: %v", proof["type"])
	}
	if cs, _ := proof["cryptosuite"].(string); cs != CryptosuiteMLDSA44Jcs2024 && cs != CryptosuiteMLDSA44JcsLegacy {
		return false, fmt.Errorf("unexpected cryptosuite: %v", proof["cryptosuite"])
	}
	signature, err := decodeMLDSA44ProofValue(proof["proofValue"])
	if err != nil {
		return false, err
	}

	unsigned := copyMap(proof)
	delete(unsigned, "proofValue")

	signingInput, err := HashData(base, unsigned)
	if err != nil {
		return false, err
	}
	if mldsa44.Verify(mldsa44Public, signingInput, nil, signature) {
		return true, nil
	}
	legacy, err := LegacyProofDigest(base, unsigned)
	if err != nil {
		return false, err
	}
	return mldsa44.Verify(mldsa44Public, legacy, nil, signature), nil
}

// decodeMLDSA44ProofValue decodes an ML-DSA-44 proofValue to exactly 2420
// bytes. It is multibase base64url without padding ("u"), decoded strictly:
// only the base64url alphabet, no padding, no line breaks, and the unused
// trailing bits must be zero, so each signature has exactly one spelling.
func decodeMLDSA44ProofValue(raw any) ([]byte, error) {
	pv, _ := raw.(string)
	if pv == "" {
		return nil, errors.New("ml-dsa proof missing proofValue")
	}
	if pv[0] != 'u' {
		return nil, errors.New("ML-DSA-44 proofValue must be multibase base64url (u)")
	}
	signature, err := decodeBase64URLStrict(pv[1:])
	if err != nil {
		return nil, fmt.Errorf("decode proofValue: %w", err)
	}
	if len(signature) != mldsa44SignatureSize {
		return nil, fmt.Errorf("ML-DSA-44 proofValue must decode to %d bytes, got %d", mldsa44SignatureSize, len(signature))
	}
	return signature, nil
}

// decodeBase64URLStrict decodes unpadded base64url and refuses anything a
// lenient decoder would skip or repair: characters outside the base64url
// alphabet (Go's decoder silently drops CR and LF), padding, and non-zero
// unused trailing bits.
func decodeBase64URLStrict(s string) ([]byte, error) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return nil, fmt.Errorf("invalid base64url character at offset %d", i)
		}
	}
	return base64.RawURLEncoding.Strict().DecodeString(s)
}

// VerifyProof verifies whichever proof shape a credential carries, so callers
// that do not know in advance whether a credential is classical or
// post-quantum have one entry point:
//
//   - a `proof` ARRAY takes the proof-set path (VerifyDualProof): both the
//     Ed25519 and the ML-DSA-44 proof must verify;
//   - a `proof` OBJECT takes the single eddsa-jcs-2022 path. A proof object
//     of any other cryptosuite is an error: the earlier composite proof is
//     refused (ErrUnsupportedCryptosuite).
//
// Every path keeps the pre-alignment signing-input fallback. When the
// credential carries an ML-DSA-44 proof and mldsa44Public is nil, this returns
// ErrMissingMLDSA44Key rather than passing on the Ed25519 proof alone.
func VerifyProof(
	credential map[string]any,
	ed25519Public ed25519.PublicKey,
	mldsa44Public *mldsa44.PublicKey,
) (bool, error) {
	switch proof := credential["proof"].(type) {
	case []any, []map[string]any:
		if mldsa44Public == nil {
			return false, ErrMissingMLDSA44Key
		}
		return VerifyDualProof(credential, ed25519Public, mldsa44Public)
	case map[string]any:
		if cs, _ := proof["cryptosuite"].(string); cs != CryptosuiteEddsaJcs2022 {
			return false, ErrUnsupportedCryptosuite
		}
		// A single classical proof with an ML-DSA-44 key supplied means the
		// caller requires post-quantum: reject rather than accept a possibly
		// stripped proof set as a classical credential.
		if mldsa44Public != nil {
			return false, nil
		}
		return VerifyDataIntegrityProof(credential, ed25519Public)
	default:
		if mldsa44Public != nil {
			return false, nil
		}
		return VerifyDataIntegrityProof(credential, ed25519Public)
	}
}

// ErrUnsupportedCryptosuite is returned for one proof object that is not an
// eddsa-jcs-2022 proof, the earlier composite proof included.
var ErrUnsupportedCryptosuite = errors.New(ReasonUnsupportedCryptosuite)

// proofSet normalizes a credential's proof member into a slice of proof
// objects. Returns false when the member is not an array.
func proofSet(raw any) ([]map[string]any, bool) {
	switch v := raw.(type) {
	case []any:
		out := make([]map[string]any, 0, len(v))
		for _, item := range v {
			m, ok := item.(map[string]any)
			if !ok {
				// A member that is not a proof object cannot be checked, so
				// the set is refused rather than read without it.
				return nil, false
			}
			out = append(out, m)
		}
		return out, true
	case []map[string]any:
		return v, true
	default:
		return nil, false
	}
}

// HybridVerificationMethodPair returns the (#key-1, #key-2) DID URL pair
// derived from a single verificationMethod identifier. The convention is
// that the Ed25519 key sits at #key-1 and the ML-DSA-44 key at the parallel
// #key-2 slot on the same DID. If the input does not end with "#key-1" it is
// returned unchanged as the Ed25519 slot, with "#key-2" appended for the
// ML-DSA-44 slot when a fragment is present, or the input again if no
// fragment.
func HybridVerificationMethodPair(verificationMethod string) (ed25519VM, mldsa44VM string) {
	if strings.HasSuffix(verificationMethod, "#key-1") {
		base := strings.TrimSuffix(verificationMethod, "#key-1")
		return verificationMethod, base + "#key-2"
	}
	if strings.Contains(verificationMethod, "#") {
		// Best-effort: replace fragment with "#key-2"
		idx := strings.Index(verificationMethod, "#")
		return verificationMethod, verificationMethod[:idx] + "#key-2"
	}
	return verificationMethod, verificationMethod + "#key-2"
}

// SLHDSA128VerificationMethodFor returns the SLH-DSA verificationMethod that
// pairs with an Ed25519 one: the #key-3 slot of the same DID.
func SLHDSA128VerificationMethodFor(verificationMethod string) string {
	if strings.HasSuffix(verificationMethod, "#key-1") {
		return strings.TrimSuffix(verificationMethod, "#key-1") + "#key-3"
	}
	if idx := strings.Index(verificationMethod, "#"); idx >= 0 {
		return verificationMethod[:idx] + "#key-3"
	}
	return verificationMethod + "#key-3"
}
