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
// The proof rules (unsigned proofs, signing inputs, proofValue encodings, the
// proof-set shape and every verification) run in the Rust core
// (vouch_proof_rules). Signing stays here: SLH-DSA on the Rust core
// (internal/core), ML-DSA-44 with CIRCL.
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

// BuildDualProofOptions configures BuildDualProof and SignDual. The same type
// under the name BuildProofSetOptions configures BuildProofSet and
// SignProofSet. The Ed25519 key always signs; the ML-DSA-44 key and the
// SLH-DSA key each add their own signature.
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

// BuildProofSetOptions configures BuildProofSet and SignProofSet: the keys
// and the key names of a proof set. It is BuildDualProofOptions under the
// name every Vouch Protocol SDK uses: one type, two names, so a value of
// either goes to any of these calls.
//
// The Ed25519 key is required and always signs. MLDSA44PrivateKey adds the
// ML-DSA-44 signature and SLHDSA128SecretKey adds the SLH-DSA signature; a
// proof set needs at least one of those two.
type BuildProofSetOptions = BuildDualProofOptions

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
// (Ed25519) first, then an mldsa44-jcs-2024 proof (ML-DSA-44) and an
// slhdsa128-jcs-2024 proof (SLH-DSA) for each post-quantum key in opts, each
// over the same unsecured document with its own proof configuration. At
// least one post-quantum key is required. The core writes each unsigned proof
// and its signing input and encodes each signature; the keys sign here.
func BuildProofSet(credential map[string]any, opts BuildProofSetOptions) ([]any, error) {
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

	// member signs one proof of a cryptosuite with sign.
	member := func(cryptosuite, vm string, sign func([]byte) ([]byte, error)) (map[string]any, error) {
		unsigned, input, err := prepareProof(base, cryptosuite, vm, purpose, created)
		if err != nil {
			return nil, err
		}
		signature, err := sign(input)
		if err != nil {
			return nil, err
		}
		return attachSignature(unsigned, signature)
	}
	edProof, err := member(CryptosuiteEddsaJcs2022, opts.Ed25519VerificationMethod, func(m []byte) ([]byte, error) {
		return ed25519.Sign(opts.Ed25519PrivateKey, m), nil
	})
	if err != nil {
		return nil, fmt.Errorf("build eddsa-jcs-2022 proof: %w", err)
	}
	proofs := []any{edProof}
	if opts.MLDSA44PrivateKey != nil {
		mlProof, err := member(CryptosuiteMLDSA44Jcs2024, mldsaVM, func(m []byte) ([]byte, error) {
			// crypto.Hash(0): the 64-byte signing input is the message.
			sig, err := opts.MLDSA44PrivateKey.Sign(rand.Reader, m, crypto.Hash(0))
			if err != nil {
				return nil, fmt.Errorf("ML-DSA-44 sign: %w", err)
			}
			return sig, nil
		})
		if err != nil {
			return nil, err
		}
		proofs = append(proofs, mlProof)
	}
	if opts.SLHDSA128SecretKey != nil {
		slhProof, err := member(CryptosuiteSLHDSA128Jcs2024, slhVM, func(m []byte) ([]byte, error) {
			sig, err := SLHDSA128Sign(opts.SLHDSA128SecretKey, m)
			if err != nil {
				return nil, fmt.Errorf("SLH-DSA sign: %w", err)
			}
			return sig, nil
		})
		if err != nil {
			return nil, err
		}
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
// with "proof" set to it: the Ed25519 signature, with the ML-DSA-44
// signature, the SLH-DSA signature or both, one for each post-quantum key in
// opts. Any existing proof on the input is replaced.
func SignProofSet(credential map[string]any, opts BuildProofSetOptions) (map[string]any, error) {
	proof, err := BuildProofSet(credential, opts)
	if err != nil {
		return nil, err
	}
	signed := unsecuredDocument(credential)
	signed["proof"] = proof
	return signed, nil
}

// verifySet runs the core's proof-set check (dual: exactly the Ed25519 and
// the ML-DSA-44 proof).
func verifySet(credential map[string]any, ed25519Public ed25519.PublicKey, mldsa44Public *mldsa44.PublicKey, slhdsa128Public []byte, dual bool) (bool, error) {
	request := map[string]any{
		"document":   credential,
		"ed25519Key": base64.StdEncoding.EncodeToString(ed25519Public),
		"dual":       dual,
	}
	if mldsa44Public != nil {
		request["mldsa44Key"] = base64.StdEncoding.EncodeToString(mldsa44Public.Bytes())
	}
	if slhdsa128Public != nil {
		request["slhdsa128Key"] = base64.StdEncoding.EncodeToString(slhdsa128Public)
	}
	answer, err := proofRules("verifySet", request, nil)
	if err != nil {
		return false, err
	}
	valid, _ := answer["valid"].(bool)
	return valid, nil
}

// VerifyDualProof verifies a proof set of exactly two proofs, eddsa-jcs-2022
// and mldsa44-jcs-2024: both must be present, both must verify, and both must
// name a key of the credential's issuer (see VerifyProofSet). Returns an
// error on a malformed proof structure; ErrMissingMLDSA44Key without an
// ML-DSA-44 key.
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
	return verifySet(credential, ed25519Public, mldsa44Public, nil, true)
}

// VerifyProofSet verifies a proof set with the issuer's keys: the Ed25519
// proof and every post-quantum proof in the array must verify, and a
// post-quantum proof whose key is not given fails the set. The array must be
// a proof set (exactly one eddsa-jcs-2022 proof, at least one post-quantum
// proof, at most one of each post-quantum suite, nothing else).
//
// A proof set speaks for the credential's issuer, which is a DID: every proof
// in it is for assertionMethod and names a key of the issuer
// (ProofNamesIssuer), as in VerifyWithReason. Anything else is false. For a
// document that someone other than its issuer signed, check its Ed25519 proof
// with VerifyDataIntegrityProof.
func VerifyProofSet(
	credential map[string]any,
	ed25519Public ed25519.PublicKey,
	mldsa44Public *mldsa44.PublicKey,
	slhdsa128Public []byte,
) (bool, error) {
	return verifySet(credential, ed25519Public, mldsa44Public, slhdsa128Public, false)
}

// ProofSuites returns the cryptosuites of a credential's proof as a verifier
// counts them: one eddsa-jcs-2022 proof object is that one suite; a proof set
// is its members' suites, in ProofSetSuites order; anything else is none.
func ProofSuites(credential map[string]any) []string {
	answer, err := proofRules("proofSuites", map[string]any{"document": credential}, nil)
	if err != nil {
		return nil
	}
	list, _ := answer["suites"].([]any)
	var out []string
	for _, item := range list {
		if suite, ok := item.(string); ok {
			out = append(out, suite)
		}
	}
	return out
}

// decodeSLHDSA128ProofValue decodes an slhdsa128-jcs-2024 proofValue.
func decodeSLHDSA128ProofValue(raw any) ([]byte, error) {
	return decodeProofValue(CryptosuiteSLHDSA128Jcs2024, raw)
}

// ErrMissingMLDSA44Key is returned when a credential carries an ML-DSA-44
// proof but the caller supplied no ML-DSA-44 public key.
var ErrMissingMLDSA44Key = errors.New(
	"vouch: credential carries an ML-DSA-44 proof but no ML-DSA-44 public key was supplied",
)

// decodeBase64URLStrict decodes base64url without padding, refusing any other
// character and non-canonical trailing bits (secret Multikey files).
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

// VerifyProof verifies a credential's proof: a proof set (Ed25519 and
// ML-DSA-44) when the proof is an array, else the single eddsa-jcs-2022 proof.
// A credential whose single proof uses another cryptosuite (the v1.6.x
// composite included) is refused with ErrUnsupportedCryptosuite.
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

// ErrUnsupportedCryptosuite is ReasonUnsupportedCryptosuite as an error.
var ErrUnsupportedCryptosuite = errors.New(ReasonUnsupportedCryptosuite)

// proofSet reads a proof array whose members are all objects.
func proofSet(raw any) ([]map[string]any, bool) {
	switch v := raw.(type) {
	case []any:
		out := make([]map[string]any, 0, len(v))
		for _, item := range v {
			m, ok := item.(map[string]any)
			if !ok {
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

// pairedMethods is the core's (ML-DSA-44, SLH-DSA) verificationMethod slots
// for an Ed25519 one.
func pairedMethods(verificationMethod string) (string, string) {
	answer, err := proofRules("pairedMethods", map[string]any{"verificationMethod": verificationMethod}, nil)
	if err != nil {
		return verificationMethod + "#key-2", verificationMethod + "#key-3"
	}
	ml, _ := answer["mldsa44"].(string)
	slh, _ := answer["slhdsa128"].(string)
	return ml, slh
}

// HybridVerificationMethodPair derives the (Ed25519, ML-DSA-44)
// verificationMethod pair from a single identifier: the Ed25519 key at the
// given method (#key-1 by convention) and the ML-DSA-44 key at the #key-2
// slot of the same DID.
func HybridVerificationMethodPair(verificationMethod string) (ed25519VM, mldsa44VM string) {
	ml, _ := pairedMethods(verificationMethod)
	return verificationMethod, ml
}

// SLHDSA128VerificationMethodFor is the SLH-DSA verificationMethod that pairs
// with an Ed25519 one: the #key-3 slot of the same DID.
func SLHDSA128VerificationMethodFor(verificationMethod string) string {
	_, slh := pairedMethods(verificationMethod)
	return slh
}
