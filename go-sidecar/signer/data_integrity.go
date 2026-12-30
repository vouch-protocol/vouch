// Data Integrity proof builder and verifier, eddsa-jcs-2022 cryptosuite.
//
// Implements §3.1 of [VC-DI-EDDSA]:
//
//	https://www.w3.org/TR/vc-di-eddsa/#eddsa-jcs-2022
//
// The rules (the proof configuration, the 64-byte W3C Data Integrity signing
// input, the pre-alignment signing input, the proof shape, the strict
// proofValue and key checks, and verification) run in the Rust core
// (vouch_proof_rules), the same code every Vouch Protocol SDK calls. Go keeps
// the key: it signs the signing input the core hands it, with a key held in
// this process or through a Sign callback.

package signer

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/proofrule"
)

const (
	CryptosuiteEddsaJcs2022 = "eddsa-jcs-2022"
	ProofTypeDataIntegrity  = "DataIntegrityProof"
)

// DataIntegrityProof represents a Data Integrity proof object.
type DataIntegrityProof struct {
	// Context is a copy of the document's @context (nil when the document has
	// none), as eddsa-jcs-2022 describes.
	Context            any    `json:"@context,omitempty"`
	Type               string `json:"type"`
	Cryptosuite        string `json:"cryptosuite"`
	Created            string `json:"created"`
	VerificationMethod string `json:"verificationMethod"`
	ProofPurpose       string `json:"proofPurpose"`
	ProofValue         string `json:"proofValue,omitempty"`
}

// BuildProofOptions configures BuildDataIntegrityProof.
//
// Provide either PrivateKey (signed in process) or Sign, a callback that takes
// the 64-byte signing input and returns the 64-byte Ed25519 signature. The Sign
// form lets the key live where this process cannot read it (an OS secure
// element, a sidecar, a cloud KMS/HSM, or an MPC quorum). If both are set, Sign
// wins.
type BuildProofOptions struct {
	PrivateKey         ed25519.PrivateKey
	Sign               func(digest []byte) []byte
	VerificationMethod string
	ProofPurpose       string // defaults to "assertionMethod"
	Created            time.Time
}

// unsecuredDocument returns a shallow copy of the credential with any proof
// member removed.
func unsecuredDocument(credential map[string]any) map[string]any {
	doc := copyMap(credential)
	delete(doc, "proof")
	return doc
}

// bytesField reads a standard-base64 member of a core answer.
func bytesField(answer map[string]any, name string) ([]byte, error) {
	text, _ := answer[name].(string)
	return base64.StdEncoding.DecodeString(text)
}

// SignerVerificationMethod is the verificationMethod an Ed25519 proof by did
// names. A did:key names its key the way the did:key method does, with the
// key value as the fragment (did:key:<mb>#<mb>); any other DID names
// <did>#key-1.
func SignerVerificationMethod(did string) string {
	answer, err := proofRules("signerMethod", map[string]any{"did": did}, nil)
	if err != nil {
		// The core reads any text; a DID that is not valid UTF-8 names #key-1.
		return did + "#key-1"
	}
	vm, _ := answer["verificationMethod"].(string)
	return vm
}

// ProofNamesIssuer reports whether a proof's verificationMethod names a key
// of issuer. An Ed25519 proof by a did:key issuer names exactly <did>#<mb>
// (the key value) or <did>#key-1. Any other DID, and every post-quantum
// proof, needs the part before '#' to be the issuer.
func ProofNamesIssuer(proof map[string]any, issuer string) bool {
	return proofrule.NamesIssuer(proof, issuer)
}

// HashData computes the 64-byte W3C Data Integrity signing input for a JCS
// cryptosuite: SHA-256 of the canonical proof configuration joined with SHA-256
// of the canonical unsecured document, proof configuration hash first. This is
// the value that gets signed. A proof that carries an @context the document's
// @context does not start with is refused.
func HashData(credential, unsignedProof map[string]any) ([]byte, error) {
	answer, err := proofRules("hashData", map[string]any{
		"document": credential, "proof": unsignedProof,
	}, nil)
	if err != nil {
		return nil, err
	}
	return bytesField(answer, "hashData")
}

// LegacyProofDigest computes the pre-alignment signing input: a single SHA-256
// over the JCS canonical form of the credential with the unsigned proof
// attached under "proof". Retained so credentials issued before the Data
// Integrity alignment continue to verify. Never used for new proofs.
func LegacyProofDigest(credential, unsignedProof map[string]any) ([]byte, error) {
	answer, err := proofRules("legacyDigest", map[string]any{
		"document": credential, "proof": unsignedProof,
	}, nil)
	if err != nil {
		return nil, err
	}
	return bytesField(answer, "digest")
}

// prepareProof asks the core for the unsigned proof of a cryptosuite and its
// signing input.
func prepareProof(document map[string]any, cryptosuite, verificationMethod, purpose string, created time.Time) (map[string]any, []byte, error) {
	answer, err := proofRules("prepare", map[string]any{
		"document":           document,
		"cryptosuite":        cryptosuite,
		"verificationMethod": verificationMethod,
		"proofPurpose":       purpose,
		"created":            formatISO8601(created),
	}, nil)
	if err != nil {
		return nil, nil, err
	}
	proof, _ := answer["proof"].(map[string]any)
	input, err := bytesField(answer, "signingInput")
	if err != nil || proof == nil {
		return nil, nil, errors.New("the core answered no signing input")
	}
	return proof, input, nil
}

// attachSignature puts a signature on an unsigned proof (the encoding of its
// cryptosuite, the size checked).
func attachSignature(proof map[string]any, signature []byte) (map[string]any, error) {
	answer, err := proofRules("attach", map[string]any{
		"proof": proof, "signature": base64.StdEncoding.EncodeToString(signature),
	}, nil)
	if err != nil {
		return nil, err
	}
	signed, _ := answer["proof"].(map[string]any)
	if signed == nil {
		return nil, errors.New("the core answered no proof")
	}
	return signed, nil
}

// BuildDataIntegrityProof generates a Data Integrity proof for the given
// credential map. The caller is responsible for attaching the returned
// proof to the credential (e.g. credential["proof"] = proof).
//
// Conforms to eddsa-jcs-2022.
func BuildDataIntegrityProof(
	credential map[string]any,
	opts BuildProofOptions,
) (DataIntegrityProof, error) {
	if opts.Sign == nil && opts.PrivateKey == nil {
		return DataIntegrityProof{}, errors.New("BuildProofOptions needs a PrivateKey or a Sign callback")
	}
	purpose := opts.ProofPurpose
	if purpose == "" {
		purpose = "assertionMethod"
	}
	created := opts.Created
	if created.IsZero() {
		created = time.Now().UTC()
	}
	unsigned, signingInput, err := prepareProof(credential, CryptosuiteEddsaJcs2022, opts.VerificationMethod, purpose, created)
	if err != nil {
		return DataIntegrityProof{}, err
	}
	var signature []byte
	if opts.Sign != nil {
		signature = opts.Sign(signingInput)
		// A backend that failed (a cloud key service that could not be
		// reached, say) hands back no signature. Never emit a proof without one.
		if len(signature) != ed25519.SignatureSize {
			return DataIntegrityProof{}, errors.New("the signing backend returned no valid signature")
		}
	} else {
		signature = ed25519.Sign(opts.PrivateKey, signingInput)
	}
	signed, err := attachSignature(unsigned, signature)
	if err != nil {
		return DataIntegrityProof{}, err
	}
	text := func(k string) string { s, _ := signed[k].(string); return s }
	return DataIntegrityProof{
		Context:            signed["@context"],
		Type:               text("type"),
		Cryptosuite:        text("cryptosuite"),
		Created:            text("created"),
		VerificationMethod: text("verificationMethod"),
		ProofPurpose:       text("proofPurpose"),
		ProofValue:         text("proofValue"),
	}, nil
}

// VerifyDataIntegrityProof verifies the proof attached to the given
// credential against the public key. Returns true on success, false on
// signature failure. Returns an error on malformed proof structure, including
// a proofValue or a key the strict Ed25519 rules refuse.
//
// The aligned 64-byte signing input is tried first. If the signature does not
// match, the pre-alignment 32-byte digest is tried, so credentials issued
// before the Data Integrity alignment still verify.
//
// The answer is about the signature and the key you pass. Someone other than
// the issuer may sign a document (an endorsement, a co-signature), so this
// call does not compare the names: use ProofNamesIssuer for that, or
// VerifyWithReason, which checks everything.
func VerifyDataIntegrityProof(
	credential map[string]any,
	publicKey ed25519.PublicKey,
) (bool, error) {
	answer, err := proofRules("verify", map[string]any{
		"document":  credential,
		"publicKey": base64.StdEncoding.EncodeToString(publicKey),
	}, nil)
	if err != nil {
		return false, err
	}
	valid, _ := answer["valid"].(bool)
	return valid, nil
}

// decodeProofValue decodes a proofValue of a cryptosuite under the strict
// rules (base58btc for Ed25519 with a strict signature, base64url of the
// exact size for each ML-DSA level and SLH-DSA).
func decodeProofValue(cryptosuite string, raw any) ([]byte, error) {
	answer, err := proofRules("decodeProofValue", map[string]any{
		"cryptosuite": cryptosuite, "proofValue": raw,
	}, nil)
	if err != nil {
		return nil, err
	}
	return bytesField(answer, "signature")
}

// decodeEd25519ProofValue decodes an eddsa-jcs-2022 proofValue.
func decodeEd25519ProofValue(raw any) ([]byte, error) {
	return decodeProofValue(CryptosuiteEddsaJcs2022, raw)
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

func proofToMap(p DataIntegrityProof) map[string]any {
	m := map[string]any{
		"type":               p.Type,
		"cryptosuite":        p.Cryptosuite,
		"created":            p.Created,
		"verificationMethod": p.VerificationMethod,
		"proofPurpose":       p.ProofPurpose,
	}
	if p.ProofValue != "" {
		m["proofValue"] = p.ProofValue
	}
	if p.Context != nil {
		m["@context"] = p.Context
	}
	return m
}

func copyMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func formatISO8601(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05Z")
}
