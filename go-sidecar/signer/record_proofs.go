package signer

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/cloudflare/circl/sign"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/pqdefault"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/shown"
)

// Signed records (budgets, reputation, decisions, authority states, audit
// heads) carry two signatures, Ed25519 and ML-DSA, and a check asks for both
// (new in 5.1.0).

// RecordSigning is how a record is signed (new in 5.1.0).
type RecordSigning struct {
	// PostQuantum nil, the default, means true: the record carries both
	// signatures, and a signer with no ML-DSA key is refused (`vouch init
	// --add-post-quantum-key` adds one). Bool(false) signs with the Ed25519
	// key alone.
	PostQuantum *bool
}

// RecordChecking is how a record's second signature is checked (new in 5.1.0).
type RecordChecking struct {
	// MLDSAPublicKey is the signer's ML-DSA public key, from a place you
	// trust: a sign.PublicKey, raw bytes, or a "u" Multikey, as
	// `vouch whoami --mldsa-key` prints it.
	MLDSAPublicKey any
	// RequirePostQuantum nil, the default, means true. Bool(false) reads a
	// record with one signature, made with 5.0.0 or older. A second
	// signature that is there must still hold under MLDSAPublicKey when it
	// is given.
	RequirePostQuantum *bool
}

// AuthorityChecking is how the second signature of a trusted authority's
// states is checked (new in 5.1.0).
type AuthorityChecking struct {
	// MLDSAKeys is {authority DID: its ML-DSA public key}.
	MLDSAKeys map[string]sign.PublicKey
	// RequirePostQuantum nil, the default, means true. Bool(false) reads a
	// state with one signature, made with 5.0.0 or older.
	RequirePostQuantum *bool
}

// given is the options of a call that may leave them out.
func given[T any](options []T) T {
	var none T
	if len(options) == 0 {
		return none
	}
	return options[0]
}

// mldsaKey is an ML-DSA public key as the core's checks read it, or nil for
// none. What is no such key goes on as text the core refuses, so a wrong key
// never reads as no key.
func mldsaKey(key any) any {
	raw, isRaw := key.([]byte)
	if public, ok := key.(sign.PublicKey); ok {
		raw, isRaw = mldsaPublicBytes(public), true
		if isNilValue(public) {
			return nil
		}
	}
	if !isRaw {
		if isNilValue(key) || key == "" {
			return nil
		}
		return key
	}
	text, err := EncodeMLDSAPublic(raw)
	if err != nil {
		return "not an ML-DSA public key"
	}
	return text
}

// members writes the check of a second signature into a request.
func (c RecordChecking) members(request map[string]any) {
	if key := mldsaKey(c.MLDSAPublicKey); key != nil {
		request["mldsaPublicKey"] = key
	}
	request["requirePostQuantum"] = pqdefault.Resolve(c.RequirePostQuantum)
}

// recordKey refuses a signer that cannot make the second signature of a
// record. It never lets one through with one signature.
func (s *Signer) recordKey() error {
	if s.signFunc != nil {
		return fmt.Errorf("the key of %s is held elsewhere, so it signs with the Ed25519 key alone: "+
			"sign with PostQuantum: signer.Bool(false)", shown.DID(s.did))
	}
	if isNilValue(s.mldsaPrivate) {
		return s.noMLDSA()
	}
	return nil
}

// signRecordWith sets record["proof"]: both signatures, or the Ed25519 one
// alone when postQuantum is false.
func (s *Signer) signRecordWith(record map[string]any, postQuantum *bool, created time.Time) error {
	if !pqdefault.Resolve(postQuantum) {
		return s.signRecord(record, "", created)
	}
	if err := s.recordKey(); err != nil {
		return err
	}
	proof, err := BuildDualProof(record, BuildProofSetOptions{
		Ed25519PrivateKey:         s.ed25519Private,
		MLDSAPrivateKey:           s.mldsaPrivate,
		Ed25519VerificationMethod: s.VerificationMethodID(),
		MLDSAVerificationMethod:   s.MLDSAVerificationMethodID(),
		Created:                   created,
	})
	if err != nil {
		return err
	}
	record["proof"] = proof
	return nil
}

// attachUnsigned signs what a rule left to sign, with the identity rule
// "attach": both signatures, or the Ed25519 one alone when postQuantum is
// false. The Ed25519 key stays in the signer, and the core makes the ML-DSA
// signature.
func attachUnsigned(s *Signer, unsigned map[string]any, postQuantum *bool) (map[string]any, error) {
	both := pqdefault.Resolve(postQuantum)
	if both {
		if err := s.recordKey(); err != nil {
			return nil, err
		}
	}
	input, _ := unsigned["signingInput"].(string)
	signature, err := s.signInput(input)
	if err != nil {
		return nil, err
	}
	request := map[string]any{
		"fn":        "attach",
		"prepared":  unsigned["prepared"],
		"publicKey": base64.StdEncoding.EncodeToString(s.PublicKeyEd25519()),
		"signature": signature,
	}
	secrets := map[string][]byte{}
	if both {
		secret, err := s.mldsaPrivate.MarshalBinary()
		if err != nil {
			return nil, fmt.Errorf("marshal ML-DSA private: %w", err)
		}
		defer clear(secret)
		public := mldsaPublicBytes(s.mldsaPublic)
		if public == nil {
			return nil, errors.New("vouch: this signer has no ML-DSA public key")
		}
		request["mldsaPublicKey"] = b64std(public)
		secrets["mldsaSecretKey"] = secret
	}
	raw, err := core.IdentityRulesSecret(request, secrets)
	if err != nil {
		return nil, coreError(err)
	}
	var out struct {
		Credential map[string]any `json:"credential"`
	}
	if err := decodeExact(raw, &out); err != nil {
		return nil, err
	}
	return out.Credential, nil
}

// trustedJSON is the core's form of trusted authorities: {DID: base64 key}, or
// {DID: {"ed25519", "mldsa"}} for one whose ML-DSA key is known.
func trustedJSON(trusted map[string]ed25519.PublicKey, mldsa map[string]sign.PublicKey) map[string]any {
	out := make(map[string]any, len(trusted))
	for did, key := range trusted {
		var ed any
		if key != nil {
			ed = base64.StdEncoding.EncodeToString(key)
		}
		out[did] = ed
		if second := mldsaKey(mldsa[did]); second != nil {
			out[did] = map[string]any{"ed25519": ed, "mldsa": second}
		}
	}
	return out
}
