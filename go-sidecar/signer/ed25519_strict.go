// Strict Ed25519 checks, matching the Rust core's verify_strict.
//
// crypto/ed25519 accepts some public keys and signatures that the Rust core
// refuses: a public key whose y coordinate is written in a non-canonical way
// (y >= p), and keys or signature R values that are points of small order.
// A small-order public key is dangerous: with it, a signature made without any
// private key verifies for every message. So every Ed25519 check in this
// package goes through these helpers, which run the core's strict rules
// (vouch_proof_rules), and every implementation of Vouch Protocol refuses the
// same inputs.

package signer

import (
	"encoding/base64"
	"errors"
	"strings"
)

// Errors from the strict Ed25519 checks.
var (
	ErrEd25519KeyLength    = errors.New("Ed25519 public key must be 32 bytes")
	ErrEd25519NonCanonical = errors.New("Ed25519 point is not canonically encoded")
	ErrEd25519NotOnCurve   = errors.New("Ed25519 point is not on the curve")
	ErrEd25519SmallOrder   = errors.New("Ed25519 point has small order")
)

// CheckEd25519PublicKey reports why an Ed25519 public key is unusable: a wrong
// length, a non-canonical encoding, a point of small order, or a point off the
// curve. It returns nil for a key that is safe to verify with.
func CheckEd25519PublicKey(pub []byte) error {
	answer, err := proofRules("ed25519KeyProblem", map[string]any{
		"publicKey": base64.StdEncoding.EncodeToString(pub),
	}, nil)
	if err != nil {
		return err
	}
	problem, _ := answer["problem"].(string)
	switch {
	case problem == "":
		return nil
	case strings.HasSuffix(problem, "must be 32 bytes"):
		return ErrEd25519KeyLength
	case strings.HasSuffix(problem, "not a canonical encoding"):
		return ErrEd25519NonCanonical
	case strings.HasSuffix(problem, "small-order point"):
		return ErrEd25519SmallOrder
	default:
		return ErrEd25519NotOnCurve
	}
}

// verifyEd25519Strict checks an Ed25519 signature the way the Rust core's
// verify_strict does: the key must pass CheckEd25519PublicKey, the signature
// must be 64 bytes, its R must be a canonical point that is not of small
// order, and S must be below the group order. It never panics, whatever the
// lengths.
func verifyEd25519Strict(pub, message, sig []byte) bool {
	answer, err := proofRules("ed25519Verify", map[string]any{
		"publicKey": base64.StdEncoding.EncodeToString(pub),
		"message":   base64.StdEncoding.EncodeToString(message),
		"signature": base64.StdEncoding.EncodeToString(sig),
	}, nil)
	if err != nil {
		return false
	}
	valid, _ := answer["valid"].(bool)
	return valid
}

// VerifyEd25519Strict is the exported form of the strict check, for callers
// outside this package that verify raw Ed25519 signatures.
func VerifyEd25519Strict(pub, message, sig []byte) bool {
	return verifyEd25519Strict(pub, message, sig)
}
