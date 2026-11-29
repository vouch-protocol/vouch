// JSON Canonicalization Scheme (JCS) per RFC 8785.
//
// Mirrors vouch/jcs.py and typescript/src/jcs.ts. Cross-implementation
// interop is REQUIRED: Python, TypeScript, and Go MUST produce byte-identical
// output for the same input. Verified against test-vectors/jcs/vectors.json.
// The implementation lives in internal/jcs so the attenuation package can
// measure a chain's JCS size with the same code.

package signer

import "github.com/vouch-protocol/vouch/go-sidecar/internal/jcs"

// Canonicalize returns the RFC 8785 canonical form of the given Go value
// as a UTF-8 byte sequence. Maps with string keys are sorted by their UTF-16
// code units, integers render without exponents, strings are escaped per JSON.
func Canonicalize(value any) ([]byte, error) { return jcs.Canonicalize(value) }

// CanonicalizeString is Canonicalize returning a string.
func CanonicalizeString(value any) (string, error) { return jcs.CanonicalizeString(value) }

// CanonicalizeJSON canonicalizes raw JSON text.
func CanonicalizeJSON(input []byte) ([]byte, error) { return jcs.CanonicalizeJSON(input) }
