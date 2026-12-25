// Package proofrule holds the rule that ties a Data Integrity proof to the
// credential's issuer, for the packages of the Go port. The rule itself runs
// in the Rust core (vouch_proof_rules), the same in every Vouch Protocol
// implementation; test-vectors/proof-set/issuer.json is the shared contract.
package proofrule

import (
	"unicode/utf8"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
)

// NamesIssuer reports whether a proof's verificationMethod names a key of
// issuer. An Ed25519 proof by a did:key issuer names exactly <did>#<mb> (the
// key value) or <did>#key-1. Any other DID, and every post-quantum proof,
// needs the part before '#' to be the issuer.
func NamesIssuer(proof map[string]any, issuer string) bool {
	return ask("proofNamesIssuer", "names",
		[]string{"cryptosuite", "verificationMethod"}, proof, issuer)
}

// BoundToIssuer reports whether issuer is a DID, the proof is for
// assertionMethod and it names a key of issuer (NamesIssuer): the rule the
// full check gives every proof of a credential.
func BoundToIssuer(proof map[string]any, issuer string) bool {
	return ask("proofBoundToIssuer", "bound",
		[]string{"cryptosuite", "verificationMethod", "proofPurpose"}, proof, issuer)
}

// ask puts one yes-or-no question about a proof and an issuer to the core.
// Only the named text members of the proof go to the core. Text that is not
// valid UTF-8, and anything the core refuses, is a no.
func ask(op, answerKey string, fields []string, proof map[string]any, issuer string) bool {
	if !utf8.ValidString(issuer) {
		return false
	}
	named := map[string]any{}
	for _, k := range fields {
		if v, ok := proof[k].(string); ok {
			if !utf8.ValidString(v) {
				return false
			}
			named[k] = v
		}
	}
	out, err := core.ProofRules(map[string]any{"op": op, "proof": named, "issuer": issuer}, nil)
	if err != nil {
		return false
	}
	var answer map[string]any
	if err := core.Into(out, &answer); err != nil {
		return false
	}
	yes, _ := answer[answerKey].(bool)
	return yes
}
