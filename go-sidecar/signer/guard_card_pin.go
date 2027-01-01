package signer

import (
	"bytes"
	"strings"
)

// A call under a job card whose owner the guard pins with both keys may carry
// the Ed25519 proof alone, as the core's guard decides (card_owner_pinned):
// helpers are made while the job runs, so no guard can pin their ML-DSA keys.
// The card itself still needs both proofs, under the owner's pinned keys.

// noteJobCallEd25519Alone is the note of an allowed call under a job card
// that carries the Ed25519 proof alone, in the core's words.
const noteJobCallEd25519Alone = "the call under the job card is signed with Ed25519 alone"

// noteOnlyEd25519Checked starts the note when an ML-DSA proof below the card
// was not checked, since this guard has no ML-DSA key for who signed it. Their
// names follow.
const noteOnlyEd25519Checked = "only the Ed25519 signature was checked for"

// ed25519Note is the note of an allowed call under a job card that was
// checked, for somebody below the card, on Ed25519 alone. "" when there is
// nothing to say.
func ed25519Note(credential map[string]any, notChecked []string) string {
	if len(notChecked) > 0 {
		names := make([]string, len(notChecked))
		for i, did := range notChecked {
			names[i] = loggable(did)
		}
		return noteOnlyEd25519Checked + " " + strings.Join(names, ", ")
	}
	if !carriesMLDSAProof(credential) {
		return noteJobCallEd25519Alone
	}
	return ""
}

// noteNoMLDSAPin starts the log note for a credential that did not verify
// because the policy pins no ML-DSA key for a did:key it trusts.
const noteNoMLDSAPin = "post-quantum checks are on, and the policy pins no ML-DSA key for"

// noteNotDecidedByCard is the note when a call let through on its card's
// pinned owner is not one the card decides.
const noteNotDecidedByCard = "the call is not one the job card decides"

// noMLDSAPinNote is the note for the did:key did that has no ML-DSA key
// pinned, and how to pin it.
func noMLDSAPinNote(did string) string {
	ed25519 := strings.TrimPrefix(did, "did:key:")
	return noteNoMLDSAPin + " " + did + ": a did:key names only its Ed25519 key. Pin its ML-DSA key in trust.keys: \"" +
		did + "\": {\"ed25519\": \"" + ed25519 + "\", \"mldsa\": \"<what vouch whoami --mldsa-key prints on the signer's computer>\"}"
}

// chainGrants is the grants of a credential's embedded chain, root first.
func chainGrants(credential map[string]any) []map[string]any {
	subject, _ := credential["credentialSubject"].(map[string]any)
	links, _ := subject["delegationChain"].([]any)
	var grants []map[string]any
	for _, link := range links {
		one, _ := link.(map[string]any)
		if grant, ok := one["parentCredential"].(map[string]any); ok {
			grants = append(grants, grant)
		}
	}
	return grants
}

// issuerDIDOf is a credential's issuer DID (a text, or an object's id), else "".
func issuerDIDOf(credential map[string]any) string {
	issuer := credential["issuer"]
	if object, ok := issuer.(map[string]any); ok {
		issuer = object["id"]
	}
	did, _ := issuer.(string)
	if !strings.HasPrefix(did, "did:") || len(did) <= 4 {
		return ""
	}
	return did
}

// mldsaRaw is the raw ML-DSA public key a Multikey ("u...") names, of any
// level, else nil.
func mldsaRaw(key any) []byte {
	text, _ := key.(string)
	if !strings.HasPrefix(text, "u") {
		return nil
	}
	algorithm, raw, err := MultikeyDecode(text)
	if err != nil || !isMLDSALevel(algorithm) {
		return nil
	}
	return raw
}

// cardOwnerPinned is true when credential's chain starts with a job card
// whose owner this policy pins with an ML-DSA key, and the card names that
// same key.
func (g *Guard) cardOwnerPinned(credential map[string]any) bool {
	grants := chainGrants(credential)
	if len(grants) == 0 {
		return false
	}
	root := grants[0]
	subject, ok := root["credentialSubject"].(map[string]any)
	if !ok {
		return false
	}
	// A card is a root grant: never one under another grant.
	if _, under := subject["parentGrantDigest"]; under {
		return false
	}
	if links, _ := subject["delegationChain"].([]any); len(links) > 0 {
		return false
	}
	intent, _ := subject["intent"].(map[string]any)
	policy, _ := intent["policy"].(map[string]any)
	job, there := policy["job"]
	if !there {
		return false
	}
	// The card as the core reads it: one it does not take names no key.
	read, err := jobRule("job.validate", map[string]any{"card": job})
	if err != nil {
		return false
	}
	card, _ := read["card"].(map[string]any)
	named := mldsaRaw(card["mldsaPublicKey"])
	owner := issuerDIDOf(root)
	if owner == "" || named == nil {
		return false
	}
	pin, pinned := g.policy.Keys[owner]
	if !pinned {
		return false
	}
	key := mldsaRaw(pin.MLDSA)
	return key != nil && bytes.Equal(key, named)
}

// carriesMLDSAProof is true when the credential carries an ML-DSA proof, as
// the core counts its proofs.
func carriesMLDSAProof(credential map[string]any) bool {
	for _, suite := range ProofSuites(credential) {
		if strings.HasPrefix(suite, "mldsa") {
			return true
		}
	}
	return false
}

// unpinnedNote is, for the server's log when a credential did not verify, the
// note for the did:key this policy trusts (the caller, or the owner of the
// card its chain starts with) that has no ML-DSA key pinned while the check
// needed one, and how to pin it. "" when there is none. The caller is told no
// more than before.
func (g *Guard) unpinnedNote(credential map[string]any, claimed string, postQuantum bool) string {
	if !postQuantum && !carriesMLDSAProof(credential) {
		return ""
	}
	owner := ""
	if grants := chainGrants(credential); len(grants) > 0 {
		owner = issuerDIDOf(grants[0])
	}
	for _, did := range []string{claimed, owner} {
		if strings.HasPrefix(did, "did:key:z6Mk") && g.names(did) && g.policy.Keys[did].MLDSA == "" {
			return noMLDSAPinNote(did)
		}
	}
	return ""
}

// isUnpinnedNote is true when note is the missing ML-DSA pin note for a
// did:key this policy names: the policy's own text, so a log line shows it as
// written.
func (g *Guard) isUnpinnedNote(note string) bool {
	rest, found := strings.CutPrefix(note, noteNoMLDSAPin+" did:key:")
	if !found {
		return false
	}
	key, _, _ := strings.Cut(rest, ":")
	did := "did:key:" + key
	return g.names(did) && note == noMLDSAPinNote(did)
}
