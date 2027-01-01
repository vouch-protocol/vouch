package signer

import (
	"bytes"
	"regexp"
	"strings"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
)

// The log's words about the keys of the agents in a chain. A job card names the
// ML-DSA key of the agent it is for, and each grant below it the key of its
// helper, so the owner's two keys are all a guard has to pin. An agent whose
// ML-DSA key nothing here names is checked on its Ed25519 proof, only under a
// card whose owner the guard pins with both keys, as the core's guard decides
// (card_owner_pinned). The card itself always needs both proofs.

// noteJobCallEd25519Alone is the note of an allowed call under a job card
// that carries the Ed25519 proof alone, where one signature is enough, in the
// core's words.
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

// noteGrantNamesNoKey starts the log note for an agent whose grant does not
// say which ML-DSA key is its own, in the core's words.
const noteGrantNamesNoKey = "a grant does not name the ML-DSA key of"

// grantNamesNoKeyNote is that note for the agent did, and the two ways out.
func grantNamesNoKeyNote(did string) string {
	return noteGrantNamesNoKey + " " + did + ". Have the agent write its line with `vouch whoami --keys > agent.txt`, " +
		"and make its grant or job card again for that line (`vouch delegate --to agent.txt`). Or pin its key here: " +
		"`vouch trust --mldsa-key agent.txt`. A helper made with 5.1.0 or later needs neither"
}

// ed25519DID is a did:key of an Ed25519 key: plain letters and digits, so safe
// in a log line.
var ed25519DID = regexp.MustCompile(`^did:key:z6Mk[1-9A-HJ-NP-Za-km-z]{44}`)

// isGrantNamesNoKeyNote is true for this guard's own words about a did:key,
// whatever the caller sent.
func isGrantNamesNoKeyNote(note string) bool {
	rest, found := strings.CutPrefix(note, noteGrantNamesNoKey+" ")
	did := ed25519DID.FindString(rest)
	return found && did != "" && note == grantNamesNoKeyNote(did)
}

// noteOneSignature starts the log note for a call or a grant with one
// signature, where the policy asks for both, in the core's words.
const noteOneSignature = "this policy asks for two signatures, Ed25519 and ML-DSA, and"

const oneSignatureFix = " has Ed25519 alone. Make the grant and sign the call with Vouch Protocol 5.1.0 or later, " +
	"which signs with both. To take one signature instead, set credential.requirePostQuantum to false in this policy"

const (
	oneSignatureCall  = noteOneSignature + " the call" + oneSignatureFix
	oneSignatureGrant = noteOneSignature + " a grant in its chain" + oneSignatureFix
)

// oneSignatureNote is that note when the call or a grant of its chain carries
// the Ed25519 proof alone, else "".
func oneSignatureNote(credential map[string]any) string {
	if !checkedPostQuantumProof(credential, true) {
		return oneSignatureCall
	}
	for _, grant := range chainGrants(credential) {
		if !checkedPostQuantumProof(grant, true) {
			return oneSignatureGrant
		}
	}
	return ""
}

// signerNoGrantNames is the first signer below the root whose ML-DSA proof has
// no key to check it with: this policy pins none, and the grant it signs under
// names none. "" when there is none.
func (g *Guard) signerNoGrantNames(credential map[string]any, claimed string) string {
	grants := chainGrants(credential)
	for i, grant := range grants {
		signed, did := credential, claimed
		if i+1 < len(grants) {
			signed = grants[i+1]
			did = issuerDIDOf(signed)
		}
		if did == "" || ed25519DID.FindString(did) != did || g.policy.Keys[did].MLDSA != "" {
			continue
		}
		subject, _ := grant["credentialSubject"].(map[string]any)
		intent, _ := subject["intent"].(map[string]any)
		named, _ := intent["delegateeKeys"].(map[string]any)
		if _, there := named["mldsa"]; !there && carriesMLDSAProof(signed) {
			return did
		}
	}
	return ""
}

// causeKeyNotKnown and causeProofMissing are why a grant was refused, in the
// core's words.
const (
	causeKeyNotKnown  = "a proof whose key is not known"
	causeProofMissing = "a post-quantum proof is missing"
)

// reasonNamedSigner is the verifier's reason when a signer this server names
// itself was checked with no key of the server's own.
const reasonNamedSigner = "missing_mldsa_key"

// reasonNoMLDSAKey is the verifier's reason when the chain holds and nobody
// says which ML-DSA key the caller has.
const reasonNoMLDSAKey = "no ML-DSA key to check the post-quantum proof with"

// reasonNeedsPQProof is the verifier's reason when a call has one signature
// and needs both.
const reasonNeedsPQProof = "a post-quantum proof is required"

// noteNoSpiffeIDs is the log note when the peer check cannot say whom it
// knows, and only a grant says which ML-DSA key an agent has.
const noteNoSpiffeIDs = "only a grant names the ML-DSA key of an agent in this chain, and the peer check cannot say " +
	"whether it knows that agent. Add SpiffeIDs(did string) []string to it: it returns the SPIFFE IDs you keep for " +
	"that agent, or none. Or pin the agent's key in trust.keys"

// noteNoRuleDIDs is the same for a GuardPolicy written in code that does not
// say which agents its rules name.
const noteNoRuleDIDs = "only a grant names the ML-DSA key of an agent in this chain, and the guard's policy does not " +
	"say whether its rules name that agent. Set GuardPolicy.RuleDIDs to the DIDs your rules name, or to an empty " +
	"list. Or pin the agent's key in trust.keys"

// spiffeKnower is a PeerCheck that can say whom it knows. spiffe.Bindings is
// one.
type spiffeKnower interface {
	SpiffeIDs(did string) []string
}

// coreCallersByName is the core's answer to whom a policy names, itself or in
// also.
func coreCallersByName(document map[string]any, also []string) (map[string]bool, error) {
	answer, err := core.PolicyRules(map[string]any{
		"fn": "callersByName", "document": document, "also": append([]string{}, also...),
	})
	if err != nil {
		return nil, err
	}
	var out struct {
		DIDs []string `json:"dids"`
	}
	if err := core.Into(answer, &out); err != nil {
		return nil, err
	}
	names := make(map[string]bool, len(out.DIDs))
	for _, did := range out.DIDs {
		names[did] = true
	}
	return names, nil
}

// namesDocument is what the core reads of this policy to say whom it names,
// as a policy document writes it.
func (p GuardPolicy) namesDocument() map[string]any {
	keys := map[string]any{}
	for did := range p.Keys {
		keys[did] = nil
	}
	rules := make([]any, 0, len(p.RuleDIDs))
	for _, did := range p.RuleDIDs {
		rules = append(rules, map[string]any{"did": did})
	}
	return map[string]any{
		"trust": map[string]any{
			"issuers": append([]string{}, p.Issuers...), "keys": keys, "roots": append([]string{}, p.Roots...),
		},
		"credential": map[string]any{
			"requirePostQuantum": p.requirePostQuantum(), "requireSuites": append([]string{}, p.RequireSuites...),
		},
		"heartbeat": map[string]any{"vitals": append([]string{}, p.TrustedVitals...)},
		"rules":     rules,
	}
}

// claimedChain is the DIDs a credential's delegation chain names, as claimed.
func claimedChain(credential map[string]any) []string {
	subject, _ := credential["credentialSubject"].(map[string]any)
	links, _ := subject["delegationChain"].([]any)
	var dids []string
	for _, item := range links {
		link, _ := item.(map[string]any)
		for _, name := range []string{"issuer", "subject"} {
			if did, ok := link[name].(string); ok {
				dids = append(dids, did)
			}
		}
	}
	return dids
}

// callersByName is the signers of this call that the server names itself: in
// its policy, in the adapter's own list, or in the SPIFFE bindings it keeps
// (SpiffeIDs of the peer check). A peer check that cannot say whom it knows
// may know each of them, and so may the rules of a policy that does not say
// whom they name: then no key counts that a grant further down names. The core
// says so (callersByName), for every guard alike.
func (g *Guard) callersByName(claimed string, credential map[string]any, call GuardCall) []string {
	knower, says := g.peer.(spiffeKnower)
	unsaid := (g.peer != nil && !says) || g.policy.RuleDIDs == nil
	var signers, more []string
	for _, did := range append([]string{claimed}, claimedChain(credential)...) {
		if containsDID(signers, did) {
			continue
		}
		signers = append(signers, did)
		if !g.byName[did] && (unsaid || containsDID(call.CallersByName, did) || (says && len(knower.SpiffeIDs(did)) > 0)) {
			more = append(more, did)
		}
	}
	known := g.byName
	if len(more) > 0 {
		found, err := coreCallersByName(g.namesDocument, more)
		if err != nil {
			return signers
		}
		known = found
	}
	named := []string{}
	for _, did := range signers {
		if known[did] {
			named = append(named, did)
		}
	}
	return named
}

// namedSignerNote is, for the server's log, the note for the signer this
// server names itself, below the first agent of the chain, that has no ML-DSA
// key pinned here. "" when there is none.
func (g *Guard) namedSignerNote(credential map[string]any, claimed string, byName []string) string {
	below := []string{claimed}
	grants := chainGrants(credential)
	for i := len(grants) - 1; i >= 2; i-- {
		below = append(below, issuerDIDOf(grants[i]))
	}
	for _, did := range below {
		if strings.HasPrefix(did, "did:key:z6Mk") && containsDID(byName, did) && g.policy.Keys[did].MLDSA == "" {
			return noMLDSAPinNote(did)
		}
	}
	return ""
}

// unsaidNote is the note for what cannot say whom it knows, or "".
func (g *Guard) unsaidNote() string {
	if g.peer != nil {
		if _, says := g.peer.(spiffeKnower); !says {
			return noteNoSpiffeIDs
		}
	}
	if g.policy.RuleDIDs == nil {
		return noteNoRuleDIDs
	}
	return ""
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
		if strings.HasPrefix(did, "did:key:z6Mk") && (g.names(did) || g.byName[did]) && g.policy.Keys[did].MLDSA == "" {
			return noMLDSAPinNote(did)
		}
	}
	return ""
}

// isUnpinnedNote is true when note is the missing ML-DSA pin note for a
// did:key this policy names: the policy's own text, so a log line shows it as
// written.
func (g *Guard) isUnpinnedNote(note, issuer string) bool {
	// The caller's own note names the caller, a did:key of plain letters.
	if strings.HasPrefix(issuer, "did:key:z6Mk") && note == noMLDSAPinNote(issuer) {
		return true
	}
	if note == oneSignatureCall || note == oneSignatureGrant || isGrantNamesNoKeyNote(note) {
		return true
	}
	rest, found := strings.CutPrefix(note, noteNoMLDSAPin+" did:key:")
	if !found {
		return false
	}
	key, _, _ := strings.Cut(rest, ":")
	did := "did:key:" + key
	return (g.names(did) || g.byName[did]) && note == noMLDSAPinNote(did)
}
