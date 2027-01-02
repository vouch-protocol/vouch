package signer

import (
	"encoding/json"
	"fmt"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/shown"
)

// The keys of the vitals services a guard trusts, for the second signature
// of their live passes, job passes and count answers (new in 5.1.0). The
// second key comes only from a place the guard trusts already: a pin in the
// policy (trust.keys), the key given to its job store, or a job card whose
// owner the policy pins with the ML-DSA key the card is signed with. Never
// from a pass or an answer.

// GuardDetailOtherVitalsKey is the detail when a job card names another key
// for its vitals service than this server has.
const GuardDetailOtherVitalsKey = "the job card names another key for its vitals service than this server has"

// checkVitalsKeys refuses a policy that asks for both signatures and pins no
// ML-DSA key for a vitals service it trusts: no live pass of it could be
// checked.
func checkVitalsKeys(p GuardPolicy) error {
	if !p.requirePostQuantum() {
		return nil
	}
	for _, did := range p.TrustedVitals {
		if p.Keys[did].MLDSA == "" {
			return fmt.Errorf("%w: heartbeat.vitals: %s has no ML-DSA key, so this guard cannot check the second "+
				"signature of its live passes. Add \"mldsa\": \"u...\" to its entry in trust.keys (the service prints "+
				"the key with vouch whoami --mldsa-key), or set credential.requirePostQuantum to false",
				ErrGuardPolicy, shown.DID(did))
		}
	}
	return nil
}

// firstGrant is the first grant of the credential's chain, or the credential
// itself: where a call under a job card has its card.
func firstGrant(credential map[string]any) map[string]any {
	subject, _ := credential["credentialSubject"].(map[string]any)
	chain, _ := subject["delegationChain"].([]any)
	if len(chain) > 0 {
		link, _ := chain[0].(map[string]any)
		if card, ok := link["parentCredential"].(map[string]any); ok {
			return card
		}
	}
	return credential
}

// cardJob is the card's job member (credentialSubject.intent.policy.job), or nil.
func cardJob(card map[string]any) map[string]any {
	node := card
	for _, name := range []string{"credentialSubject", "intent", "policy", "job"} {
		node, _ = node[name].(map[string]any)
	}
	return node
}

// countedAtVitals is the vitals service the card counts at, or "".
func countedAtVitals(card map[string]any) string {
	counted, _ := cardJob(card)["countedAt"].(map[string]any)
	vitals, _ := counted["vitals"].(string)
	return vitals
}

// cardVitalsKeys is job.vitalsKeys for a verified card: the ML-DSA key of the
// vitals service that counts it. The key this guard was given (in the
// policy, or with its job store) stands first. The one on the card counts
// when the policy pins the ML-DSA key of the card's owner.
func (g *Guard) cardVitalsKeys(card map[string]any) (JobVitalsKeysAnswer, error) {
	vitals := countedAtVitals(card)
	var given *DelegateeKeys
	if vitals != "" {
		if key := g.policy.Keys[vitals].MLDSA; key != "" {
			given = &DelegateeKeys{MLDSA: key}
		} else if store, ok := g.jobs.(*VitalsJobStore); ok && store.vitals == vitals && store.mldsaKey != "" {
			given = &DelegateeKeys{MLDSA: store.mldsaKey}
		}
	}
	return JobVitalsKeys(card, g.policy.Keys[issuerOf(card)].MLDSA, given)
}

// jobVitals is the vitals services' keys for a verified call under a job
// card counted at vitals: services, with the key of the service that counts
// the card. A note, and nil, when the card names another key for it than
// this guard was given.
func (g *Guard) jobVitals(credential map[string]any, vitals string, services map[string]any) (map[string]any, string) {
	said, err := g.cardVitalsKeys(firstGrant(credential))
	if err != nil {
		return nil, err.Error()
	}
	if said.Problem != "" {
		return nil, said.Problem + ": the card names another ML-DSA key for " + shown.DID(vitals) + " than this guard was given"
	}
	pinned, isPinned := g.policy.Keys[vitals]
	mldsa := ""
	if said.Keys != nil {
		mldsa = said.Keys.MLDSA
	}
	if mldsa == "" && !isPinned {
		return services, ""
	}
	out := make(map[string]any, len(services)+1)
	for did, key := range services {
		out[did] = key
	}
	ed := pinned.Ed25519
	if ed == "" {
		ed = vitals
	}
	var second any
	if mldsa != "" {
		second = mldsa
	}
	out[vitals] = map[string]any{"ed25519": ed, "mldsa": second}
	return out, ""
}

// counterFor is the guard's job store as a counter elsewhere, with the vitals
// service's key from card when the store was given none; nil for a store
// that counts here. checked is false for a card whose signatures nothing has
// checked yet.
func (g *Guard) counterFor(card map[string]any, checked bool) signedCallCounter {
	counter, ok := g.jobs.(signedCallCounter)
	if !ok {
		return nil
	}
	store, ok := g.jobs.(*VitalsJobStore)
	if !ok || store.mldsaKey != "" || card == nil {
		return counter
	}
	if !checked {
		// A card with two signatures names its owner's key.
		if key, _ := cardJob(card)["mldsaPublicKey"].(string); key == "" {
			return counter
		}
		if _, err := jobRule("job.cardVerify", map[string]any{"card": card}); err != nil {
			return counter
		}
	}
	said, err := g.cardVitalsKeys(card)
	if err != nil || said.Keys == nil || said.Keys.MLDSA == "" || said.Vitals != store.vitals {
		return counter
	}
	return store.withKey(said.Keys.MLDSA)
}

// cardOfText is the card of a signed call, from its text, or nil.
func cardOfText(text []byte) map[string]any {
	var credential map[string]any
	if json.Unmarshal(text, &credential) != nil || credential == nil {
		return nil
	}
	return firstGrant(credential)
}
