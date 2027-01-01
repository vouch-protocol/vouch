// The Vouch Credential on an A2A Agent Card: signing one and checking one. The
// rules are the core's (core/vouch-core/src/agent_card.rs). The Python reference
// is vouch.guard.a2a and vouch.integrations.a2a.

package signer

import (
	"encoding/json"
	"errors"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/pyjson"
)

// What the credential on an Agent Card must name, and the refusal details for a
// card.
const (
	AgentCardAction   = "operate"
	AgentCardResource = "a2a:agent-card"
	// AgentCardField is the member that holds a card's credential: a member of
	// the card, or of the params of the extension A2AExtensionURI when the
	// card declares it.
	AgentCardField = "vouchCredential"
	// A2AExtensionURI is the A2A extension a card declares in
	// capabilities.extensions to hold its credential in the params of that
	// declaration. It counts when it is written exactly so. A signed call in an
	// A2A message goes in metadata under it.
	A2AExtensionURI = "https://github.com/vouch-protocol/vouch/blob/main/docs/interop/a2a-extension-v1.md"

	GuardDetailCardChanged = "the card does not match its credential: it was changed after signing, or the " +
		"credential was signed for another card"
	GuardDetailCardAddress    = "an address in the card is not a plain https address"
	GuardDetailCardForeign    = "an address in the card does not belong to the agent that signed it"
	GuardDetailCardPlace      = "the card must list the Vouch Protocol extension once, with its one credential in that entry's params.vouchCredential and none at the top"
	GuardDetailCardSignatures = "the card's signatures are not written the way A2A writes them"
)

// The most that a card may nest lists and objects.
const maxCardNesting = 128

// CheckAgentCard decides whether an Agent Card's credential is good for this
// card. card is the card as it was received: its JSON text ([]byte or string),
// which is the form to give when you have it, or a map.
//
// The credential must name the action "operate", the card's url as its target,
// "a2a:agent-card" as its resource and the digest of the whole card
// (intent.cardDigest). Every address where the agent is called must be a plain
// https address, and one the signer may speak for.
//
// On a card that declares the extension A2AExtensionURI, the credential is
// in the params of that declaration and nowhere else, and the digest leaves out
// A2A's own signatures too. This check does not verify them.
//
// A card is a page that many peers check, so its credential is not marked used.
// singleUse true marks it used once every check passed, and holds it to the
// lifetime cap of a call.
func (g *Guard) CheckAgentCard(card any, singleUse bool) GuardDecision {
	text, read, problem := readAgentCard(card)
	if problem != "" {
		return g.refuseBefore(guardDeny(GuardReasonNotReadable, problem), GuardCall{
			Action: AgentCardAction, Resource: AgentCardResource, Transport: "a2a", logResource: AgentCardResource,
		})
	}
	var credential any
	if json.Unmarshal(read.Credential, new(string)) == nil {
		_ = json.Unmarshal(read.Credential, &credential)
	} else {
		credential = []byte(read.Credential)
	}
	call := GuardCall{
		Action: AgentCardAction, Resource: AgentCardResource, Target: read.Target, Transport: "a2a",
		Presentation: !singleUse, logResource: AgentCardResource,
	}
	call.then = func(allowed GuardDecision) *GuardDecision {
		return g.cardRefusal(text, allowed)
	}
	return g.Check(credential, call)
}

// cardRefusal is nil when the verified credential is good for this card, else
// the refusal. The core says which.
func (g *Guard) cardRefusal(card string, allowed GuardDecision) *GuardDecision {
	passport := allowed.Passport
	chain := make([]map[string]any, len(passport.DelegationChain))
	for i, link := range passport.DelegationChain {
		chain[i] = map[string]any{"issuer": link.Issuer, "intent": link.Intent}
	}
	pinned := make([]string, 0, len(g.policy.Keys))
	for did := range g.policy.Keys {
		pinned = append(pinned, did)
	}
	var answer struct {
		Refusal *struct{ Reason, Detail, Note string }
	}
	err := cardRule("cardRefusal", card, map[string]any{
		"passport": map[string]any{
			"issuer": passport.Issuer, "intent": map[string]any{"cardDigest": passport.Intent["cardDigest"]},
			"delegationChain": chain,
		},
		"trust": map[string]any{
			"issuers": append([]string{}, g.policy.Issuers...), "keys": pinned,
			"roots": append([]string{}, g.policy.Roots...), "delegatesAccepted": g.policy.DelegatesAccepted,
		},
	}, &answer)
	if err != nil {
		return &GuardDecision{Reason: GuardReasonMismatch, Detail: GuardDetailCardChanged, Issuer: allowed.Issuer}
	}
	refusal := answer.Refusal
	if refusal == nil {
		return nil
	}
	out := &GuardDecision{Reason: refusal.Reason, Detail: refusal.Detail, Note: refusal.Note, Issuer: allowed.Issuer}
	if out.Detail == "" {
		out.Detail = allowed.Issuer
	}
	if refusal.Reason != GuardReasonUntrustedIssuer {
		// Left out for any untrusted issuer.
		out.Passport = passport
	}
	return out
}

// AgentCardDigest is what a card's credential carries as intent.cardDigest:
// "sha256:" and the SHA-256 of the RFC 8785 JSON of the card without its
// credential, and without the signatures of a card that declares the extension
// A2AExtensionURI. Give such a declaration its params, empty if need be,
// before you ask for the digest: the credential goes in there.
func AgentCardDigest(card any) (string, error) {
	_, read, problem := readAgentCard(card)
	if problem != "" {
		return "", errors.New("vouch: the agent card cannot be read: " + problem)
	}
	return read.Digest, nil
}

// AgentCardTarget is what a card's credential names as intent.target: the
// card's url, else its name.
func AgentCardTarget(card any) (string, error) {
	_, read, problem := readAgentCard(card)
	if problem != "" {
		return "", errors.New("vouch: the agent card cannot be read: " + problem)
	}
	return read.Target, nil
}

// AgentCardOptions is what SignAgentCard can also say.
type AgentCardOptions struct {
	// ParentChain is the grant chain to sign under, root first. Left out, the
	// card is signed under none: the one VOUCH_GRANT names is for calls.
	ParentChain []map[string]any
	// ValidSeconds is how long the credential lasts. Left out, 30 days for a card
	// that lists the extension (the most a guard takes by default), and the signer's own
	// default for any other card.
	ValidSeconds int
	// PostQuantum says whether the credential carries the post-quantum proofs
	// too. nil, the default, means yes (as SignOptions.PostQuantum).
	PostQuantum *bool
}

// SignAgentCard signs an A2A Agent Card: its JSON text ([]byte or string), or a
// map. Give the card as it will be served. What comes back is a copy of it with
// this signer's credential on it: in the extension A2AExtensionURI when the
// card declares it, else as its vouchCredential.
//
// Every address in the card where the agent is called must be a plain https
// address and belong to the signer. The error says which one does not, and what
// to do.
func (s *Signer) SignAgentCard(card any, opts AgentCardOptions) (map[string]any, error) {
	text, problem := cardText(card)
	if problem != "" {
		return nil, errors.New("vouch: the agent card cannot be read: " + problem)
	}
	request := map[string]any{"issuer": s.DID()}
	if opts.ParentChain != nil {
		request["parentCredential"] = opts.ParentChain
	}
	var asked struct {
		Intent       map[string]any
		ValidSeconds int
	}
	if err := cardRule("signCard", text, request, &asked); err != nil {
		return nil, coreError(err)
	}
	if opts.ValidSeconds != 0 {
		asked.ValidSeconds = opts.ValidSeconds
	}
	credential, err := s.Sign(SignOptions{
		Intent: asked.Intent, ParentChain: opts.ParentChain, ValidSeconds: asked.ValidSeconds,
		PostQuantum: opts.PostQuantum,
	})
	if err != nil {
		return nil, err
	}
	var signed struct{ Card map[string]any }
	if err := cardRule("signedCard", text, map[string]any{"credential": credential}, &signed); err != nil {
		return nil, coreError(err)
	}
	return signed.Card, nil
}

// SignAgentCard signs an A2A Agent Card, as Signer.SignAgentCard does.
func (a *AgentIdentity) SignAgentCard(card any, opts AgentCardOptions) (map[string]any, error) {
	return a.signer.SignAgentCard(card, opts)
}

// cardRule runs one of the core's card rules (vouch_guard_rules) on the text of
// a card.
func cardRule(rule, card string, request map[string]any, answer any) error {
	if request == nil {
		request = map[string]any{}
	}
	request["fn"], request["card"] = rule, card
	out, err := core.GuardRules(request)
	if err != nil {
		return err
	}
	return json.Unmarshal(out, answer)
}

// cardRead is what the core reads from a card.
type cardRead struct {
	Credential     json.RawMessage
	Target, Digest string
	Refusal        *struct{ Detail string }
}

// readAgentCard reads a card: its text, and what its credential must say.
// problem is the refusal detail when it cannot be used.
func readAgentCard(card any) (string, cardRead, string) {
	text, problem := cardText(card)
	if problem != "" {
		return "", cardRead{}, problem
	}
	var read cardRead
	if err := cardRule("readCard", text, nil, &read); err != nil {
		return "", cardRead{}, GuardDetailNotJSON
	}
	if read.Refusal != nil {
		return "", cardRead{}, read.Refusal.Detail
	}
	return text, read, ""
}

// cardText is the JSON text of a card. problem is the refusal detail when it is
// none.
func cardText(card any) (string, string) {
	var text []byte
	switch v := card.(type) {
	case []byte:
		text = v
	case string:
		text = []byte(v)
	case json.RawMessage:
		text = v
	case map[string]any:
		if v == nil {
			return "", GuardDetailNotObject
		}
		encoded, err := jsonText(v)
		if err != nil {
			return "", GuardDetailNotJSON
		}
		text = encoded
	default:
		return "", GuardDetailNotObject
	}
	if pyjson.Depth(text) > maxCardNesting {
		return "", GuardDetailTooDeep
	}
	switch pyjson.Check(text, pyjson.Options{}) {
	case pyjson.None:
		return string(text), ""
	case pyjson.NotObject:
		return "", GuardDetailNotObject
	}
	return "", GuardDetailNotJSON
}
