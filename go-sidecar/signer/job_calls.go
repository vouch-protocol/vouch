package signer

// Job cards in one line each: a helper under the card the agent holds
// (AgentIdentity.Helper), one call signed under it (AgentIdentity.SignCall),
// and the guard's matching check (Guard.CheckCall). The rules are the core's
// (job.callIntent, job.readCall), the same in every language.

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	"github.com/vouch-protocol/vouch/go-sidecar/help"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/pyjson"
)

// HelperOptions says more about a helper.
type HelperOptions struct {
	// ParentChain is the job card, or the chain from the card down to this
	// agent's grant, root first, to make the helper under. Left out, it is
	// the chain this identity was made with, else the grant VOUCH_GRANT
	// names.
	ParentChain []map[string]any
	// PostQuantum says whether the helper's grant carries the ML-DSA proof
	// too. nil, the default, means no: the grant is signed with the Ed25519
	// key alone. A helper is made while the job runs, so no guard can pin its
	// ML-DSA key. Its calls are let through with Ed25519 alone only under a
	// card whose owner the guard pins with both keys. Bool(true) signs with
	// both keys, for an agent whose ML-DSA key the guard pins.
	PostQuantum *bool
}

// SignCallOptions says more about a signed call.
type SignCallOptions struct {
	// Target is the guard's target. Left out, it is the card's.
	Target string
	// ParentChain is as for HelperOptions.ParentChain.
	ParentChain []map[string]any
	// PostQuantum says whether the call carries the ML-DSA proof too. nil,
	// the default, means no, as for HelperOptions.PostQuantum. Bool(true)
	// signs with both keys: use it for an agent whose ML-DSA key the guard
	// pins, because a pinned key always needs its proof.
	PostQuantum *bool
}

// underCard is the post-quantum choice for a helper or a call under a card:
// Ed25519 alone unless the caller turned it on.
func underCard(postQuantum *bool) *bool {
	if postQuantum == nil {
		return Bool(false)
	}
	return postQuantum
}

// noJobCard is the refusal for an agent that holds no job card.
const noJobCard = "this agent holds no job card. Give the card the owner signed for it once, as ParentChain, " +
	"or run it under: vouch job"

// heldChain is the whole chain this identity works under, root first: the one
// given, the one it was made with, or the one VOUCH_GRANT names.
func (a *AgentIdentity) heldChain(given []map[string]any) ([]map[string]any, error) {
	chain := given
	if chain == nil {
		chain = a.heldOwn()
	}
	if chain == nil {
		operator, err := a.grantFor(nil, nil)
		if err != nil {
			return nil, err
		}
		chain = operator
	}
	if len(chain) == 0 || chain[len(chain)-1] == nil {
		return nil, errors.New(noJobCard)
	}
	return chain, nil
}

// Helper makes a helper: a new identity, kept in memory, with a grant from
// this agent for exactly these actions, under the job card this agent holds.
// Its calls count against the card's limits with the whole family's. The
// helper remembers its chain, so its own Sign, SignCall and Helper need no
// ParentChain.
//
//	helper, err := lead.Helper([]string{"crm_lookup"}, signer.HelperOptions{})
//	request, err := helper.SignCall("crm_lookup", map[string]any{"customer_id": "C1"}, signer.SignCallOptions{})
//
// Errors: this agent holds no grant, or the actions are not ones it may hand
// on.
func (a *AgentIdentity) Helper(actions []string, opts HelperOptions) (*AgentIdentity, error) {
	if len(actions) == 0 {
		return nil, errors.New("actions must be a list of tool names")
	}
	for _, action := range actions {
		if action == "" {
			return nil, errors.New("actions must be a list of tool names")
		}
	}
	chain, err := a.heldChain(opts.ParentChain)
	if err != nil {
		return nil, err
	}
	if !isJobCard(chain[0]) {
		return nil, errors.New(notUnderCard)
	}
	subject, _ := chain[len(chain)-1]["credentialSubject"].(map[string]any)
	own, _ := subject["intent"].(map[string]any)
	names := append([]string(nil), actions...)
	sort.Strings(names)
	unique := names[:0]
	for i, name := range names {
		if i == 0 || name != names[i-1] {
			unique = append(unique, name)
		}
	}
	made, err := NewAgentIdentity("")
	if err != nil {
		return nil, err
	}
	grant, err := a.signer.Sign(SignOptions{
		Intent: map[string]any{
			"action": unique, "target": own["target"], "resource": own["resource"], "delegatee": made.DID(),
		},
		ParentChain: chain,
		PostQuantum: underCard(opts.PostQuantum),
	})
	if err != nil {
		return nil, err
	}
	held, err := GrantChain(chain, grant)
	if err != nil {
		return nil, err
	}
	made.hold(held)
	made.isHelper = true
	a.keep(chain, opts.ParentChain)
	return made, nil
}

// notUnderCard is the refusal for a helper under a chain that does not start
// with a job card.
const notUnderCard = "this agent holds no job card: the first grant of its chain is not one. A helper is made " +
	"under a job card (vouch job, or owner.JobCard(...))"

// isJobCard is true when a grant carries a job card (intent.policy.job).
func isJobCard(grant map[string]any) bool {
	value := any(grant)
	for _, name := range []string{"credentialSubject", "intent", "policy", "job"} {
		object, _ := value.(map[string]any)
		if value = object[name]; value == nil {
			return false
		}
	}
	_, isObject := value.(map[string]any)
	return isObject
}

// SignCall signs one tool call under the job card this agent holds. What
// comes back is the signed call, {"action", "arguments", "credential"}: send
// it to the tool's server, which checks it with Guard.CheckCall and runs the
// tool with exactly these arguments.
//
// Errors: this agent holds no job card, the action is not on the card or not
// in this agent's grant, or the arguments are not an object a card can take.
func (a *AgentIdentity) SignCall(action string, arguments map[string]any, opts SignCallOptions) (map[string]any, error) {
	chain, err := a.heldChain(opts.ParentChain)
	if err != nil {
		return nil, err
	}
	if arguments == nil {
		arguments = map[string]any{}
	}
	if err := jsonArguments(arguments, 0); err != nil {
		return nil, fmt.Errorf("cannot sign %s: an argument has no JSON form (%v)", quoteName(action), err)
	}
	text, err := core.Marshal(arguments)
	if err != nil {
		return nil, fmt.Errorf("cannot sign %s: an argument has no JSON form (%v)", quoteName(action), err)
	}
	var given map[string]any
	if err := decodeNumbers(text, &given); err != nil {
		return nil, fmt.Errorf("cannot sign %s: the arguments are not a JSON object", quoteName(action))
	}
	request := map[string]any{"chain": chain, "action": action, "arguments": given}
	if opts.Target != "" {
		request["target"] = opts.Target
	}
	made, err := jobRule("job.callIntent", request)
	if err != nil {
		return nil, fmt.Errorf("cannot sign %s: %v", quoteName(action), err)
	}
	intent, _ := made["intent"].(map[string]any)
	if intent == nil {
		return nil, fmt.Errorf("cannot sign %s: the core gave no intent", quoteName(action))
	}
	credential, err := a.signer.Sign(SignOptions{Intent: intent, ParentChain: chain, PostQuantum: underCard(opts.PostQuantum)})
	if err != nil {
		return nil, err
	}
	a.keep(chain, opts.ParentChain)
	return map[string]any{"action": action, "arguments": given, "credential": credential}, nil
}

// quoteName is a tool name in single quotes, as the other languages write it.
func quoteName(name string) string {
	return "'" + name + "'"
}

// CheckCallOptions is what else came with a signed call, as GuardCall has
// it. The action, the resource and the arguments come from the request alone.
type CheckCallOptions struct {
	// Target overrides the policy's target for this call.
	Target string
	// Tier overrides the rule's freshness tier.
	Tier string
	// Amount is what this call really spends, as GuardCall has it, or nil.
	Amount *float64
	// LivePass is the live pass that came with the call, or nil. Under a
	// card counted at a vitals service, it is the job pass.
	LivePass any
	// SessionProof is the session proof that came with the call, for a card
	// counted at a vitals service, or nil.
	SessionProof any
	// PeerSpiffeID, PeerRead and SpiffeBinding are as GuardCall has them.
	PeerSpiffeID  string
	PeerRead      bool
	SpiffeBinding any
	// Transport is how the call came, for the trace span.
	Transport string

	// after is as GuardCall has it.
	after *checkedCall
}

// guardCall is the call these options describe.
func (o CheckCallOptions) guardCall() GuardCall {
	return GuardCall{
		Target: o.Target, Tier: o.Tier, Amount: o.Amount, LivePass: o.LivePass, SessionProof: o.SessionProof, PeerSpiffeID: o.PeerSpiffeID,
		PeerRead: o.PeerRead, SpiffeBinding: o.SpiffeBinding, Transport: o.Transport, after: o.after,
	}
}

// CheckCall decides one call signed with AgentIdentity.SignCall: the same
// decision as Check. request is the signed call, as JSON text or as a value
// that encodes to it, and opts is what else came with it, such as the live
// pass:
//
//	decision := guard.CheckCall(request, signer.CheckCallOptions{LivePass: pass})
//
// Run the tool with exactly the request's arguments. It never panics.
func (g *Guard) CheckCall(request any, opts CheckCallOptions) (decision GuardDecision) {
	defer func() {
		if r := recover(); r != nil {
			decision = guardDeny(GuardReasonDidNotVerify, GuardDetailFailed)
			decision.Note = "panic"
		}
	}()
	signed := signedCallJSON(request)
	read, err := jobRule("job.readCall", map[string]any{"request": signed})
	if err != nil {
		read = map[string]any{"refusal": map[string]any{"reason": GuardReasonMismatch, "detail": GuardDetailSignedCall}}
	}
	if refusal, ok := read["refusal"].(map[string]any); ok {
		reason, _ := refusal["reason"].(string)
		detail, _ := refusal["detail"].(string)
		call := opts.guardCall()
		var asked map[string]any
		if text, ok := signed.(json.RawMessage); ok && json.Unmarshal(text, &asked) == nil {
			call.Action, _ = asked["action"].(string)
		}
		return g.concluded(call, "-", nil, func() GuardDecision {
			d := guardDeny(reason, detail)
			d.Code, _ = help.CodeFor(reason, detail)
			return d
		})
	}
	asked, _ := read["call"].(map[string]any)
	action, _ := asked["action"].(string)
	resource, _ := asked["resource"].(string)
	arguments, _ := asked["arguments"].(map[string]any)
	call := opts.guardCall()
	call.Action, call.Resource, call.Arguments = action, resource, arguments
	return g.Check(read["credential"], call)
}

// GuardDetailSignedCall is the detail for a request to CheckCall that is not
// a signed call.
const GuardDetailSignedCall = "a signed call holds a tool name, its arguments and a credential, and nothing else"

// signedCallJSON is the request as the core reads it: its JSON text when it
// is JSON with each name once, else nil, which the core refuses.
func signedCallJSON(request any) any {
	text, err := jsonText(request)
	if err != nil {
		return nil
	}
	if problem := pyjson.Check(text, pyjson.Options{}); problem != pyjson.None && problem != pyjson.NotObject {
		return nil
	}
	return json.RawMessage(text)
}
