package signer

import (
	"context"
	"encoding/json"
	"fmt"
	gomaps "maps"
	"reflect"
	"slices"
	"sync/atomic"

	"github.com/vouch-protocol/vouch/go-sidecar/help"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
)

// SigningRefused is a function that was not run, because its call could not be
// signed.
type SigningRefused struct{ Why string }

func (e *SigningRefused) Error() string { return e.Why }

// Help is what to do next, or "".
func (e *SigningRefused) Help() string {
	text, _ := help.For(e.Why, "")
	return text
}

// ToolFunc is a function an agent runs as a tool: its arguments, and the
// credential of this call.
type ToolFunc func(ctx context.Context, arguments map[string]any, credential map[string]any) (any, error)

// SignedToolFunc is a ToolFunc wrapped so that each call is signed first.
type SignedToolFunc func(ctx context.Context, arguments map[string]any) (any, error)

// SignToolsOptions says what each call is signed for.
type SignToolsOptions struct {
	// Target is a template, such as "billing-api". Left out, it is the grant's
	// target, else the first of the arguments "target", "url", "endpoint",
	// "to", "host" and "service" that is text, else "agent:tool-call".
	Target string
	// Resource is a template, such as "invoices/{invoice_id}". Left out, it is
	// the first of the arguments "resource", "path", "id", "invoice_id",
	// "query" and "table" that is not null, else the function's name, as
	// Python's sign_tools derives it. It is not used under a job card: a call
	// there signs the hash of its own arguments.
	Resource string
	// Amount is the name of the argument that holds what a call spends.
	Amount string
	// ParentChain is the grant chain to sign under, root first. Left out, it is
	// the one the agent holds (a helper's), else the grant VOUCH_GRANT names.
	// A call the job card does not allow does not run.
	ParentChain []map[string]any
	// ValidSeconds is how long each credential lasts.
	ValidSeconds int
	// OnSigned is called with each credential before the function runs.
	OnSigned func(credential map[string]any, name string)
	// PostQuantum says whether each call carries the post-quantum proof too.
	// nil, the default, means yes: the Ed25519 proof plus the ML-DSA proof.
	// An identity with no ML-DSA key then refuses and says how to add one.
	// Bool(false) signs with the Ed25519 key alone, and so does nil for a call
	// under a job card by an agent Helper made.
	PostQuantum *bool
	// Guard, when set, checks each call under a job card right here, after it
	// is signed and before the function runs, so the card's limits hold for a
	// function in this process. Leave it out when a server with its own guard
	// checks the call: it would be counted twice. New in 5.1.0.
	Guard *Guard
}

// SignTools wraps each function so that every call is signed by agent before
// it runs. A call that cannot be signed does not run: it returns a
// *SigningRefused.
func SignTools(agent *AgentIdentity, tools map[string]ToolFunc, options SignToolsOptions) (map[string]SignedToolFunc, error) {
	if agent == nil {
		return nil, fmt.Errorf("vouch: SignTools needs an AgentIdentity")
	}
	// A copy of the list, so a change to the caller's own reaches no wrapper.
	options.ParentChain = slices.Clone(options.ParentChain)
	out := make(map[string]SignedToolFunc, len(tools))
	for name, run := range tools {
		if name == "" || run == nil {
			return nil, fmt.Errorf("vouch: SignTools cannot sign %q: it needs a name and a function", name)
		}
		out[name] = agent.signTool(name, run, options)
	}
	return out, nil
}

func (a *AgentIdentity) signTool(name string, run ToolFunc, options SignToolsOptions) SignedToolFunc {
	tool := new(int) // its address alone says which signed function this is
	return func(ctx context.Context, arguments map[string]any) (any, error) {
		cannot := func(why string) error { return &SigningRefused{Why: name + " was not run: " + why} }
		if arguments == nil {
			arguments = map[string]any{}
		}
		if err := jsonArguments(arguments, 0); err != nil {
			return nil, cannot("an argument has no JSON form (" + err.Error() + ")")
		}
		given, err := core.Marshal(arguments)
		if err != nil {
			return nil, cannot("an argument has no JSON form (" + err.Error() + ")")
		}
		chain, under, fromEnvironment, err := a.grantUnder(options.ParentChain)
		if err != nil {
			return nil, cannot(err.Error())
		}
		request := map[string]any{"fn": "functionCall", "name": name, "arguments": json.RawMessage(given), "grantFromEnvironment": fromEnvironment,
			"postQuantum": options.PostQuantum, "helper": a.isHelper, "guard": options.Guard != nil}
		for key, value := range map[string]string{"target": options.Target, "resource": options.Resource, "amount": options.Amount} {
			if value != "" {
				request[key] = value
			}
		}
		if chain != nil {
			request["parentCredential"] = chain
		}
		if options.ValidSeconds != 0 {
			request["validSeconds"] = options.ValidSeconds
		}
		answer, err := identityRule(request)
		if err != nil {
			return nil, cannot(err.Error())
		}
		if why, ok := answer["refusal"]; ok {
			return nil, &SigningRefused{Why: textOf(why)}
		}
		var sign map[string]json.RawMessage
		// The function gets the arguments that were signed, not the caller's map.
		var signed map[string]any
		if json.Unmarshal(answer["sign"], &sign) != nil || json.Unmarshal(answer["arguments"], &signed) != nil {
			return nil, cannot("the core gave an answer that cannot be read")
		}
		call := &checkedCall{refused: new(atomic.Pointer[SigningRefused])}
		var credential map[string]any
		if options.Guard != nil {
			// How long the credential lasts does not make it another call.
			same := gomaps.Clone(sign)
			delete(same, "validSeconds")
			text, err := json.Marshal([]any{a.DID(), chain, same})
			if err != nil {
				return nil, cannot(err.Error())
			}
			call.call = string(text)
			credential = call.handedOver(ctx, tool)
		}
		again := credential != nil
		if !again {
			if credential, err = a.signRequest(sign, chain, proofsFor(answer, options.PostQuantum)); err != nil {
				return nil, cannot(fmt.Sprintf("it cannot be signed%s (%v)", under, err))
			}
			if options.OnSigned != nil {
				options.OnSigned(credential, name)
			}
		}
		if options.Guard != nil && !slices.Contains(call.guards, options.Guard) {
			livePass, sessionProof := a.passesFor(credential)
			d := options.Guard.CheckCall(map[string]any{"action": name, "arguments": answer["arguments"], "credential": credential},
				CheckCallOptions{LivePass: livePass, SessionProof: sessionProof, after: call})
			if !d.Allowed {
				still := ""
				if again {
					still = ". Another guard let it through first, so the call still counts"
				}
				refused := &SigningRefused{Why: name + " was not run: the guard refused it: " + withDetail(d.Reason, d.Detail) + still}
				call.refused.Store(refused)
				return nil, refused
			}
		}
		counted := textOf(answer["counted"])
		if options.Guard != nil && ctx != nil && ctx.Err() != nil {
			return nil, fmt.Errorf("%s was not run: %w (%s)", name, ctx.Err(), counted)
		}
		if options.Guard == nil {
			return run(ctx, signed, credential)
		}
		text, err := json.Marshal(credential)
		if err != nil {
			return nil, cannot(err.Error())
		}
		if ctx == nil {
			ctx = context.Background()
		}
		call.credential = text
		call.through = append(slices.Clone(call.through), tool)
		call.guards = append(slices.Clone(call.guards), options.Guard)
		call.outer, _ = ctx.Value(checkedCallKey{}).(*checkedCall)
		defer call.used.Store(true)
		result, err := run(context.WithValue(ctx, checkedCallKey{}, call), signed, credential)
		if refused := call.refused.Load(); refused != nil {
			// A function that a guard inside it refused this call gives no answer.
			if err == nil {
				err = refused
			}
			return nil, err
		}
		if err != nil && !again {
			// The function around this one, which counted the call, says it.
			err = fmt.Errorf("%w (%s)", err, counted)
		}
		return result, err
	}
}

// checkedCall is a call that a guard here let through and counted, while its
// function runs. Another signed function inside it that makes the same call is
// that call: it runs with the same credential, a guard that checked it is not
// asked again, and another guard checks it without counting it twice in the
// same store. It is good for one call, so a second one counts, and so does a
// function that calls itself.
type checkedCall struct {
	call       string
	credential []byte
	used       atomic.Bool
	// through is the signed functions it went through, and guards the guards
	// that let it through.
	through []*int
	guards  []*Guard
	// refused is why a guard refused it, for every function it went through.
	refused *atomic.Pointer[SigningRefused]
	outer   *checkedCall
}

// marked is true when a guard that let this call through marked its credential
// in the very replay store that g uses. That is no second use.
func (c *checkedCall) marked(g *Guard) bool {
	return c != nil && slices.ContainsFunc(c.guards, func(each *Guard) bool { return sameStore(each.store, g.store) })
}

// counted is true when a guard that let this call through counted it in the
// very job store that g uses. Without a store of their own, two guards count in
// the same folder store.
func (c *checkedCall) counted(g *Guard) bool {
	return c != nil && slices.ContainsFunc(c.guards, func(each *Guard) bool {
		return each.jobs == nil && g.jobs == nil || sameStore(each.jobs, g.jobs)
	})
}

// sameStore is true for one and the same store, not for two that are alike.
func sameStore(a, b any) bool {
	one, other := reflect.ValueOf(a), reflect.ValueOf(b)
	return one.Kind() == reflect.Pointer && other.Kind() == reflect.Pointer && one.Type() == other.Type() && one.Pointer() == other.Pointer()
}

type checkedCallKey struct{}

// handedOver is the credential of this call when another signed function around
// tool had it checked and counted, else nil. The call takes over what it went
// through.
func (c *checkedCall) handedOver(ctx context.Context, tool *int) map[string]any {
	if ctx == nil {
		return nil
	}
	checked, _ := ctx.Value(checkedCallKey{}).(*checkedCall)
	for ; checked != nil; checked = checked.outer {
		if checked.call == c.call && !slices.Contains(checked.through, tool) && checked.used.CompareAndSwap(false, true) {
			var credential map[string]any
			if json.Unmarshal(checked.credential, &credential) != nil {
				return nil
			}
			c.through, c.guards, c.refused = checked.through, checked.guards, checked.refused
			return credential
		}
	}
	return nil
}

func withDetail(reason, detail string) string {
	if detail == "" {
		return reason
	}
	return reason + " (" + detail + ")"
}
