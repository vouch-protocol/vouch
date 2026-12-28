package signer

import (
	"context"
	"encoding/json"
	"fmt"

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
	// Python's sign_tools derives it.
	Resource string
	// Amount is the name of the argument that holds what a call spends.
	Amount string
	// ParentChain is the grant chain to sign under, root first. Left out, it is
	// the grant VOUCH_GRANT names.
	ParentChain []map[string]any
	// ValidSeconds is how long each credential lasts.
	ValidSeconds int
	// OnSigned is called with each credential before the function runs.
	OnSigned func(credential map[string]any, name string)
	// PostQuantum says whether each call carries the post-quantum proof too.
	// nil, the default, means yes: the Ed25519 proof plus the ML-DSA proof.
	// An identity with no ML-DSA key then refuses and says how to add one.
	// Bool(false) signs with the Ed25519 key alone.
	PostQuantum *bool
}

// SignTools wraps each function so that every call is signed by agent before
// it runs. A call that cannot be signed does not run: it returns a
// *SigningRefused.
func SignTools(agent *AgentIdentity, tools map[string]ToolFunc, options SignToolsOptions) (map[string]SignedToolFunc, error) {
	if agent == nil {
		return nil, fmt.Errorf("vouch: SignTools needs an AgentIdentity")
	}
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
		request := map[string]any{"fn": "functionCall", "name": name, "arguments": json.RawMessage(given), "grantFromEnvironment": fromEnvironment}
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
		credential, err := a.signRequest(sign, chain, options.PostQuantum)
		if err != nil {
			return nil, cannot(fmt.Sprintf("it cannot be signed%s (%v)", under, err))
		}
		if options.OnSigned != nil {
			options.OnSigned(credential, name)
		}
		return run(ctx, signed, credential)
	}
}
