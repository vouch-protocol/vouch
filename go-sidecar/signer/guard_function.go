package signer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
)

// FunctionOptions says how the calls to a guarded function are checked.
type FunctionOptions struct {
	// Action is the action a credential must name. Required.
	Action string
	// Resource says what a call acts on, as a template filled from its
	// arguments by their JSON names: "accounts/{to}". Left empty, a credential
	// is for exactly the call's arguments.
	Resource string
	// Amount is the JSON name of the argument that holds what a call spends,
	// so that a spending cap in the caller's grant holds for it: the
	// credential must state the same amount.
	Amount string
}

// RefusedError is a call the guard refused, so the function did not run.
type RefusedError struct {
	// Decision says why. Its Help says what to do next.
	Decision GuardDecision
	// Action is the action that was called.
	Action string
}

func (e *RefusedError) Error() string {
	if e.Decision.Detail != "" {
		return e.Decision.Reason + " (" + e.Decision.Detail + ")"
	}
	return e.Decision.Reason
}

type passportKey struct{}

// CallerPassport is the verified credential of the guarded call now running, or
// nil outside of one. ctx is the context the function was given.
func CallerPassport(ctx context.Context) *CredentialPassport {
	passport, _ := ctx.Value(passportKey{}).(*CredentialPassport)
	return passport
}

// GuardFunction wraps a function so that it runs only when the guard allows the
// call:
//
//	type transfer struct {
//		To     string `json:"to"`
//		Amount int    `json:"amount"`
//	}
//	send, err := signer.GuardFunction(gate, signer.FunctionOptions{Action: "transfer", Amount: "amount"},
//		func(ctx context.Context, t transfer) (string, error) { return pay(t) })
//
//	receipt, err := send(ctx, credential, transfer{To: "bob", Amount: 10})
//
// A refused call gives a *RefusedError, and the function does not run. The
// credential is the caller's: a JSON object, or its text.
//
// The arguments are a struct or a map, and they are checked in their JSON form.
// The function gets them as read back from that JSON, so it runs with what was
// checked: a field that JSON leaves out arrives empty.
func GuardFunction[A, R any](
	g *Guard, opts FunctionOptions, fn func(ctx context.Context, args A) (R, error),
) (func(ctx context.Context, credential any, args A) (R, error), error) {
	if g == nil || fn == nil {
		return nil, errors.New("vouch: GuardFunction takes a guard and a function")
	}
	if opts.Action == "" {
		return nil, errors.New("vouch: GuardFunction needs an Action, the name callers sign for")
	}
	if g.policy.Target == "" {
		where := g.policy.Source
		if where == "" || strings.HasPrefix(where, "<") {
			where = "it"
		}
		return nil, fmt.Errorf(`%w: the policy does not say what callers sign for: add "target": "billing-api" `+
			"(the name of your service) to %s", ErrGuardPolicy, where)
	}
	if err := checkTemplate(opts.Resource); err != nil {
		return nil, fmt.Errorf("vouch: '%s': %w", opts.Action, err)
	}
	takes := reflect.TypeFor[A]()
	if takes.Kind() == reflect.Pointer {
		takes = takes.Elem()
	}
	if takes.Kind() != reflect.Struct && (takes.Kind() != reflect.Map || takes.Key().Kind() != reflect.String) {
		return nil, fmt.Errorf("vouch: '%s': a guarded function takes its arguments as a struct, or as a map by name", opts.Action)
	}
	return func(ctx context.Context, credential any, args A) (R, error) {
		var none R
		var checked A
		read := callArguments{resource: opts.Resource, amount: opts.Amount}
		read.sent, read.problem = asChecked(&args, &checked)
		decision := g.checkArguments(credential, GuardCall{Action: opts.Action}, read, nil)
		if !decision.Allowed {
			return none, &RefusedError{Decision: decision, Action: opts.Action}
		}
		return fn(context.WithValue(ctx, passportKey{}, decision.Passport), checked)
	}, nil
}

// asChecked is what args are in JSON, and reads that JSON into into, which the
// function then runs with. It refuses arguments that do not come back the same,
// such as a whole number too large for the type that reads it.
func asChecked(args, into any) (map[string]any, error) {
	text, err := jsonText(args)
	if err != nil {
		return nil, err
	}
	sent, err := readArguments(text)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(text, into); err != nil {
		return nil, err
	}
	again, err := jsonText(into)
	if err != nil {
		return nil, err
	}
	back, err := readArguments(again)
	if err != nil {
		return nil, err
	}
	one, err := resourceOf(sent, "")
	if err != nil {
		return nil, err
	}
	if other, err := resourceOf(back, ""); err != nil || one != other {
		return nil, errors.New("the arguments do not come back from JSON as they went in")
	}
	return sent, nil
}
