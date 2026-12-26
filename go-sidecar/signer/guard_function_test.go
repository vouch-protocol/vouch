package signer_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/policy"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

type transfer struct {
	To     string `json:"to"`
	Amount int64  `json:"amount"`
	Hidden string `json:"-"`
}

func TestAGuardedFunctionRunsOnlyOnAYes(t *testing.T) {
	agent := newParty(t)
	ran := 0
	send, err := signer.GuardFunction(toolGuard(t, agent), signer.FunctionOptions{Action: "transfer"},
		func(ctx context.Context, a transfer) (string, error) {
			ran++
			if signer.CallerPassport(ctx).Issuer != agent.did {
				t.Error("the function does not know its caller")
			}
			return "sent to " + a.To + a.Hidden, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	args := transfer{To: "bob", Amount: 10}
	resource, err := signer.CallResource(args, "")
	if err != nil || resource != `{"amount":10,"to":"bob"}` {
		t.Fatal(resource, err)
	}
	cred := credential(t, agent, "transfer", resource)
	got, err := send(context.Background(), cred, args)
	if err != nil || got != "sent to bob" || ran != 1 {
		t.Fatalf("got %q, %v", got, err)
	}
	var refused *signer.RefusedError
	fails := func(what string, credential any, args transfer, reason string) {
		t.Helper()
		got, err := send(context.Background(), credential, args)
		if got != "" || !errors.As(err, &refused) || refused.Decision.Reason != reason || refused.Decision.Help == "" || !strings.HasPrefix(err.Error(), reason) {
			t.Errorf("%s: got %q, %v", what, got, err)
		}
	}
	fails("used twice", cred, args, signer.GuardReasonAlreadyUsed)
	fails("another amount", credential(t, agent, "transfer", resource), transfer{To: "bob", Amount: 11}, signer.GuardReasonMismatch)
	fails("another action", credential(t, agent, "read", resource), args, signer.GuardReasonMismatch)
	fails("a stranger", credential(t, newParty(t), "transfer", resource), args, signer.GuardReasonUntrustedIssuer)
	fails("none", nil, args, signer.GuardReasonNoCredential)
	fails("rubbish", "{", args, signer.GuardReasonNotReadable)
	fails("text not UTF-8", credential(t, agent, "transfer", "x"), transfer{To: "\xff"}, signer.GuardReasonMismatch)
	if ran != 1 {
		t.Fatalf("the function ran %d times", ran)
	}
	// The signature says nothing about a field JSON leaves out, so the
	// function never sees one.
	got, err = send(context.Background(), credential(t, agent, "transfer", resource), transfer{To: "bob", Amount: 10, Hidden: "!"})
	if err != nil || got != "sent to bob" {
		t.Fatalf("got %q, %v", got, err)
	}
	if signer.CallerPassport(context.Background()) != nil {
		t.Error("a caller outside of a guarded call")
	}
}

func TestAGuardedFunctionWithATemplateAndAnAmount(t *testing.T) {
	agent := newParty(t)
	send, err := signer.GuardFunction(toolGuard(t, agent), signer.FunctionOptions{Action: "transfer", Resource: "accounts/{to}", Amount: "amount"},
		func(_ context.Context, a *transfer) (int64, error) { return a.Amount, nil })
	if err != nil {
		t.Fatal(err)
	}
	signed := func(amount any) map[string]any {
		return credential(t, agent, "transfer", "accounts/bob", func(o *signer.SignOptions) { o.Intent["amount"] = amount })
	}
	if got, err := send(context.Background(), signed(10), &transfer{To: "bob", Amount: 10}); err != nil || got != 10 {
		t.Fatalf("got %d, %v", got, err)
	}
	for name, args := range map[string]*transfer{
		"another account": {To: "eve", Amount: 10}, "more": {To: "bob", Amount: 1000}, "a climb": {To: "../bob", Amount: 10}, "nothing": nil,
	} {
		if got, err := send(context.Background(), signed(10), args); err == nil {
			t.Errorf("%s: ran, and gave %d", name, got)
		}
	}
}

// A function never runs with something other than what was checked.
func TestAGuardedFunctionRunsWithWhatWasChecked(t *testing.T) {
	agent := newParty(t)
	var got map[string]any
	run, err := signer.GuardFunction(toolGuard(t, agent), signer.FunctionOptions{Action: "run"},
		func(_ context.Context, a map[string]any) (bool, error) { got = a; return true, nil })
	if err != nil {
		t.Fatal(err)
	}
	call := func(args map[string]any) error {
		resource, err := signer.CallResource(args, "")
		if err != nil {
			t.Fatal(err)
		}
		_, err = run(context.Background(), credential(t, agent, "run", resource), args)
		return err
	}
	given := map[string]any{"list": []any{"a"}}
	if err := call(given); err != nil {
		t.Fatal(err)
	}
	given["list"].([]any)[0] = "changed later"
	if got["list"].([]any)[0] != "a" {
		t.Error("the function holds the caller's own list")
	}
	// A map reads numbers as float64, which cannot hold this one.
	if err := call(map[string]any{"n": int64(9007199254740993)}); err == nil {
		t.Errorf("ran with %v", got)
	}
}

func TestGuardFunctionRefusesASetupThatCannotWork(t *testing.T) {
	agent := newParty(t)
	g := toolGuard(t, agent)
	fn := func(context.Context, transfer) (string, error) { return "", nil }
	noTarget, err := policy.NewRules(policy.WithIssuers(agent.did)).Allow("a", "**", policy.ForTarget("x")).Guard()
	if err != nil {
		t.Fatal(err)
	}
	for name, build := range map[string]func() error{
		"no guard":  func() error { _, err := signer.GuardFunction(nil, signer.FunctionOptions{Action: "a"}, fn); return err },
		"no action": func() error { _, err := signer.GuardFunction(g, signer.FunctionOptions{}, fn); return err },
		"no target": func() error {
			_, err := signer.GuardFunction(noTarget, signer.FunctionOptions{Action: "a"}, fn)
			return err
		},
		"a bad template": func() error {
			_, err := signer.GuardFunction(g, signer.FunctionOptions{Action: "a", Resource: "{a}{b}"}, fn)
			return err
		},
		"no function": func() error {
			_, err := signer.GuardFunction[transfer, string](g, signer.FunctionOptions{Action: "a"}, nil)
			return err
		},
		"text for arguments": func() error {
			_, err := signer.GuardFunction(g, signer.FunctionOptions{Action: "a"}, func(context.Context, string) (string, error) { return "", nil })
			return err
		},
	} {
		if build() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// 100 calls at once with one credential: the function runs once.
func TestOneCredentialRunsAGuardedFunctionOnce(t *testing.T) {
	agent := newParty(t)
	rules := policy.NewRules(policy.WithTarget(guardTarget), policy.WithIssuers(agent.did),
		policy.WithSection("checks", map[string]any{"revocation": false})).Allow("run", "**")
	g, err := rules.Guard(signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)), signer.WithGuardLog(nil))
	if err != nil {
		t.Fatal(err)
	}
	run, err := signer.GuardFunction(g, signer.FunctionOptions{Action: "run"},
		func(context.Context, map[string]any) (bool, error) { time.Sleep(time.Millisecond); return true, nil })
	if err != nil {
		t.Fatal(err)
	}
	cred, answers := credential(t, agent, "run", "{}"), make(chan bool, 100)
	for range 100 {
		go func() { ok, _ := run(context.Background(), cred, map[string]any{}); answers <- ok }()
	}
	yes := 0
	for range 100 {
		if <-answers {
			yes++
		}
	}
	if yes != 1 {
		t.Fatalf("it ran %d times", yes)
	}
}
