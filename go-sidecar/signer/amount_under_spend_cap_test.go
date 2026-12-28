package signer_test

// An action under a spend cap states what it spends, and a tool can bind it
// (tests/test_amount_under_spend_cap.py is the reference). policy.maxSpend
// caps the intent.amount of every action under a grant (Specification 9.3):
// under an effective cap an action states a number amount from zero up to
// the cap, and a sub-grant hands the cap on and states none. A tool that
// knows what it really spends sets GuardCall.Amount, and the guard refuses a
// credential whose intent.amount is missing or different.

import (
	"bytes"
	"log"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

const spendBank = "https://bank.example/accounts/7"

func payIntent(extra map[string]any) map[string]any {
	intent := map[string]any{"action": "pay", "target": "bank", "resource": spendBank}
	for k, v := range extra {
		intent[k] = v
	}
	return intent
}

type cappedWorld struct {
	root, a, b party
	grants     []map[string]any
	guard      *signer.Guard
}

// newCapped: root grants pay to a (capped at rootCap, or uncapped when nil),
// and a hands pay on to b with aPolicy (none when nil).
func newCapped(t *testing.T, rootCap any, aPolicy map[string]any) cappedWorld {
	t.Helper()
	w := cappedWorld{root: newParty(t), a: newParty(t), b: newParty(t)}
	rootExtra := map[string]any{"delegatee": w.a.did}
	if rootCap != nil {
		rootExtra["policy"] = map[string]any{"maxSpend": rootCap}
	}
	rootGrant, err := w.root.sign.Sign(signer.SignOptions{Intent: payIntent(rootExtra), ValidSeconds: 3600})
	if err != nil {
		t.Fatal(err)
	}
	aExtra := map[string]any{"delegatee": w.b.did}
	if aPolicy != nil {
		aExtra["policy"] = aPolicy
	}
	aGrant, err := w.a.sign.Sign(signer.SignOptions{Intent: payIntent(aExtra), ParentCredential: rootGrant, ValidSeconds: 3600})
	if err != nil {
		t.Fatal(err)
	}
	if w.grants, err = signer.GrantChain([]map[string]any{rootGrant}, aGrant); err != nil {
		t.Fatal(err)
	}
	w.guard = newGuardWithRules(t, w)
	return w
}

func newGuardWithRules(t *testing.T, w cappedWorld) *signer.Guard {
	t.Helper()
	g, err := loadPolicy(t, map[string]any{
		"target": "bank",
		"trust":  map[string]any{"issuers": []any{w.b.did}, "roots": []any{w.root.did}},
		"rules":  []any{map[string]any{"did": w.b.did, "allow": []any{map[string]any{"action": "pay", "resource": "**"}}}},
		"checks": map[string]any{"revocation": false},
	}).Guard(
		signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)),
		signer.WithGuardClock(time.Now),
		signer.WithGuardLog(nil),
	)
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	return g
}

// raw is b's credential over hand-built links, as a key holder can sign it:
// one link per grant, with no signer-side check.
func (w cappedWorld) raw(t *testing.T, intent map[string]any) map[string]any {
	t.Helper()
	links := make([]map[string]any, 0, len(w.grants))
	for j, grant := range w.grants {
		step := intent
		if j+1 < len(w.grants) {
			step = w.grants[j+1]["credentialSubject"].(map[string]any)["intent"].(map[string]any)
		}
		proof := grant["proof"].(map[string]any)["proofValue"].(string)
		links = append(links, map[string]any{
			"issuer":           grant["issuer"],
			"subject":          grant["credentialSubject"].(map[string]any)["intent"].(map[string]any)["delegatee"],
			"intent":           step,
			"validFrom":        grant["validFrom"],
			"validUntil":       grant["validUntil"],
			"parentProofValue": proof[:64],
			"parentCredential": grant,
		})
	}
	cred, err := w.b.sign.Sign(signer.SignOptions{Intent: intent, DelegationChain: links, ValidSeconds: 60})
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return cred
}

func (w cappedWorld) verdict(cred map[string]any) string {
	now := time.Now().UTC().Format(time.RFC3339)
	return signer.VerifyDelegationChain(cred, now, 30, nil, []string{w.root.did})
}

func spendCall(amount *float64) signer.GuardCall {
	return signer.GuardCall{Action: "pay", Resource: spendBank, Amount: amount}
}

func amt(f float64) *float64 { return &f }

const spendRefused = "scope_exceeds_parent:policy"

func TestAnActionWithNoAmountUnderACapIsRefused(t *testing.T) {
	w := newCapped(t, 100, nil)
	if got := w.verdict(w.raw(t, payIntent(nil))); got != spendRefused {
		t.Fatalf("no amount under a cap: %q", got)
	}
	// The root's cap binds b through a's grant, which writes no policy.
	if got := w.verdict(w.raw(t, payIntent(map[string]any{"amount": 15}))); got != "" {
		t.Fatalf("15 under 100: %q", got)
	}
	lowered := newCapped(t, 100, map[string]any{"maxSpend": 20})
	for amount, want := range map[any]string{nil: spendRefused, 20: "", 21: spendRefused} {
		intent := payIntent(nil)
		if amount != nil {
			intent["amount"] = amount
		}
		if got := lowered.verdict(lowered.raw(t, intent)); got != want {
			t.Fatalf("amount %v under a cap of 20: %q, want %q", amount, got, want)
		}
	}
}

func TestAnAmountThatIsNotANumberWithinTheCapIsRefused(t *testing.T) {
	w := newCapped(t, 100, nil)
	for _, amount := range []any{nil, "15", true, []any{15}, map[string]any{"v": 15}, -1, 101, 100.5} {
		got := w.verdict(w.raw(t, payIntent(map[string]any{"amount": amount})))
		if got != spendRefused {
			t.Fatalf("amount %#v: %q", amount, got)
		}
	}
}

func TestNoCapNeedsNoAmountAndASubGrantStatesNone(t *testing.T) {
	open := newCapped(t, nil, nil)
	if got := open.verdict(open.raw(t, payIntent(nil))); got != "" {
		t.Fatalf("no cap: %q", got)
	}
	w := newCapped(t, 100, nil)
	c := newParty(t)
	sub, err := w.b.sign.Sign(signer.SignOptions{Intent: payIntent(map[string]any{"delegatee": c.did}), ParentChain: w.grants, ValidSeconds: 600})
	if err != nil {
		t.Fatalf("a sub-grant under a cap: %v", err)
	}
	if got := w.verdict(sub); got != "" {
		t.Fatalf("sub-grant: %q", got)
	}
}

func TestTheSignerRefusesAnActionWithNoAmountUnderACap(t *testing.T) {
	w := newCapped(t, 100, nil)
	if _, err := w.b.sign.Sign(signer.SignOptions{Intent: payIntent(nil), ParentChain: w.grants}); err == nil {
		t.Fatal("the signer signed an action with no amount under a cap")
	}
	if _, err := w.b.sign.Sign(signer.SignOptions{Intent: payIntent(map[string]any{"amount": 15}), ParentChain: w.grants}); err != nil {
		t.Fatalf("the signer refused 15 under 100: %v", err)
	}
}

func TestTheGuardRefusesAnActionWithNoAmountUnderACap(t *testing.T) {
	w := newCapped(t, 100, nil)
	d := w.guard.Check(w.raw(t, payIntent(nil)), spendCall(nil))
	if d.Allowed || d.Detail != signer.GuardDetailScope {
		t.Fatalf("no amount at the tool: %+v", d)
	}
}

func TestTheGuardBindsTheStatedAmountToTheCall(t *testing.T) {
	w := newCapped(t, 10000, nil)
	for _, ok := range []struct{ stated, real float64 }{{15, 15}, {7.25, 7.25}} {
		if d := w.guard.Check(w.raw(t, payIntent(map[string]any{"amount": ok.stated})), spendCall(amt(ok.real))); !d.Allowed {
			t.Fatalf("stated %v, spends %v: %+v", ok.stated, ok.real, d)
		}
	}
	if d := w.guard.Check(w.raw(t, payIntent(map[string]any{"amount": 15})), spendCall(nil)); !d.Allowed {
		t.Fatalf("no amount on the call compares nothing: %+v", d)
	}
	for _, bad := range []struct{ stated, real float64 }{{1, 1000}, {15, 15.5}, {100, 99}, {0, 1}} {
		d := w.guard.Check(w.raw(t, payIntent(map[string]any{"amount": bad.stated})), spendCall(amt(bad.real)))
		if d.Allowed || d.Detail != signer.GuardDetailAmount {
			t.Fatalf("stated %v, spends %v: %+v", bad.stated, bad.real, d)
		}
	}
	open := newCapped(t, nil, nil)
	if d := open.guard.Check(open.raw(t, payIntent(nil)), spendCall(amt(15))); d.Allowed || d.Detail != signer.GuardDetailAmount {
		t.Fatalf("a missing amount when the call spends: %+v", d)
	}
	for _, stated := range []any{"15", true, nil, []any{15}, float64(1 << 53)} {
		if d := open.guard.Check(open.raw(t, payIntent(map[string]any{"amount": stated})), spendCall(amt(15))); d.Allowed {
			t.Fatalf("a stated amount of %#v was compared: %+v", stated, d)
		}
	}
	for _, real := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), 1 << 53, -(1 << 53)} {
		d := w.guard.Check(w.raw(t, payIntent(map[string]any{"amount": 15})), spendCall(amt(real)))
		if d.Allowed || d.Detail != signer.GuardDetailCallAmount {
			t.Fatalf("a call amount of %v: %+v", real, d)
		}
	}
}

func TestAFleetLeafWithNoAmountUnderACapIsRefused(t *testing.T) {
	w := newCapped(t, 50, nil)
	roots := map[string][]byte{w.root.did: w.root.pub}
	leaf := w.raw(t, payIntent(nil))
	chain := append(append([]map[string]any{}, w.grants...), leaf)
	if r := signer.VerifyDelegatedChain(chain, signer.VerifyDelegatedChainOptions{TrustedRoots: roots}); r.OK {
		t.Fatal("a fleet leaf with no amount under a cap verified")
	}
	honest, err := w.b.sign.Sign(signer.SignOptions{Intent: payIntent(map[string]any{"amount": 50}), ParentChain: w.grants})
	if err != nil {
		t.Fatal(err)
	}
	chain = append(append([]map[string]any{}, w.grants...), honest)
	if r := signer.VerifyDelegatedChain(chain, signer.VerifyDelegatedChainOptions{TrustedRoots: roots}); !r.OK {
		t.Fatalf("an honest fleet leaf: %s", r.Reason)
	}
}

// A guard that is not told what a call spends says so, once for each action.
func TestAGuardSaysWhenACapRestsOnTheCallersWord(t *testing.T) {
	var out bytes.Buffer
	was := log.Writer()
	log.SetOutput(&out)
	defer log.SetOutput(was)
	const said = `a grant caps what "pay" may spend`
	capped, open := newCapped(t, 100, nil), newCapped(t, nil, nil)
	check := func(w cappedWorld, amount *float64) {
		t.Helper()
		if d := w.guard.Check(w.raw(t, payIntent(map[string]any{"amount": 5})), spendCall(amount)); !d.Allowed {
			t.Fatalf("refused: %+v", d)
		}
	}
	check(capped, amt(5))
	check(open, nil)
	if strings.Contains(out.String(), said) {
		t.Fatalf("said for a counted or an uncapped call: %s", out.String())
	}
	check(capped, nil)
	check(capped, nil)
	if n := strings.Count(out.String(), said); n != 1 {
		t.Fatalf("said %d times: %s", n, out.String())
	}
}
