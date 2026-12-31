package signer

import (
	"strings"
	"testing"
)

// setDelegatee returns an edit for resign that names delegatee in the intent.
func setDelegatee(delegatee string) func(cred, proof map[string]any) {
	return func(cred, _ map[string]any) {
		subject, _ := cred["credentialSubject"].(map[string]any)
		intent, _ := subject["intent"].(map[string]any)
		intent["delegatee"] = delegatee
	}
}

func wantCycle(t *testing.T, what string, ok bool, reason string, err error) {
	t.Helper()
	if ok || err != nil || !strings.Contains(reason, "delegation_cycle") {
		t.Fatalf("%s: ok=%v reason=%q err=%v, want a delegation_cycle refusal", what, ok, reason, err)
	}
}

// A grant to its own issuer is refused by the verifier, as a grant and as
// a credential acted on.
func TestTheVerifierRefusesAGrantToItsOwnIssuer(t *testing.T) {
	p := newFlatParties(t)
	grant := mustSign(t, p.root, SignOptions{Intent: grantTo(p.a.DID(), nil), ValidSeconds: 3600})
	self := resign(t, p.root, grant, setDelegatee(p.root.DID()))
	ok, _, reason, err := VerifyWithReason(self, WithTrustedRoot(p.root.DID()), WithGrantRole(), WithoutReplayStore())
	wantCycle(t, "grant role", ok, reason, err)
	ok, _, reason, err = VerifyWithReason(self, WithTrustedRoot(p.root.DID()), WithoutReplayStore())
	wantCycle(t, "leaf role", ok, reason, err)
}

// A grant whose own delegatee is a principal already in its embedded chain
// is refused: root -> a, then a hands it back to root.
func TestTheVerifierRefusesAGrantBackToItsChainsRoot(t *testing.T) {
	p := newFlatParties(t)
	g1 := mustSign(t, p.root, SignOptions{Intent: grantTo(p.a.DID(), nil), ValidSeconds: 3600})
	leaf := mustSign(t, p.a, SignOptions{Intent: readIntent(nil), ParentCredential: g1, ValidSeconds: 300})
	back := resign(t, p.a, leaf, setDelegatee(p.root.DID()))
	ok, _, reason, err := VerifyWithReason(back, WithTrustedRoot(p.root.DID()), WithGrantRole(), WithoutReplayStore())
	wantCycle(t, "grant back to root", ok, reason, err)
	if r := VerifyDelegationChain(back, nowISO(), 30, nil, []string{p.root.DID()}); !strings.Contains(r, "delegation_cycle") {
		t.Fatalf("chain verdict %q", r)
	}
}

// loopedChain is root -> a -> b -> a: the last grant was made by hand, as
// the signer refuses to make it.
func loopedChain(t *testing.T, p flatParties) []map[string]any {
	t.Helper()
	c := newFlatChain(t, p)
	g3 := mustSign(t, p.b, SignOptions{Intent: grantTo(p.c.DID(), nil), ParentChain: c.bChain, ValidSeconds: 1800})
	g3 = resign(t, p.b, g3, setDelegatee(p.a.DID()))
	return []map[string]any{c.g1, c.g2, g3}
}

// Nothing is signed under a parent chain that already loops: not an action,
// not a grant onward to someone new, and the chain is not extended.
func TestTheSignerRefusesToSignUnderALoopedParentChain(t *testing.T) {
	p := newFlatParties(t)
	looped := loopedChain(t, p)
	_, err := p.a.Sign(SignOptions{Intent: readIntent(nil), ParentChain: looped})
	wantErrContaining(t, err, "delegation_cycle")
	_, err = p.a.SignPostQuantum(SignOptions{Intent: readIntent(nil), ParentChain: looped})
	wantErrContaining(t, err, "delegation_cycle")
	_, err = p.a.Sign(SignOptions{Intent: grantTo(p.mallory.DID(), nil), ParentChain: looped})
	wantErrContaining(t, err, "delegation_cycle")
	_, err = DelegationLinks(anyList(looped), readIntent(nil), p.a.DID())
	wantErrContaining(t, err, "delegation_cycle")
	_, err = GrantChain(looped[:2], looped[2])
	wantErrContaining(t, err, "delegation_cycle")
}

// A delegatee that is not a DID, or is a DID URL, is refused at signing.
func TestTheSignerRefusesADelegateeThatIsNotAPlainDID(t *testing.T) {
	p := newFlatParties(t)
	for _, delegatee := range []string{
		p.a.DID() + "#key-1",
		p.a.DID() + "?x=1",
		p.a.DID() + "/path",
		"did:web:agent.example ",
		"did:Web:agent.example",
	} {
		if _, err := p.root.Sign(SignOptions{Intent: grantTo(delegatee, nil)}); err == nil {
			t.Errorf("signed a grant to %q", delegatee)
		}
	}
}

func anyList(maps []map[string]any) []any {
	out := make([]any, len(maps))
	for i, m := range maps {
		out[i] = m
	}
	return out
}
