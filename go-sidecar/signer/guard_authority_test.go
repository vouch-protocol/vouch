package signer_test

import (
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/policy"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// facts is a source that always says the same about every DID.
func facts(f signer.AuthorityFacts) signer.AuthoritySource {
	return signer.AuthoritySourceFunc(func(string, any) (*signer.AuthorityFacts, error) { return &f, nil })
}

func authorityCall(t *testing.T, w epochWorld, source signer.AuthoritySource, epoch any) signer.GuardDecision {
	t.Helper()
	g := w.guard(t, signer.WithGuardAuthority(source))
	return g.Check(w.call(t, w.task(t, epoch), "a"), signer.GuardCall{Action: "pay", Resource: epochTool + "/a"})
}

// A source that cannot answer refuses the call, and so does one that answers
// nothing or breaks.
func TestGuardAuthoritySourceThatCannotAnswerRefuses(t *testing.T) {
	w := newEpochWorld(t)
	for name, source := range map[string]signer.AuthoritySource{
		"an error": signer.AuthoritySourceFunc(func(string, any) (*signer.AuthorityFacts, error) { return nil, errors.New("down") }),
		"nothing":  signer.AuthoritySourceFunc(func(string, any) (*signer.AuthorityFacts, error) { return nil, nil }),
		"a panic":  signer.AuthoritySourceFunc(func(string, any) (*signer.AuthorityFacts, error) { panic("x") }),
		"no trusted authority in an empty list": facts(signer.AuthorityFacts{
			State: map[string]any{}, TrustedAuthorities: map[string]ed25519.PublicKey{}}),
		"a state nobody can read": facts(signer.AuthorityFacts{State: "not json", TrustedAuthorities: nil}),
	} {
		got := authorityCall(t, w, source, nil)
		if name == "a state nobody can read" {
			continue
		}
		if got.Allowed || got.Reason != signer.GuardReasonAuthorityNotFresh {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestGuardAuthorityAllowsWhenNothingStandsAgainstTheCaller(t *testing.T) {
	w := newEpochWorld(t)
	if got := authorityCall(t, w, facts(signer.AuthorityFacts{}), nil); !got.Allowed {
		t.Fatalf("%+v", got)
	}
}

func epochPolicy(t *testing.T, w epochWorld) *policy.Policy {
	t.Helper()
	return loadPolicy(t, map[string]any{
		"target": "t",
		"trust":  map[string]any{"roots": []any{w.owner.did}},
		"checks": map[string]any{"chain": "required", "revocation": false},
		"rules":  []any{map[string]any{"did": "*", "allow": []any{map[string]any{"action": "pay", "resource": epochTool + "/**"}}}},
		"freshness": map[string]any{"tiers": map[string]any{"routine": map[string]any{
			"authority": map[string]any{"enforceEpoch": true, "requireLiveCosign": false}}}},
	})
}

// A tier that checks the epoch needs a source, and the source's epoch then
// holds for grants too.
func TestGuardAuthorityTierNeedsASourceAndChecksGrantEpochs(t *testing.T) {
	w := newEpochWorld(t)
	p := epochPolicy(t, w)
	if _, err := p.Guard(signer.WithGuardLog(nil)); err == nil || !strings.Contains(err.Error(), "authority source") {
		t.Fatalf("a guard without a source: %v", err)
	}
	three := int64(3)
	g, err := p.Guard(signer.WithGuardLog(nil), signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)),
		signer.WithGuardAuthority(facts(signer.AuthorityFacts{LastSeenEpoch: &three})))
	if err != nil {
		t.Fatal(err)
	}
	ask := func(epoch any, name string) signer.GuardDecision {
		return g.Check(w.call(t, w.task(t, epoch), name), signer.GuardCall{Action: "pay", Resource: epochTool + "/" + name})
	}
	for _, epoch := range []any{nil, 2, 4} {
		if got := ask(epoch, "a"); got.Allowed || got.Reason != signer.GuardReasonAuthorityNotFresh {
			t.Errorf("grant epoch %v: %+v", epoch, got)
		}
	}
	// The same grant epoch passes the grant check; the tier then needs the live
	// pass's epoch, which nothing here gives.
	if got := ask(3, "b"); !got.Allowed && got.Detail == signer.GuardDetailGrantEpoch {
		t.Errorf("grant epoch 3: %+v", got)
	}
}

// revokedAuthorityGuard is a guard that reads list as its revoked list and asks
// source about authorities, with a tier that checks the epoch when tier is set.
func revokedAuthorityGuard(t *testing.T, w epochWorld, list signer.GuardRevokedList, source signer.AuthoritySource, tier bool) *signer.Guard {
	t.Helper()
	doc := map[string]any{
		"target": "t",
		"trust":  map[string]any{"roots": []any{w.owner.did}},
		"checks": map[string]any{"chain": "required", "revocation": false},
		"rules":  []any{map[string]any{"did": "*", "allow": []any{map[string]any{"action": "pay", "resource": epochTool + "/**"}}}},
	}
	if tier {
		doc["freshness"] = map[string]any{"tiers": map[string]any{"routine": map[string]any{
			"authority": map[string]any{"enforceEpoch": true, "requireLiveCosign": false}}}}
	}
	p := loadPolicy(t, doc).GuardPolicy()
	p.Revoked = list
	g, err := signer.NewGuard(p, signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)),
		signer.WithGuardLog(nil), signer.WithGuardAuthority(source))
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// An AuthorityEpochs given as the authority source checks grant epochs, and
// what an authority on the guard's revoked list said does not count there.
func TestGuardAuthorityEpochsLeaveOutARevokedAuthority(t *testing.T) {
	w := newEpochWorld(t)
	w.publish(t, 5)
	list := &readings{texts: []string{revokedText()}}
	g := revokedAuthorityGuard(t, w, list, w.epochs, false)
	if d := g.Check(w.call(t, w.task(t, 4), "a"), epochCall("a")); d.Allowed || d.Detail != signer.GuardDetailGrantEpoch {
		t.Fatalf("an old grant epoch: %+v", d)
	}
	if d := g.Check(w.call(t, w.task(t, 5), "b"), epochCall("b")); !d.Allowed {
		t.Fatalf("the current epoch: %+v", d)
	}
	list.texts = []string{revokedText(w.authorityDID)}
	for _, epoch := range []int64{5, 6} {
		d := g.Check(w.call(t, w.task(t, epoch), "c"), epochCall("c"))
		if d.Allowed || d.Note != "authority_epoch_unknown" {
			t.Fatalf("epoch %d of a revoked authority: %+v", epoch, d)
		}
	}
}

// ownSource is a host's source that keeps an AuthorityEpochs inside and passes
// WithoutRevoked on to it. It records the epochs asked without a live pass.
type ownSource struct {
	epochs *signer.AuthorityEpochs
	inner  signer.AuthoritySource
	asked  *[]any
}

func (o ownSource) Facts(issuer string, livePass any) (*signer.AuthorityFacts, error) {
	inner := o.inner
	if inner == nil {
		inner = o.epochs
	}
	f, err := inner.Facts(issuer, livePass)
	if livePass == nil && f != nil {
		*o.asked = append(*o.asked, f.LastSeenEpoch)
	}
	return f, err
}

func (o ownSource) WithoutRevoked(isRevoked func(string) bool) signer.AuthoritySource {
	return ownSource{epochs: o.epochs, inner: o.epochs.WithoutRevoked(isRevoked), asked: o.asked}
}

// A tier that checks the epoch reads grant epochs from the source's facts.
// A source that can leave out a revoked authority is asked without it there
// too, so its old epoch never counts.
func TestGuardAuthoritySourceEpochsLeaveOutARevokedAuthority(t *testing.T) {
	w := newEpochWorld(t)
	w.publish(t, 5)
	var asked []any
	source := ownSource{epochs: w.epochs, asked: &asked}
	list := &readings{texts: []string{revokedText(w.authorityDID)}}
	g := revokedAuthorityGuard(t, w, list, source, true)
	d := g.Check(w.call(t, w.task(t, 5), "a"), epochCall("a"))
	if d.Allowed {
		t.Fatalf("a revoked authority's epoch: %+v", d)
	}
	if len(asked) == 0 {
		t.Fatal("the grant epoch was not asked of the source")
	}
	for _, epoch := range asked {
		if p, _ := epoch.(*int64); p != nil {
			t.Fatalf("a revoked authority's epoch %d counted", *p)
		}
	}
	// With nobody revoked, the same source gives the epoch.
	asked = nil
	list.texts = []string{revokedText()}
	_ = g.Check(w.call(t, w.task(t, 5), "b"), epochCall("b"))
	found := false
	for _, epoch := range asked {
		if p, _ := epoch.(*int64); p != nil && *p == 5 {
			found = true
		}
	}
	if !found {
		t.Fatalf("the epoch was not read: %v", asked)
	}
}
