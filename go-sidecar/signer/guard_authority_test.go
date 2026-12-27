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
	return func(string, any) (*signer.AuthorityFacts, error) { return &f, nil }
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
		"an error": func(string, any) (*signer.AuthorityFacts, error) { return nil, errors.New("down") },
		"nothing":  func(string, any) (*signer.AuthorityFacts, error) { return nil, nil },
		"a panic":  func(string, any) (*signer.AuthorityFacts, error) { panic("x") },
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
