package signer

import (
	"testing"
)

// A did:webvh agent's keys come from its log: the guard asks for the
// post-quantum proof the log's latest state lists a key for, pinned or not.
func TestAGuardReadsADIDWebVHLog(t *testing.T) {
	w := newWebvhIssuer(t, true)
	key, err := w.signer.PublicKeyMultikey()
	if err != nil {
		t.Fatal(err)
	}
	host, _ := didWebHost(w.log.did)
	intent := map[string]any{"action": "read", "target": "api.example", "resource": "db/x"}
	listed := GuardPolicy{Issuers: []string{w.log.did}}
	pinned := GuardPolicy{Keys: map[string]GuardKey{w.log.did: {Ed25519: key}}}
	elsewhere := func(p GuardPolicy, hosts ...string) GuardPolicy { p.FetchHosts = hosts; return p }
	off := func(p GuardPolicy) GuardPolicy { p.NoDIDResolution = true; return p }
	for name, tc := range map[string]struct {
		policy  GuardPolicy
		both    bool
		allowed bool
		fetches int
	}{
		"listed, one proof":                  {listed, false, false, 1},
		"listed, both proofs":                {listed, true, true, 1},
		"pinned, one proof":                  {pinned, false, false, 1},
		"pinned, both proofs":                {pinned, true, true, 1},
		"its host is listed":                 {elsewhere(listed, host), true, true, 1},
		"its host is not listed":             {elsewhere(listed, "friend.example"), true, false, 0},
		"its host is not listed, but pinned": {elsewhere(pinned, "friend.example"), false, true, 0},
		"no lookups":                         {off(listed), true, false, 0},
		"no lookups, but pinned":             {off(pinned), false, true, 0},
		"somebody else is trusted":           {GuardPolicy{Issuers: []string{"did:web:friend.example"}}, true, false, 0},
	} {
		tc.policy.Target, tc.policy.Rules = "api.example", allowRules("")
		*w.calls = 0
		g, err := NewGuard(tc.policy, WithGuardLog(nil), WithGuardReplayStore(NewMemoryReplayStore(10)), WithGuardDIDLogFetcher(w.fetch))
		if err != nil {
			t.Fatal(err)
		}
		sign := w.signer.Sign
		if tc.both {
			sign = w.signer.SignPostQuantum
		}
		cred, err := sign(SignOptions{Intent: intent})
		if err != nil {
			t.Fatal(err)
		}
		if d := g.Check(cred, GuardCall{Action: "read", Resource: "db/x"}); d.Allowed != tc.allowed {
			t.Errorf("%s: %+v", name, d)
		}
		if *w.calls != tc.fetches {
			t.Errorf("%s: the log was fetched %d times, want %d", name, *w.calls, tc.fetches)
		}
	}
}

// The document fetcher is for did:web alone, and the log fetcher for did:webvh:
// neither is asked for the other's DIDs.
func TestAGuardAsksEachFetcherForItsOwnDIDs(t *testing.T) {
	w := newWebvhIssuer(t, true)
	web, _ := webSigner(t, "did:web:agent.example")
	documents := 0
	g, err := NewGuard(GuardPolicy{
		Target: "api.example", Issuers: []string{w.log.did, web.DID()}, Rules: allowRules(""),
	}, WithGuardLog(nil), WithGuardReplayStore(NewMemoryReplayStore(10)), WithGuardDIDLogFetcher(w.fetch),
		WithGuardDIDDocumentFetcher(func(string) (map[string]any, error) { documents++; return nil, nil }))
	if err != nil {
		t.Fatal(err)
	}
	intent := map[string]any{"action": "read", "target": "api.example", "resource": "db/x"}
	if d := g.Check(mustSignHybrid(t, w.signer, SignOptions{Intent: intent}), GuardCall{Action: "read", Resource: "db/x"}); !d.Allowed || documents != 0 {
		t.Errorf("did:webvh: %+v, %d documents asked for", d, documents)
	}
	*w.calls = 0
	if d := g.Check(mustSign(t, web, SignOptions{Intent: intent}), GuardCall{Action: "read", Resource: "db/x"}); d.Allowed || documents != 1 || *w.calls != 0 {
		t.Errorf("did:web: %+v, %d documents and %d logs asked for", d, documents, *w.calls)
	}
}
