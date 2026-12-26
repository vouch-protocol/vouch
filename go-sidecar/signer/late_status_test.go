package signer

import (
	"testing"
	"time"
)

// A status list that stops counting during the check is refused: one whose
// own end passes, or one that gets older than the tier accepts, while a slow
// step after the verification runs (tests/test_late_credential.py is the
// reference).

const listEndedNote = "a status list stopped counting while the call was being checked"

// listIssuer is a signer and a status list it signed, valid listSeconds from
// the clock's start, with one entry for its credentials.
type listIssuer struct {
	signer *Signer
	entry  map[string]any
	list   map[string]any
}

func newListIssuer(t *testing.T, c *lateClock, url string, listSeconds int) listIssuer {
	t.Helper()
	id, err := GenerateIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{MLDSA44PrivateKey: testMLDSA44(), DID: id.DID, Ed25519Seed: id.Seed, DefaultExpirySeconds: 300})
	if err != nil {
		t.Fatal(err)
	}
	list, err := NewStatusList(url, "revocation", 0)
	if err != nil {
		t.Fatal(err)
	}
	index, err := list.AllocateIndex()
	if err != nil {
		t.Fatal(err)
	}
	entry, err := BuildStatusListEntry(BuildStatusListEntryOptions{StatusListCredential: url, StatusListIndex: index})
	if err != nil {
		t.Fatal(err)
	}
	doc, err := BuildStatusListCredential(BuildStatusListCredentialOptions{
		IssuerDID: s.DID(), StatusList: list, ValidFrom: c.start, ValidSeconds: listSeconds,
	})
	if err != nil {
		t.Fatal(err)
	}
	return listIssuer{signer: s, entry: entry, list: resignWith(t, doc, id.Seed, s.VerificationMethodID())}
}

// listEndsDuring checks a call at in (seconds), then the same with the slow
// step moving the clock to past, and then at past directly. It returns the
// second and third answers.
func listEndsDuring(t *testing.T, c *lateClock, check func() GuardDecision, in, past time.Duration) (GuardDecision, GuardDecision) {
	t.Helper()
	c.to = 0
	c.at(in)
	if d := check(); !d.Allowed {
		t.Fatalf("in time: %+v", d)
	}
	c.at(in)
	asked := c.asked
	c.to = past
	during := check()
	if c.asked == asked {
		t.Fatal("nothing was looked up")
	}
	c.to = 0
	c.at(past)
	return during, check()
}

func TestAStatusListThatEndsDuringTheCheckIsRefused(t *testing.T) {
	for _, slow := range []string{"the workspace", "the store"} {
		t.Run(slow, func(t *testing.T) {
			c := newLateClock()
			own := newListIssuer(t, c, "https://status.example/list/1", 100)
			options := []GuardOption{WithGuardStatusFetcher(func(string) (map[string]any, error) { return own.list, nil })}
			call := lateCall()
			if slow == "the store" {
				options = append(options, WithGuardReplayStore(lateStore{c, NewMemoryReplayStore(10)}))
			} else {
				options = append(options, WithGuardPeerCheck(latePeer{c}))
				call.PeerSpiffeID = "spiffe://example.org/a"
			}
			g := lateGuard(t, c, GuardPolicy{Issuers: []string{own.signer.DID()}, Revocation: true}, options...)
			check := func() GuardDecision {
				return g.Check(signLate(t, own.signer, c, SignOptions{CredentialStatus: own.entry}), call)
			}
			// The list counts until 100 s plus the skew.
			during, direct := listEndsDuring(t, c, check, 129*time.Second, 135*time.Second)
			if during.Allowed || during.Reason != GuardReasonStatusUnavailable || during.Note != listEndedNote {
				t.Fatalf("during: %+v", during)
			}
			if direct.Allowed || direct.Reason != GuardReasonStatusUnavailable {
				t.Fatalf("directly: %+v", direct)
			}
		})
	}
}

func TestAGrantStatusListThatEndsWhileTheStoreAnswersIsRefused(t *testing.T) {
	c := newLateClock()
	root := newListIssuer(t, c, "https://status.example/root", 100)
	agent := didKeySigner(t)
	intent := validIntent()
	intent["delegatee"] = agent.DID()
	grant := signLate(t, root.signer, c, SignOptions{Intent: intent, ValidSeconds: 3600, CredentialStatus: root.entry})
	g := lateGuard(t, c, GuardPolicy{Roots: []string{root.signer.DID()}, DelegatesAccepted: true, Revocation: true},
		WithGuardStatusFetcher(func(string) (map[string]any, error) { return root.list, nil }),
		WithGuardReplayStore(lateStore{c, NewMemoryReplayStore(10)}))
	check := func() GuardDecision {
		return g.Check(signLate(t, agent, c, SignOptions{ParentCredential: grant}), lateCall())
	}
	during, direct := listEndsDuring(t, c, check, 129*time.Second, 135*time.Second)
	if during.Allowed || during.Reason != GuardReasonGrantStatusUnavailable || during.Note != listEndedNote {
		t.Fatalf("during: %+v", during)
	}
	if direct.Allowed || direct.Reason != GuardReasonGrantStatusUnavailable {
		t.Fatalf("directly: %+v", direct)
	}
}

func TestAStatusListThatGetsTooOldDuringTheCheckIsRefused(t *testing.T) {
	c := newLateClock()
	own := newListIssuer(t, c, "https://status.example/list/1", 30*24*3600)
	g := lateGuard(t, c, GuardPolicy{
		Issuers: []string{own.signer.DID()}, Revocation: true,
		Tiers: map[string]GuardTier{"routine": {StatusMaxAge: Seconds(100)}},
	}, WithGuardStatusFetcher(func(string) (map[string]any, error) { return own.list, nil }),
		WithGuardReplayStore(lateStore{c, NewMemoryReplayStore(10)}))
	check := func() GuardDecision {
		return g.Check(signLate(t, own.signer, c, SignOptions{CredentialStatus: own.entry}), lateCall())
	}
	during, direct := listEndsDuring(t, c, check, 99*time.Second, 101*time.Second)
	if during.Allowed || during.Reason != GuardReasonStatusUnavailable || during.Note != listEndedNote {
		t.Fatalf("during: %+v", during)
	}
	if direct.Allowed || direct.Note != "the status list is older than this tier accepts" {
		t.Fatalf("directly: %+v", direct)
	}
}

func TestVerifyWithRefusesAStatusListThatEndsWhileTheStoreAnswers(t *testing.T) {
	c := newLateClock().onWallClock(t)
	own := newListIssuer(t, c, "https://status.example/list/1", 100)
	store := lateStore{c, NewMemoryReplayStore(10)}
	check := func() (bool, string) {
		cred := signLate(t, own.signer, c, SignOptions{CredentialStatus: own.entry})
		ok, _, reason, _ := VerifyWithReason(cred, WithPublicKey(own.signer.PublicKeyEd25519()),
			WithStatusFetcher(func(string) (map[string]any, error) { return own.list, nil }), WithReplayStore(store))
		return ok, reason
	}
	c.at(129 * time.Second)
	if ok, why := check(); !ok {
		t.Fatalf("in time: %s", why)
	}
	c.at(129 * time.Second)
	c.to = 135 * time.Second
	if ok, why := check(); ok || why != "status_unavailable" {
		t.Fatalf("during the store: %v %q", ok, why)
	}
	c.to = 0
	c.at(135 * time.Second)
	if ok, why := check(); ok || why != "status_unavailable" {
		t.Fatalf("directly: %v %q", ok, why)
	}
}

func TestTheStatusListEndRuleReadsEveryTimeOnTheList(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	at := func(s int) time.Time { return start.Add(time.Duration(s) * time.Second) }
	text := func(s int) string { return formatProtocolTime(at(s)) }
	ends := statusEnds(map[string]any{
		"a": map[string]any{"validUntil": text(100), "proof": map[string]any{"expires": text(50)}},
		"b": map[string]any{"validUntil": text(200), "proof": []map[string]any{{"expires": text(300)}, {}}},
		"c": map[string]any{"proof": map[string]any{}},
		"d": map[string]any{"validUntil": "not a time"},
		"e": map[string]any{"validUntil": text(200), "proof": []any{map[string]any{"expires": 7}}},
	}, 30)
	want := map[string]time.Time{"a": at(80), "b": at(230), "d": {}, "e": {}}
	if len(ends) != len(want) {
		t.Fatalf("ends %v, want %v", ends, want)
	}
	for url, end := range want {
		if !ends[url].Equal(end) {
			t.Fatalf("%s ends %v, want %v", url, ends[url], end)
		}
	}
	own := map[string]any{"credentialStatus": []any{map[string]any{"statusListCredential": "a"}, "junk"}}
	two := map[string]time.Time{"a": at(80), "b": at(60)}
	for _, tc := range []struct {
		now  int
		want string
	}{{60, ""}, {61, "delegation_status_unavailable"}, {81, "status_unavailable"}} {
		if got := statusRefusal(own, two, at(tc.now)); got != tc.want {
			t.Fatalf("at %d: %q, want %q", tc.now, got, tc.want)
		}
	}
	if got := statusRefusal(map[string]any{}, map[string]time.Time{"a": at(0)}, at(0)); got != "" {
		t.Fatalf("on the end: %q", got)
	}
}
