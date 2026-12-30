package signer

// A credential that ends while it is being checked is refused
// (tests/test_late_credential.py is the reference). A check may look up a key,
// a did:webvh log, a status list, an epoch or a workspace, and that takes
// time. Every test here moves a fake clock forward while something is looked
// up, past the end of a credential that was already used once, and then
// expects a refusal.

import (
	"crypto/ed25519"
	"errors"
	"testing"
	"time"
)

const (
	lateLife = 300 * time.Second
	lateSkew = 30 * time.Second
	// A live pass gets at most 5 seconds of the guard's clock allowance.
	livePassSkew = 5 * time.Second
	// Two seconds before and one second after the last moment it counts.
	lateBefore = lateLife + lateSkew - 2*time.Second
	lateAfter  = lateLife + lateSkew + time.Second
	lateNote   = "the credential ended while it was being checked"
	// Past the time every replay store keeps a key: the credential's end plus
	// the largest clock skew any verifier may allow (120 seconds). A store has
	// let go of the key by then, so only the check after it answers can refuse.
	lateForgotten = lateLife + 120*time.Second + time.Second
)

// lateClock only moves when told to.
type lateClock struct {
	start, now time.Time
	to         time.Duration // where the next look-up leaves the clock, or 0
	asked      int
}

func newLateClock() *lateClock {
	start := time.Now().UTC().Truncate(time.Second)
	return &lateClock{start: start, now: start}
}

func (c *lateClock) read() time.Time        { return c.now }
func (c *lateClock) at(after time.Duration) { c.now = c.start.Add(after) }
func (c *lateClock) lookUp() {
	c.asked++
	if c.to != 0 {
		c.at(c.to)
	}
}

// onWallClock makes the clock the computer's, for the calls that take none.
func (c *lateClock) onWallClock(t *testing.T) *lateClock {
	t.Helper()
	before := wallClock
	wallClock = c.read
	t.Cleanup(func() { wallClock = before })
	return c
}

// secondUse checks a first use, then the same credential again with a look-up
// that runs past its end, and returns the second answer.
func (c *lateClock) secondUse(t *testing.T, check func() (bool, string)) string {
	t.Helper()
	return c.secondUseTo(t, lateAfter, check)
}

// secondUseTo is secondUse with the look-up running to “to“.
func (c *lateClock) secondUseTo(t *testing.T, to time.Duration, check func() (bool, string)) string {
	t.Helper()
	c.to = 0
	c.at(0)
	if ok, why := check(); !ok {
		t.Fatalf("the first use: %s", why)
	}
	c.at(lateBefore)
	asked := c.asked
	c.to = to
	ok, why := check()
	if c.asked == asked {
		t.Fatal("nothing was looked up")
	}
	if ok {
		t.Fatal("a used credential was accepted again")
	}
	c.to = 0
	c.at(to)
	if ok, _ := check(); ok {
		t.Fatal("accepted after its end")
	}
	return why
}

type lateEpochs struct{ *lateClock }

func (e lateEpochs) Epoch(string) (int64, bool, error) { e.lookUp(); return 3, true, nil }

type latePeer struct{ *lateClock }

func (p latePeer) Refusal(string, string, any, PeerKeys, time.Time) string {
	p.lookUp()
	return ""
}

// lateStore reads its own clock, as a shared store does, and lets go of a key
// once it has ended.
type lateStore struct {
	*lateClock
	inner *MemoryReplayStore
}

func (s lateStore) CheckAndMark(key string, expiresAt time.Time) (bool, error) {
	s.lookUp()
	return s.inner.CheckAndMarkAt(key, expiresAt, s.now)
}

func signLate(t *testing.T, s *Signer, c *lateClock, opts SignOptions) map[string]any {
	t.Helper()
	if opts.Intent == nil {
		opts.Intent = validIntent()
	}
	opts.ValidFrom = c.start
	cred, err := s.Sign(opts)
	if err != nil {
		t.Fatal(err)
	}
	return cred
}

func lateGuard(t *testing.T, c *lateClock, p GuardPolicy, opts ...GuardOption) *Guard {
	t.Helper()
	p.Target = "users_table"
	if p.Rules == nil {
		p.Rules = allowRules("")
	}
	g, err := NewGuard(p, append([]GuardOption{
		WithGuardLog(nil), WithGuardClock(c.read), WithGuardReplayStore(NewMemoryReplayStore(10)),
	}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func lateCall() GuardCall {
	intent := validIntent()
	return GuardCall{Action: intent["action"].(string), Resource: intent["resource"].(string)}
}

func TestTheGuardRefusesACredentialThatEndedDuringALookUp(t *testing.T) {
	web := newTestSigner(t, "did:web:agent.example.com")
	root, agent := didKeySigner(t), didKeySigner(t)
	granted := func(t *testing.T, c *lateClock) map[string]any {
		intent := validIntent()
		intent["delegatee"], intent[GrantEpochKey] = agent.DID(), 3
		grant := signLate(t, root, c, SignOptions{Intent: intent, ValidSeconds: 3600})
		return signLate(t, agent, c, SignOptions{ParentCredential: grant})
	}
	alone := func(s *Signer) func(*testing.T, *lateClock) map[string]any {
		return func(t *testing.T, c *lateClock) map[string]any { return signLate(t, s, c, SignOptions{}) }
	}
	for name, tc := range map[string]struct {
		policy GuardPolicy
		signed func(*testing.T, *lateClock) map[string]any
		option func(*lateClock) GuardOption
		call   func(*GuardCall)
	}{
		"key": {GuardPolicy{Issuers: []string{web.DID()}}, alone(web), func(c *lateClock) GuardOption {
			return WithGuardKeyResolver(func(string) (ed25519.PublicKey, error) { c.lookUp(); return web.PublicKeyEd25519(), nil })
		}, nil},
		"epoch": {GuardPolicy{Roots: []string{root.DID()}, DelegatesAccepted: true}, granted, func(c *lateClock) GuardOption {
			return WithGuardEpochs(lateEpochs{c})
		}, nil},
		"workspace": {GuardPolicy{Issuers: []string{agent.DID()}}, alone(agent), func(c *lateClock) GuardOption {
			return WithGuardPeerCheck(latePeer{c})
		}, func(call *GuardCall) { call.PeerSpiffeID = "spiffe://example.org/a" }},
		"store": {GuardPolicy{Issuers: []string{agent.DID()}}, alone(agent), func(c *lateClock) GuardOption {
			return WithGuardReplayStore(lateStore{c, NewMemoryReplayStore(10)})
		}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			c := newLateClock()
			g := lateGuard(t, c, tc.policy, tc.option(c))
			cred, call := tc.signed(t, c), lateCall()
			if tc.call != nil {
				tc.call(&call)
			}
			var answers []GuardDecision
			check := func() (bool, string) {
				d := g.Check(cred, call)
				answers = append(answers, d)
				return d.Allowed, d.Note
			}
			if name == "store" {
				// The store still holds the key just past the end: a second
				// use is a replay. Once it has let go, the check after it refuses.
				c.secondUse(t, check)
				if during := answers[1]; during.Reason != GuardReasonAlreadyUsed {
					t.Fatalf("just past the end: %+v, want a replay", during)
				}
				c.start = c.start.Add(time.Hour)
				cred = tc.signed(t, c)
			}
			to := lateAfter
			if name == "store" {
				to = lateForgotten
			}
			note := c.secondUseTo(t, to, check)
			if note != lateNote {
				t.Fatalf("refused with note %q, want %q", note, lateNote)
			}
		})
	}
}

func TestTheGuardRefusesACredentialThatEndedWhileItsStatusListCame(t *testing.T) {
	id, err := GenerateIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{DID: id.DID, Ed25519Seed: id.Seed, DefaultExpirySeconds: 300, MLDSAPrivateKey: testMLDSAKey(t)})
	if err != nil {
		t.Fatal(err)
	}
	const url = "https://status.example/list/1"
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
	doc, err := BuildStatusListCredential(BuildStatusListCredentialOptions{IssuerDID: s.DID(), StatusList: list})
	if err != nil {
		t.Fatal(err)
	}
	doc = resignWith(t, doc, id.Seed, s.VerificationMethodID())
	c := newLateClock()
	fetch := func(string) (map[string]any, error) { c.lookUp(); return doc, nil }
	cred := signLate(t, s, c, SignOptions{CredentialStatus: entry})
	g := lateGuard(t, c, GuardPolicy{Issuers: []string{s.DID()}, Revocation: true}, WithGuardStatusFetcher(fetch))
	note := c.secondUse(t, func() (bool, string) {
		d := g.Check(cred, lateCall())
		return d.Allowed, d.Note
	})
	if note != lateNote {
		t.Fatalf("the guard refused with note %q, want %q", note, lateNote)
	}
	c.onWallClock(t)
	store := NewMemoryReplayStore(10)
	reason := c.secondUse(t, func() (bool, string) {
		ok, _, reason, _ := VerifyWithReason(cred, WithPublicKey(s.PublicKeyEd25519()), WithStatusFetcher(fetch), WithReplayStore(store))
		return ok, reason
	})
	if reason != reasonExpired {
		t.Fatalf("VerifyWith refused with %q, want %q", reason, reasonExpired)
	}
}

func TestAFirstUseAndAPresentationThatEndDuringTheCheckAreRefused(t *testing.T) {
	c := newLateClock()
	s := newTestSigner(t, "did:web:agent.example.com")
	g := lateGuard(t, c, GuardPolicy{Issuers: []string{s.DID()}}, WithGuardKeyResolver(func(string) (ed25519.PublicKey, error) {
		c.lookUp()
		return s.PublicKeyEd25519(), nil
	}))
	for _, presentation := range []bool{false, true} {
		call := lateCall()
		call.Presentation = presentation
		c.at(lateBefore)
		c.to = lateAfter
		if d := g.Check(signLate(t, s, c, SignOptions{}), call); d.Allowed || d.Note != lateNote {
			t.Fatalf("presentation %v: %+v", presentation, d)
		}
		// One that ends in time, at the last moment it counts, still passes.
		c.at(lateBefore)
		c.to = lateLife + lateSkew
		if d := g.Check(signLate(t, s, c, SignOptions{}), call); !d.Allowed {
			t.Fatalf("presentation %v, in time: %+v", presentation, d)
		}
	}
}

func TestASessionThatEndsDuringTheCheckIsRefused(t *testing.T) {
	c := newLateClock()
	agent, vitals := didKeySigner(t), didKeySigner(t)
	livePass, err := vitals.AttachProof(map[string]any{
		"@context":   []any{"https://www.w3.org/ns/credentials/v2"},
		"type":       []any{"VerifiableCredential", "LivePass"},
		"issuer":     vitals.DID(),
		"validFrom":  c.start.Format(time.RFC3339),
		"validUntil": c.start.Add(time.Minute).Format(time.RFC3339),
		"credentialSubject": map[string]any{
			"id": agent.DID(), "initialTrust": 1.0, "decayLambda": 0.0,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	g := lateGuard(t, c, GuardPolicy{
		Issuers: []string{agent.DID()}, TrustedVitals: []string{vitals.DID()}, Rules: allowRules("sensitive"),
		Tiers: map[string]GuardTier{"sensitive": {RequireSession: ptrTrue()}},
	}, WithGuardPeerCheck(latePeer{c}))
	call := lateCall()
	call.LivePass, call.PeerSpiffeID = livePass, "spiffe://example.org/a"
	if d := g.Check(signLate(t, agent, c, SignOptions{}), call); !d.Allowed {
		t.Fatalf("a live session: %+v", d)
	}
	c.at(time.Minute + livePassSkew - time.Second)
	c.to = time.Minute + livePassSkew + time.Second
	if d := g.Check(signLate(t, agent, c, SignOptions{}), call); d.Allowed || d.Reason != GuardReasonNoSession {
		t.Fatalf("a session that ended: %+v", d)
	}
}

func TestASessionThatEndsWhileTheStoreAnswersIsRefused(t *testing.T) {
	c := newLateClock()
	agent, vitals := didKeySigner(t), didKeySigner(t)
	livePass, err := vitals.AttachProof(map[string]any{
		"@context":   []any{"https://www.w3.org/ns/credentials/v2"},
		"type":       []any{"VerifiableCredential", "LivePass"},
		"issuer":     vitals.DID(),
		"validFrom":  c.start.Format(time.RFC3339),
		"validUntil": c.start.Add(time.Minute).Format(time.RFC3339),
		"credentialSubject": map[string]any{
			"id": agent.DID(), "initialTrust": 1.0, "decayLambda": 0.0,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	g := lateGuard(t, c, GuardPolicy{
		Issuers: []string{agent.DID()}, TrustedVitals: []string{vitals.DID()}, Rules: allowRules("sensitive"),
		Tiers: map[string]GuardTier{"sensitive": {RequireSession: ptrTrue()}},
	}, WithGuardReplayStore(lateStore{c, NewMemoryReplayStore(10)}))
	call := lateCall()
	call.LivePass = livePass
	if d := g.Check(signLate(t, agent, c, SignOptions{}), call); !d.Allowed {
		t.Fatalf("a live session: %+v", d)
	}
	c.at(time.Minute + livePassSkew - time.Second)
	c.to = time.Minute + livePassSkew + time.Second
	asked := c.asked
	if d := g.Check(signLate(t, agent, c, SignOptions{}), call); d.Allowed || d.Reason != GuardReasonNoSession {
		t.Fatalf("a session that ended while the store answered: %+v", d)
	}
	if c.asked == asked {
		t.Fatal("the store was not asked")
	}
}

func TestVerifyWithRefusesACredentialThatEndedDuringALookUp(t *testing.T) {
	c := newLateClock().onWallClock(t)
	s := newTestSigner(t, "did:web:agent.example.com")
	resolve := WithKeyResolver(func(string) (ed25519.PublicKey, error) { c.lookUp(); return s.PublicKeyEd25519(), nil })
	cred := signLate(t, s, c, SignOptions{})
	webvh := newWebvhIssuer(t, false)
	fetch := WithDIDLogFetcher(func(url string) ([]byte, error) { c.lookUp(); return webvh.fetch(url) })
	logged := signLate(t, webvh.signer, c, SignOptions{Intent: webvhIntent()})
	for name, tc := range map[string]struct {
		cred   map[string]any
		option VerifyOption
		store  ReplayStore
	}{
		"key": {cred, resolve, NewMemoryReplayStore(10)},
		"log": {logged, fetch, NewMemoryReplayStore(10)},
	} {
		reason := c.secondUse(t, func() (bool, string) {
			ok, _, reason, err := VerifyWithReason(tc.cred, tc.option, WithReplayStore(tc.store), WithoutDIDWebVHVersionRecord())
			if err != nil && !errors.Is(err, ErrCredentialAlreadyUsed) {
				t.Fatalf("%s: %v", name, err)
			}
			return ok, reason
		})
		if reason != reasonExpired {
			t.Errorf("%s: refused with %q, want %q", name, reason, reasonExpired)
		}
	}
	// With nothing remembered, the end still counts.
	c.at(lateBefore)
	c.to = lateAfter
	if ok, _, reason, _ := VerifyWithReason(cred, resolve, WithoutReplayStore()); ok || reason != reasonExpired {
		t.Fatalf("without a store: %v %q", ok, reason)
	}
	// A slow store still holds the key just past the end: a second use is a
	// replay. Once it has let go of the key, the check after it refuses.
	for _, tc := range []struct {
		to   time.Duration
		want string
	}{{lateAfter, ErrCredentialAlreadyUsed.Error()}, {lateForgotten, reasonExpired}} {
		c := newLateClock().onWallClock(t)
		cred := signLate(t, s, c, SignOptions{})
		store := lateStore{c, NewMemoryReplayStore(10)}
		reason := c.secondUseTo(t, tc.to, func() (bool, string) {
			ok, _, reason, err := VerifyWithReason(cred, WithPublicKey(s.PublicKeyEd25519()), WithReplayStore(store), WithoutDIDWebVHVersionRecord())
			if err != nil && !errors.Is(err, ErrCredentialAlreadyUsed) {
				t.Fatalf("store: %v", err)
			}
			return ok, reason
		})
		if reason != tc.want {
			t.Errorf("store, look-up to %v: refused with %q, want %q", tc.to, reason, tc.want)
		}
	}
}

// Another call that let go of ended keys meanwhile makes no difference.
func TestVerifyWithMarksAtTheTimeTheMarkIsMade(t *testing.T) {
	c := newLateClock().onWallClock(t)
	s := newTestSigner(t, "did:web:agent.example.com")
	store := NewMemoryReplayStore(10)
	late := false
	resolve := WithKeyResolver(func(string) (ed25519.PublicKey, error) {
		if late {
			c.at(lateAfter)
			if _, err := store.CheckAndMarkAt("another", c.now.Add(time.Minute), c.now); err != nil {
				t.Fatal(err)
			}
		}
		return s.PublicKeyEd25519(), nil
	})
	cred := signLate(t, s, c, SignOptions{})
	if ok, _, err := VerifyWith(cred, resolve, WithReplayStore(store)); !ok {
		t.Fatal(err)
	}
	c.at(lateBefore)
	late = true
	if ok, _, _ := VerifyWith(cred, resolve, WithReplayStore(store)); ok {
		t.Fatal("a used credential was accepted again")
	}
}

// WithNow is the time every date is judged at, however long the check takes.
// Only the answer of a replay store, which forgets in real time, counts the
// seconds the check took.
func TestATimeTheCallerFixedStaysFixed(t *testing.T) {
	c := newLateClock().onWallClock(t)
	s := newTestSigner(t, "did:web:agent.example.com")
	cred := signLate(t, s, c, SignOptions{})
	check := func(at, takes time.Duration, store ReplayStore) (bool, string) {
		opts := []VerifyOption{WithNow(c.start.Add(at).Format(time.RFC3339Nano)),
			WithKeyResolver(func(string) (ed25519.PublicKey, error) {
				c.now = c.now.Add(takes)
				return s.PublicKeyEd25519(), nil
			})}
		if store == nil {
			opts = append(opts, WithoutReplayStore())
		} else {
			opts = append(opts, WithReplayStore(store))
		}
		ok, _, reason, err := VerifyWithReason(cred, opts...)
		if err != nil {
			t.Fatal(err)
		}
		return ok, reason
	}
	// No store: the same answer at the very last moment, fast or slow.
	for _, takes := range []time.Duration{0, 5 * time.Second, 40 * time.Second} {
		if ok, reason := check(lateLife+lateSkew, takes, nil); !ok {
			t.Fatalf("the last moment, %v: %q", takes, reason)
		}
	}
	// With a store: its answer counts only up to the end.
	if ok, reason := check(lateLife, 5*time.Second, NewMemoryReplayStore(10)); !ok {
		t.Fatalf("in time: %q", reason)
	}
	if ok, reason := check(lateBefore, 5*time.Second, NewMemoryReplayStore(10)); ok || reason != reasonExpired {
		t.Fatalf("too late: %v %q", ok, reason)
	}
	// Part of a second counts too.
	if ok, reason := check(lateLife+lateSkew-5*time.Second, 250*time.Millisecond, NewMemoryReplayStore(10)); !ok {
		t.Fatalf("in time, part of a second: %q", reason)
	}
	if ok, reason := check(lateLife+lateSkew-100*time.Millisecond, 250*time.Millisecond, NewMemoryReplayStore(10)); ok || reason != reasonExpired {
		t.Fatalf("too late by part of a second: %v %q", ok, reason)
	}
}

// timedStore notes the time it is asked at.
type timedStore struct {
	inner *MemoryReplayStore
	asked *[]time.Time
}

func (s timedStore) CheckAndMark(key string, expiresAt time.Time) (bool, error) {
	return s.inner.CheckAndMark(key, expiresAt)
}

func (s timedStore) CheckAndMarkAt(key string, expiresAt, now time.Time) (bool, error) {
	*s.asked = append(*s.asked, now)
	return s.inner.CheckAndMarkAt(key, expiresAt, now)
}

// A slow check of one credential does not make a shared store forget another
// one that was asked at the same fixed time.
func TestASharedStoreWithAFixedTimeIsAskedAtThatTime(t *testing.T) {
	c := newLateClock().onWallClock(t)
	s := newTestSigner(t, "did:web:agent.example.com")
	c.at(-10 * time.Second)
	short := signLate(t, s, c, SignOptions{ValidSeconds: 12})
	long := signLate(t, s, c, SignOptions{})
	c.at(0)
	var asked []time.Time
	store := timedStore{NewMemoryReplayStore(10), &asked}
	takes := time.Duration(0)
	check := func(cred map[string]any) (bool, string) {
		ok, _, reason, _ := VerifyWithReason(cred, WithReplayStore(store),
			WithNow(c.now.Format(time.RFC3339)),
			WithKeyResolver(func(string) (ed25519.PublicKey, error) {
				c.now = c.now.Add(takes)
				return s.PublicKeyEd25519(), nil
			}))
		return ok, reason
	}
	fixed := c.start.Add(-10 * time.Second)
	c.now = fixed
	if ok, reason := check(short); !ok {
		t.Fatalf("first use: %q", reason)
	}
	takes = 40 * time.Second
	if ok, reason := check(long); !ok {
		t.Fatalf("the slow one: %q", reason)
	}
	takes = 0
	c.now = fixed
	if ok, reason := check(short); ok || reason != ErrCredentialAlreadyUsed.Error() {
		t.Fatalf("again: %v %q", ok, reason)
	}
	for _, at := range asked {
		if !at.Equal(fixed) {
			t.Fatalf("the store was asked at %v, want %v", at, fixed)
		}
	}
}

// A guard whose clock stands still gets no real seconds added.
func TestTheGuardJudgesEveryDateOnItsOwnClock(t *testing.T) {
	wall := newLateClock().onWallClock(t)
	c := newLateClock()
	web := newTestSigner(t, "did:web:agent.example.com")
	g := lateGuard(t, c, GuardPolicy{Issuers: []string{web.DID()}},
		WithGuardKeyResolver(func(string) (ed25519.PublicKey, error) {
			wall.now = wall.now.Add(40 * time.Second)
			return web.PublicKeyEd25519(), nil
		}))
	cred := signLate(t, web, c, SignOptions{})
	c.at(lateBefore)
	if d := g.Check(cred, lateCall()); !d.Allowed {
		t.Fatalf("refused: %+v", d)
	}
}

// The proof's own end counts, the same in every language.
func TestRememberOnceCountsAProofThatEndsFirst(t *testing.T) {
	c := newLateClock()
	s := didKeySigner(t)
	cred := signLate(t, s, c, SignOptions{})
	proof := cred["proof"].(map[string]any)
	cred["proof"] = map[string]any{"expires": c.start.Add(time.Minute).Format(time.RFC3339), "proofValue": proof["proofValue"]}
	passport := passportOf(cred)
	c.at(time.Minute + lateSkew + time.Second)
	if got := rememberOnce(passport, NewMemoryReplayStore(10), 30, c.read); got != reasonExpired {
		t.Fatalf("a proof that ended: %q", got)
	}
}

func TestADeviceChainWhoseLastStepEndsDuringTheCheckIsRefused(t *testing.T) {
	c := newLateClock().onWallClock(t)
	root, device, rootDID, deviceDID := rootAndDeviceSigners(t)
	grant := signLate(t, root, c, SignOptions{
		Intent: map[string]any{
			"action": "charge", "target": "api.bank", "resource": "https://api.bank/invoices", "delegatee": deviceDID,
		},
		ValidSeconds: 3600,
	})
	action := signLate(t, device, c, SignOptions{
		Action: "charge", Target: "api.bank", Resource: "https://api.bank/invoices/42", ParentCredential: grant,
	})
	store := NewMemoryReplayStore(10)
	c.secondUse(t, func() (bool, string) {
		result := VerifyDelegatedChain([]map[string]any{grant, action}, VerifyDelegatedChainOptions{
			TrustedRoot: map[string][]byte{rootDID: root.PublicKeyEd25519()},
			ReplayStore: store,
			Revoked:     func(string) bool { c.lookUp(); return false },
		})
		return result.OK, result.Reason
	})
}

func TestRememberOnceRefusesACredentialThatHasEnded(t *testing.T) {
	c := newLateClock()
	s := didKeySigner(t)
	passport := passportOf(signLate(t, s, c, SignOptions{}))
	badge := passportOf(signLate(t, s, c, SignOptions{ValidSeconds: 13 * 3600}))
	store := NewMemoryReplayStore(10)
	for _, step := range []struct {
		at   time.Duration
		skew int64
		want string
	}{
		{0, 30, ""},
		{0, 30, ErrCredentialAlreadyUsed.Error()},
		{lateLife + lateSkew, 30, ErrCredentialAlreadyUsed.Error()},
		{lateLife + lateSkew + time.Nanosecond, 30, reasonExpired},
		{lateAfter, 30, reasonExpired},
	} {
		c.at(step.at)
		if got := rememberOnce(passport, store, step.skew, c.read); got != step.want {
			t.Errorf("at %v: %q, want %q", step.at, got, step.want)
		}
	}
	// One valid too long to be remembered still ends.
	if got := rememberOnce(badge, store, 30, c.read); got != "" {
		t.Errorf("a badge: %q", got)
	}
	c.at(13*time.Hour + lateAfter)
	if got := rememberOnce(badge, store, 30, c.read); got != reasonExpired {
		t.Errorf("a badge that ended: %q", got)
	}
}

func TestHasEndedReadsGrantsAndProofs(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 1, 0, 0, time.UTC)
	const past, ahead = "2026-01-01T00:00:29Z", "2026-01-01T00:00:30Z"
	one := func(until, expires any) map[string]any {
		proof := map[string]any{}
		if expires != nil {
			proof["expires"] = expires
		}
		return map[string]any{"validUntil": until, "proof": proof}
	}
	under := func(grant any) map[string]any {
		out := one(ahead, nil)
		out["credentialSubject"] = map[string]any{"delegationChain": []any{
			map[string]any{"parentCredential": one(ahead, nil)}, map[string]any{"parentCredential": grant},
		}}
		return out
	}
	set := one(ahead, nil)
	set["proof"] = []any{map[string]any{}, map[string]any{"expires": past}}
	// A map built in Go may hold its lists as []map[string]any.
	typedSet := one(ahead, nil)
	typedSet["proof"] = []map[string]any{{}, {"expires": past}}
	typedChain := one(ahead, nil)
	typedChain["credentialSubject"] = map[string]any{"delegationChain": []map[string]any{
		{"parentCredential": one(ahead, nil)}, {"parentCredential": one(ahead, past)},
	}}
	for name, tc := range map[string]struct {
		credential map[string]any
		want       bool
	}{
		"live":                {one(ahead, ahead), false},
		"ended":               {one(past, nil), true},
		"proof ended":         {one(ahead, past), true},
		"a proof of a set":    {set, true},
		"a typed proof set":   {typedSet, true},
		"a typed chain":       {typedChain, true},
		"live grants":         {under(one(ahead, ahead)), false},
		"grant ended":         {under(one(past, nil)), true},
		"grant's proof ended": {under(one(ahead, past)), true},
		"no end":              {map[string]any{}, true},
		"end not a time":      {one("soon", nil), true},
		"expires null":        {one(ahead, 7), true},
		"grant not an object": {under("x"), true},
	} {
		if got := hasEnded(tc.credential, 30, now); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}

// The dates of an identity chain are read again after each question.
func TestAnIdentityThatEndsDuringTheWalkIsRefused(t *testing.T) {
	c := newLateClock().onWallClock(t)
	root, issuer, agent := fixedSigner(t, 0x61), fixedSigner(t, 0x62), fixedSigner(t, 0x63)
	rec, err := BuildRecognizedIssuer(root, RecognizedIssuerOptions{IssuerDID: issuer.DID(), ValidFrom: c.start, Created: c.start})
	if err != nil {
		t.Fatal(err)
	}
	ident, err := BuildAgentIdentityCredential(issuer, BuildAgentIdentityCredentialOptions{
		SubjectDID: agent.DID(), Attributes: map[string]any{"owner": "Acme"},
		ValidSeconds: int(lateLife / time.Second), ValidFrom: c.start, Created: c.start,
	})
	if err != nil {
		t.Fatal(err)
	}
	walk := func(to time.Duration) bool {
		c.at(lateBefore)
		c.to = to
		asked := c.asked
		result, err := WalkRootOfTrust(map[string]any{
			"op": "verifyChain", "identity": ident, "recognized": rec, "trustedRoot": root.DID(),
			"requiredAction": ActionIssueAgentIdentity, "clockSkewSeconds": int64(lateSkew / time.Second), "hasAction": true,
			// The credentials here carry the Ed25519 proof alone.
			"requirePostQuantum": false,
		}, nil, func() (bool, string) { c.lookUp(); return true, agent.DID() })
		if err != nil {
			t.Fatal(err)
		}
		if c.asked == asked {
			t.Fatal("nothing was looked up")
		}
		return result["ok"] == true
	}
	if !walk(lateLife + lateSkew) {
		t.Fatal("an identity that ends in time was refused")
	}
	if walk(lateAfter) {
		t.Fatal("an identity that ended during the walk was accepted")
	}
}

// A known limit, kept on purpose: with a store, the time the check took
// counts after the store answers, so a fixed time right on the end is already
// past it. Without a store the same time is still in the window.
func TestAFixedTimeOnTheExactEndWithAStoreIsRefused(t *testing.T) {
	c := newLateClock()
	s := didKeySigner(t)
	cred := signLate(t, s, c, SignOptions{})
	check := func(at time.Duration, store ReplayStore) (bool, string) {
		opts := []VerifyOption{WithNow(c.start.Add(at).Format(time.RFC3339Nano)), WithoutPinnedDidKey()}
		if store == nil {
			opts = append(opts, WithoutReplayStore())
		} else {
			opts = append(opts, WithReplayStore(store))
		}
		ok, _, reason, _ := VerifyWithReason(cred, opts...)
		return ok, reason
	}
	if ok, reason := check(lateLife+lateSkew, nil); !ok {
		t.Fatalf("no store, on the end: %q", reason)
	}
	if ok, reason := check(lateLife+lateSkew, NewMemoryReplayStore(10)); ok || reason != reasonExpired {
		t.Fatalf("a store, on the end: %v %q", ok, reason)
	}
	if ok, reason := check(lateLife+lateSkew-time.Second, NewMemoryReplayStore(10)); !ok {
		t.Fatalf("a store, a second before the end: %q", reason)
	}
}

// movingStore moves the clock while it answers, when told to.
type movingStore struct {
	c     *lateClock
	slow  *bool
	inner *MemoryReplayStore
}

func (s movingStore) CheckAndMark(key string, expiresAt time.Time) (bool, error) {
	if *s.slow {
		s.c.lookUp()
	}
	return s.inner.CheckAndMarkAt(key, expiresAt, s.c.now)
}

// A grant sent beside the action, not inside it, counts only while its proof
// does, up to the mark and after the store answers.
func TestASeparateGrantWhoseProofEndsDuringTheCheckIsRefused(t *testing.T) {
	c := newLateClock().onWallClock(t)
	root, device, rootDID, deviceDID := rootAndDeviceSigners(t)
	intent := map[string]any{"action": "charge", "target": "api.bank", "resource": "https://api.bank/invoices"}
	granted := map[string]any{"delegatee": deviceDID}
	for k, v := range intent {
		granted[k] = v
	}
	// The grant counts for an hour, its proof up to 60 s and 30 s of skew.
	grant := resign(t, root, signLate(t, root, c, SignOptions{Intent: granted, ValidSeconds: 3600}), func(_, p map[string]any) {
		p["created"] = formatISO8601(c.start)
		p["expires"] = formatISO8601(c.start.Add(time.Minute))
	})
	var revokedSlow, storeSlow bool
	store := movingStore{c: c, slow: &storeSlow, inner: NewMemoryReplayStore(10)}
	check := func() FleetResult {
		action, err := device.Sign(SignOptions{Intent: intent, ValidFrom: c.now, ValidSeconds: 40})
		if err != nil {
			t.Fatal(err)
		}
		return VerifyDelegatedChain([]map[string]any{grant, action}, VerifyDelegatedChainOptions{
			TrustedRoot: map[string][]byte{rootDID: root.PublicKeyEd25519()},
			ReplayStore: store,
			Revoked: func(string) bool {
				if revokedSlow {
					c.lookUp()
				}
				return false
			},
		})
	}
	c.at(88 * time.Second)
	if got := check(); !got.OK {
		t.Fatalf("in time: %+v", got)
	}
	for name, slow := range map[string]*bool{"revocation": &revokedSlow, "store": &storeSlow} {
		c.at(88 * time.Second)
		c.to, *slow = 95*time.Second, true
		got := check()
		c.to, *slow = 0, false
		if got.OK {
			t.Fatalf("%s: a grant whose proof ended was accepted", name)
		}
		if name == "store" && got.Reason != reasonExpired {
			t.Fatalf("%s: %q, want %q", name, got.Reason, reasonExpired)
		}
	}
	c.at(95 * time.Second)
	if got := check(); got.OK {
		t.Fatal("accepted after the grant's proof ended")
	}
}

// The log says the credential ended during the check only when that is why
// it was refused.
func TestARefusalKeepsItsOwnNoteWhenTheCredentialEndsAfterIt(t *testing.T) {
	web := newTestSigner(t, "did:web:agent.example.com")
	c := newLateClock()
	// The clock passes the end just after the core decided: on the first
	// reading after the key look-up, which is the time the core decides at.
	moveNext := false
	clock := func() time.Time {
		now := c.now
		if moveNext {
			moveNext = false
			c.at(lateAfter)
		}
		return now
	}
	resolve := WithGuardKeyResolver(func(string) (ed25519.PublicKey, error) {
		moveNext = true
		return web.PublicKeyEd25519(), nil
	})
	g := lateGuard(t, c, GuardPolicy{Issuers: []string{web.DID()}}, resolve, WithGuardClock(clock))
	bad := signLate(t, web, c, SignOptions{})
	proof := bad["proof"].(map[string]any)
	value := proof["proofValue"].(string)
	proof["proofValue"] = value[:len(value)-3] + "abc"
	c.at(lateBefore)
	d := g.Check(bad, lateCall())
	if d.Allowed || d.Note == lateNote || c.now != c.start.Add(lateAfter) {
		t.Fatalf("a bad signature: %+v", d)
	}
	// Ended during the check, and refused for it: the note says so.
	slow := WithGuardKeyResolver(func(string) (ed25519.PublicKey, error) { c.lookUp(); return web.PublicKeyEd25519(), nil })
	g = lateGuard(t, c, GuardPolicy{Issuers: []string{web.DID()}}, slow)
	c.at(lateBefore)
	c.to = lateAfter
	d = g.Check(signLate(t, web, c, SignOptions{}), lateCall())
	if d.Allowed || d.Note != lateNote {
		t.Fatalf("ended during the check: %+v", d)
	}
}
