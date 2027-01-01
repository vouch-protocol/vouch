package signer

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// Roots the caller names go to the core even when the list is empty, so an
// empty list trusts no starting point instead of reading as "no roots".
func TestAnEmptyTrustedRootsListIsSentAsAnEmptyList(t *testing.T) {
	request := func(opts ...VerifyOption) map[string]any {
		var cfg verifyConfig
		for _, o := range opts {
			o(&cfg)
		}
		out := map[string]any{}
		cfg.applyTrustedRoots(out)
		return out
	}
	named := request(WithTrustedRoot())
	text, err := json.Marshal(named["trustedRoot"])
	if err != nil || string(text) != "[]" {
		t.Fatalf("WithTrustedRoot() sends %s (%v), want []", text, err)
	}
	if text, _ := json.Marshal(request(WithTrustedRootKeys(nil))["trustedRoot"]); string(text) != "[]" {
		t.Fatalf("WithTrustedRootKeys(nil) sends %s, want []", text)
	}
	if _, sent := request()["trustedRoot"]; sent {
		t.Fatal("no roots option still sent a trustedRoot member")
	}
}

// An issuer outside an explicitly empty trusted roots list needs a chain,
// as it does outside any other list of roots.
func TestAnEmptyTrustedRootsListRefusesAnUnchainedIssuer(t *testing.T) {
	s := newTestSigner(t, "did:web:agent.example.com")
	cred, err := s.Sign(SignOptions{Intent: validIntent()})
	if err != nil {
		t.Fatal(err)
	}
	if ok, _, reason, err := VerifyWithReason(cred, WithPublicKey(s.PublicKeyEd25519()), WithoutReplayStore()); !ok || err != nil {
		t.Fatalf("control: %v %q %v", ok, reason, err)
	}
	for name, roots := range map[string][]string{"empty": {}, "another root": {"did:web:other.example"}} {
		ok, _, reason, _ := VerifyWithReason(cred, WithPublicKey(s.PublicKeyEd25519()), WithTrustedRoot(roots...), WithoutReplayStore())
		if ok || reason != "delegation_chain_required" {
			t.Errorf("%s roots: ok=%v reason=%q, want delegation_chain_required", name, ok, reason)
		}
	}
}

// A key lookup that fails refuses the DID: a did:key's own key is never
// used in its place.
func TestAFailingKeyResolverRefusesADidKeyIssuer(t *testing.T) {
	s := didKeySigner(t)
	cred, err := s.Sign(SignOptions{Intent: validIntent()})
	if err != nil {
		t.Fatal(err)
	}
	unknown := func(string) (ed25519.PublicKey, error) { return nil, nil }
	if ok, _, reason, err := VerifyWithReason(cred, WithoutPinnedDidKey(), WithKeyResolver(unknown), WithoutReplayStore()); !ok || err != nil {
		t.Fatalf("a resolver that does not know the DID: %v %q %v", ok, reason, err)
	}
	failing := func(string) (ed25519.PublicKey, error) { return nil, errors.New("lookup failed") }
	if ok, _, reason, _ := VerifyWithReason(cred, WithoutPinnedDidKey(), WithKeyResolver(failing), WithoutReplayStore()); ok {
		t.Fatalf("accepted under a failing resolver (%q)", reason)
	}
}

func allowRules(tier string) RuleCheck {
	return func(string, string, string, string) (bool, string, string, string) { return true, "", "r1", tier }
}

// A pinned Ed25519 key that does not decode is refused when the guard is
// built, so it can never fall back to the DID's own key.
func TestAGuardWithAnUndecodablePinnedEd25519KeyIsRefused(t *testing.T) {
	s := didKeySigner(t)
	for _, bad := range []string{"", "not-a-multikey", "zNOTAKEY"} {
		p := GuardPolicy{Target: "api.example", Keys: map[string]GuardKey{s.DID(): {Ed25519: bad}}, Rules: allowRules("")}
		if _, err := NewGuard(p, WithGuardLog(nil)); err == nil || !strings.Contains(err.Error(), "ed25519") {
			t.Errorf("pin %q: guard built (%v)", bad, err)
		}
	}
}

// The guard never looks up the claimed issuer before its delegation chain
// has verified: a forged chain is refused without asking for its key.
func TestTheGuardDoesNotLookUpAnIssuerBeforeItsChain(t *testing.T) {
	root := didKeySigner(t)
	attacker := newTestSigner(t, "did:web:attacker.example")
	var asked []string
	resolver := func(did string) (ed25519.PublicKey, error) {
		asked = append(asked, did)
		if did == attacker.DID() {
			return attacker.PublicKeyEd25519(), nil
		}
		return nil, nil
	}
	ri := readIntent(nil)
	p := GuardPolicy{Target: ri["target"].(string), Roots: []string{root.DID()}, DelegatesAccepted: true, Rules: allowRules("")}
	g, err := NewGuard(p, WithGuardLog(nil), WithGuardKeyResolver(resolver), WithGuardReplayStore(NewMemoryReplayStore(10)))
	if err != nil {
		t.Fatal(err)
	}
	call := GuardCall{Action: ri["action"].(string), Resource: ri["resource"].(string)}
	d := g.Check(orderChain(t, root, attacker, true), call)
	if d.Allowed {
		t.Fatalf("forged chain allowed: %+v", d)
	}
	for _, did := range asked {
		if did == attacker.DID() {
			t.Fatalf("the issuer was looked up before its chain verified: %v (%+v)", asked, d)
		}
	}
	// A genuine chain from the root still reaches the resolver for the issuer.
	asked = nil
	if d := g.Check(orderChain(t, root, attacker, false), call); !d.Allowed {
		t.Fatalf("genuine chain refused: %+v", d)
	}
	if len(asked) == 0 || asked[len(asked)-1] != attacker.DID() {
		t.Fatalf("keys asked for = %v, want the issuer last", asked)
	}
}

// A clock skew of exactly zero is kept: a credential that expired seconds
// ago is refused, while the default 30 seconds still accepts it.
func TestAGuardKeepsAZeroClockSkew(t *testing.T) {
	s := didKeySigner(t)
	cred, err := s.Sign(SignOptions{Intent: validIntent(), ValidSeconds: 60})
	if err != nil {
		t.Fatal(err)
	}
	until, err := parseISO8601(cred["validUntil"].(string))
	if err != nil {
		t.Fatal(err)
	}
	later := until.Add(15 * time.Second)
	intent := validIntent()
	call := GuardCall{Action: intent["action"].(string), Resource: intent["resource"].(string)}
	for _, tc := range []struct {
		skew    *int64
		allowed bool
	}{{nil, true}, {Seconds(30), true}, {Seconds(0), false}} {
		p := GuardPolicy{Target: "users_table", Issuers: []string{s.DID()}, ClockSkew: tc.skew, Rules: allowRules("")}
		g, err := NewGuard(p, WithGuardLog(nil), WithGuardClock(func() time.Time { return later }), WithGuardReplayStore(NewMemoryReplayStore(10)))
		if err != nil {
			t.Fatal(err)
		}
		if d := g.Check(cred, call); d.Allowed != tc.allowed {
			t.Errorf("skew %v: allowed=%v (%+v), want %v", tc.skew, d.Allowed, d, tc.allowed)
		}
	}
}

// A tier's statusMaxAge of exactly zero is kept: a status list issued a
// minute ago is too old for it.
func TestAGuardTierKeepsAZeroStatusMaxAge(t *testing.T) {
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
	intent := map[string]any{"action": "read", "target": "api.example", "resource": "db/x"}
	later := time.Now().Add(time.Minute)
	for _, tc := range []struct {
		age     *int64
		allowed bool
	}{{nil, true}, {Seconds(0), false}} {
		p := GuardPolicy{
			Target: "api.example", Issuers: []string{s.DID()}, Revocation: true, Rules: allowRules("critical"),
			Tiers: map[string]GuardTier{"critical": {TrustThreshold: 0.9, StatusMaxAge: tc.age}},
		}
		g, err := NewGuard(p, WithGuardLog(nil), WithGuardReplayStore(NewMemoryReplayStore(10)),
			WithGuardClock(func() time.Time { return later }),
			WithGuardStatusFetcher(func(string) (map[string]any, error) { return doc, nil }))
		if err != nil {
			t.Fatal(err)
		}
		cred, err := s.Sign(SignOptions{Intent: intent, CredentialStatus: entry, ValidSeconds: 600})
		if err != nil {
			t.Fatal(err)
		}
		if d := g.Check(cred, GuardCall{Action: "read", Resource: "db/x"}); d.Allowed != tc.allowed {
			t.Errorf("statusMaxAge %v: allowed=%v (%+v), want %v", tc.age, d.Allowed, d, tc.allowed)
		}
	}
}

// recordingPeer records the presented binding the guard hands it.
type recordingPeer struct {
	called    bool
	presented any
	keys      PeerKeys
}

func (r *recordingPeer) Refusal(_, _ string, binding any, keys PeerKeys, _ time.Time) string {
	r.called, r.presented, r.keys = true, binding, keys
	return ""
}

// A policy that requires a post-quantum suite asks post-quantum of the
// issuer, and the peer check is told so.
func TestRequiredPostQuantumSuitesAskPostQuantumOfTheBinding(t *testing.T) {
	for _, tc := range []struct {
		suites   []string
		required bool
	}{
		{nil, false},
		{[]string{"eddsa-jcs-2022"}, false},
		{[]string{"eddsa-jcs-2022", "mldsa44-jcs-2024"}, true},
		{[]string{"eddsa-jcs-2022", "slhdsa128-jcs-2024"}, true},
		{[]string{"mldsa44-jcs-2024"}, true},
	} {
		p := GuardPolicy{RequireSuites: tc.suites}
		if got := p.postQuantumRequired("did:web:agent.example", false); got != tc.required {
			t.Errorf("suites %v: post-quantum required = %v, want %v", tc.suites, got, tc.required)
		}
	}
	// With no post-quantum rule, a presented binding reaches the peer check.
	s := didKeySigner(t)
	intent := validIntent()
	peer := &recordingPeer{}
	p := GuardPolicy{Target: "users_table", Issuers: []string{s.DID()}, RequireSuites: []string{"eddsa-jcs-2022"}, Rules: allowRules("")}
	g, err := NewGuard(p, WithGuardLog(nil), WithGuardPeerCheck(peer), WithGuardReplayStore(NewMemoryReplayStore(10)))
	if err != nil {
		t.Fatal(err)
	}
	cred, err := s.Sign(SignOptions{Intent: intent})
	if err != nil {
		t.Fatal(err)
	}
	binding := map[string]any{"type": "VouchSpiffeBinding"}
	d := g.Check(cred, GuardCall{Action: intent["action"].(string), Resource: intent["resource"].(string), SpiffeBinding: binding})
	if !d.Allowed || !peer.called || peer.presented == nil || peer.keys.PostQuantum || peer.keys.MLDSA != nil || peer.keys.Ed25519 == nil {
		t.Fatalf("classical policy: %+v (peer called %v, binding %v)", d, peer.called, peer.presented)
	}
}

// A tier that sets intentSealMaxAge refuses a call without a fresh intent
// seal witnessed by the guard's escrow, and allows one with it.
func TestATierIntentSealMaxAgeIsEnforced(t *testing.T) {
	priv, pub := testKey(t)
	edmk, err := EncodeEd25519Public(pub)
	if err != nil {
		t.Fatal(err)
	}
	_, escrowPub := testEscrowKey()
	exec := time.Now().UTC().Truncate(time.Second)
	intent := testIntent()
	call := GuardCall{Action: intent["action"].(string), Resource: intent["resource"].(string)}
	agent, err := New(Config{DID: testAgentDID, Ed25519Seed: priv.Seed(), DefaultExpirySeconds: 300, MLDSAPrivateKey: testMLDSAKey(t)})
	if err != nil {
		t.Fatal(err)
	}
	// A call credential that carries its justification and, when
	// depositedAt is set, the escrow's receipt for it.
	sealed := func(t *testing.T, depositedAt string, id string) map[string]any {
		t.Helper()
		level := TierCritical
		just, err := BuildJustification(intent, testAnchors(t), &level)
		if err != nil {
			t.Fatal(err)
		}
		// The justification block as a reasoned action carries it.
		opts := SignReasonedActionOptions{SealedAt: depositedAt}
		if depositedAt != "" {
			digest, _ := JustificationDigest(just)
			receipt, err := testEscrow(t)(testAgentDID, digest, depositedAt)
			if err != nil {
				t.Fatal(err)
			}
			opts.EscrowReceipt = receipt
		}
		reasoned, err := SignReasonedAction(priv, testAgentDID, testAgentDID+"#key-1", intent, just, formatProtocolTime(exec), id, opts)
		if err != nil {
			t.Fatal(err)
		}
		block := reasoned["credentialSubject"].(map[string]any)["justification"]
		cred, err := agent.Sign(SignOptions{Intent: intent, ValidFrom: exec, CredentialID: id})
		if err != nil {
			t.Fatal(err)
		}
		cred["credentialSubject"].(map[string]any)["justification"] = block
		return resignWith(t, cred, priv.Seed(), agent.VerificationMethodID())
	}
	guard := func(t *testing.T, seal *int64, opts ...GuardOption) *Guard {
		t.Helper()
		p := GuardPolicy{
			Target: "account:9911", Keys: map[string]GuardKey{testAgentDID: {Ed25519: edmk}}, Rules: allowRules("critical"),
			MaxLifetime: 12 * 3600,
			Tiers:       map[string]GuardTier{"critical": {TrustThreshold: 0.9, IntentSealMaxAge: seal}},
		}
		g, err := NewGuard(p, append([]GuardOption{WithGuardLog(nil), WithGuardReplayStore(NewMemoryReplayStore(10)),
			WithGuardClock(func() time.Time { return exec.Add(time.Second) })}, opts...)...)
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	fresh := formatProtocolTime(exec.Add(-10 * time.Second))
	stale := formatProtocolTime(exec.Add(-120 * time.Second))

	// No seal age on the tier: nothing asked.
	if d := guard(t, nil).Check(sealed(t, "", "urn:uuid:a1"), call); !d.Allowed {
		t.Fatalf("no seal rule: %+v", d)
	}
	for _, tc := range []struct {
		name    string
		cred    map[string]any
		opts    []GuardOption
		allowed bool
		note    string
	}{
		{"no seal", sealed(t, "", "urn:uuid:b1"), []GuardOption{WithGuardEscrowKey(escrowPub)}, false, ReasonIntentSealMissing},
		{"no escrow key", sealed(t, fresh, "urn:uuid:b2"), nil, false, ReasonEscrowInvalid},
		{"older than the max age", sealed(t, stale, "urn:uuid:b3"), []GuardOption{WithGuardEscrowKey(escrowPub)}, false, ReasonIntentSealExpired},
		{"before the last pulse", sealed(t, fresh, "urn:uuid:b4"), []GuardOption{WithGuardEscrowKey(escrowPub),
			WithGuardLastPulse(func(string) string { return formatProtocolTime(exec.Add(-5 * time.Second)) })}, false, ReasonIntentSealStale},
		{"fresh", sealed(t, fresh, "urn:uuid:b5"), []GuardOption{WithGuardEscrowKey(escrowPub)}, true, ""},
	} {
		d := guard(t, Seconds(60), tc.opts...).Check(tc.cred, call)
		if d.Allowed != tc.allowed {
			t.Errorf("%s: allowed=%v (%+v), want %v", tc.name, d.Allowed, d, tc.allowed)
			continue
		}
		if !tc.allowed && (d.Reason != GuardReasonIntentNotFresh || !strings.HasPrefix(d.Note, tc.note)) {
			t.Errorf("%s: reason %q note %q, want %q / %s", tc.name, d.Reason, d.Note, GuardReasonIntentNotFresh, tc.note)
		}
	}

	// An escrow this server revoked is no witness, by whichever name.
	escrowText, err := EncodeEd25519Public(escrowPub)
	if err != nil {
		t.Fatal(err)
	}
	for i, tc := range []struct {
		revoked revokedText
		note    string
	}{
		{`{"version": 1, "revoked": []}`, ""},
		{revokedText(`{"version": 1, "revoked": [{"did": "did:key:` + escrowText + `"}]}`), "escrow_revoked"},
		{`{"version": 1, "revoked": [{"did": "did:web:Pinned.example"}]}`, "escrow_revoked"},
		// The name on its receipt, which the policy does not have.
		{revokedText(`{"version": 1, "revoked": [{"did": "` + testEscrowDID + `"}]}`), "escrow_revoked"},
	} {
		g := guard(t, Seconds(60), WithGuardEscrowKey(escrowPub))
		g.policy.Revoked = tc.revoked
		g.policy.Keys["did:web:pinned.example"] = GuardKey{Ed25519: escrowText}
		d := g.Check(sealed(t, fresh, fmt.Sprintf("urn:uuid:c%d", i)), call)
		if d.Allowed != (tc.note == "") || d.Note != tc.note {
			t.Errorf("%s: %+v", tc.revoked, d)
		}
	}

	// A seal that passes its max age while something is looked up, or while
	// the store answers, is refused. The last pulse is asked for once.
	for i, slow := range []string{"look-up", "store"} {
		at := exec.Add(time.Second)
		pulses := 0
		opts := []GuardOption{WithGuardEscrowKey(escrowPub), WithGuardClock(func() time.Time { return at }),
			WithGuardLastPulse(func(string) string { pulses++; return "" })}
		late := func() { at = exec.Add(121 * time.Second) }
		slowCall := call
		if slow == "look-up" {
			opts = append(opts, WithGuardPeerCheck(slowPeer{late}))
			slowCall.PeerSpiffeID = "spiffe://example.org/a"
		} else {
			opts = append(opts, WithGuardReplayStore(slowStore{late, NewMemoryReplayStore(10)}))
		}
		cred := sealed(t, fresh, fmt.Sprintf("urn:uuid:d%d", i))
		d := guard(t, Seconds(60), opts...).Check(cred, slowCall)
		if d.Allowed || d.Reason != GuardReasonIntentNotFresh || pulses != 1 {
			t.Errorf("a slow %s: %+v (pulse asked %d times)", slow, d, pulses)
		}
		// The control: the same seal is accepted when nothing is slow.
		at = exec.Add(time.Second)
		if d := guard(t, Seconds(60), WithGuardEscrowKey(escrowPub), WithGuardClock(func() time.Time { return at })).Check(cred, call); !d.Allowed {
			t.Errorf("a slow %s, control: %+v", slow, d)
		}
	}
}

// slowPeer moves a clock while it checks the caller's workload.
type slowPeer struct{ late func() }

func (p slowPeer) Refusal(string, string, any, PeerKeys, time.Time) string {
	p.late()
	return ""
}

// slowStore moves a clock while it answers.
type slowStore struct {
	late  func()
	inner *MemoryReplayStore
}

func (s slowStore) CheckAndMark(key string, expiresAt time.Time) (bool, error) {
	s.late()
	return s.inner.CheckAndMark(key, expiresAt)
}

// revokedText is a revoked list in memory.
type revokedText string

func (r revokedText) Read() (string, bool, error) { return string(r), true, nil }

// Where any issuer may call, one may do so on its own, also when others are
// listed for their grants. Once there are roots, it needs a chain from one.
func TestAnyIssuerMayCallOnItsOwnUntilThereAreRoots(t *testing.T) {
	s, other := didKeySigner(t), didKeySigner(t).DID()
	open := GuardPolicy{Target: "files", AllowAnyIssuer: true, Rules: allowRules("")}
	listed, rooted := open, open
	listed.Issuers, rooted.Roots = []string{other}, []string{other}
	for _, tc := range []struct {
		name   string
		policy GuardPolicy
		detail string
	}{{"open", open, ""}, {"with issuers", listed, ""}, {"with roots", rooted, GuardDetailChainRequired}} {
		g, err := NewGuard(tc.policy, WithGuardReplayStore(NewMemoryReplayStore(10)))
		if err != nil {
			t.Fatal(err)
		}
		cred, err := s.Sign(SignOptions{Intent: map[string]any{"action": "read", "target": "files", "resource": "db/x"}})
		if err != nil {
			t.Fatal(err)
		}
		if d := g.Check(cred, GuardCall{Action: "read", Resource: "db/x"}); d.Allowed != (tc.detail == "") || d.Detail != tc.detail {
			t.Errorf("%s: %+v", tc.name, d)
		}
	}
}
