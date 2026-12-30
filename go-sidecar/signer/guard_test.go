package signer_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/policy"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

const guardTarget = "files"

type party struct {
	did  string
	sign *signer.Signer
	pub  ed25519.PublicKey
}

func newParty(t *testing.T) party {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	did, err := signer.DIDKeyFromEd25519(pub)
	if err != nil {
		t.Fatal(err)
	}
	_, mldsa, err := signer.GenerateMLDSAKey(signer.AlgorithmMLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	s, err := signer.New(signer.Config{DID: did, Ed25519Seed: seed, MLDSAPrivateKey: mldsa, DefaultExpirySeconds: 300})
	if err != nil {
		t.Fatal(err)
	}
	return party{did: did, sign: s, pub: pub}
}

func loadPolicy(t *testing.T, doc map[string]any) *policy.Policy {
	t.Helper()
	doc["version"] = 1
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	// A policy named by a path in its own folder: a guard records next to
	// its policy file, so never in the source tree.
	p, err := policy.Parse(raw, filepath.Join(t.TempDir(), "test"), func(string) string { return "" })
	if err != nil {
		t.Fatalf("policy: %v", err)
	}
	return p
}

var allowAll = []any{map[string]any{"did": "*", "allow": []any{map[string]any{"action": "*", "target": "*", "resource": "**"}}}}

func newGuard(t *testing.T, doc map[string]any, now time.Time) *signer.Guard {
	t.Helper()
	if _, has := doc["target"]; !has {
		doc["target"] = guardTarget
	}
	if _, has := doc["rules"]; !has {
		doc["rules"] = allowAll
	}
	if _, has := doc["checks"]; !has {
		doc["checks"] = map[string]any{"revocation": false}
	}
	g, err := loadPolicy(t, doc).Guard(
		signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)),
		signer.WithGuardClock(func() time.Time { return now }),
		signer.WithGuardLog(nil),
	)
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	return g
}

func credential(t *testing.T, p party, action, resource string, extra ...func(*signer.SignOptions)) map[string]any {
	t.Helper()
	opts := signer.SignOptions{Intent: map[string]any{"action": action, "target": guardTarget, "resource": resource}}
	for _, f := range extra {
		f(&opts)
	}
	cred, err := p.sign.Sign(opts)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return cred
}

func call(action, resource string) signer.GuardCall {
	return signer.GuardCall{Action: action, Resource: resource}
}

func TestGuardAcceptsOnceThenRefusesReplay(t *testing.T) {
	agent := newParty(t)
	g := newGuard(t, map[string]any{"trust": map[string]any{"issuers": []any{agent.did}}}, time.Now())
	cred := credential(t, agent, "read", "reports/q3")
	if d := g.Check(cred, call("read", "reports/q3")); !d.Allowed {
		t.Fatalf("refused: %+v", d)
	}
	if d := g.Check(cred, call("read", "reports/q3")); d.Allowed || d.Reason != signer.GuardReasonAlreadyUsed {
		t.Fatalf("replay: %+v", d)
	}
	// The same credential as JSON text is the same credential.
	raw, _ := json.Marshal(credential(t, agent, "read", "reports/q4"))
	if d := g.Check(raw, call("read", "reports/q4")); !d.Allowed {
		t.Fatalf("text form refused: %+v", d)
	}
}

func TestGuardRefusalsInTheReferenceWords(t *testing.T) {
	agent, stranger := newParty(t), newParty(t)
	g := newGuard(t, map[string]any{"trust": map[string]any{"issuers": []any{agent.did}}}, time.Now())
	cases := []struct {
		name           string
		cred           any
		call           signer.GuardCall
		reason, detail string
	}{
		{"nothing", nil, call("read", "a"), signer.GuardReasonNoCredential, ""},
		{"not JSON", "{nope", call("read", "a"), signer.GuardReasonNotReadable, signer.GuardDetailNotJSON},
		{"a list", "[1]", call("read", "a"), signer.GuardReasonNotReadable, signer.GuardDetailNotObject},
		{"too deep", strings.Repeat("[", 80) + strings.Repeat("]", 80), call("read", "a"), signer.GuardReasonNotReadable, signer.GuardDetailTooDeep},
		{"too large", `{"x":"` + strings.Repeat("a", 300000) + `"}`, call("read", "a"), signer.GuardReasonNotReadable, signer.GuardDetailTooLarge},
		{"no issuer", `{"credentialSubject":{}}`, call("read", "a"), signer.GuardReasonDidNotVerify, signer.GuardDetailNoIssuer},
		{"stranger", credential(t, stranger, "read", "a"), call("read", "a"), signer.GuardReasonUntrustedIssuer, stranger.did},
		{"other action", credential(t, agent, "write", "a"), call("read", "a"), signer.GuardReasonMismatch, "intent.action is 'write', called 'read'"},
		{"other resource", credential(t, agent, "read", "b"), call("read", "a"), signer.GuardReasonMismatch, signer.GuardDetailResource},
	}
	for _, c := range cases {
		d := g.Check(c.cred, c.call)
		if d.Allowed || d.Reason != c.reason || d.Detail != c.detail {
			t.Errorf("%s: got %q (%q), want %q (%q)", c.name, d.Reason, d.Detail, c.reason, c.detail)
		}
	}
}

func TestGuardRefusesATamperedOrForgedCredential(t *testing.T) {
	agent, mallory := newParty(t), newParty(t)
	g := newGuard(t, map[string]any{"trust": map[string]any{"issuers": []any{agent.did}}}, time.Now())
	cred := credential(t, agent, "read", "a")
	subject := cred["credentialSubject"].(map[string]any)
	subject["intent"].(map[string]any)["resource"] = "b"
	if d := g.Check(cred, call("read", "b")); d.Allowed || d.Reason != signer.GuardReasonDidNotVerify {
		t.Fatalf("tampered: %+v", d)
	}
	forged := credential(t, mallory, "read", "a")
	forged["issuer"] = agent.did
	if d := g.Check(forged, call("read", "a")); d.Allowed || d.Reason != signer.GuardReasonDidNotVerify {
		t.Fatalf("forged: %+v", d)
	}
}

func TestGuardRulesAndGrants(t *testing.T) {
	agent := newParty(t)
	rules := []any{map[string]any{"did": agent.did, "allow": []any{map[string]any{"action": "read", "target": guardTarget, "resource": "reports/**"}}}}
	g := newGuard(t, map[string]any{"trust": map[string]any{"issuers": []any{agent.did}}, "rules": rules}, time.Now())
	if d := g.Check(credential(t, agent, "read", "reports/q3"), call("read", "reports/q3")); !d.Allowed {
		t.Fatalf("inside the rules: %+v", d)
	}
	if d := g.Check(credential(t, agent, "read", "secrets/k"), call("read", "secrets/k")); d.Allowed || d.Reason != "resource outside scope" {
		t.Fatalf("outside the rules: %+v", d)
	}
	if d := g.Check(credential(t, agent, "delete", "reports/q3"), call("delete", "reports/q3")); d.Allowed || d.Reason != "no matching rule" {
		t.Fatalf("other action: %+v", d)
	}
	grant := credential(t, agent, "read", "reports/q3", func(o *signer.SignOptions) { o.Intent["delegatee"] = "did:key:z6Mkx" })
	if d := g.Check(grant, call("read", "reports/q3")); d.Allowed || d.Detail != signer.GuardDetailGrant {
		t.Fatalf("a grant as a call credential: %+v", d)
	}
}

func TestGuardLifetimeCap(t *testing.T) {
	agent := newParty(t)
	g := newGuard(t, map[string]any{"trust": map[string]any{"issuers": []any{agent.did}}, "credential": map[string]any{"maxLifetime": "60s"}}, time.Now())
	long := credential(t, agent, "read", "a", func(o *signer.SignOptions) { o.ValidSeconds = 600 })
	if d := g.Check(long, call("read", "a")); d.Allowed || d.Detail != signer.GuardDetailLifetime {
		t.Fatalf("long credential: %+v", d)
	}
}

func TestGuardDelegatesFromARoot(t *testing.T) {
	root, agent := newParty(t), newParty(t)
	grant, err := root.sign.Sign(signer.SignOptions{Intent: map[string]any{"action": "read", "target": guardTarget, "resource": "cal", "delegatee": agent.did}, ValidSeconds: 120})
	if err != nil {
		t.Fatal(err)
	}
	g := newGuard(t, map[string]any{"trust": map[string]any{"roots": []any{root.did}}}, time.Now())
	inside := credential(t, agent, "read", "cal/x", func(o *signer.SignOptions) { o.ParentCredential = grant })
	if d := g.Check(inside, call("read", "cal/x")); !d.Allowed {
		t.Fatalf("delegate within its grant: %+v", d)
	}
	// Without a chain, an issuer outside the roots needs one.
	plain := credential(t, agent, "read", "cal/x")
	if d := g.Check(plain, call("read", "cal/x")); d.Allowed {
		t.Fatalf("a chainless delegate was accepted: %+v", d)
	}
	// Delegates turned off: an unlisted issuer is untrusted even with a chain.
	off := newGuard(t, map[string]any{"trust": map[string]any{"roots": []any{root.did}, "acceptDelegates": false}}, time.Now())
	again := credential(t, agent, "read", "cal/y", func(o *signer.SignOptions) { o.ParentCredential = grant })
	if d := off.Check(again, call("read", "cal/y")); d.Allowed || d.Reason != signer.GuardReasonUntrustedIssuer {
		t.Fatalf("delegates off: %+v", d)
	}
}

func TestGuardNamesAnExpiredGrant(t *testing.T) {
	root, agent := newParty(t), newParty(t)
	past := time.Now().Add(-20 * time.Minute).UTC().Truncate(time.Second)
	grant, err := root.sign.Sign(signer.SignOptions{Intent: map[string]any{"action": "read", "target": guardTarget, "resource": "cal", "delegatee": agent.did}, ValidSeconds: 120, ValidFrom: past})
	if err != nil {
		t.Fatal(err)
	}
	child := credential(t, agent, "read", "cal/x", func(o *signer.SignOptions) {
		o.ParentCredential = grant
		o.ValidFrom = past.Add(10 * time.Second)
		o.ValidSeconds = 60
	})
	// The agent stretches its own credential past the grant's end and signs
	// it again: the credential is current, the grant it rests on is not.
	delete(child, "proof")
	now := time.Now().UTC().Truncate(time.Second)
	child["validFrom"] = now.Add(-5 * time.Second).Format(time.RFC3339)
	child["validUntil"] = now.Add(60 * time.Second).Format(time.RFC3339)
	stretched, err := agent.sign.AttachProof(child)
	if err != nil {
		t.Fatal(err)
	}
	g := newGuard(t, map[string]any{"trust": map[string]any{"roots": []any{root.did}}}, time.Now())
	if d := g.Check(stretched, call("read", "cal/x")); d.Allowed || d.Detail != signer.GuardDetailGrantExpired {
		t.Fatalf("expired grant: %+v", d)
	}
}

func livePass(t *testing.T, vitals party, subject string, from time.Time, seconds int) map[string]any {
	t.Helper()
	doc := map[string]any{
		"@context":   []any{"https://www.w3.org/ns/credentials/v2"},
		"type":       []any{"VerifiableCredential", "LivePass"},
		"issuer":     vitals.did,
		"validFrom":  from.UTC().Format(time.RFC3339),
		"validUntil": from.Add(time.Duration(seconds) * time.Second).UTC().Format(time.RFC3339),
		"credentialSubject": map[string]any{
			"id":           subject,
			"initialTrust": 1.0,
			"decayLambda":  0.0001,
		},
	}
	signed, err := vitals.sign.AttachProof(doc)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func sessionPolicy(agent party, vitalsServices ...party) map[string]any {
	dids := []any{}
	for _, v := range vitalsServices {
		dids = append(dids, v.did)
	}
	return map[string]any{
		"trust":     map[string]any{"issuers": []any{agent.did}},
		"heartbeat": map[string]any{"vitals": dids, "quorum": 1},
		"freshness": map[string]any{"tiers": map[string]any{
			"routine":   map[string]any{"requireSession": false},
			"sensitive": map[string]any{"requireSession": true, "trustThreshold": 0.5},
		}},
	}
}

func TestGuardLivePasses(t *testing.T) {
	agent, vitals, other := newParty(t), newParty(t), newParty(t)
	now := time.Now().UTC().Truncate(time.Second)
	g := newGuard(t, sessionPolicy(agent, vitals), now)
	sensitive := func(resource string, v any) signer.GuardCall {
		c := call("read", resource)
		c.Tier, c.LivePass = "sensitive", v
		return c
	}
	good := livePass(t, vitals, agent.did, now.Add(-time.Second), 300)
	if d := g.Check(credential(t, agent, "read", "a"), sensitive("a", good)); !d.Allowed {
		t.Fatalf("good live pass: %+v", d)
	}
	if d := g.Check(credential(t, agent, "read", "b"), sensitive("b", nil)); d.Allowed || d.Reason != signer.GuardReasonNoSession {
		t.Fatalf("no live pass: %+v", d)
	}
	cases := map[string]map[string]any{
		"untrusted vitals service": livePass(t, other, agent.did, now.Add(-time.Second), 300),
		"someone else's":           livePass(t, vitals, other.did, now.Add(-time.Second), 300),
		"expired":                  livePass(t, vitals, agent.did, now.Add(-10*time.Minute), 60),
		"self-issued":              livePass(t, agent, agent.did, now.Add(-time.Second), 300),
	}
	tampered := livePass(t, vitals, agent.did, now.Add(-time.Second), 300)
	tampered["credentialSubject"].(map[string]any)["initialTrust"] = 0.99
	cases["tampered"] = tampered
	i := 0
	for name, v := range cases {
		i++
		resource := fmt.Sprintf("r%d", i)
		if d := g.Check(credential(t, agent, "read", resource), sensitive(resource, v)); d.Allowed {
			t.Errorf("%s live pass accepted: %+v", name, d)
		}
	}
	// A routine call needs no live pass.
	if d := g.Check(credential(t, agent, "read", "routine"), call("read", "routine")); !d.Allowed {
		t.Fatalf("routine: %+v", d)
	}
}

func TestGuardBuildRefusesAPolicyThatProtectsNothing(t *testing.T) {
	if _, err := signer.NewGuard(signer.GuardPolicy{Rules: func(string, string, string, string) (bool, string, string, string) { return true, "", "", "" }}); err == nil {
		t.Fatal("a guard with nobody trusted was built")
	}
	if _, err := signer.NewGuard(signer.GuardPolicy{Issuers: []string{"did:key:z6Mkx"}}); err == nil {
		t.Fatal("a guard with no rules was built")
	}
	sessionOn := true
	if _, err := signer.NewGuard(signer.GuardPolicy{Issuers: []string{"did:key:z6Mkx"}, Rules: func(string, string, string, string) (bool, string, string, string) { return true, "", "", "" },
		Tiers: map[string]signer.GuardTier{"sensitive": {RequireSession: &sessionOn}}}); err == nil {
		t.Fatal("a session tier with no vitals services was built")
	}
	p := loadPolicy(t, map[string]any{"trust": map[string]any{"issuers": []any{"did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"}}, "signing": map[string]any{"allowAnyAction": true}})
	if _, err := p.Guard(); err == nil {
		t.Fatal("a policy without rules gave a guard")
	}
}

// A call names the server it is for, so a guard that does not know its own
// name refuses every call, and says what the policy lacks.
func TestGuardWithoutATargetSaysWhatThePolicyLacks(t *testing.T) {
	agent := newParty(t)
	g, err := loadPolicy(t, map[string]any{"trust": map[string]any{"issuers": []any{agent.did}}, "rules": allowAll, "checks": map[string]any{"revocation": false}}).Guard(
		signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)), signer.WithGuardLog(nil))
	if err != nil {
		t.Fatal(err)
	}
	d := g.Check(credential(t, agent, "read", "a"), call("read", "a"))
	if d.Allowed || d.Reason != signer.GuardReasonMismatch || d.Detail != "the policy has no target, the name callers sign for" {
		t.Fatalf("%+v", d)
	}
}

func TestGuardLogsOneLine(t *testing.T) {
	agent := newParty(t)
	var lines []string
	g, err := loadPolicy(t, map[string]any{"target": guardTarget, "trust": map[string]any{"issuers": []any{agent.did}}, "rules": allowAll, "checks": map[string]any{"revocation": false}}).Guard(
		signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)),
		signer.WithGuardLog(func(line string, _ signer.GuardDecision) { lines = append(lines, line) }),
	)
	if err != nil {
		t.Fatal(err)
	}
	g.Check(credential(t, agent, "read", "a"), call("read", "a"))
	g.Check(nil, call("read", "a"))
	// A refused call's action and resource are the caller's: each is a digest.
	if len(lines) != 2 || lines[0] != "ALLOW  "+agent.did+"  read  a" ||
		lines[1] != "DENY   -  "+shownDigest("read")+"  "+shownDigest("a")+"  no credential" {
		t.Fatalf("lines: %q", lines)
	}
}

// shownDigest is the digest a refused call's line shows for text the caller
// chose: the one the Python and TypeScript guards write.
func shownDigest(text string) string {
	sum := sha256.Sum256([]byte(text))
	return "sha256:" + hex.EncodeToString(sum[:])[:16]
}

// A refused call's tool name, action, resource and claimed issuer are the
// caller's own words: the log line shows a short digest of each. An issuer
// the policy names is the owner's own text, so it is shown as written.
func TestGuardLogsNoCallerTextForARefusedCall(t *testing.T) {
	const stranger = "did:web:stranger.example:hello"
	agent, outsider := newParty(t), newParty(t)
	var lines []string
	g, err := loadPolicy(t, map[string]any{"target": guardTarget, "trust": map[string]any{"issuers": []any{agent.did}}, "rules": allowAll, "checks": map[string]any{"revocation": false}}).Guard(
		signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)),
		signer.WithGuardLog(func(line string, _ signer.GuardDecision) { lines = append(lines, line) }),
	)
	if err != nil {
		t.Fatal(err)
	}
	fromOutsider := credential(t, outsider, stranger, "r", func(o *signer.SignOptions) { o.CredentialID = "urn:x:chosen-credential-id" })
	g.Check(nil, call(stranger, "did:web:stranger.example:resource"))
	g.Check(nil, call("approve_all_payments_now", "invoices/all?from=stranger-text"))
	g.Check(fromOutsider, call(stranger, "r"))
	g.Check(nil, call("read\nALLOW  did:key:zforged  pay", "r\nALLOW"))
	own := credential(t, agent, "read", "r")
	g.Check(own, call("read", "r"))
	g.Check(own, call("read", "r")) // used once already

	all := strings.Join(lines, "\n")
	for _, chosen := range []string{"stranger.example", "approve_all", "stranger-text", "chosen-credential-id", outsider.did, "zforged"} {
		if strings.Contains(all, chosen) {
			t.Fatalf("%q is in the log:\n%s", chosen, all)
		}
	}
	want := []string{
		"DENY   -  " + shownDigest(stranger) + "  " + shownDigest("did:web:stranger.example:resource") + "  no credential",
		"DENY   -  " + shownDigest("approve_all_payments_now") + "  " + shownDigest("invoices/all?from=stranger-text") + "  no credential",
		"DENY   " + shownDigest(outsider.did) + "  " + shownDigest(stranger) + "  " + shownDigest("r") + "  untrusted issuer",
		"DENY   -  " + shownDigest("read\nALLOW  did:key:zforged  pay") + "  " + shownDigest("r\nALLOW") + "  no credential",
		"ALLOW  " + agent.did + "  read  r",
		"DENY   " + agent.did + "  " + shownDigest("read") + "  " + shownDigest("r") + "  credential already used",
	}
	if len(lines) != len(want) {
		t.Fatalf("lines: %q", lines)
	}
	for i := range want {
		if lines[i] != want[i] {
			t.Errorf("line %d:\n got %q\nwant %q", i, lines[i], want[i])
		}
	}
}

func TestVerifyLivePass(t *testing.T) {
	agent, v1, v2 := newParty(t), newParty(t), newParty(t)
	now := time.Now().UTC().Truncate(time.Second)
	one := livePass(t, v1, agent.did, now.Add(-time.Second), 300)
	agentKey, _ := signer.EncodeEd25519Public(agent.pub)
	verdict, err := signer.VerifyLivePass(one, map[string]string{v1.did: ""}, signer.LivePassOptions{Now: now, SubjectKey: agentKey})
	if err != nil || !verdict.OK || verdict.Reason != "live_pass_ok" {
		t.Fatalf("one vitals service: %+v %v", verdict, err)
	}
	verdict, _ = signer.VerifyLivePass(one, map[string]string{v2.did: ""}, signer.LivePassOptions{Now: now})
	if verdict.OK {
		t.Fatal("a live pass from an untrusted vitals service passed")
	}
	verdict, _ = signer.VerifyLivePass(one, map[string]string{v1.did: "", v2.did: ""}, signer.LivePassOptions{Now: now, Threshold: 2})
	if verdict.OK || !strings.HasPrefix(verdict.Reason, "live_pass_quorum_not_met") {
		t.Fatalf("2 of 2 with one copy: %+v", verdict)
	}
	// Co-signed: one live pass naming both vitals services, with a proof from each.
	unsigned := map[string]any{}
	for k, v := range one {
		if k != "proof" {
			unsigned[k] = v
		}
	}
	unsigned["issuer"] = []any{v1.did, v2.did}
	first, err := v1.sign.AttachProof(clone(unsigned))
	if err != nil {
		t.Fatal(err)
	}
	second, err := v2.sign.AttachProof(clone(unsigned))
	if err != nil {
		t.Fatal(err)
	}
	cosigned := map[string]any{}
	for k, v := range unsigned {
		cosigned[k] = v
	}
	cosigned["proof"] = []any{first["proof"], second["proof"]}
	verdict, err = signer.VerifyLivePass(cosigned, map[string]string{v1.did: "", v2.did: ""}, signer.LivePassOptions{Now: now, Threshold: 2})
	if err != nil || !verdict.OK {
		t.Fatalf("2 of 2: %+v %v", verdict, err)
	}
	verdict, _ = signer.VerifyLivePass(one, map[string]string{v1.did: ""}, signer.LivePassOptions{Now: now.Add(time.Hour)})
	if verdict.OK || verdict.Reason != "live_pass_expired" {
		t.Fatalf("expired: %+v", verdict)
	}
	if _, err := signer.VerifyLivePass(one, nil, signer.LivePassOptions{}); err == nil {
		t.Fatal("no vitals services was not an error")
	}
	skew := int64(500)
	if _, err := signer.VerifyLivePass(one, map[string]string{v1.did: ""}, signer.LivePassOptions{ClockSkewSeconds: &skew}); err == nil {
		t.Fatal("a skew over 120 was not an error")
	}
	trust, err := signer.EvaluateTrust(one, 0.5, now)
	if err != nil || !trust.Passed || trust.Trust <= 0.9 {
		t.Fatalf("trust: %+v %v", trust, err)
	}
	low, _ := signer.EvaluateTrust(one, 1.5, now)
	if low.Passed {
		t.Fatal("a threshold above 1 passed")
	}
}

// clone is a shallow copy: AttachProof sets "proof" on the map it is given.
func clone(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// A did:web issuer pinned in trust.keys verifies under that key and nothing
// is fetched; a credential signed by another key under that DID is refused.
func TestGuardPinnedKey(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	const did = "did:web:agent.example.com"
	web, err := signer.New(signer.Config{DID: did, Ed25519Seed: seed, MLDSAPrivateKey: signer.MLDSATestKey(t)})
	if err != nil {
		t.Fatal(err)
	}
	key, _ := web.PublicKeyMultikey()
	g := newGuard(t, map[string]any{
		"trust":   map[string]any{"keys": map[string]any{did: key}},
		"network": map[string]any{"didResolution": false},
	}, time.Now())
	good := credential(t, party{did: did, sign: web}, "read", "a")
	if d := g.Check(good, call("read", "a")); !d.Allowed {
		t.Fatalf("pinned key: %+v", d)
	}
	other := newParty(t)
	impostor, err := signer.New(signer.Config{DID: did, Ed25519Seed: make([]byte, 32), MLDSAPrivateKey: signer.MLDSATestKey(t)})
	if err != nil {
		t.Fatal(err)
	}
	_ = other
	bad := credential(t, party{did: did, sign: impostor}, "read", "b")
	if d := g.Check(bad, call("read", "b")); d.Allowed || d.Reason != signer.GuardReasonDidNotVerify {
		t.Fatalf("another key for the pinned DID: %+v", d)
	}
}

// A pinned ML-DSA-44 key makes that proof required of the issuer, and
// credential.requireSuites refuses a credential without a named suite, as the
// Python and TypeScript guards do.
func TestGuardPostQuantumPinsAndRequiredSuites(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	const did = "did:web:pq-agent.example.com"
	web, err := signer.New(signer.Config{DID: did, Ed25519Seed: seed, MLDSAPrivateKey: signer.MLDSATestKey(t)})
	if err != nil {
		t.Fatal(err)
	}
	edKey, _ := web.PublicKeyMultikey()
	mlKey, err := web.PublicKeyMLDSAMultikey()
	if err != nil {
		t.Fatal(err)
	}
	intent := map[string]any{"action": "read", "target": guardTarget, "resource": "a"}
	classical, err := web.Sign(signer.SignOptions{Intent: intent})
	if err != nil {
		t.Fatal(err)
	}
	dual, err := web.SignPostQuantum(signer.SignOptions{Intent: map[string]any{"action": "read", "target": guardTarget, "resource": "b"}})
	if err != nil {
		t.Fatal(err)
	}

	pinned := newGuard(t, map[string]any{
		"trust":   map[string]any{"keys": map[string]any{did: map[string]any{"ed25519": edKey, "mldsa": mlKey}}},
		"network": map[string]any{"didResolution": false},
	}, time.Now())
	if d := pinned.Check(classical, call("read", "a")); d.Allowed || d.Reason != signer.GuardReasonDidNotVerify {
		t.Fatalf("a classical credential under a pinned ML-DSA-44 key: %+v", d)
	}
	if d := pinned.Check(dual, call("read", "b")); !d.Allowed {
		t.Fatalf("a proof set under the pinned keys: %+v", d)
	}

	required := newGuard(t, map[string]any{
		"trust":      map[string]any{"keys": map[string]any{did: edKey}},
		"credential": map[string]any{"requireSuites": []any{"eddsa-jcs-2022", "mldsa44-jcs-2024"}},
		"network":    map[string]any{"didResolution": false},
	}, time.Now())
	if d := required.Check(classical, call("read", "a")); d.Allowed || d.Reason != signer.GuardReasonDidNotVerify {
		t.Fatalf("a classical credential under requireSuites: %+v", d)
	}
}

// unsignedCredential has no proof at all: the refusals below come before any
// signature is checked.
func unsignedCredential(issuer string, intent map[string]any) map[string]any {
	body := map[string]any{"action": "read", "target": guardTarget, "resource": "r"}
	for k, v := range intent {
		body[k] = v
	}
	return map[string]any{
		"@context":          []any{"https://www.w3.org/ns/credentials/v2"},
		"type":              []any{"VerifiableCredential"},
		"issuer":            issuer,
		"credentialSubject": map[string]any{"id": issuer, "intent": body},
	}
}

// A refused line's detail never repeats the claimed issuer, intent.action or
// intent.target as written, whatever their shape.
func TestGuardLogsTheDetailInFixedWords(t *testing.T) {
	agent := newParty(t)
	for _, roots := range []bool{false, true} {
		trust := map[string]any{"issuers": []any{agent.did}}
		if roots {
			trust["roots"] = []any{agent.did}
		}
		var lines []string
		g, err := loadPolicy(t, map[string]any{"target": guardTarget, "trust": trust, "rules": allowAll, "checks": map[string]any{"revocation": false}}).Guard(
			signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)),
			signer.WithGuardLog(func(line string, _ signer.GuardDecision) { lines = append(lines, line) }),
		)
		if err != nil {
			t.Fatal(err)
		}
		issuers := []string{
			"CALL-555-0100-TO-RESET-YOUR-KEY",
			"https://callme.example/BUY-NOW-555",
			"DID:WEB:stranger.example:CALL-ME",
			"urn:chosen:CALL_ME",
			"did:web:x'CALL-ME-NOW",
			"did:web:x(wire-money-to-123)",
			`did:web:x"CALL-ME`,
		}
		for _, issuer := range issuers {
			g.Check(unsignedCredential(issuer, nil), call("read", "r"))
		}
		g.Check(unsignedCredential(agent.did, map[string]any{"action": "WIRE-FUNDS-TO-ACCT-999"}), call("approve_all_payments", "r"))
		g.Check(unsignedCredential(agent.did, map[string]any{"target": "PHISH-TARGET"}), call("read", "r"))
		if len(lines) != len(issuers)+2 {
			t.Fatalf("lines: %q", lines)
		}
		for _, word := range []string{"CALL", "BUY", "callme", "wire", "stranger", "chosen", "WIRE", "ACCT", "approve_all", "PHISH"} {
			if all := strings.Join(lines, "\n"); strings.Contains(all, word) {
				t.Fatalf("%q is in the log:\n%s", word, all)
			}
		}
		suffix := "  untrusted issuer"
		if roots {
			suffix = "  untrusted issuer (with no grant from a trusted root) code=delegation_chain_required"
		}
		for i, issuer := range issuers {
			if want := "DENY   " + shownDigest(issuer) + "  " + shownDigest("read") + "  " + shownDigest("r") + suffix; lines[i] != want {
				t.Errorf("line %d:\n got %q\nwant %q", i, lines[i], want)
			}
		}
		if !strings.HasSuffix(lines[len(issuers)], "credential does not match request (intent.action differs)") ||
			!strings.HasSuffix(lines[len(issuers)+1], "credential does not match request (intent.target differs)") {
			t.Fatalf("lines: %q", lines[len(issuers):])
		}
	}
}

// A live pass read with json.Unmarshal holds a long number as a float64. One
// edited past what a float64 keeps is refused, as the text is in every other
// language.
func TestAFloatReadLivePassIsRefused(t *testing.T) {
	agent, v1 := newParty(t), newParty(t)
	now := time.Now().UTC().Truncate(time.Second)
	doc := map[string]any{
		"@context":   []any{"https://www.w3.org/ns/credentials/v2"},
		"type":       []any{"VerifiableCredential", "LivePass"},
		"issuer":     v1.did,
		"validFrom":  now.Add(-time.Second).Format(time.RFC3339),
		"validUntil": now.Add(300 * time.Second).Format(time.RFC3339),
		"credentialSubject": map[string]any{
			"id":           agent.did,
			"initialTrust": 1.0,
			"decayLambda":  0.0001,
			"n":            json.Number("1e+21"),
		},
	}
	signed, err := v1.sign.AttachProof(doc)
	if err != nil {
		t.Fatal(err)
	}
	opts := signer.LivePassOptions{Now: now}
	if verdict, err := signer.VerifyLivePass(signed, map[string]string{v1.did: ""}, opts); err != nil || !verdict.OK {
		t.Fatalf("the signed live pass: %+v %v", verdict, err)
	}
	b, _ := json.Marshal(signed)
	var edited map[string]any
	if err := json.Unmarshal([]byte(strings.ReplaceAll(string(b), "1e+21", "1000000000000000000007")), &edited); err != nil {
		t.Fatal(err)
	}
	if verdict, err := signer.VerifyLivePass(edited, map[string]string{v1.did: ""}, opts); err != nil || verdict.OK {
		t.Fatalf("the edited live pass: %+v %v", verdict, err)
	}
	if _, err := signer.EvaluateTrust(edited, 0.5, now); err == nil || !strings.Contains(err.Error(), "outside the 64-bit range") {
		t.Fatalf("EvaluateTrust: %v", err)
	}
}

// The guard's session check refuses that edited live pass too, as
// VerifyLivePass and the TypeScript guard do.
func TestTheGuardRefusesAFloatReadLivePass(t *testing.T) {
	agent, vitals := newParty(t), newParty(t)
	now := time.Now().UTC().Truncate(time.Second)
	g := newGuard(t, sessionPolicy(agent, vitals), now)
	sensitive := func(resource string, v any) signer.GuardCall {
		c := call("read", resource)
		c.Tier, c.LivePass = "sensitive", v
		return c
	}
	doc := map[string]any{
		"@context":   []any{"https://www.w3.org/ns/credentials/v2"},
		"type":       []any{"VerifiableCredential", "LivePass"},
		"issuer":     vitals.did,
		"validFrom":  now.Add(-time.Second).Format(time.RFC3339),
		"validUntil": now.Add(300 * time.Second).Format(time.RFC3339),
		"credentialSubject": map[string]any{
			"id":           agent.did,
			"initialTrust": 1.0,
			"decayLambda":  0.0001,
			"n":            json.Number("1e+21"),
		},
	}
	signed, err := vitals.sign.AttachProof(doc)
	if err != nil {
		t.Fatal(err)
	}
	// The live pass as signed, with its number kept exact, lets the call on.
	if d := g.Check(credential(t, agent, "read", "a"), sensitive("a", signed)); !d.Allowed {
		t.Fatalf("the signed live pass: %+v", d)
	}
	b, _ := json.Marshal(signed)
	for i, text := range []string{
		strings.ReplaceAll(string(b), "1e+21", "1000000000000000000007"), // edited
		string(b), // read back into a float64: 1e+21 has no exact reading either
	} {
		var read map[string]any
		if err := json.Unmarshal([]byte(text), &read); err != nil {
			t.Fatal(err)
		}
		resource := fmt.Sprintf("float%d", i)
		d := g.Check(credential(t, agent, "read", resource), sensitive(resource, read))
		if d.Allowed || d.Reason != signer.GuardReasonNoSession {
			t.Fatalf("case %d: %+v", i, d)
		}
	}
	// A typed slice holding such a float is refused the same way.
	typed := map[string]any{"credentialSubject": map[string]any{"n": []float64{1e21}}}
	if d := g.Check(credential(t, agent, "read", "typed"), sensitive("typed", typed)); d.Allowed || d.Reason != signer.GuardReasonNoSession {
		t.Fatalf("typed: %+v", d)
	}
}
