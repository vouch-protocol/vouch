package signer

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/help"
)

// The fixed code of a refusal, spelled the same in every language. The Python
// reference, the Rust core and the TypeScript SDK read the same files.

func codeOf(t *testing.T, reason, detail string) string {
	t.Helper()
	code, _ := help.CodeFor(reason, detail)
	return code
}

func readShared(t *testing.T, out any, parts ...string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(append([]string{"..", "..", "test-vectors"}, parts...)...))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		t.Fatal(err)
	}
}

func rootKeys(t *testing.T, multikeys map[string]string) map[string][]byte {
	t.Helper()
	roots := map[string][]byte{}
	for did, mk := range multikeys {
		alg, raw, err := MultikeyDecode(mk)
		if err != nil || alg != "Ed25519" {
			t.Fatalf("root key %s: %s %v", did, alg, err)
		}
		roots[did] = raw
	}
	return roots
}

func TestFleetCodesMatchTheSharedCases(t *testing.T) {
	var v struct {
		Cases []struct {
			Name         string            `json:"name"`
			TrustedRoots map[string]string `json:"trustedRoots"`
			Credentials  []map[string]any  `json:"credentials"`
			Revoked      []string          `json:"revoked"`
			Reason       string            `json:"reason"`
			Code         *string           `json:"code"`
			CoreReason   *string           `json:"coreReason"`
			CoreCode     *string           `json:"coreCode"`
			// RequirePostQuantum is the case's choice, passed to the verifier.
			RequirePostQuantum *bool `json:"requirePostQuantum"`
		} `json:"cases"`
	}
	readShared(t, &v, "refusal-help", "fleet-codes.json")
	if len(v.Cases) < 17 {
		t.Fatalf("%d cases", len(v.Cases))
	}
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			revoked := c.Revoked
			if c.RequirePostQuantum == nil {
				t.Fatal("the case does not say requirePostQuantum")
			}
			r := VerifyDelegatedChain(c.Credentials, VerifyDelegatedChainOptions{
				TrustedRoot: rootKeys(t, c.TrustedRoots), WithoutReplay: true,
				RequirePostQuantum: c.RequirePostQuantum,
				Revoked: func(id string) bool {
					for _, r := range revoked {
						if r == id {
							return true
						}
					}
					return false
				},
			})
			// A two-fault case carries the core's own answer.
			reason, code := c.Reason, c.Code
			if c.CoreReason != nil {
				reason, code = *c.CoreReason, c.CoreCode
			}
			if r.OK || r.Reason != reason || r.Code != orEmpty(code) {
				t.Fatalf("got %v %q with the code %q, want %q with %q", r.OK, r.Reason, r.Code, reason, orEmpty(code))
			}
		})
	}
}

// Refusals made before the core is asked carry their code too.
func TestFleetRefusalsMadeHereHaveTheirCode(t *testing.T) {
	p := newFlatParties(t)
	creds := statusChain(t, p, nil, nil)
	roots := fleetRoots(p.root)
	check := func(name string, creds []map[string]any, opts VerifyDelegatedChainOptions, reason, code string) {
		t.Helper()
		opts.TrustedRoot, opts.WithoutReplay = roots, true
		if r := VerifyDelegatedChain(creds, opts); r.OK || r.Reason != reason || r.Code != code {
			t.Errorf("%s: %v %q with the code %q, want %q with %q", name, r.OK, r.Reason, r.Code, reason, code)
		}
	}
	zero := 0
	check("empty", nil, VerifyDelegatedChainOptions{}, "empty chain", "malformed_delegation")
	check("not an object", []map[string]any{creds[0], nil}, VerifyDelegatedChainOptions{}, "credential 1 is not a JSON object", "malformed_delegation")
	check("depth", creds, VerifyDelegatedChainOptions{MaxDepth: &zero}, ReasonBudgetExceeded, "verifier_budget_exceeded")
	check("skew is a setting", creds, VerifyDelegatedChainOptions{ClockSkewSeconds: 500}, "clock skew must be between 0 and 120 seconds", "")
	for _, revoked := range []string{p.root.DID(), p.a.DID()} {
		r := VerifyDelegatedChain(creds, VerifyDelegatedChainOptions{
			TrustedRoot: roots, WithoutReplay: true, Revoked: func(id string) bool { return id == revoked },
		})
		if r.OK || r.Code != "delegation_revoked" {
			t.Errorf("revoked %s: %q with the code %q", revoked, r.Reason, r.Code)
		}
	}
	// The leaf policy of the caller is not a fault of the chain.
	check("leaf policy", creds, VerifyDelegatedChainOptions{RequireAction: "write"}, "leaf intent.action != 'write'", "")
	if r := VerifyDelegatedChain(creds, VerifyDelegatedChainOptions{TrustedRoot: roots, WithoutReplay: true}); !r.OK || r.Code != "" {
		t.Errorf("an accepted chain: %v %q %q", r.OK, r.Reason, r.Code)
	}
}

// A post-quantum grant whose key is not known, and a status that cannot be
// read, for a grant and for the leaf.
func TestFleetCodesForAMissingKeyAndForStatus(t *testing.T) {
	p := newFlatParties(t)
	pqGrant := mustSignHybrid(t, p.root, SignOptions{Intent: grantTo(p.a.DID(), nil), ValidSeconds: 3600})
	leaf := mustSign(t, p.a, SignOptions{Intent: readIntent(nil), ParentCredential: pqGrant, ValidSeconds: 300})
	r := fleetOf([]map[string]any{pqGrant, leaf}, fleetRoots(p.root))
	if r.Reason != "credential 0 needs an ML-DSA key" || r.Code != "link_signature_invalid" {
		t.Errorf("grant: %q with the code %q", r.Reason, r.Code)
	}
	grant := mustSign(t, p.root, SignOptions{Intent: grantTo(p.a.DID(), nil), ValidSeconds: 3600})
	pqLeaf := mustSignHybrid(t, p.a, SignOptions{Intent: readIntent(nil), ParentCredential: grant, ValidSeconds: 300})
	r = fleetOf([]map[string]any{grant, pqLeaf}, fleetRoots(p.root, p.a))
	if r.Reason != "credential 1 needs an ML-DSA key" || r.Code != "" {
		t.Errorf("leaf: %q with the code %q", r.Reason, r.Code)
	}

	list := newHeldList(t, p.root, "https://root.example/status/1", StatusPurposeRevocation)
	creds := statusChain(t, p, list.entry, nil)
	opts := VerifyDelegatedChainOptions{TrustedRoot: fleetRoots(p.root), WithoutReplay: true}
	// No list to read: nothing is known to be revoked.
	if r := VerifyDelegatedChain(creds, opts); r.OK || r.Reason != "credential 0 failed verification" || r.Code != "" {
		t.Errorf("unreadable status: %q with the code %q", r.Reason, r.Code)
	}
	opts.StatusFetcher = newPublisher(t, list).fetch
	if r := VerifyDelegatedChain(creds, opts); !r.OK {
		t.Fatalf("a good status was refused: %s", r.Reason)
	}
	if err := list.list.Revoke(list.index); err != nil {
		t.Fatal(err)
	}
	if r := VerifyDelegatedChain(creds, opts); r.OK || r.Reason != "credential 0 failed verification" || r.Code != "delegation_revoked" {
		t.Errorf("revoked grant: %q with the code %q", r.Reason, r.Code)
	}
}

// The verifier's outcome carries the code of the shared cases' reason.
func TestOutcomeCodesMatchTheChainCases(t *testing.T) {
	seen := map[string]bool{}
	run := func(name, now, expected string, cred map[string]any, roots []string) {
		t.Run(name, func(t *testing.T) {
			out, err := VerifyWithOutcome(cred, WithNow(now), namedRoots(roots), WithChainOutsideRoots(), WithoutPinnedDidKey(), WithoutReplayStore())
			if err != nil && !errors.Is(err, ErrNoVerificationKey) && !errors.Is(err, ErrChainRootsRequired) {
				t.Fatal(err)
			}
			if out.Valid != (expected == "") {
				t.Fatalf("valid = %v (%s), want %q", out.Valid, out.Reason, expected)
			}
			// In two cases the credential's own fields are refused before its
			// chain is read, and a credential's own fault has no code.
			own := map[string]string{"expired_grant": "the credential expired", "null_action_on_leaf": "intent.action is missing"}[name]
			if own != "" {
				if out.Reason != own {
					t.Fatalf("reason %q, want %q", out.Reason, own)
				}
				expected = own
			}
			if want := codeOf(t, expected, ""); out.Code != want {
				t.Fatalf("%q has the code %q, want %q", out.Reason, out.Code, want)
			}
			seen[out.Code] = true
		})
	}
	for _, c := range loadDelegationChainCases(t) {
		var roots []string
		raw, _ := c["trustedRoots"].([]any)
		for _, r := range raw {
			roots = append(roots, asString(r))
		}
		cred, _ := c["credential"].(map[string]any)
		run(asString(c["name"]), asString(c["now"]), asString(c["expected"]), cred, roots)
	}
	for _, c := range loadFlatVector(t).Cases {
		run("flat_"+c.Name, c.Now, orEmpty(c.Expected), c.Credential, c.TrustedRoots)
	}
	for _, code := range []string{"", "link_signature_invalid", "scope_exceeds_parent", "subject_issuer_mismatch", "delegation_parent_mismatch", "malformed_delegation"} {
		if !seen[code] {
			t.Errorf("no case has the code %q", code)
		}
	}
}

// withoutID is a credential by s with no id. The replay check covers it too.
func withoutID(t *testing.T, s *Signer) map[string]any {
	t.Helper()
	cred := mustSign(t, s, SignOptions{Intent: readIntent(nil), ValidSeconds: 300})
	delete(cred, "id")
	delete(cred, "proof")
	if _, err := s.AttachProof(cred); err != nil {
		t.Fatal(err)
	}
	return cred
}

func TestACredentialUsedAgainHasItsCode(t *testing.T) {
	p := newFlatParties(t)
	for name, cred := range map[string]map[string]any{
		"with an id":    mustSign(t, p.a, SignOptions{Intent: readIntent(nil), ValidSeconds: 300}),
		"without an id": withoutID(t, p.a),
	} {
		store := NewMemoryReplayStore(10)
		check := func() VerifyOutcome {
			out, _ := VerifyWithOutcome(cred, WithoutPinnedDidKey(), WithReplayStore(store))
			return out
		}
		if first := check(); !first.Valid || first.Code != "" {
			t.Fatalf("%s: first use: %+v", name, first)
		}
		if again := check(); again.Valid || again.Reason != ErrCredentialAlreadyUsed.Error() || again.Code != "nonce_replay" {
			t.Errorf("%s: second use: %q with the code %q", name, again.Reason, again.Code)
		}
		// A store that cannot answer does not say the credential was used.
		out, _ := VerifyWithOutcome(cred, WithoutPinnedDidKey(), WithReplayStore(failingStore{}))
		if out.Valid || out.Reason != ErrReplayStore.Error() || out.Code != "" {
			t.Errorf("%s: store down: %q with the code %q", name, out.Reason, out.Code)
		}
	}
	// The leaf of a fleet chain.
	creds := statusChain(t, p, nil, nil)
	opts := VerifyDelegatedChainOptions{TrustedRoot: fleetRoots(p.root), ReplayStore: NewMemoryReplayStore(10)}
	if r := VerifyDelegatedChain(creds, opts); !r.OK || r.Code != "" {
		t.Fatalf("first use: %+v", r)
	}
	if r := VerifyDelegatedChain(creds, opts); r.OK || r.Code != "nonce_replay" {
		t.Errorf("second use: %q with the code %q", r.Reason, r.Code)
	}
}

// ---------------------------------------------------------------------------
// The guard: the exact code stays here, a caller gets the code of the text
// ---------------------------------------------------------------------------

func codeGuard(t *testing.T, policy GuardPolicy, store ReplayStore, lines *[]string) *Guard {
	t.Helper()
	policy.Target = "files"
	policy.Rules = allowRules("")
	g, err := NewGuard(policy, WithGuardReplayStore(store),
		WithGuardLog(func(line string, _ GuardDecision) { *lines = append(*lines, line) }))
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func fileIntent(extra map[string]any) map[string]any {
	intent := map[string]any{"action": "read", "target": "files", "resource": "db/x"}
	for k, v := range extra {
		intent[k] = v
	}
	return intent
}

func TestGuardCodeIsExactHereAndCoarseForTheCaller(t *testing.T) {
	root, agent := didKeySigner(t), didKeySigner(t)
	var lines []string
	g := codeGuard(t, GuardPolicy{Roots: []string{root.DID()}, DelegatesAccepted: true}, NewMemoryReplayStore(10), &lines)
	call := GuardCall{Action: "read", Resource: "db/x"}
	grant := mustSign(t, root, SignOptions{Intent: fileIntent(map[string]any{"delegatee": agent.DID()}), ValidSeconds: 3600})
	good := mustSign(t, agent, SignOptions{Intent: fileIntent(nil), ParentCredential: grant, ValidSeconds: 300})
	if d := g.Check(good, call); !d.Allowed || d.Code != "" {
		t.Fatalf("a good call: %+v", d)
	}

	changed := jsonRoundTrip(t, grant)
	changed["id"] = "urn:uuid:00000000-0000-4000-8000-000000000000"
	links, err := chainLinks([]map[string]any{changed}, fileIntent(nil))
	if err != nil {
		t.Fatal(err)
	}
	bad := mustSign(t, agent, SignOptions{Intent: fileIntent(nil), DelegationChain: links, ValidSeconds: 300})
	d := g.Check(bad, call)
	if d.Allowed || d.Reason != GuardReasonDidNotVerify || d.Detail != GuardDetailFailed {
		t.Fatalf("a changed grant: %+v", d)
	}
	if d.Code != "link_signature_invalid" {
		t.Errorf("the exact code is %q", d.Code)
	}
	if sent := codeOf(t, d.Reason, d.Detail); sent != "" {
		t.Errorf("a caller would be sent the code %q", sent)
	}
	// A host that writes the whole decision as JSON sends no code with it.
	if whole, err := json.Marshal(d); err != nil || strings.Contains(string(whole), "link_signature_invalid") || strings.Contains(string(whole), `"Code"`) {
		t.Errorf("the decision as JSON: %s (%v)", whole, err)
	}
	if last := lines[len(lines)-1]; !strings.HasSuffix(last, " code=link_signature_invalid") {
		t.Errorf("log line %q", last)
	}
	// The other lines say all they know already, and gain nothing.
	if strings.Contains(lines[0], "code=") {
		t.Errorf("log line %q", lines[0])
	}
}

func TestGuardChainCodeForAnUntrustedIssuerOnlyWithoutAChain(t *testing.T) {
	root, agent := didKeySigner(t), didKeySigner(t)
	call := GuardCall{Action: "read", Resource: "db/x"}
	grant := mustSign(t, root, SignOptions{Intent: fileIntent(map[string]any{"delegatee": agent.DID()}), ValidSeconds: 3600})
	chained := mustSign(t, agent, SignOptions{Intent: fileIntent(nil), ParentCredential: grant, ValidSeconds: 300})
	plain := mustSign(t, agent, SignOptions{Intent: fileIntent(nil), ValidSeconds: 300})
	want := agent.DID() + ", with no grant from a trusted root"

	// Roots set and no chain sent: the verifier's code, kept on this side.
	var lines []string
	d := codeGuard(t, GuardPolicy{Roots: []string{root.DID()}, DelegatesAccepted: true}, NewMemoryReplayStore(10), &lines).Check(plain, call)
	if d.Allowed || d.Reason != GuardReasonUntrustedIssuer || d.Detail != want || d.Code != "delegation_chain_required" {
		t.Fatalf("no chain: %+v", d)
	}
	if sent := codeOf(t, d.Reason, d.Detail); sent != "" {
		t.Errorf("a caller would be sent the code %q", sent)
	}
	if last := lines[len(lines)-1]; !strings.HasSuffix(last, " code=delegation_chain_required") {
		t.Errorf("log line %q", last)
	}

	// A chain sent to a guard that takes no delegates: the same words, no code.
	lines = nil
	d = codeGuard(t, GuardPolicy{Roots: []string{root.DID()}}, NewMemoryReplayStore(10), &lines).Check(chained, call)
	if d.Allowed || d.Reason != GuardReasonUntrustedIssuer || d.Detail != want || d.Code != "" {
		t.Fatalf("a chain, no delegates: %+v", d)
	}
	if strings.Contains(strings.Join(lines, "\n"), "code=") {
		t.Errorf("log lines %q", lines)
	}

	// No chain sent to a guard that takes no delegates: a chain would not
	// help, so no code.
	lines = nil
	d = codeGuard(t, GuardPolicy{Roots: []string{root.DID()}}, NewMemoryReplayStore(10), &lines).Check(plain, call)
	if d.Allowed || d.Reason != GuardReasonUntrustedIssuer || d.Detail != want || d.Code != "" {
		t.Fatalf("no chain, no delegates: %+v", d)
	}
	if strings.Contains(strings.Join(lines, "\n"), "code=") {
		t.Errorf("log lines %q", lines)
	}
}

func TestGuardCodeForACredentialUsedAgain(t *testing.T) {
	agent := didKeySigner(t)
	call := GuardCall{Action: "read", Resource: "db/x"}
	for name, build := range map[string]func() map[string]any{
		"with an id": func() map[string]any {
			return mustSign(t, agent, SignOptions{Intent: fileIntent(nil), ValidSeconds: 300})
		},
		"without an id": func() map[string]any {
			cred := mustSign(t, agent, SignOptions{Intent: fileIntent(nil), ValidSeconds: 300})
			delete(cred, "id")
			delete(cred, "proof")
			if _, err := agent.AttachProof(cred); err != nil {
				t.Fatal(err)
			}
			return cred
		},
	} {
		var lines []string
		g := codeGuard(t, GuardPolicy{Issuers: []string{agent.DID()}}, NewMemoryReplayStore(10), &lines)
		cred := build()
		if d := g.Check(cred, call); !d.Allowed || d.Code != "" {
			t.Fatalf("%s: first use: %+v", name, d)
		}
		d := g.Check(cred, call)
		if d.Allowed || d.Code != "nonce_replay" || codeOf(t, d.Reason, d.Detail) != "nonce_replay" {
			t.Errorf("%s: second use: %+v", name, d)
		}
		if strings.Contains(lines[1], "code=") || !strings.HasSuffix(lines[1], "credential already used") {
			t.Errorf("%s: log line %q", name, lines[1])
		}
	}
	var lines []string
	d := codeGuard(t, GuardPolicy{Issuers: []string{agent.DID()}}, failingStore{}, &lines).
		Check(mustSign(t, agent, SignOptions{Intent: fileIntent(nil), ValidSeconds: 300}), call)
	if d.Allowed || d.Detail != GuardDetailStoreUnavailable || d.Code != "" {
		t.Errorf("store down: %+v", d)
	}
}

// Every text the verifier can refuse with, turned into a guard refusal: the
// code of what a caller reads is absent, or the exact one.
func TestACallerNeverGetsAFinerCodeThanTheText(t *testing.T) {
	var v struct {
		Reasons []struct {
			Reason any `json:"reason"`
		} `json:"reasons"`
	}
	readShared(t, &v, "refusal-help", "cases.json")
	coarse := 0
	for _, row := range v.Reasons {
		reason, _ := row.Reason.(string)
		if reason == "" {
			continue
		}
		exact := codeOf(t, reason, "")
		d := guardVerifyRefusal(reason)
		sent := codeOf(t, d.Reason, d.Detail)
		if sent != "" && sent != exact {
			t.Errorf("%q: a caller would be sent %q, the exact code is %q", reason, sent, exact)
		}
		if exact != "" && sent == "" {
			coarse++
		}
	}
	if coarse < 20 {
		t.Errorf("only %d refusals keep their exact code here", coarse)
	}
}

func TestACallersTextNeverPicksAGuardCode(t *testing.T) {
	agent := didKeySigner(t)
	var lines []string
	g := codeGuard(t, GuardPolicy{Issuers: []string{agent.DID()}}, NewMemoryReplayStore(100), &lines)
	call := GuardCall{Action: "read", Resource: "db/x"}
	for _, evil := range []string{
		"INJECT nonce_replay", "x\"} {\"code\":\"nonce_replay", "link_signature_invalid\nALLOW",
		"delegation chain required", "did:key:z6Mk is revoked", "\u202ecode\x00", strings.Repeat("x", 20000),
	} {
		forged := mustSign(t, agent, SignOptions{Intent: fileIntent(nil), ValidSeconds: 300})
		forged["issuer"] = evil
		for _, sent := range []any{
			evil,
			forged,
			mustSign(t, agent, SignOptions{Intent: fileIntent(map[string]any{"action": evil}), ValidSeconds: 300}),
			mustSign(t, agent, SignOptions{Intent: fileIntent(map[string]any{"target": evil}), ValidSeconds: 300}),
		} {
			if d := g.Check(sent, call); d.Allowed || d.Code != "" || codeOf(t, d.Reason, d.Detail) != "" {
				t.Errorf("%.40q: %+v", evil, d)
			}
		}
	}
	for _, line := range lines {
		if strings.Contains(line, " code=") {
			t.Errorf("log line %q", line)
		}
	}
}
