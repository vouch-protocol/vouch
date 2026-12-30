package signer

import (
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
)

// grantChain builds root -> leaf with the root's grant changed by edit before
// the leaf signs under it (so the leaf's own proof covers the edited grant).
func grantChain(t *testing.T, root, leaf *Signer, edit func(grant map[string]any)) map[string]any {
	t.Helper()
	grant, err := root.Sign(SignOptions{Intent: map[string]any{
		"action": "read", "target": "t", "resource": "https://x/a", "delegatee": leaf.DID(),
	}, ValidSeconds: 600})
	if err != nil {
		t.Fatal(err)
	}
	intent := map[string]any{"action": "read", "target": "t", "resource": "https://x/a/b"}
	if edit != nil {
		edit(grant)
		return underUncheckedGrant(t, leaf, intent, grant)
	}
	return mustSign(t, leaf, SignOptions{Intent: intent, ParentCredential: grant})
}

// underUncheckedGrant signs under a grant the signer refuses, as someone who
// skips the signer's check would: the links are put together alone.
func underUncheckedGrant(t *testing.T, leaf *Signer, intent, grant map[string]any) map[string]any {
	t.Helper()
	if _, err := leaf.Sign(SignOptions{Intent: intent, ParentCredential: grant}); err == nil ||
		!strings.Contains(err.Error(), "Delegation refused: the parent grant") {
		t.Fatalf("signed under a grant that does not verify: %v", err)
	}
	links, err := chainLinks([]map[string]any{grant}, intent)
	if err != nil {
		t.Fatal(err)
	}
	return mustSign(t, leaf, SignOptions{Intent: intent, DelegationChain: links})
}

func chainReason(cred map[string]any, roots ...string) string {
	return VerifyDelegationChain(cred, formatISO8601(time.Now()), 30, nil, roots)
}

// Grant proofs follow the top-level proof rules (D32).
func TestGrantProofRules(t *testing.T) {
	root := didKeySigner(t)
	leaf := didKeySigner(t)
	if got := chainReason(grantChain(t, root, leaf, nil), root.DID()); got != "" {
		t.Fatalf("baseline: %q", got)
	}
	resigned := func(edit func(c, p map[string]any)) func(map[string]any) {
		return func(g map[string]any) {
			out := resign(t, root, g, edit)
			for k := range g {
				delete(g, k)
			}
			for k, v := range out {
				g[k] = v
			}
		}
	}
	cases := map[string]struct {
		edit func(map[string]any)
		want string
	}{
		"proof expired":          {resigned(func(_, p map[string]any) { p["expires"] = "2020-01-01T00:00:00Z" }), reasonSignatureInvalid},
		"proof expires null":     {resigned(func(_, p map[string]any) { p["expires"] = nil }), reasonSignatureInvalid},
		"proof created bad":      {resigned(func(_, p map[string]any) { p["created"] = "yesterday" }), reasonSignatureInvalid},
		"purpose authentication": {resigned(func(_, p map[string]any) { p["proofPurpose"] = "authentication" }), reasonSignatureInvalid},
		"vm of another did":      {resigned(func(_, p map[string]any) { p["verificationMethod"] = leaf.VerificationMethodID() }), reasonSignatureInvalid},
		"array of one": {func(g map[string]any) {
			g["proof"] = []any{g["proof"]}
		}, reasonSignatureInvalid},
		"two eddsa members": {func(g map[string]any) {
			g["proof"] = []any{g["proof"], g["proof"]}
		}, reasonSignatureInvalid},
		"string member": {func(g map[string]any) {
			g["proof"] = []any{g["proof"], "junk"}
		}, reasonSignatureInvalid},
		"unknown cryptosuite member": {func(g map[string]any) {
			p := copyMap(g["proof"].(map[string]any))
			p["cryptosuite"] = "rsa-2048"
			g["proof"] = []any{g["proof"], p}
		}, reasonSignatureInvalid},
	}
	for name, c := range cases {
		cred := grantChain(t, root, leaf, c.edit)
		if got := chainReason(cred, root.DID()); got != c.want {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}

	// Cases the signer will not build: swap the grant in the finished chain
	// (the chain check does not look at the leaf's own proof).
	swapped := func(edit func(c, p map[string]any)) map[string]any {
		cred := grantChain(t, root, leaf, nil)
		link := cred["credentialSubject"].(map[string]any)["delegationChain"].([]any)[0].(map[string]any)
		grant := resign(t, root, link["parentCredential"].(map[string]any), edit)
		link["parentCredential"] = grant
		link["parentProofValue"] = parentProofBindingValue(grant)[:64]
		return cred
	}
	if got := chainReason(swapped(func(c, _ map[string]any) {
		c["issuer"] = []any{c["issuer"]}
	}), root.DID()); got != "delegation_link_issuer_mismatch" {
		t.Errorf("issuer array: %q", got)
	}
	if got := chainReason(swapped(func(c, _ map[string]any) {
		c["issuer"] = map[string]any{"id": c["issuer"]}
	}), root.DID()); got != "" {
		t.Errorf("issuer object: %q", got)
	}
	if got := chainReason(swapped(func(c, _ map[string]any) {
		c["credentialSubject"].(map[string]any)["intent"].(map[string]any)["delegatee"] = 7.0
	}), root.DID()); got != "malformed_delegation" {
		t.Errorf("delegatee not a DID string: %q", got)
	}
}

func TestChainNullFieldsAreMalformed(t *testing.T) {
	root := didKeySigner(t)
	leaf := didKeySigner(t)
	cred := grantChain(t, root, leaf, nil)
	link := cred["credentialSubject"].(map[string]any)["delegationChain"].([]any)[0].(map[string]any)
	link["parentProofValue"] = nil
	if got := chainReason(cred, root.DID()); got != reasonMalformedDelegation {
		t.Fatalf("null parentProofValue: %q", got)
	}
	for _, v := range []any{nil, map[string]any{}, "", 0.0, false} {
		c := deepCopy(t, cred)
		c["credentialSubject"].(map[string]any)["delegationChain"] = v
		if got := chainReason(c, root.DID()); got != reasonMalformedDelegation {
			t.Errorf("delegationChain %#v: %q", v, got)
		}
	}
	// The full verifier refuses them too.
	c := deepCopy(t, cred)
	c["credentialSubject"].(map[string]any)["delegationChain"] = nil
	resignedLeaf := resign(t, leaf, c, func(_, _ map[string]any) {})
	if ok, _, _ := VerifyWith(resignedLeaf, WithTrustedRoot(root.DID()), WithoutReplayStore()); ok {
		t.Fatal("a null delegationChain verified")
	}
}

// Roots: none and empty refuse, and the size guard runs first (D35).
func TestChainRootsAndSizeGuardOrder(t *testing.T) {
	root := didKeySigner(t)
	leaf := didKeySigner(t)
	cred := grantChain(t, root, leaf, nil)
	if got := chainReason(cred); got != reasonUntrustedPrincipal {
		t.Fatalf("nil roots: %q", got)
	}
	if got := VerifyDelegationChain(cred, formatISO8601(time.Now()), 30, nil, []string{}); got != reasonUntrustedPrincipal {
		t.Fatalf("empty roots: %q", got)
	}
	big := deepCopy(t, cred)
	big["credentialSubject"].(map[string]any)["delegationChain"].([]any)[0].(map[string]any)["pad"] = string(make([]byte, MaxEncodedChainBytes))
	if got := chainReason(big); got != ReasonBudgetExceeded {
		t.Fatalf("oversized chain without roots: %q", got)
	}
}

// Nothing is resolved before the link fields show a continuous chain from a
// trusted root (D30).
func TestChainPrefilterRunsBeforeKeyResolution(t *testing.T) {
	root := newTestSigner(t, "did:web:root.example")
	leaf := didKeySigner(t)
	cred := grantChain(t, root, leaf, nil)
	calls := 0
	resolver := func(did string) (ed25519.PublicKey, error) {
		calls++
		return root.PublicKeyEd25519(), nil
	}
	now := formatISO8601(time.Now())
	got, _ := verifyDelegationChainCfg(cred, chainConfig{now: time.Now(), skew: 30, rootDIDs: []string{"did:web:other.example"}, keyResolver: resolver})
	if got != reasonUntrustedPrincipal || calls != 0 {
		t.Fatalf("untrusted root: %q after %d resolver calls", got, calls)
	}
	broken := deepCopy(t, cred)
	chain := broken["credentialSubject"].(map[string]any)["delegationChain"].([]any)
	second := deepCopy(t, chain[0].(map[string]any))
	second["issuer"] = "did:web:somewhere-else.example"
	broken["credentialSubject"].(map[string]any)["delegationChain"] = append(chain, second)
	got, _ = verifyDelegationChainCfg(broken, chainConfig{now: time.Now(), skew: 30, rootDIDs: []string{root.DID()}, keyResolver: resolver})
	if got != reasonSubjectIssuer || calls != 0 {
		t.Fatalf("discontinuous chain: %q after %d resolver calls", got, calls)
	}
	if got := VerifyDelegationChain(cred, now, 30, map[string]ed25519.PublicKey{root.DID(): root.PublicKeyEd25519()}, []string{root.DID()}); got != "" {
		t.Fatalf("valid chain: %q", got)
	}
}

// A key supplied for a did:key issuer must be the key the DID encodes, and an
// unusable supplied key is not replaced by another source (D31).
func TestChainKeysForDidKeyIssuers(t *testing.T) {
	root := didKeySigner(t)
	leaf := didKeySigner(t)
	other := didKeySigner(t)
	cred := grantChain(t, root, leaf, nil)
	now := formatISO8601(time.Now())
	wrong := map[string]ed25519.PublicKey{root.DID(): other.PublicKeyEd25519()}
	if got := VerifyDelegationChain(cred, now, 30, wrong, []string{root.DID()}); got != reasonKeyUnresolved {
		t.Fatalf("another key for a did:key: %q", got)
	}
	unusable := map[string]ed25519.PublicKey{root.DID(): make([]byte, 31)}
	if got := VerifyDelegationChain(cred, now, 30, unusable, []string{root.DID()}); got != reasonKeyUnresolved {
		t.Fatalf("unusable pinned key: %q", got)
	}
	right := map[string]ed25519.PublicKey{root.DID(): root.PublicKeyEd25519()}
	if got := VerifyDelegationChain(cred, now, 30, right, []string{root.DID()}); got != "" {
		t.Fatalf("the DID's own key: %q", got)
	}
}

// A grant's ML-DSA-44 member is checked whenever its key is known, the leaf's
// ML key does not stand in for a grant's, and the earlier composite grant is
// accepted when the ML key is known (D32, D33, D21).
func TestGrantPostQuantumMembers(t *testing.T) {
	root := hybridSigner(t)
	leaf := hybridSigner(t)
	pqGrant, _ := root.SignPostQuantum(SignOptions{Intent: map[string]any{
		"action": "read", "target": "t", "resource": "https://x/a", "delegatee": leaf.DID(),
	}, ValidSeconds: 600})
	pqGrant["proof"].([]any)[1].(map[string]any)["proofValue"] = "u" + string(make([]byte, 0)) + "AAAA"
	cred, err := leaf.Sign(SignOptions{Intent: map[string]any{
		"action": "read", "target": "t", "resource": "https://x/a",
	}, ParentCredential: pqGrant})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	known := func(did string) (*mldsa44.PublicKey, error) {
		if did == root.DID() {
			return root.PublicKeyMLDSA44(), nil
		}
		return nil, errors.New("unknown")
	}
	cfg := chainConfig{now: now, skew: 30, rootDIDs: []string{root.DID()}}
	if got, _ := verifyDelegationChainCfg(cred, cfg); got != reasonSignatureInvalid {
		t.Fatalf("broken ML member, no ML key known: %q", got)
	}
	cfg.mldsaResolver = known
	if got, _ := verifyDelegationChainCfg(cred, cfg); got != reasonSignatureInvalid {
		t.Fatalf("broken ML member with its key known: %q", got)
	}
	// The leaf's ML-DSA key never checks a grant.
	if ok, _, _ := VerifyWith(cred, WithTrustedRoot(root.DID()), WithMLDSA44PublicKey(root.PublicKeyMLDSA44()), WithoutReplayStore()); ok {
		t.Fatal("a classical leaf passed with a post-quantum requirement")
	}

	// The earlier composite proof on a grant.
	grant, _ := root.Sign(SignOptions{Intent: map[string]any{
		"action": "read", "target": "t", "resource": "https://x/a", "delegatee": leaf.DID(),
	}, ValidSeconds: 600})
	// The grant's composite proof carries two valid signatures.
	grant["proof"] = buildCompositeProofForTest(t, grant, root.ed25519Private, root.mldsa44Private, root.VerificationMethodID())
	cred = underUncheckedGrant(t, leaf, map[string]any{
		"action": "read", "target": "t", "resource": "https://x/a",
	}, grant)
	cfg = chainConfig{now: now, skew: 30, rootDIDs: []string{root.DID()}}
	if got, _ := verifyDelegationChainCfg(cred, cfg); got != reasonSignatureInvalid {
		t.Fatalf("composite grant without the ML key: %q", got)
	}
	// Release 4.0 refuses the earlier composite proof everywhere, even with
	// the ML-DSA-44 key known.
	cfg.mldsaResolver = known
	if got, _ := verifyDelegationChainCfg(cred, cfg); got != reasonSignatureInvalid {
		t.Fatalf("composite grant with the ML key: %q", got)
	}
}

func TestStatusCheckRound2Rules(t *testing.T) {
	s := didKeySigner(t)
	other := didKeySigner(t)
	lst, _ := NewStatusList("https://issuer.example/status/2", StatusPurposeRevocation, 0)
	idx, _ := lst.AllocateIndex()
	entry, _ := BuildStatusListEntry(BuildStatusListEntryOptions{StatusListCredential: lst.StatusListID(), StatusListIndex: idx})
	cred, _ := s.Sign(SignOptions{Intent: validIntent(), CredentialStatus: entry})
	listCred, _ := BuildStatusListCredential(BuildStatusListCredentialOptions{IssuerDID: s.DID(), StatusList: lst})
	signed, _ := s.AttachProof(listCred)
	published := deepCopy(t, signed)
	now := formatISO8601(time.Now())
	check := func(c, l map[string]any, key ed25519.PublicKey) StatusCheckResult {
		return CheckCredentialStatus(c, StatusCheckOptions{
			Fetch:     func(string) (map[string]any, error) { return l, nil },
			IssuerKey: key, Now: now, ClockSkewSeconds: 30,
		})
	}
	if got := check(cred, published, nil); !got.OK {
		t.Fatalf("baseline: %+v", got)
	}
	// A key supplied for a did:key issuer must be the DID's key.
	if got := check(cred, published, other.PublicKeyEd25519()); got.OK {
		t.Fatal("another key was used for a did:key issuer")
	}
	// statusSize other than 1.
	sized := deepCopy(t, cred)
	sized["credentialStatus"].(map[string]any)["statusSize"] = 2.0
	if got := check(sized, published, nil); got.OK {
		t.Fatal("statusSize 2 accepted")
	}
	sized["credentialStatus"].(map[string]any)["statusSize"] = 1.0
	if got := check(sized, published, nil); !got.OK {
		t.Fatalf("statusSize 1: %+v", got)
	}
	// Null bounds, and the list proof's own times.
	for name, edit := range map[string]func(l, p map[string]any){
		"validUntil null":   func(l, _ map[string]any) { l["validUntil"] = nil },
		"validFrom null":    func(l, _ map[string]any) { l["validFrom"] = nil },
		"proof expired":     func(_, p map[string]any) { p["expires"] = "2020-01-01T00:00:00Z" },
		"proof created bad": func(_, p map[string]any) { p["created"] = "soon" },
	} {
		l := resign(t, s, listCred, edit)
		if got := check(cred, l, nil); got.OK || got.Reason != StatusCheckUnavailable {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestNullEscrowReceiptIsInvalid(t *testing.T) {
	cred, pub := sealedAction(t, "2026-08-02T10:00:10Z", "", "2026-08-02T10:00:20Z", TierHigh)
	jblock := cred["credentialSubject"].(map[string]any)["justification"].(map[string]any)
	jblock["escrowReceipt"] = nil
	priv, _ := testKey(t)
	delete(cred, "proof")
	if err := attachProof(cred, priv, testAgentDID+"#key-1", "2026-08-02T10:00:20Z"); err != nil {
		t.Fatal(err)
	}
	_, escrowPub := testEscrowKey()
	if r, _ := CheckReasonedActionAt(cred, pub, escrowPub, false, "2026-08-02T10:00:20Z", 30); r != ReasonEscrowInvalid {
		t.Fatalf("check: %q", r)
	}
	if r := freshness(t, cred, TierHigh, testPulse, "2026-08-02T10:00:20Z"); r != ReasonEscrowInvalid {
		t.Fatalf("freshness: %q", r)
	}
}
