package signer

import (
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
)

// resignWith signs an edited credential again with one eddsa-jcs-2022 proof.
func resignWith(t *testing.T, cred map[string]any, seed []byte, vm string) map[string]any {
	t.Helper()
	delete(cred, "proof")
	proof, err := BuildDataIntegrityProof(cred, BuildProofOptions{
		PrivateKey: ed25519.NewKeyFromSeed(seed), VerificationMethod: vm,
	})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(proof)
	var pm map[string]any
	_ = json.Unmarshal(b, &pm)
	cred["proof"] = pm
	return cred
}

// A credential that names a parent grant by digest, with no chain, from a
// did:key nobody pinned, is refused even with trusted roots named.
func TestAParentGrantDigestFromAStrangerIsRefusedWithRootsNamed(t *testing.T) {
	root := didKeySigner(t)
	id, err := GenerateIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	stranger, err := New(Config{DID: id.DID, Ed25519Seed: id.Seed, DefaultExpirySeconds: 300, MLDSAPrivateKey: testMLDSAKey(t)})
	if err != nil {
		t.Fatal(err)
	}
	cred, err := stranger.Sign(SignOptions{Intent: validIntent()})
	if err != nil {
		t.Fatal(err)
	}
	cred["credentialSubject"].(map[string]any)["parentGrantDigest"] = "sha256:" + strings.Repeat("0", 64)
	forged := resignWith(t, cred, id.Seed, stranger.VerificationMethodID())
	for name, opts := range map[string][]VerifyOption{
		"no roots":              {WithoutReplayStore()},
		"roots":                 {WithoutReplayStore(), WithTrustedRoot(root.DID())},
		"roots, chain rule off": {WithoutReplayStore(), WithTrustedRoot(root.DID()), WithChainOutsideRoots()},
	} {
		if ok, _, reason, _ := VerifyWithReason(forged, opts...); ok {
			t.Errorf("%s: a forged sub-grant was accepted (%q)", name, reason)
		}
	}
}

// The core reads the credential text as it was received: a member named
// twice, or a number Go would round, does not verify.
func TestTheCoreDecidesOnTheReceivedText(t *testing.T) {
	s := didKeySigner(t)
	intent := validIntent()
	intent["amount"] = int64(9007199254740992)
	intent["resource"] = "https://api.example.com/\uFFFD"
	cred, err := s.Sign(SignOptions{Intent: intent})
	if err != nil {
		t.Fatal(err)
	}
	text, _ := json.Marshal(cred)
	accept := func(raw []byte) bool {
		var decoded map[string]any
		if err := json.Unmarshal(raw, &decoded); err != nil {
			return false
		}
		ok, _, _, _ := VerifyWithReason(decoded, WithCredentialText(raw), WithoutReplayStore(), WithTrustedRoot(s.DID()))
		return ok
	}
	if !accept(text) {
		t.Fatal("the signed text did not verify")
	}
	rounded := []byte(strings.Replace(string(text), "9007199254740992", "9007199254740993", 1))
	if accept(rounded) {
		t.Fatal("a number that differs from the signed one verified")
	}
	doubled := []byte(strings.Replace(string(text), `"credentialSubject":{`, `"credentialSubject":{"id":"x",`, 1))
	if string(doubled) != string(text) && accept(doubled) {
		t.Fatal("a member named twice verified")
	}
	// The signed U+FFFD written as a raw 0xFF byte: Go's reader would turn
	// it back into U+FFFD.
	bad := []byte(strings.Replace(string(text), "\uFFFD", "\xff", 1))
	if string(bad) == string(text) {
		t.Fatal("the test text holds no U+FFFD")
	}
	if accept(bad) {
		t.Fatal("text that is not UTF-8 verified")
	}
}

// A guard tier that checks authority state needs an authority source, which
// the Go guard does not have: the guard is refused, as in Python.
func TestAGuardTierThatChecksAuthorityStateIsRefused(t *testing.T) {
	base := GuardPolicy{
		Issuers: []string{"did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"},
		Rules: func(string, string, string, string) (bool, string, string, string) {
			return true, "", "r", "critical"
		},
	}
	for _, a := range []GuardAuthority{{EnforceEpoch: true}, {RequireLiveCosign: true}} {
		p := base
		auth := a
		p.Tiers = map[string]GuardTier{"critical": {TrustThreshold: 0.9, Authority: &auth}}
		if _, err := NewGuard(p); err == nil || !strings.Contains(err.Error(), "checks authority state") {
			t.Fatalf("authority %+v: %v", a, err)
		}
	}
	p := base
	p.Tiers = map[string]GuardTier{"critical": {TrustThreshold: 0.9, Authority: &GuardAuthority{}}}
	if _, err := NewGuard(p); err != nil {
		t.Fatalf("authority written with nothing on: %v", err)
	}
}

// An unknown tier name reads as critical, the strictest.
func TestAnUnknownTierIsCritical(t *testing.T) {
	p := GuardPolicy{Tiers: map[string]GuardTier{
		"routine":  {TrustThreshold: 0.1},
		"critical": {RequireSession: ptrTrue(), TrustThreshold: 0.95, StatusMaxAge: Seconds(60)},
	}}
	got, name := p.tierSettings("no-such-tier")
	if name != "critical" || (got.RequireSession == nil || !*got.RequireSession) || got.TrustThreshold != 0.95 || *got.StatusMaxAge != 60 {
		t.Fatalf("unknown tier read as %q %+v", name, got)
	}
	got, _ = GuardPolicy{}.tierSettings("sensitive")
	if *got.StatusMaxAge != 86400 || got.TrustThreshold != 0.75 {
		t.Fatalf("default sensitive tier %+v", got)
	}
}
