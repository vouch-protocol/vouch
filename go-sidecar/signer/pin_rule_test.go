package signer

import (
	"crypto/ed25519"
	"errors"
	"testing"
	"time"
)

// A did:key carries its own key, so anyone can make one: with no key source
// it is accepted only when the caller pinned or listed it.
func TestAFreshDidKeyNeedsAPinOrAListing(t *testing.T) {
	s := didKeySigner(t)
	other := didKeySigner(t)
	fresh := func() map[string]any {
		cred, err := s.Sign(SignOptions{Intent: validIntent()})
		if err != nil {
			t.Fatal(err)
		}
		return cred
	}
	ok, _, reason, err := VerifyWithReason(fresh(), WithoutReplayStore())
	if ok || err != nil || reason != ReasonUnpinnedDidKey {
		t.Fatalf("unpinned: ok=%v reason=%q err=%v", ok, reason, err)
	}
	if ok, _, _ := Verify(fresh(), nil, 30); ok {
		t.Fatal("Verify with no key accepted an unpinned did:key")
	}
	if ok, _, _ := VerifyCredential(fresh(), nil, formatISO8601(time.Now()), 30); ok {
		t.Fatal("VerifyCredential with no key accepted an unpinned did:key")
	}
	pins := map[string][]VerifyOption{
		"its key":        {WithPublicKey(s.PublicKeyEd25519())},
		"a resolver":     {WithKeyResolver(func(did string) (ed25519.PublicKey, error) { return s.PublicKeyEd25519(), nil })},
		"root keys":      {WithTrustedRootKeys(map[string]ed25519.PublicKey{s.DID(): s.PublicKeyEd25519()})},
		"a trusted root": {WithTrustedRoots(s.DID())},
		"the old Verify": nil,
	}
	for name, opts := range pins {
		if opts == nil {
			if ok, _, err := Verify(fresh(), s.PublicKeyEd25519(), 30); !ok || err != nil {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if ok, _, reason, err := VerifyWithReason(fresh(), append(opts, WithoutReplayStore())...); !ok || err != nil {
			t.Errorf("%s: refused %q %v", name, reason, err)
		}
	}
	// A resolver that answers for no one, or another root, pins nothing.
	nobody := WithKeyResolver(func(string) (ed25519.PublicKey, error) { return nil, errors.New("unknown") })
	if ok, _, _, _ := VerifyWithReason(fresh(), nobody, WithoutReplayStore()); ok {
		t.Fatal("a resolver that named no one pinned the issuer")
	}
	if ok, _, _, _ := VerifyWithReason(fresh(), WithTrustedRoots(other.DID()), WithoutReplayStore()); ok {
		t.Fatal("another root listed the issuer")
	}
	// A tampered credential still gets its own reason first.
	bad := fresh()
	bad["credentialSubject"].(map[string]any)["intent"].(map[string]any)["resource"] = "https://evil.example.com"
	if _, _, reason, _ := VerifyWithReason(bad, WithoutReplayStore()); reason == ReasonUnpinnedDidKey || reason == "" {
		t.Fatalf("tampered: %q", reason)
	}
	// The words match the Python and TypeScript SDKs.
	if ReasonUnpinnedDidKey != "the issuer is a did:key that was not pinned or listed: pass its key, or list its DID in the trusted roots" {
		t.Fatal("reason text changed")
	}
}
