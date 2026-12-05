package signer

import (
	"crypto/ed25519"
	"errors"
	"testing"
	"time"
)

// The replay store checks and marks at the verification time (WithNow).
func TestReplayStoreUsesTheVerificationTime(t *testing.T) {
	s := didKeySigner(t)
	from := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	cred, _ := s.Sign(SignOptions{Intent: validIntent(), ValidFrom: from, ValidSeconds: 300})
	store := NewMemoryReplayStore(10)
	at := func(iso string) (bool, error) {
		ok, _, err := VerifyWith(cred, WithoutPinnedDidKey(), WithNow(iso), WithReplayStore(store))
		return ok, err
	}
	if ok, err := at("2026-06-01T00:02:00Z"); !ok || err != nil {
		t.Fatalf("first, at a fixed past time: %v %v", ok, err)
	}
	// Months later in real time, but judged at the fixed time: still live.
	if ok, err := at("2026-06-01T00:04:59Z"); ok || !errors.Is(err, ErrCredentialAlreadyUsed) {
		t.Fatalf("second within the window: ok=%v err=%v", ok, err)
	}
	if ok, err := at("2026-06-01T00:05:29.999999999Z"); ok || !errors.Is(err, ErrCredentialAlreadyUsed) {
		t.Fatalf("second a nanosecond before validUntil + skew: ok=%v err=%v", ok, err)
	}
	if ok, _ := at("2026-06-01T00:05:31Z"); ok {
		t.Fatal("verified after the window")
	}
}

func TestReplayOptionsEdgeCases(t *testing.T) {
	s := didKeySigner(t)
	cred, _ := s.Sign(SignOptions{Intent: validIntent()})
	for _, d := range []time.Duration{0, -time.Second} {
		if ok, _, err := VerifyWith(cred, WithoutPinnedDidKey(), WithMaxReplayWindow(d)); ok || !errors.Is(err, ErrReplayWindow) {
			t.Errorf("window %v: ok=%v err=%v", d, ok, err)
		}
	}
	// WithReplayStore(nil) and a typed nil mean the default store, never off.
	if ok, _, err := VerifyWith(cred, WithoutPinnedDidKey(), WithReplayStore(nil)); !ok || err != nil {
		t.Fatalf("nil store, first: %v %v", ok, err)
	}
	var typedNil *MemoryReplayStore
	if ok, _, err := VerifyWith(cred, WithoutPinnedDidKey(), WithReplayStore(typedNil)); ok || !errors.Is(err, ErrCredentialAlreadyUsed) {
		t.Fatalf("typed nil store, second: ok=%v err=%v", ok, err)
	}
	if _, err := typedNil.CheckAndMark("k", time.Now()); err == nil {
		t.Fatal("a nil store answered")
	}
	if ok, _, err := VerifyWith(cred, WithoutPinnedDidKey(), WithReplayStore(nil), WithoutReplayStore()); !ok || err != nil {
		t.Fatalf("turned off: %v %v", ok, err)
	}
}

// WithKeyResolver resolves the credential's own issuer when no key is given;
// for a did:key issuer its answer must be the DID's key.
func TestKeyResolverIsUsedForTheLeafIssuer(t *testing.T) {
	web := newTestSigner(t, "did:web:agent.example.com")
	cred, _ := web.Sign(SignOptions{Intent: validIntent()})
	resolver := func(did string) (ed25519.PublicKey, error) {
		if did == web.DID() {
			return web.PublicKeyEd25519(), nil
		}
		return nil, errors.New("unknown")
	}
	if ok, _, err := VerifyWith(cred, WithoutPinnedDidKey(), WithKeyResolver(resolver), WithoutReplayStore()); !ok || err != nil {
		t.Fatalf("did:web leaf through the resolver: %v %v", ok, err)
	}
	if ok, _, err := VerifyWith(cred, WithoutPinnedDidKey(), WithoutReplayStore()); ok || !errors.Is(err, ErrNoVerificationKey) {
		t.Fatalf("no key source: ok=%v err=%v", ok, err)
	}
	dk := didKeySigner(t)
	dkCred, _ := dk.Sign(SignOptions{Intent: validIntent()})
	other := didKeySigner(t)
	wrong := func(string) (ed25519.PublicKey, error) { return other.PublicKeyEd25519(), nil }
	if ok, _, _ := VerifyWith(dkCred, WithoutPinnedDidKey(), WithKeyResolver(wrong), WithoutReplayStore()); ok {
		t.Fatal("a resolver key that is not the did:key's own verified")
	}
	right := func(string) (ed25519.PublicKey, error) { return dk.PublicKeyEd25519(), nil }
	if ok, _, err := VerifyWith(dkCred, WithoutPinnedDidKey(), WithKeyResolver(right), WithoutReplayStore()); !ok || err != nil {
		t.Fatalf("the did:key's own key from the resolver: %v %v", ok, err)
	}
}

func TestVerifyDelegationChainNormalizesRootsAndChecksTheLastLinkFirst(t *testing.T) {
	root := newTestSigner(t, "did:web:yourcompany.com")
	leaf := didKeySigner(t)
	cred := grantChain(t, root, leaf, nil)
	now := formatISO8601(time.Now())
	keys := map[string]ed25519.PublicKey{"yourcompany.com": root.PublicKeyEd25519()}
	if got := VerifyDelegationChain(cred, now, 30, keys, []string{"yourcompany.com"}); got != "" {
		t.Fatalf("bare-domain roots: %q", got)
	}
	if got := VerifyDelegationChain(cred, now, 30, keys, []string{"yourcompany.com", "0x7f.1"}); got != reasonUntrustedPrincipal {
		t.Fatalf("a bad root: %q", got)
	}
	// A chain presented under someone else's credential: the last link names
	// another subject. Refused from the link fields, before any key lookup.
	stolen := deepCopy(t, cred)
	stolen["issuer"] = "did:key:z6MkSomeoneElse"
	calls := 0
	resolver := func(string) (ed25519.PublicKey, error) { calls++; return nil, errors.New("x") }
	got, _ := verifyDelegationChainCfg(stolen, chainConfig{now: time.Now(), skew: 30, rootDIDs: []string{root.DID()}, keyResolver: resolver})
	if got != reasonSubjectIssuer || calls != 0 {
		t.Fatalf("stolen chain: %q after %d lookups", got, calls)
	}
	// parentProofValue that is not a string is malformed, not tampered.
	odd := deepCopy(t, cred)
	odd["credentialSubject"].(map[string]any)["delegationChain"].([]any)[0].(map[string]any)["parentProofValue"] = 5.0
	if got := VerifyDelegationChain(odd, now, 30, keys, []string{"yourcompany.com"}); got != reasonMalformedDelegation {
		t.Fatalf("numeric parentProofValue: %q", got)
	}
}

func TestFleetLeafIsSingleUse(t *testing.T) {
	root, device, rootDID, deviceDID := rootAndDeviceSigners(t)
	grant, action := signedChain(t, root, device, deviceDID)
	store := NewMemoryReplayStore(10)
	opts := VerifyDelegatedChainOptions{
		TrustedRoots: map[string][]byte{rootDID: root.PublicKeyEd25519()},
		ReplayStore:  store,
	}
	if r := VerifyDelegatedChain([]map[string]any{grant, action}, opts); !r.OK {
		t.Fatalf("first: %s", r.Reason)
	}
	if store.Len() != 1 {
		t.Fatalf("%d entries; only the leaf is marked", store.Len())
	}
	if r := VerifyDelegatedChain([]map[string]any{grant, action}, opts); r.OK || r.Reason != ErrCredentialAlreadyUsed.Error() {
		t.Fatalf("second: %+v", r)
	}
	opts.WithoutReplay = true
	if r := VerifyDelegatedChain([]map[string]any{grant, action}, opts); !r.OK {
		t.Fatalf("turned off: %s", r.Reason)
	}
	// A fresh action under the same grant still verifies.
	next, _ := device.Sign(SignOptions{Action: "charge", Target: "api.bank", Resource: "https://api.bank/invoices/43", ParentCredential: grant})
	opts.WithoutReplay = false
	if r := VerifyDelegatedChain([]map[string]any{grant, next}, opts); !r.OK {
		t.Fatalf("a new action under the same grant: %s", r.Reason)
	}
}
