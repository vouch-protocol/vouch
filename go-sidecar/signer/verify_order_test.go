package signer

import (
	"crypto/ed25519"
	"errors"
	"testing"
)

// A chained credential's delegation chain is checked from its trusted root
// down before the credential issuer's own key is looked up, as in the Python
// reference: each grant issuer's key is asked for only after the grant naming
// that issuer has verified.

// orderChain is a did:web leaf under one root grant. With forged set, the root
// grant no longer matches its signature.
func orderChain(t *testing.T, root, leaf *Signer, forged bool) map[string]any {
	t.Helper()
	grant := mustSign(t, root, SignOptions{Intent: grantTo(leaf.DID(), nil), ValidSeconds: 3600})
	if forged {
		grant = jsonRoundTrip(t, grant)
		grant["id"] = "urn:uuid:00000000-0000-4000-8000-0000000000ff"
	}
	return forge(t, leaf, chainLinksFor(t, []map[string]any{grant}))
}

// recordingResolver answers for the leaf and records every DID it is asked.
func recordingResolver(leaf *Signer, asked *[]string) KeyResolver {
	return func(did string) (ed25519.PublicKey, error) {
		*asked = append(*asked, did)
		if did == leaf.DID() {
			return leaf.PublicKeyEd25519(), nil
		}
		// Not known here (a did:key then uses its own key).
		return nil, nil
	}
}

func TestVerifyWithDoesNotAskForAnIssuerWhoseRootGrantFails(t *testing.T) {
	root := didKeySigner(t)
	leaf := newTestSigner(t, "did:web:agent.example")
	cred := orderChain(t, root, leaf, true)
	roots := []string{root.DID()}

	var asked []string
	ok, _, err := VerifyWith(cred, namedRoots(roots), WithKeyResolver(recordingResolver(leaf, &asked)), WithoutReplayStore())
	if ok || err != nil {
		t.Fatalf("verify = %v, %v; want false, nil", ok, err)
	}
	for _, did := range asked {
		if did == leaf.DID() {
			t.Fatalf("the issuer's key was asked for before its chain verified: %v", asked)
		}
	}
	if reason := VerifyDelegationChain(cred, nowISO(), 30, nil, roots); reason != reasonSignatureInvalid {
		t.Fatalf("chain reason = %q, want %q", reason, reasonSignatureInvalid)
	}

	// With no key source for the issuer at all, the chain still decides:
	// refused as invalid, never ErrNoVerificationKey.
	if ok, _, err := VerifyWith(cred, namedRoots(roots), WithoutReplayStore()); ok || err != nil {
		t.Fatalf("no issuer key: verify = %v, %v; want false, nil", ok, err)
	}
}

func TestVerifyWithAsksForTheIssuerAfterItsRootGrantVerifies(t *testing.T) {
	root := didKeySigner(t)
	leaf := newTestSigner(t, "did:web:agent.example")
	cred := orderChain(t, root, leaf, false)

	var asked []string
	ok, _, err := VerifyWith(cred, WithTrustedRoots(root.DID()), WithKeyResolver(recordingResolver(leaf, &asked)), WithoutReplayStore())
	if !ok || err != nil {
		t.Fatalf("verify = %v, %v; want true, nil", ok, err)
	}
	if len(asked) != 2 || asked[0] != root.DID() || asked[1] != leaf.DID() {
		t.Fatalf("keys asked for = %v, want the root, then the issuer", asked)
	}
	// A genuine chain with no key for the issuer is a caller error, as before.
	if _, _, err := VerifyWith(cred, WithTrustedRoots(root.DID()), WithoutReplayStore()); !errors.Is(err, ErrNoVerificationKey) {
		t.Fatalf("err = %v, want ErrNoVerificationKey", err)
	}
}

func TestVerifyWithBrokenChainAndBrokenIssuerProofIsDecidedByTheChain(t *testing.T) {
	var base map[string]any
	for _, c := range loadDelegationChainCases(t) {
		if c["name"] == "forged_grant_signature" {
			base = c
		}
	}
	if base == nil {
		t.Fatal("vector case forged_grant_signature not found")
	}
	now, _ := base["now"].(string)
	var roots []string
	for _, r := range base["trustedRoots"].([]any) {
		roots = append(roots, asString(r))
	}
	cred := jsonRoundTrip(t, base["credential"].(map[string]any))
	// The issuer's own proof no longer matches either.
	cred["id"] = "urn:uuid:00000000-0000-4000-8000-0000000000ff"
	issuer := issuerOf(cred)

	if reason := VerifyDelegationChain(cred, now, 30, nil, roots); reason != reasonSignatureInvalid {
		t.Fatalf("chain reason = %q, want %q", reason, reasonSignatureInvalid)
	}
	var asked []string
	resolver := func(did string) (ed25519.PublicKey, error) {
		asked = append(asked, did)
		return nil, errors.New("unknown DID")
	}
	ok, _, err := VerifyWith(cred, WithNow(now), namedRoots(roots), WithKeyResolver(resolver), WithoutReplayStore())
	if ok || err != nil {
		t.Fatalf("verify = %v, %v; want false, nil", ok, err)
	}
	for _, did := range asked {
		if did == issuer {
			t.Fatalf("the issuer's key was asked for before its chain verified: %v", asked)
		}
	}
}

// A chain whose first grant does not verify names a second grant issuer
// further down: that issuer is never handed to the resolver and its DID log
// is never fetched.
func TestVerifyWithLooksUpNothingBelowAGrantThatFails(t *testing.T) {
	root := didKeySigner(t)
	leaf := didKeySigner(t)
	for _, middleDID := range []string{
		"did:web:middle.example",
		"did:webvh:QmfGEUAcMpzo25kF2Rhn8L5FAXysfGnkzjwdKoNPi615XQ:middle.example",
	} {
		middle := newTestSigner(t, middleDID)
		grant0 := mustSign(t, root, SignOptions{Intent: grantTo(middle.DID(), nil), ValidSeconds: 3600})
		grant0 = jsonRoundTrip(t, grant0)
		grant0["id"] = "urn:uuid:00000000-0000-4000-8000-0000000000ff"
		digest, err := GrantDigest(grant0)
		if err != nil {
			t.Fatal(err)
		}
		grant1 := withSubject(t, middle, grantTo(leaf.DID(), nil), map[string]any{"parentGrantDigest": digest})
		cred := forge(t, leaf, chainLinksFor(t, []map[string]any{grant0, grant1}))

		var asked, fetched []string
		resolver := func(did string) (ed25519.PublicKey, error) {
			asked = append(asked, did)
			return nil, errors.New("unknown DID")
		}
		fetch := func(url string) ([]byte, error) {
			fetched = append(fetched, url)
			return nil, errors.New("no network in tests")
		}
		ok, _, err := VerifyWith(cred,
			WithTrustedRoots(root.DID()),
			WithKeyResolver(resolver),
			WithDIDLogFetcher(fetch),
			WithoutReplayStore())
		if ok || err != nil {
			t.Fatalf("%s: verify = %v, %v; want false, nil", middleDID, ok, err)
		}
		_, _, reason, _ := VerifyWithReason(cred, WithTrustedRoots(root.DID()), WithoutReplayStore())
		if reason != reasonSignatureInvalid {
			t.Fatalf("%s: reason = %q, want %q", middleDID, reason, reasonSignatureInvalid)
		}
		for _, did := range asked {
			if did == middle.DID() || did == leaf.DID() {
				t.Fatalf("%s: a DID below the failed grant was asked for: %v", middleDID, asked)
			}
		}
		if len(fetched) != 0 {
			t.Fatalf("%s: fetched %v below the failed grant", middleDID, fetched)
		}
	}
}
