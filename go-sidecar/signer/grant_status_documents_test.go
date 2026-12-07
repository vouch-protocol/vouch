package signer

import (
	"crypto/ed25519"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
)

// grantStatusCase is a did:key holder's credential under one grant from a
// did:webvh root whose DID document publishes an ML-DSA-44 key. The grant
// carries a status entry; list is the status list its issuer publishes.
func grantStatusCase(t *testing.T, hybridList bool) (cred map[string]any, root *webvhIssuer, list map[string]any) {
	t.Helper()
	root = newWebvhIssuer(t, true)
	holder := didKeySigner(t)
	const url = "https://status.example/grants/1"
	sl, err := NewStatusList(url, "revocation", 0)
	if err != nil {
		t.Fatal(err)
	}
	index, err := sl.AllocateIndex()
	if err != nil {
		t.Fatal(err)
	}
	entry, err := BuildStatusListEntry(BuildStatusListEntryOptions{StatusListCredential: url, StatusListIndex: index})
	if err != nil {
		t.Fatal(err)
	}
	doc, err := BuildStatusListCredential(BuildStatusListCredentialOptions{IssuerDID: root.signer.DID(), StatusList: sl})
	if err != nil {
		t.Fatal(err)
	}
	if hybridList {
		list, err = root.signer.AttachHybridProof(doc)
	} else {
		list, err = root.signer.AttachProof(doc)
	}
	if err != nil {
		t.Fatal(err)
	}
	grant, err := root.signer.SignHybrid(SignOptions{
		Intent: grantTo(holder.DID(), nil), CredentialStatus: entry, ValidSeconds: 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	cred = mustSign(t, holder, SignOptions{Intent: readIntent(nil), ParentCredential: grant, ValidSeconds: 300})
	return cred, root, list
}

// A grant issuer whose Ed25519 key the caller pinned still has its DID
// document read before its grant's status is decided, so a post-quantum key
// the document publishes is required on the grant's status list.
func TestAPinnedGrantIssuerStillHasItsPublishedKeysRequiredOnItsLists(t *testing.T) {
	for _, tc := range []struct {
		name       string
		hybridList bool
		valid      bool
		pinML      bool
	}{
		{"an Ed25519-only list", false, false, false},
		{"an Ed25519-only list, ML-DSA-44 key pinned", false, false, true},
		{"a list with the ML-DSA-44 proof, ML-DSA-44 key pinned", true, true, true},
	} {
		cred, root, list := grantStatusCase(t, tc.hybridList)
		pinned := map[string]ed25519.PublicKey{root.signer.DID(): root.signer.PublicKeyEd25519()}
		var opts []VerifyOption
		if tc.pinML {
			opts = append(opts, WithMLDSA44KeyResolver(func(did string) (*mldsa44.PublicKey, error) {
				if did == root.signer.DID() {
					return root.signer.PublicKeyMLDSA44(), nil
				}
				return nil, nil
			}))
		}
		ok, _, reason, err := VerifyWithReason(cred, append(opts,
			WithTrustedRootKeys(pinned),
			WithDIDLogFetcher(root.fetch),
			WithStatusFetcher(func(string) (map[string]any, error) { return list, nil }),
			WithoutReplayStore(),
		)...)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if ok != tc.valid {
			t.Fatalf("%s: valid=%v (%q), want %v", tc.name, ok, reason, tc.valid)
		}
		if !tc.valid && reason != "delegation_status_unavailable" {
			t.Fatalf("%s: reason %q", tc.name, reason)
		}
		if *root.calls == 0 {
			t.Fatalf("%s: the pinned grant issuer's DID document was never read", tc.name)
		}
	}
}

// Without a status entry to decide, a pinned grant issuer's document is not
// fetched: the pinned key alone checks its grant.
func TestAPinnedGrantIssuerIsNotFetchedWithoutStatus(t *testing.T) {
	root := newWebvhIssuer(t, true)
	holder := didKeySigner(t)
	grant, err := root.signer.SignHybrid(SignOptions{Intent: grantTo(holder.DID(), nil), ValidSeconds: 3600})
	if err != nil {
		t.Fatal(err)
	}
	cred := mustSign(t, holder, SignOptions{Intent: readIntent(nil), ParentCredential: grant, ValidSeconds: 300})
	pinned := map[string]ed25519.PublicKey{root.signer.DID(): root.signer.PublicKeyEd25519()}
	ok, _, reason, err := VerifyWithReason(cred, WithTrustedRootKeys(pinned), WithDIDLogFetcher(root.fetch), WithoutReplayStore())
	if !ok || err != nil {
		t.Fatalf("verify = %v (%q), %v", ok, reason, err)
	}
	if *root.calls != 0 {
		t.Fatalf("fetched %d times", *root.calls)
	}
}

// A grant issuer whose Ed25519 key alone is pinned has its lists checked
// with the post-quantum key its DID document publishes.
func TestAPinnedGrantIssuerListIsCheckedWithItsPublishedKey(t *testing.T) {
	t.Skip("needs the core to read a pinned DID's published post-quantum keys for its status lists")
	cred, root, list := grantStatusCase(t, true)
	pinned := map[string]ed25519.PublicKey{root.signer.DID(): root.signer.PublicKeyEd25519()}
	ok, _, reason, err := VerifyWithReason(cred,
		WithTrustedRootKeys(pinned),
		WithDIDLogFetcher(root.fetch),
		WithStatusFetcher(func(string) (map[string]any, error) { return list, nil }),
		WithoutReplayStore(),
	)
	if !ok || err != nil {
		t.Fatalf("verify = %v (%q), %v", ok, reason, err)
	}
}
