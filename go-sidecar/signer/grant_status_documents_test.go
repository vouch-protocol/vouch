package signer

import (
	"crypto/ed25519"
	"strings"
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
	grant, err := root.signer.SignPostQuantum(SignOptions{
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

// A pinned grant issuer's DID document is read even with no status to
// decide, so the post-quantum key it publishes is required on the grant.
func TestAPinnedGrantIssuerHasItsDocumentRead(t *testing.T) {
	root := newWebvhIssuer(t, true)
	holder := didKeySigner(t)
	grant, err := root.signer.SignPostQuantum(SignOptions{Intent: grantTo(holder.DID(), nil), ValidSeconds: 3600})
	if err != nil {
		t.Fatal(err)
	}
	cred := mustSign(t, holder, SignOptions{Intent: readIntent(nil), ParentCredential: grant, ValidSeconds: 300})
	pinned := map[string]ed25519.PublicKey{root.signer.DID(): root.signer.PublicKeyEd25519()}
	ok, _, reason, err := VerifyWithReason(cred, WithTrustedRootKeys(pinned), WithDIDLogFetcher(root.fetch), WithoutReplayStore())
	if !ok || err != nil {
		t.Fatalf("verify = %v (%q), %v", ok, reason, err)
	}
	if *root.calls == 0 {
		t.Fatal("the pinned grant issuer's DID document was never read")
	}
}

// A grant from a pinned issuer whose DID document publishes an ML-DSA-44 key
// must carry a good ML-DSA-44 proof: an Ed25519-only grant, or one whose
// ML-DSA-44 proof was altered, is refused.
func TestAPinnedGrantIssuerMustCarryItsPublishedPostQuantumProof(t *testing.T) {
	root := newWebvhIssuer(t, true)
	holder := didKeySigner(t)
	edOnly, err := root.signer.Sign(SignOptions{Intent: grantTo(holder.DID(), nil), ValidSeconds: 3600})
	if err != nil {
		t.Fatal(err)
	}
	hybrid, err := root.signer.SignPostQuantum(SignOptions{Intent: grantTo(holder.DID(), nil), ValidSeconds: 3600})
	if err != nil {
		t.Fatal(err)
	}
	tampered := tamperPostQuantumProof(t, hybrid)
	pinned := map[string]ed25519.PublicKey{root.signer.DID(): root.signer.PublicKeyEd25519()}
	for name, grant := range map[string]map[string]any{"Ed25519 only": edOnly, "altered ML-DSA-44 proof": tampered} {
		cred := mustSign(t, holder, SignOptions{Intent: readIntent(nil), ParentCredential: grant, ValidSeconds: 300})
		ok, _, reason, err := VerifyWithReason(cred, WithTrustedRootKeys(pinned), WithDIDLogFetcher(root.fetch), WithoutReplayStore())
		if ok {
			t.Errorf("%s: accepted (%q, %v)", name, reason, err)
		}
	}
}

// A credential whose issuer's Ed25519 key is pinned with WithPublicKey is
// still held to the post-quantum key the issuer's DID document publishes.
func TestAPinnedIssuerMustCarryItsPublishedPostQuantumProof(t *testing.T) {
	issuer := newWebvhIssuer(t, true)
	edOnly, err := issuer.signer.Sign(SignOptions{Intent: readIntent(nil), ValidSeconds: 300})
	if err != nil {
		t.Fatal(err)
	}
	hybrid, err := issuer.signer.SignPostQuantum(SignOptions{Intent: readIntent(nil), ValidSeconds: 300})
	if err != nil {
		t.Fatal(err)
	}
	verify := func(cred map[string]any) (bool, string) {
		ok, _, reason, err := VerifyWithReason(cred,
			WithPublicKey(issuer.signer.PublicKeyEd25519()),
			WithDIDLogFetcher(issuer.fetch),
			WithoutReplayStore())
		if err != nil {
			reason += " (" + err.Error() + ")"
		}
		return ok, reason
	}
	if ok, reason := verify(hybrid); !ok {
		t.Fatalf("hybrid credential refused: %q", reason)
	}
	if *issuer.calls == 0 {
		t.Fatal("the pinned issuer's DID document was never read")
	}
	if ok, _ := verify(edOnly); ok {
		t.Fatal("an Ed25519-only credential was accepted though the issuer publishes an ML-DSA-44 key")
	}
	if ok, _ := verify(tamperPostQuantumProof(t, hybrid)); ok {
		t.Fatal("an altered ML-DSA-44 proof was accepted")
	}
}

// tamperPostQuantumProof returns a copy of cred whose ML-DSA-44 proof value
// is altered (its signature no longer verifies).
func tamperPostQuantumProof(t *testing.T, cred map[string]any) map[string]any {
	t.Helper()
	out := deepCopy(t, cred)
	proofs, _ := out["proof"].([]any)
	changed := false
	for _, p := range proofs {
		proof, _ := p.(map[string]any)
		suite, _ := proof["cryptosuite"].(string)
		if strings.HasPrefix(suite, "mldsa44") {
			value, _ := proof["proofValue"].(string)
			last := value[len(value)-2]
			swap := byte('2')
			if last == swap {
				swap = '3'
			}
			proof["proofValue"] = value[:len(value)-2] + string(swap) + value[len(value)-1:]
			changed = true
		}
	}
	if !changed {
		t.Fatal("no ML-DSA-44 proof to alter")
	}
	return out
}

// A grant issuer whose Ed25519 key alone is pinned has its lists checked
// with the post-quantum key its DID document publishes.
func TestAPinnedGrantIssuerListIsCheckedWithItsPublishedKey(t *testing.T) {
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
