package signer

import (
	"fmt"
	"strings"
	"testing"
)

// A did:key signer names its key with the key value as the fragment; a
// did:web signer keeps #key-1.
func TestSignerVerificationMethod(t *testing.T) {
	mb := "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
	if got := SignerVerificationMethod("did:key:" + mb); got != "did:key:"+mb+"#"+mb {
		t.Fatalf("did:key: %s", got)
	}
	if got := SignerVerificationMethod("did:web:agent.example.com"); got != "did:web:agent.example.com#key-1" {
		t.Fatalf("did:web: %s", got)
	}
}

// An Ed25519 proof by a did:key issuer names exactly #<mb> or #key-1.
func TestProofNamesIssuer(t *testing.T) {
	mb := "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
	other := "z6MkmtWtY63GQVBrpMyRJWEzsnxfsGkemu6CtMDwGTv4RYj2"
	did := "did:key:" + mb
	ed := func(vm string) map[string]any {
		return map[string]any{"cryptosuite": CryptosuiteEddsaJcs2022, "verificationMethod": vm}
	}
	for vm, want := range map[string]bool{
		did + "#" + mb:                    true,
		did + "#key-1":                    true,
		did + "#" + other:                 false,
		did + "#primary":                  false,
		did:                               false,
		"did:key:" + other + "#" + other:  false,
		"did:web:agent.example.com#key-1": false,
	} {
		if got := ProofNamesIssuer(ed(vm), did); got != want {
			t.Errorf("%s: %v, want %v", vm, got, want)
		}
	}
	pq := map[string]any{"cryptosuite": "mldsa44-jcs-2024", "verificationMethod": did + "#key-2"}
	if !ProofNamesIssuer(pq, did) {
		t.Error("the post-quantum #key-2 slot of a did:key must stay bound")
	}
}

// Text that is not valid UTF-8 names no issuer.
func TestProofNamesIssuerRefusesBadText(t *testing.T) {
	did := "did:web:agent.example"
	if ProofNamesIssuer(map[string]any{"verificationMethod": did + "#key-1\xff"}, did) {
		t.Error("a method that is not valid UTF-8 must name no issuer")
	}
	if ProofNamesIssuer(map[string]any{"verificationMethod": did + "#key-1"}, did+"\xff") {
		t.Error("an issuer that is not valid UTF-8 must name no issuer")
	}
}

// A did:key signer's credential names the key value, carries the document's
// @context in its proof, and verifies; the earlier name verifies too.
func TestDidKeyCredentialNameAndContext(t *testing.T) {
	s := didKeySigner(t)
	cred, err := s.Sign(SignOptions{Intent: validIntent()})
	if err != nil {
		t.Fatal(err)
	}
	proof := cred["proof"].(map[string]any)
	mb := strings.TrimPrefix(s.DID(), "did:key:")
	if proof["verificationMethod"] != s.DID()+"#"+mb {
		t.Fatalf("verificationMethod %v", proof["verificationMethod"])
	}
	if fmt.Sprint(proof["@context"]) != fmt.Sprint(cred["@context"]) {
		t.Fatalf("proof @context %v", proof["@context"])
	}
	if ok, _, err := verifyAnyDidKey(cred, nil, 30); !ok {
		t.Fatalf("refused: %v", err)
	}
	earlier := resign(t, s, cred, func(_, p map[string]any) {
		p["verificationMethod"] = s.DID() + "#key-1"
		delete(p, "@context")
	})
	if ok, _, err := verifyAnyDidKey(earlier, nil, 30); !ok {
		t.Fatalf("the earlier form refused: %v", err)
	}
}
