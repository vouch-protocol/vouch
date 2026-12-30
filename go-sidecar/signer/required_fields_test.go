package signer

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
)

// requireFields checks the fields every credential the Go signer writes must
// carry: the Vouch context in @context, credentialSubject.id,
// intent.action, intent.target (a grant may leave it out) and proof.created
// on every proof.
func requireFields(t *testing.T, path string, cred map[string]any, grant bool) {
	t.Helper()
	// Read it back as JSON, as a verifier receives it.
	raw, err := json.Marshal(cred)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	contexts, _ := doc["@context"].([]any)
	found := false
	for _, c := range contexts {
		if c == VouchContextV1 {
			found = true
		}
	}
	if !found {
		t.Errorf("%s: @context %v has no %s", path, doc["@context"], VouchContextV1)
	}
	subject, _ := doc["credentialSubject"].(map[string]any)
	if id, _ := subject["id"].(string); id == "" {
		t.Errorf("%s: credentialSubject.id is %v", path, subject["id"])
	}
	intent, _ := subject["intent"].(map[string]any)
	if a, _ := intent["action"].(string); a == "" {
		t.Errorf("%s: intent.action is %v", path, intent["action"])
	}
	_, delegates := intent["delegatee"]
	if delegates != grant {
		t.Errorf("%s: intent.delegatee present=%v, want %v", path, delegates, grant)
	}
	if target, present := intent["target"]; !grant || present {
		if s, _ := target.(string); s == "" {
			t.Errorf("%s: intent.target is %v", path, target)
		}
	}
	var proofs []any
	switch p := doc["proof"].(type) {
	case map[string]any:
		proofs = []any{p}
	case []any:
		proofs = p
	}
	if len(proofs) == 0 {
		t.Fatalf("%s: no proof", path)
	}
	for i, p := range proofs {
		proof, _ := p.(map[string]any)
		created, _ := proof["created"].(string)
		if _, err := ParseProtocolTime(created); err != nil {
			t.Errorf("%s: proof %d created is %v", path, i, proof["created"])
		}
	}
}

// Every signing path the Go signer ships writes the required fields: a
// credential, a hybrid credential (ML-DSA-44, SLH-DSA, both), a backend
// (external key) credential, a credential under a grant, and grants made each
// of those ways, with and without intent.target.
func TestEveryGoSigningPathWritesTheRequiredFields(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	_, mlPriv, err := mldsa44.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, slhSecret, err := GenerateSLHDSA128KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	did, err := DIDKeyFromEd25519(pub)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{
		DID: did, Ed25519Seed: seed, MLDSA44PrivateKey: mlPriv, SLHDSA128SecretKey: slhSecret,
		DefaultExpirySeconds: 300,
	})
	if err != nil {
		t.Fatal(err)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	backend, err := NewBackend(did, pub, func(digest []byte) []byte { return ed25519.Sign(priv, digest) }, 300)
	if err != nil {
		t.Fatal(err)
	}
	holder := didKeySigner(t)

	action := map[string]any{"action": "read", "target": "calendar", "resource": flatCAL}
	grantFull := grantTo(holder.DID(), nil)
	grantNoTarget := map[string]any{"action": "read", "resource": flatCAL, "delegatee": holder.DID()}

	type signFn func(SignOptions) (map[string]any, error)
	signJSON := func(o SignOptions) (map[string]any, error) {
		raw, err := s.SignJSON(o)
		if err != nil {
			return nil, err
		}
		var out map[string]any
		return out, json.Unmarshal(raw, &out)
	}
	hybridWith := func(suites ...string) signFn {
		return func(o SignOptions) (map[string]any, error) {
			o.PostQuantumSuites = suites
			return s.SignPostQuantum(o)
		}
	}
	paths := map[string]signFn{
		"Sign":                      s.Sign,
		"SignJSON":                  signJSON,
		"SignPostQuantum":           s.SignPostQuantum,
		"SignPostQuantum mldsa44":   hybridWith(CryptosuiteMLDSA44Jcs2024),
		"SignPostQuantum slhdsa128": hybridWith(CryptosuiteSLHDSA128Jcs2024),
		"backend Sign":              backend.Sign,
		"Sign with AttachProofSet": func(o SignOptions) (map[string]any, error) {
			cred, err := s.Sign(o)
			if err != nil {
				return nil, err
			}
			delete(cred, "proof")
			return s.AttachProofSet(cred)
		},
	}
	for name, sign := range paths {
		cred, err := sign(SignOptions{Intent: action})
		if err != nil {
			t.Fatalf("%s credential: %v", name, err)
		}
		requireFields(t, name+" credential", cred, false)
		for label, intent := range map[string]map[string]any{"grant": grantFull, "grant without target": grantNoTarget} {
			grant, err := sign(SignOptions{Intent: intent, ValidSeconds: 3600})
			if err != nil {
				t.Fatalf("%s %s: %v", name, label, err)
			}
			requireFields(t, name+" "+label, grant, true)
			// The holder's credential under that grant.
			leaf, err := holder.Sign(SignOptions{Intent: action, ParentCredential: grant, ValidSeconds: 300})
			if err != nil {
				t.Fatalf("%s %s, credential under it: %v", name, label, err)
			}
			requireFields(t, name+" "+label+", credential under it", leaf, false)
		}
	}
}

// Every signing path refuses an intent whose action or target is an empty
// list or holds an empty string, and a delegatee that is not a DID, as the
// core does.
func TestEveryGoSigningPathRefusesAMalformedIntent(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	_, mlPriv, err := mldsa44.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	did, err := DIDKeyFromEd25519(pub)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{DID: did, Ed25519Seed: seed, MLDSA44PrivateKey: mlPriv, DefaultExpirySeconds: 300})
	if err != nil {
		t.Fatal(err)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	backend, err := NewBackend(did, pub, func(digest []byte) []byte { return ed25519.Sign(priv, digest) }, 300)
	if err != nil {
		t.Fatal(err)
	}
	paths := map[string]func(SignOptions) (map[string]any, error){
		"Sign":            s.Sign,
		"SignPostQuantum": s.SignPostQuantum,
		"backend Sign":    backend.Sign,
	}
	bad := map[string]map[string]any{
		"empty action list":        {"action": []any{}, "target": "calendar", "resource": flatCAL},
		"empty string in action":   {"action": []any{"read", ""}, "target": "calendar", "resource": flatCAL},
		"empty target list":        {"action": "read", "target": []any{}, "resource": flatCAL},
		"delegatee not a DID":      {"action": "read", "resource": flatCAL, "delegatee": "agent-1"},
		"delegatee with no id":     {"action": "read", "resource": flatCAL, "delegatee": "did:key:"},
		"delegatee with no method": {"action": "read", "resource": flatCAL, "delegatee": "did::abc"},
	}
	for name, sign := range paths {
		for label, intent := range bad {
			if _, err := sign(SignOptions{Intent: intent}); err == nil {
				t.Errorf("%s signed an intent with %s", name, label)
			}
		}
	}
}

// A grant without a target verifies only when the caller checks it as a grant.
func TestAGrantWithoutATargetVerifiesOnlyInTheGrantRole(t *testing.T) {
	root := didKeySigner(t)
	holder := didKeySigner(t)
	grant, err := root.Sign(SignOptions{
		Intent:       map[string]any{"action": "read", "resource": flatCAL, "delegatee": holder.DID()},
		ValidSeconds: 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	ok, _, reason, err := VerifyWithReason(grant, WithTrustedRoot(root.DID()), WithoutReplayStore())
	if err != nil {
		t.Fatal(err)
	}
	if ok || !strings.Contains(reason, "intent.target is missing") {
		t.Fatalf("a grant checked as the credential presented: ok=%v reason=%q", ok, reason)
	}
	ok, _, reason, err = VerifyWithReason(grant, WithTrustedRoot(root.DID()), WithoutReplayStore(), WithGrantRole())
	if err != nil || !ok {
		t.Fatalf("a grant checked as a grant: ok=%v reason=%q err=%v", ok, reason, err)
	}
}
