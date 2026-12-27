// Go side of the authority-state-by-reference cases in the shared vector
// (test-vectors/authority-state/: issuer_binding_cases, digest_cases), plus
// the live pass authority-fields rule and the attached-state reasons.

package signer

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type bindingVector struct {
	SignedCredential map[string]any `json:"signed_credential"`
	Binding          struct {
		Now     string            `json:"now"`
		Skew    int64             `json:"skew"`
		Trusted map[string]string `json:"trusted_authorities"`
		Cases   []struct {
			Name          string `json:"name"`
			Text          string `json:"credential_text"`
			ExpectedValid bool   `json:"expected_valid"`
		} `json:"cases"`
		EmptyCases []struct {
			Name          string          `json:"name"`
			Text          string          `json:"credential_text"`
			Trusted       json.RawMessage `json:"trusted_authorities"`
			ExpectedError bool            `json:"expected_error"`
		} `json:"empty_trusted_cases"`
	} `json:"issuer_binding_cases"`
	Digest struct {
		Cases []struct {
			Name           string `json:"name"`
			Text           string `json:"credential_text"`
			ExpectedDigest string `json:"expected_digest"`
			ExpectedError  bool   `json:"expected_error"`
		} `json:"cases"`
	} `json:"digest_cases"`
}

func loadBindingVector(t *testing.T) bindingVector {
	t.Helper()
	wd, _ := os.Getwd()
	raw, err := os.ReadFile(filepath.Join(wd, "..", "..", "test-vectors", "authority-state", "vector.json"))
	if err != nil {
		t.Fatalf("read vector: %v", err)
	}
	var v bindingVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parse vector: %v", err)
	}
	return v
}

func bindingTrusted(t *testing.T, v bindingVector) map[string]ed25519.PublicKey {
	t.Helper()
	keys := map[string]ed25519.PublicKey{}
	for did, b64 := range v.Binding.Trusted {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			t.Fatal(err)
		}
		keys[did] = raw
	}
	trusted, err := TrustedAuthorityKeys(keys, nil)
	if err != nil {
		t.Fatal(err)
	}
	return trusted
}

func caseText(t *testing.T, v bindingVector, name string) []byte {
	t.Helper()
	for _, c := range v.Binding.Cases {
		if c.Name == name {
			return []byte(c.Text)
		}
	}
	t.Fatalf("no case %s", name)
	return nil
}

func TestAuthorityIssuerBindingCases(t *testing.T) {
	v := loadBindingVector(t)
	trusted := bindingTrusted(t, v)
	if len(v.Binding.Cases) != 4 {
		t.Fatalf("want 4 cases, got %d", len(v.Binding.Cases))
	}
	for _, c := range v.Binding.Cases {
		p, err := VerifyAuthorityStateBoundText([]byte(c.Text), AuthorityBinding{Trusted: trusted}, v.Binding.Now, v.Binding.Skew)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if (p != nil) != c.ExpectedValid {
			t.Fatalf("%s: valid=%v, want %v", c.Name, p != nil, c.ExpectedValid)
		}
	}
	// With the expected issuer named, the forged state fails under the first
	// key, and naming the second authority refuses a state that names the first.
	forged := caseText(t, v, "signed_by_another_trusted_authority")
	for _, b := range []AuthorityBinding{
		{PublicKey: trusted["did:web:treasury.example.com"], IssuerDID: "did:web:treasury.example.com"},
		{PublicKey: trusted["did:web:audit.example.com"], IssuerDID: "did:web:audit.example.com"},
	} {
		if p, _ := VerifyAuthorityStateBoundText(forged, b, v.Binding.Now, 30); p != nil {
			t.Fatalf("forged state verified under %s", b.IssuerDID)
		}
	}
	if _, err := VerifyAuthorityStateBoundText(forged, AuthorityBinding{Trusted: trusted}, v.Binding.Now, 121); err == nil {
		t.Fatal("a skew of 121 must be refused")
	}
}

func TestAuthorityStateDigestCases(t *testing.T) {
	v := loadBindingVector(t)
	if len(v.Digest.Cases) != 4 {
		t.Fatalf("want 4 cases, got %d", len(v.Digest.Cases))
	}
	for _, c := range v.Digest.Cases {
		got, err := AuthorityStateDigestText([]byte(c.Text))
		if c.ExpectedError {
			if err == nil {
				t.Fatalf("%s must be refused", c.Name)
			}
			continue
		}
		if err != nil || got != c.ExpectedDigest {
			t.Fatalf("%s: got %q (%v), want %q", c.Name, got, err, c.ExpectedDigest)
		}
	}
	got, err := AuthorityStateDigest(v.SignedCredential)
	if err != nil || got != v.Digest.Cases[0].ExpectedDigest {
		t.Fatalf("parsed credential digest %q (%v)", got, err)
	}
	// A key named twice at depth, also when spelled with an escape.
	nested := strings.Replace(v.Digest.Cases[0].Text, `"status":"active"`, `"status":"active","status":"revoked"`, 1)
	if _, err := AuthorityStateDigestText([]byte(nested)); err == nil {
		t.Fatal("a nested duplicate key must be refused")
	}
	if _, err := ParseAuthorityState([]byte(nested)); err == nil {
		t.Fatal("ParseAuthorityState must refuse a duplicate key")
	}
	if _, err := AuthorityStateDigestText([]byte(`[]`)); err == nil {
		t.Fatal("a list has no digest")
	}
}

func didKeyState(t *testing.T, issuerSeed, signerSeed byte, subject string) (map[string]any, string) {
	t.Helper()
	pub := ed25519.NewKeyFromSeed(make32(issuerSeed)).Public().(ed25519.PublicKey)
	did, _ := DIDKeyFromEd25519(pub)
	from, _ := time.Parse(time.RFC3339, "2026-07-26T10:00:00Z")
	cred, err := BuildAuthorityState(BuildAuthorityStateOptions{
		IssuerDID: did, AuthorityEpoch: 9, Status: StatusActive, ValidSeconds: 300,
		ValidFrom: from, CredentialID: "urn:uuid:22222222-2222-4222-8222-222222222222", SubjectDID: subject,
	})
	if err != nil {
		t.Fatal(err)
	}
	proof, err := BuildDataIntegrityProof(cred, BuildProofOptions{
		PrivateKey: ed25519.NewKeyFromSeed(make32(signerSeed)), VerificationMethod: did + "#key-1", Created: from,
	})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(proof)
	var pm map[string]any
	_ = json.Unmarshal(b, &pm)
	cred["proof"] = pm
	return cred, did
}

func make32(b byte) []byte {
	s := make([]byte, 32)
	for i := range s {
		s[i] = b
	}
	return s
}

func TestAuthorityDidKeyStateOnlyUnderItsOwnKey(t *testing.T) {
	now := "2026-07-26T10:02:00Z"
	own, did := didKeyState(t, 3, 3, "did:web:agent.example")
	forged, _ := didKeyState(t, 3, 4, "did:web:agent.example")
	ownKey := ed25519.NewKeyFromSeed(make32(3)).Public().(ed25519.PublicKey)
	otherKey := ed25519.NewKeyFromSeed(make32(4)).Public().(ed25519.PublicKey)
	if r, err := VerifyAuthorityState(own, ownKey, now, 30); err != nil || !r.IsValid() {
		t.Fatalf("own did:key state: %v %v", r, err)
	}
	if r, _ := VerifyAuthorityState(forged, otherKey, now, 30); r.IsValid() {
		t.Fatal("a did:key state signed by another key verified")
	}
	p, _ := VerifyAuthorityStateBound(own, AuthorityBinding{}, now, 30)
	if p == nil || p.IssuerDID != did || p.SubjectDID != "did:web:agent.example" || p.AuthorityEpoch != 9 {
		t.Fatalf("passport %+v", p)
	}
	if p, _ := VerifyAuthorityStateBound(forged, AuthorityBinding{PublicKey: otherKey}, now, 30); p != nil {
		t.Fatal("forged did:key state verified under the key passed")
	}
	trusted, err := TrustedAuthorityKeys(nil, []string{did})
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := VerifyAuthorityStateBound(own, AuthorityBinding{Trusted: trusted}, now, 30); p == nil {
		t.Fatal("trusted did:key list refused its own state")
	}
	for _, bad := range []map[string]ed25519.PublicKey{
		{did: otherKey},
		{"treasury": ownKey},
		{"did:web:x": ed25519.PublicKey{1, 2, 3}},
	} {
		if _, err := TrustedAuthorityKeys(bad, nil); err == nil {
			t.Fatalf("%v must be refused", bad)
		}
	}
	if _, err := TrustedAuthorityKeys(nil, []string{"did:web:x"}); err == nil {
		t.Fatal("a did:web without a key must be refused")
	}
	if p, _ := VerifyAuthorityStateBound(own, AuthorityBinding{IssuerDID: "did:web:other"}, now, 30); p != nil {
		t.Fatal("expected issuer not checked")
	}
	v := loadBindingVector(t)
	if p, _ := VerifyAuthorityStateBound(v.SignedCredential, AuthorityBinding{}, now, 30); p != nil {
		t.Fatal("a did:web state with no key verified")
	}
}

func livePassWith(fields map[string]any) map[string]any {
	subject := map[string]any{"id": "did:web:agent.example", "decayLambda": 0.001}
	for k, v := range fields {
		subject[k] = v
	}
	return map[string]any{"credentialSubject": subject}
}

func fullAuthority(digest string) map[string]any {
	return map[string]any{
		"authorityStateDigest": digest,
		"authorityEpoch":       json.Number("5"),
		"authorityStatus":      "active",
		"authorityIssuer":      "did:web:treasury.example.com",
	}
}

func TestLivePassAuthorityFieldsAllOrNothing(t *testing.T) {
	full := fullAuthority("uEiCz45BPZlHi8r-QKCcK_ioMl9mMNbbVdY2lhmvY1s4FjA")
	a := LivePassAuthorityOf(livePassWith(full))
	if a == nil || a.Epoch != 5 || a.Issuer != "did:web:treasury.example.com" {
		t.Fatalf("full record %+v", a)
	}
	lone := livePassWith(map[string]any{"authorityEpoch": json.Number("42")})
	if LivePassAuthorityProblem(lone["credentialSubject"]) != "" || LivePassAuthorityOf(lone) != nil || LivePassAuthorityEpoch(lone) != nil {
		t.Fatal("a lone epoch must count as none")
	}
	for _, drop := range LivePassAuthorityFields {
		part := map[string]any{}
		for k, v := range full {
			if k != drop {
				part[k] = v
			}
		}
		pv := livePassWith(part)
		if got := LivePassAuthorityProblem(pv["credentialSubject"]); got != "the authority fields must be all present or all absent" {
			t.Fatalf("drop %s: %q", drop, got)
		}
		if LivePassAuthorityOf(pv) != nil {
			t.Fatalf("drop %s: record read", drop)
		}
	}
	for _, name := range []string{"authorityStateDigest", "authorityStatus", "authorityIssuer"} {
		for _, bad := range []any{"", json.Number("5"), nil} {
			part := map[string]any{}
			for k, v := range full {
				part[k] = v
			}
			part[name] = bad
			if got := LivePassAuthorityProblem(livePassWith(part)["credentialSubject"]); got != name+" must be a non-empty string" {
				t.Fatalf("%s=%v: %q", name, bad, got)
			}
		}
	}
}

func TestAttachedAuthorityStateReasons(t *testing.T) {
	v := loadBindingVector(t)
	trusted := bindingTrusted(t, v)
	now := v.Binding.Now
	good, err := ParseAuthorityState(caseText(t, v, "own_issuer_own_key"))
	if err != nil {
		t.Fatal(err)
	}
	digest, _ := AuthorityStateDigest(good)
	caller := "did:web:treasury.example.com"
	livePass := livePassWith(fullAuthority(digest))
	check := func(state map[string]any, livePass map[string]any, caller string) string {
		p, reason, err := CheckAttachedAuthorityState(state, trusted, livePass, caller, now, 30)
		if err != nil {
			t.Fatal(err)
		}
		if (p == nil) == (reason == "") {
			t.Fatalf("passport %v with reason %q", p, reason)
		}
		return reason
	}
	if r := check(good, livePass, caller); r != "" {
		t.Fatalf("good state refused: %s", r)
	}
	rogue, _ := ParseAuthorityState(caseText(t, v, "untrusted_issuer"))
	forged, _ := ParseAuthorityState(caseText(t, v, "signed_by_another_trusted_authority"))
	other := livePassWith(fullAuthority("uEiAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
	otherIssuer := livePassWith(fullAuthority(digest))
	otherIssuer["credentialSubject"].(map[string]any)["authorityIssuer"] = "did:web:audit.example.com"
	lone := livePassWith(map[string]any{"authorityEpoch": json.Number("5")})
	for _, c := range []struct {
		name     string
		state    map[string]any
		livePass map[string]any
		caller   string
		want     string
	}{
		{"no state", nil, livePass, caller, AuthorityStateMissing},
		{"untrusted issuer", rogue, livePass, caller, AuthorityIssuerUntrusted},
		{"signed by another authority", forged, livePass, caller, AuthorityStateMissing},
		{"another subject", good, livePass, "did:web:someone.else", AuthorityStateMissing},
		{"no caller", good, livePass, "", AuthorityStateMissing},
		{"another digest", good, other, caller, AuthorityStateDigestMismatch},
		{"another issuer", good, otherIssuer, caller, AuthorityStateDigestMismatch},
		{"lone epoch", good, lone, caller, AuthorityStateDigestMismatch},
		{"no live pass", good, nil, caller, AuthorityStateDigestMismatch},
	} {
		if got := check(c.state, c.livePass, c.caller); got != c.want {
			t.Fatalf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	text := caseText(t, v, "own_issuer_own_key")
	doubled := append(append([]byte{}, text[:len(text)-1]...), []byte(`,"id":"urn:x"}`)...)
	if _, r, _ := CheckAttachedAuthorityStateText(doubled, trusted, livePass, caller, now, 30); r != AuthorityStateMissing {
		t.Fatalf("doubled text: %q", r)
	}
	if p, _, _ := CheckAttachedAuthorityStateText(text, trusted, livePass, caller, now, 30); p == nil || p.AuthorityEpoch != 5 {
		t.Fatalf("text form: %+v", p)
	}
	if AuthorityStateMissing != "authority_state_missing" || AuthorityStateDigestMismatch != "authority_state_digest_mismatch" || AuthorityIssuerUntrusted != "authority_issuer_untrusted" {
		t.Fatal("reason strings differ from the shared ones")
	}
}

// An empty trusted-authority map or list is a configuration error: an error,
// never a verdict.
func TestEmptyTrustedAuthoritiesIsAnError(t *testing.T) {
	v := loadBindingVector(t)
	if len(v.Binding.EmptyCases) != 2 {
		t.Fatalf("want 2 empty cases, got %d", len(v.Binding.EmptyCases))
	}
	for _, c := range v.Binding.EmptyCases {
		if !c.ExpectedError {
			t.Fatalf("%s: expected_error", c.Name)
		}
		var asMap map[string]ed25519.PublicKey
		var asList []string
		if c.Name == "empty_list" {
			if err := json.Unmarshal(c.Trusted, &asList); err != nil || asList == nil {
				t.Fatalf("%s: %v", c.Name, err)
			}
		} else if err := json.Unmarshal(c.Trusted, &map[string]any{}); err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if _, err := TrustedAuthorityKeys(asMap, asList); !errors.Is(err, ErrEmptyTrustedAuthorities) {
			t.Fatalf("%s: TrustedAuthorityKeys gave %v", c.Name, err)
		}
		empty := map[string]ed25519.PublicKey{}
		if p, err := VerifyAuthorityStateBoundText([]byte(c.Text), AuthorityBinding{Trusted: empty}, v.Binding.Now, 30); p != nil || !errors.Is(err, ErrEmptyTrustedAuthorities) {
			t.Fatalf("%s: VerifyAuthorityStateBoundText gave %v %v", c.Name, p, err)
		}
		if _, _, err := CheckAttachedAuthorityStateText([]byte(c.Text), empty, nil, "", v.Binding.Now, 30); !errors.Is(err, ErrEmptyTrustedAuthorities) {
			t.Fatalf("%s: CheckAttachedAuthorityStateText gave %v", c.Name, err)
		}
	}
}
