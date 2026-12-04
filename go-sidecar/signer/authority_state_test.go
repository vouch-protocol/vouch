// Go side of the shared Authority Freshness interop vector.
//
// Loads test-vectors/authority-state/vector.json and asserts that Go reproduces
// proofValue byte-for-byte, verifies the shared credential, rejects a
// stale-epoch tamper, and reaches the same allow/reason on every freshness case
// as the Rust core, the TypeScript SDK, and Python.

package signer

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type authorityVector struct {
	Ed25519 struct {
		SeedB64      string `json:"seed_b64"`
		PublicKeyB64 string `json:"public_key_b64"`
	} `json:"ed25519"`
	VerificationMethod string         `json:"verificationMethod"`
	Created            string         `json:"created"`
	UnsignedCredential map[string]any `json:"unsigned_credential"`
	SignedCredential   map[string]any `json:"signed_credential"`
	ProofValue         string         `json:"proofValue"`
	Freshness          struct {
		Cases []struct {
			Name           string  `json:"name"`
			Tier           string  `json:"tier"`
			VoucherEpoch   *int64  `json:"voucher_epoch"`
			LastSeenEpoch  *int64  `json:"last_seen_epoch"`
			CurrentStatus  *string `json:"current_status"`
			LiveCosignOK   *bool   `json:"live_cosign_ok"`
			ExpectedAllow  bool    `json:"expected_allow"`
			ExpectedError  bool    `json:"expected_error"`
			ExpectedReason string  `json:"expected_reason"`
		} `json:"cases"`
	} `json:"freshness"`
	VerifyCases struct {
		Now   string `json:"now"`
		Skew  int64  `json:"skew"`
		Cases []struct {
			Name           string `json:"name"`
			CredentialText string `json:"credential_text"`
			ExpectedValid  bool   `json:"expected_valid"`
		} `json:"cases"`
	} `json:"verify_cases"`
}

func loadAuthorityVector(t *testing.T) authorityVector {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	repoRoot := filepath.Clean(filepath.Join(wd, "..", ".."))
	vecPath := filepath.Join(repoRoot, "test-vectors", "authority-state", "vector.json")
	raw, err := os.ReadFile(vecPath)
	if err != nil {
		t.Fatalf("read vector: %v", err)
	}
	var v authorityVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parse vector: %v", err)
	}
	return v
}

func TestAuthorityStateReproducesProofValue(t *testing.T) {
	v := loadAuthorityVector(t)
	seed, err := base64.StdEncoding.DecodeString(v.Ed25519.SeedB64)
	if err != nil {
		t.Fatalf("decode seed: %v", err)
	}
	created, err := time.Parse("2006-01-02T15:04:05Z", v.Created)
	if err != nil {
		t.Fatalf("parse created: %v", err)
	}
	proof, err := BuildDataIntegrityProof(v.UnsignedCredential, BuildProofOptions{
		PrivateKey:         ed25519.NewKeyFromSeed(seed),
		VerificationMethod: v.VerificationMethod,
		Created:            created,
	})
	if err != nil {
		t.Fatalf("build proof: %v", err)
	}
	if proof.ProofValue != v.ProofValue {
		t.Fatalf("proofValue mismatch:\n got %s\nwant %s", proof.ProofValue, v.ProofValue)
	}
}

func TestAuthorityStateVerifiesAndRejectsTamper(t *testing.T) {
	v := loadAuthorityVector(t)
	pubRaw, err := base64.StdEncoding.DecodeString(v.Ed25519.PublicKeyB64)
	if err != nil {
		t.Fatalf("decode public key: %v", err)
	}
	pub := ed25519.PublicKey(pubRaw)

	res, err := VerifyAuthorityState(v.SignedCredential, pub, "2026-07-26T10:02:00Z", 30)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !res.IsValid() {
		t.Fatalf("expected valid credential, got %+v", res)
	}

	// Tamper the epoch after signing; the proof must no longer verify.
	tampered := map[string]any{}
	raw, _ := json.Marshal(v.SignedCredential)
	_ = json.Unmarshal(raw, &tampered)
	tampered["credentialSubject"].(map[string]any)["authorityEpoch"] = float64(999)
	res2, err := VerifyAuthorityState(tampered, pub, "2026-07-26T10:02:00Z", 30)
	if err != nil {
		t.Fatalf("verify tampered: %v", err)
	}
	if res2.ProofValid {
		t.Fatal("expected tampered credential to fail proof verification")
	}
}

func TestAuthorityStateFreshnessCasesMatch(t *testing.T) {
	v := loadAuthorityVector(t)
	for _, c := range v.Freshness.Cases {
		verdict, err := EvaluateAuthorityFreshness(c.Tier, c.VoucherEpoch, c.LastSeenEpoch, c.CurrentStatus, c.LiveCosignOK)
		if c.ExpectedError {
			if err == nil {
				t.Fatalf("%s: expected an error, got %+v", c.Name, verdict)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: unexpected error %v", c.Name, err)
		}
		if verdict.Allow != c.ExpectedAllow {
			t.Fatalf("%s: allow mismatch got %v want %v", c.Name, verdict.Allow, c.ExpectedAllow)
		}
		if c.ExpectedReason != "" && verdict.Reason != c.ExpectedReason {
			t.Fatalf("%s: reason mismatch got %q want %q", c.Name, verdict.Reason, c.ExpectedReason)
		}
	}
}

func TestAuthorityStateBuildShape(t *testing.T) {
	cred, err := BuildAuthorityState(BuildAuthorityStateOptions{
		IssuerDID:      "did:web:treasury.example.com",
		AuthorityEpoch: 7,
		Status:         StatusActive,
		CredentialID:   "urn:uuid:00000000-0000-4000-8000-000000000000",
		ValidFrom:      time.Date(2026, 7, 26, 10, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	subject := cred["credentialSubject"].(map[string]any)
	if subject["authorityEpoch"].(int64) != 7 {
		t.Fatalf("epoch mismatch: %v", subject["authorityEpoch"])
	}
	if subject["status"].(string) != "active" {
		t.Fatalf("status mismatch: %v", subject["status"])
	}
}

func TestAuthorityStateVerifyCasesMatch(t *testing.T) {
	v := loadAuthorityVector(t)
	pubRaw, err := base64.StdEncoding.DecodeString(v.Ed25519.PublicKeyB64)
	if err != nil {
		t.Fatal(err)
	}
	pub := ed25519.PublicKey(pubRaw)
	if len(v.VerifyCases.Cases) == 0 {
		t.Fatal("vector has no verify_cases")
	}
	for _, c := range v.VerifyCases.Cases {
		cred, err := ParseAuthorityState([]byte(c.CredentialText))
		valid := false
		if err == nil {
			// A refusal by error counts as not valid.
			res, verr := VerifyAuthorityState(cred, pub, v.VerifyCases.Now, v.VerifyCases.Skew)
			valid = verr == nil && res.IsValid()
		}
		if valid != c.ExpectedValid {
			t.Errorf("%s: got valid=%v want %v", c.Name, valid, c.ExpectedValid)
		}
	}
}

func TestAuthorityEpochMustBeAWholeNumberInRange(t *testing.T) {
	good := map[string]int64{"0": 0, "-0": 0, "7": 7, "9007199254740991": MaxAuthorityEpoch}
	for lit, want := range good {
		got, ok := authorityEpochOf(json.Number(lit))
		if !ok || got != want {
			t.Errorf("%s: got %d ok=%v", lit, got, ok)
		}
	}
	for _, lit := range []string{
		"9007199254740992", "9223372036854775807", "9223372036854775808", "18446744073709551616",
		"-1", "5.0", "5.5", "1e2", "5E0", "", "-", "05", "0x5", "NaN", "+5",
	} {
		if _, ok := authorityEpochOf(json.Number(lit)); ok {
			t.Errorf("%s must be refused", lit)
		}
	}
	for _, v := range []any{5.5, -1.0, math.Inf(1), math.NaN(), 9007199254740992.0, "5", true, nil, int64(-1), int64(MaxAuthorityEpoch + 1)} {
		if _, ok := authorityEpochOf(v); ok {
			t.Errorf("%v must be refused", v)
		}
	}
}

func TestAuthorityFreshnessEmptyStatusIsNotActive(t *testing.T) {
	empty := ""
	one := int64(1)
	v, _ := EvaluateAuthorityFreshness(ConsequenceSensitive, &one, &one, &empty, nil)
	if v.Allow || v.Reason != "authority_status_not_active:status=" {
		t.Fatalf("an empty status must deny, got %+v", v)
	}
	if got, _ := EvaluateAuthorityFreshness(ConsequenceSensitive, &one, &one, nil, nil); !got.Allow {
		t.Fatalf("an unknown status must not deny, got %+v", got)
	}
}

func TestAuthorityStateRefusesIssuerObjectAndUnboundProof(t *testing.T) {
	v := loadAuthorityVector(t)
	pubRaw, _ := base64.StdEncoding.DecodeString(v.Ed25519.PublicKeyB64)
	pub := ed25519.PublicKey(pubRaw)
	signed := func(mutate func(map[string]any)) map[string]any {
		cred := map[string]any{}
		raw, _ := json.Marshal(v.UnsignedCredential)
		_ = json.Unmarshal(raw, &cred)
		mutate(cred)
		created, err := time.Parse("2006-01-02T15:04:05Z", v.Created)
		if err != nil {
			t.Fatal(err)
		}
		proof, err := BuildDataIntegrityProof(cred, BuildProofOptions{
			PrivateKey:         ed25519.NewKeyFromSeed(mustSeed(t, v)),
			VerificationMethod: v.VerificationMethod,
			Created:            created,
		})
		if err != nil {
			t.Fatal(err)
		}
		cred["proof"] = proofToMap(proof)
		return cred
	}
	valid := func(c map[string]any) bool {
		res, err := VerifyAuthorityState(c, pub, "2026-07-26T10:02:00Z", 30)
		return err == nil && res.IsValid()
	}
	if !valid(signed(func(map[string]any) {})) {
		t.Fatal("baseline must verify")
	}
	if !valid(signed(func(c map[string]any) { c["type"] = "AuthorityState" })) {
		t.Error("a string type must be accepted")
	}
	if valid(signed(func(c map[string]any) { c["issuer"] = map[string]any{"id": c["issuer"]} })) {
		t.Error("an issuer object must be refused")
	}
	if valid(signed(func(c map[string]any) { c["validFrom"] = nil })) {
		t.Error("a null validFrom must be refused")
	}
	if valid(signed(func(c map[string]any) { c["credentialSubject"].(map[string]any)["status"] = "bogus" })) {
		t.Error("an unknown status must be refused")
	}
}

func mustSeed(t *testing.T, v authorityVector) []byte {
	t.Helper()
	seed, err := base64.StdEncoding.DecodeString(v.Ed25519.SeedB64)
	if err != nil {
		t.Fatal(err)
	}
	return seed
}
