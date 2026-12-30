package signer

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
)

// preparedFreshness has the core prepare a freshness token for s, and s sign
// its signing input: the finish request FinishRobotics takes.
func preparedFreshness(t *testing.T, s *Signer) map[string]any {
	t.Helper()
	pub := base64.StdEncoding.EncodeToString(s.PublicKeyEd25519())
	raw, err := core.Robotics("prepare:build_freshness_token", map[string]any{
		"publicKey": pub,
		"params": map[string]any{
			"relayDid": s.DID(), "subjectDid": "did:web:robot.example.com", "epoch": 7, "nonce": "n-1",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var prep struct {
		Credential   map[string]any `json:"credential"`
		SigningInput string         `json:"signingInput"`
	}
	if err := json.Unmarshal(raw, &prep); err != nil {
		t.Fatal(err)
	}
	input, err := base64.StdEncoding.DecodeString(prep.SigningInput)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := s.SignBytes(input)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{
		"credential": prep.Credential, "signature": base64.StdEncoding.EncodeToString(sig), "publicKey": pub,
	}
}

// didKeySignerFor makes a did:key signer from seed, with an ML-DSA key of
// its own when withMLDSA.
func didKeySignerFor(t *testing.T, seed byte, withMLDSA bool) *Signer {
	t.Helper()
	s32 := make([]byte, 32)
	for i := range s32 {
		s32[i] = seed
	}
	did, err := DIDKeyFromEd25519(ed25519.NewKeyFromSeed(s32).Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{DID: did, Ed25519Seed: s32}
	if withMLDSA {
		cfg.MLDSAPrivateKey = testMLDSAKey(t)
	}
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func proofsOf(t *testing.T, out []byte) []any {
	t.Helper()
	var cred map[string]any
	if err := json.Unmarshal(out, &cred); err != nil {
		t.Fatal(err)
	}
	switch p := cred["proof"].(type) {
	case []any:
		return p
	case map[string]any:
		return []any{p}
	}
	t.Fatalf("no proof in %s", out)
	return nil
}

// With postQuantum the finished credential carries both proofs: Ed25519
// first, then the ML-DSA one under the DID's #key-2.
func TestFinishRoboticsAddsTheMLDSAProof(t *testing.T) {
	s := didKeySignerFor(t, 0x21, true)
	out, err := s.FinishRobotics(preparedFreshness(t, s), true)
	if err != nil {
		t.Fatal(err)
	}
	proofs := proofsOf(t, out)
	if len(proofs) != 2 {
		t.Fatalf("want two proofs, got %v", proofs)
	}
	first, second := proofs[0].(map[string]any), proofs[1].(map[string]any)
	if first["cryptosuite"] != "eddsa-jcs-2022" || second["cryptosuite"] != "mldsa44-jcs-2024" {
		t.Fatalf("proof suites: %v, %v", first["cryptosuite"], second["cryptosuite"])
	}
	if second["verificationMethod"] != s.DID()+"#key-2" {
		t.Fatalf("ML-DSA verification method: %v", second["verificationMethod"])
	}
}

// Without postQuantum the credential keeps the Ed25519 proof alone, even for
// a signer that holds an ML-DSA key.
func TestFinishRoboticsOptOutSignsOneProof(t *testing.T) {
	for _, withMLDSA := range []bool{true, false} {
		s := didKeySignerFor(t, 0x22, withMLDSA)
		out, err := s.FinishRobotics(preparedFreshness(t, s), false)
		if err != nil {
			t.Fatal(err)
		}
		proofs := proofsOf(t, out)
		if len(proofs) != 1 || proofs[0].(map[string]any)["cryptosuite"] != "eddsa-jcs-2022" {
			t.Fatalf("want the Ed25519 proof alone, got %v", proofs)
		}
	}
}

// A signer with no ML-DSA key is refused, and says how to add one or opt out.
func TestFinishRoboticsRefusesASignerWithNoMLDSAKey(t *testing.T) {
	s := didKeySignerFor(t, 0x23, false)
	_, err := s.FinishRobotics(preparedFreshness(t, s), true)
	if err == nil || !strings.Contains(err.Error(), "holds no post-quantum key") ||
		!strings.Contains(err.Error(), "PostQuantum: signer.Bool(false)") {
		t.Fatalf("want the no-key refusal, got %v", err)
	}
}

// A backend signer's key lives elsewhere, so it cannot add the ML-DSA proof.
func TestFinishRoboticsRefusesABackendSigner(t *testing.T) {
	local := didKeySignerFor(t, 0x24, true)
	backend, err := NewBackend(local.DID(), local.PublicKeyEd25519(), func(msg []byte) []byte {
		sig, _ := local.SignBytes(msg)
		return sig
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	// The backend signs through its function: the local key makes the same
	// Ed25519 signature, since SignBytes needs a key held in this process.
	req := preparedFreshness(t, local)
	if _, err := backend.FinishRobotics(req, true); err == nil || !strings.Contains(err.Error(), "held elsewhere") {
		t.Fatalf("want the held-elsewhere refusal, got %v", err)
	}
	out, err := backend.FinishRobotics(req, false)
	if err != nil {
		t.Fatalf("the opt-out: %v", err)
	}
	if proofs := proofsOf(t, out); len(proofs) != 1 {
		t.Fatalf("want one proof, got %v", proofs)
	}
}

// A signature that is not this signer's is refused by the core.
func TestFinishRoboticsRefusesAWrongSignature(t *testing.T) {
	s := didKeySignerFor(t, 0x25, true)
	req := preparedFreshness(t, s)
	sig, _ := base64.StdEncoding.DecodeString(req["signature"].(string))
	sig[0] ^= 1
	req["signature"] = base64.StdEncoding.EncodeToString(sig)
	if _, err := s.FinishRobotics(req, true); err == nil {
		t.Fatal("a changed signature was finished")
	}
}
