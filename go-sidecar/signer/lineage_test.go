// Go side of the shared heartbeat equivocation vector
// (test-vectors/heartbeat-equivocation/): every case's verdict and reason.

package signer

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

type equivocationVector struct {
	AgentDID string `json:"agent_did"`
	Ed25519  struct {
		PublicKeyB64 string `json:"public_key_b64"`
	} `json:"ed25519"`
	Cases []struct {
		Name           string          `json:"name"`
		Proof          json.RawMessage `json:"proof"`
		ExpectedValid  bool            `json:"expected_valid"`
		ExpectedReason string          `json:"expected_reason"`
	} `json:"cases"`
	MaxProofsChecked int `json:"max_proofs_checked"`
	AppliesCases     []struct {
		Name          string            `json:"name"`
		Proofs        []json.RawMessage `json:"proofs"`
		ExpectedIndex *int              `json:"expected_index"`
	} `json:"applies_cases"`
}

func loadEquivocationVector(t *testing.T) equivocationVector {
	t.Helper()
	wd, _ := os.Getwd()
	raw, err := os.ReadFile(filepath.Join(wd, "..", "..", "test-vectors", "heartbeat-equivocation", "vector.json"))
	if err != nil {
		t.Fatalf("read vector: %v", err)
	}
	var v equivocationVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parse vector: %v", err)
	}
	return v
}

// decodeProof decodes a proof both ways a caller might: numbers as
// json.Number, or as float64 from a plain decode.
func decodeProof(t *testing.T, raw []byte, useNumber bool) map[string]any {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	if useNumber {
		dec.UseNumber()
	}
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestEquivocationVectorCases(t *testing.T) {
	v := loadEquivocationVector(t)
	if len(v.Cases) != 9 {
		t.Fatalf("want 9 cases, got %d", len(v.Cases))
	}
	fromDID := EquivocationKeyFromText(v.AgentDID)
	fromB64 := EquivocationKeyFromText(v.Ed25519.PublicKeyB64)
	if fromDID == nil || !bytes.Equal(fromDID, fromB64) {
		t.Fatal("the vector's key is not the one its did:key names")
	}
	for _, c := range v.Cases {
		for _, useNumber := range []bool{false, true} {
			ok, reason := VerifyEquivocationProof(decodeProof(t, c.Proof, useNumber), fromDID)
			if ok != c.ExpectedValid || reason != c.ExpectedReason {
				t.Fatalf("%s (useNumber=%v): got %v %q, want %v %q", c.Name, useNumber, ok, reason, c.ExpectedValid, c.ExpectedReason)
			}
		}
	}
}

func TestEquivocationAdversarial(t *testing.T) {
	v := loadEquivocationVector(t)
	key := EquivocationKeyFromText(v.AgentDID)
	fresh := func() map[string]any { return decodeProof(t, v.Cases[0].Proof, true) }
	beat := func(p map[string]any, i int) map[string]any { return p["heartbeats"].([]any)[i].(map[string]any) }
	reason := func(p any, k ed25519.PublicKey) string { _, r := VerifyEquivocationProof(p, k); return r }
	if r := reason(fresh(), key); r != "equivocation_proven" {
		t.Fatal(r)
	}
	other := ed25519.NewKeyFromSeed(make32(9)).Public().(ed25519.PublicKey)
	if r := reason(fresh(), other); r != "proof_signature_invalid" {
		t.Fatal(r)
	}
	if r := reason(fresh(), ed25519.PublicKey{1, 2, 3}); r != "proof_key_unusable" {
		t.Fatal(r)
	}
	if EquivocationKeyFromText("not a key") != nil {
		t.Fatal("not a key")
	}
	mut := []struct {
		name string
		f    func(p map[string]any)
		want string
	}{
		{"tampered session", func(p map[string]any) { beat(p, 1)["session_id"] = "urn:uuid:tampered" }, "proof_signature_invalid"},
		{"tampered predecessor", func(p map[string]any) { beat(p, 1)["predecessor"] = "genesis" }, "proof_signature_invalid"},
		{"other purpose", func(p map[string]any) {
			beat(p, 0)["proof"].(map[string]any)["proofPurpose"] = "authentication"
		}, "proof_signature_invalid"},
		{"no proof", func(p map[string]any) { delete(beat(p, 0), "proof") }, "proof_signature_invalid"},
		{"sidecars ignored", func(p map[string]any) {
			beat(p, 0)["lineage"] = []any{map[string]any{"x": 1}}
			beat(p, 1)["authorityState"] = map[string]any{"y": 2}
		}, "equivocation_proven"},
		{"type", func(p map[string]any) { p["type"] = "Other" }, "proof_malformed:type"},
		{"agent", func(p map[string]any) { p["agent"] = "" }, "proof_malformed:agent"},
		{"one beat", func(p map[string]any) { p["heartbeats"] = p["heartbeats"].([]any)[:1] }, "proof_malformed:two heartbeats are needed"},
		{"beat not object", func(p map[string]any) { p["heartbeats"].([]any)[0] = "x" }, "proof_malformed:heartbeat"},
		{"another agent", func(p map[string]any) { p["agent"] = "did:key:z6MkOther" }, "proof_subject_mismatch"},
	}
	for field, bad := range map[string]any{
		"version": "2.0", "canaryCommitment": "uAAA", "issued_at": "2026-12-03 06:00:00",
		"predecessor": nil, "subject_did": "not a did", "audience": []any{},
		"authorityStateDigest": "uEiA", "behavioralDigest": []any{},
	} {
		field, bad := field, bad
		mut = append(mut, struct {
			name string
			f    func(p map[string]any)
			want string
		}{field, func(p map[string]any) { beat(p, 0)[field] = bad }, "proof_malformed:heartbeat"})
	}
	for _, bad := range []any{json.Number("-1"), json.Number("1.5"), json.Number("1e2"), 1.5} {
		bad := bad
		mut = append(mut, struct {
			name string
			f    func(p map[string]any)
			want string
		}{"interval_index", func(p map[string]any) { beat(p, 0)["interval_index"] = bad }, "proof_malformed:heartbeat"})
	}
	for _, m := range mut {
		p := fresh()
		m.f(p)
		if r := reason(p, key); r != m.want {
			t.Fatalf("%s: got %q, want %q", m.name, r, m.want)
		}
	}
	if r := reason([]any{}, key); r != "proof_malformed:type" {
		t.Fatal(r)
	}
	proofs := []any{decodeProof(t, v.Cases[2].Proof, true), fresh()}
	if ProofAppliesTo(proofs, v.AgentDID, key) == nil || ProofAppliesTo(proofs, "did:web:x", key) != nil || ProofAppliesTo(proofs[:1], v.AgentDID, key) != nil {
		t.Fatal("ProofAppliesTo")
	}
}

func TestHeartbeatShapeHelpers(t *testing.T) {
	for _, ok := range []string{"did:key:z6Mk", "did:web:example.com", "did:web:example.com%3A8443:a:b", "did:a1:x", "did:web::x"} {
		if !IsDIDSyntax(ok) {
			t.Fatal(ok)
		}
	}
	for _, bad := range []string{"did:Web:x", "did:web:", "did:web:x:", "did::x", "did:web", "dad:web:x", "did:web:a%2", "did:web:a%zz", "did:web:a b", "did:web:é"} {
		if IsDIDSyntax(bad) {
			t.Fatal(bad)
		}
	}
	a43 := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	if !IsCanaryValue("u"+a43) || IsCanaryValue("u"+a43[:42]+"B") || IsCanaryValue("u"+a43[:42]) || IsCanaryValue("z"+a43) || IsCanaryValue(5) {
		t.Fatal("canary")
	}
	if PredecessorProblem("genesis") != "" || PredecessorProblem(map[string]any{"session": "s"}) != "" ||
		PredecessorProblem(map[string]any{"session": ""}) == "" || PredecessorProblem(map[string]any{"session": "s", "x": 1}) == "" ||
		PredecessorProblem(nil) == "" {
		t.Fatal("predecessor")
	}
}

// ProofAppliesTo skips proofs for other DIDs before it counts, and checks at
// most MaxEquivocationProofsChecked proofs that name the DID.
func TestEquivocationAppliesCases(t *testing.T) {
	v := loadEquivocationVector(t)
	if v.MaxProofsChecked != MaxEquivocationProofsChecked || len(v.AppliesCases) != 4 {
		t.Fatalf("cap %d, %d cases", v.MaxProofsChecked, len(v.AppliesCases))
	}
	key := EquivocationKeyFromText(v.AgentDID)
	for _, c := range v.AppliesCases {
		proofs := make([]any, len(c.Proofs))
		for i, raw := range c.Proofs {
			proofs[i] = decodeProof(t, raw, false)
		}
		found := ProofAppliesTo(proofs, v.AgentDID, key)
		index := -1
		for i, p := range proofs {
			if found != nil && fmt.Sprintf("%p", p) == fmt.Sprintf("%p", found) {
				index = i
				break
			}
		}
		want := -1
		if c.ExpectedIndex != nil {
			want = *c.ExpectedIndex
		}
		if index != want {
			t.Fatalf("%s: got index %d, want %d", c.Name, index, want)
		}
	}
}
