package signer

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func epochToISO(sec int64) string {
	return time.Unix(sec, 0).UTC().Format("2006-01-02T15:04:05Z")
}

// --- Shared cross-language interop vector -----------------------------------

type intentVector struct {
	PublicKeyHex                string         `json:"public_key_hex"`
	EscrowPublicKeyHex          string         `json:"escrow_public_key_hex"`
	MLDSAPublicKey              string         `json:"mldsa_public_key"`
	EscrowMLDSAPublicKey        string         `json:"escrow_mldsa_public_key"`
	ClockSkewSeconds            int64          `json:"clock_skew_seconds"`
	ReferenceJustification      map[string]any `json:"reference_justification"`
	ExpectedJustificationDigest string         `json:"expected_justification_digest"`
	ExpectedArtifactDigest      string         `json:"expected_artifact_digest"`
	Cases                       []intentCase   `json:"cases"`
}

type intentCase struct {
	Name           string         `json:"name"`
	Tier           int            `json:"tier"`
	LastPulse      string         `json:"last_pulse"`
	Now            string         `json:"now"`
	Credential     map[string]any `json:"credential"`
	ExpectedReason *string        `json:"expected_reason"`
	ExpectedCheck  *string        `json:"expected_check_reason"`
}

func loadIntentVector(t *testing.T) intentVector {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	repoRoot := filepath.Clean(filepath.Join(wd, "..", ".."))
	raw, err := os.ReadFile(filepath.Join(repoRoot, "test-vectors", "intent-recheck", "vector.json"))
	if err != nil {
		t.Fatalf("read vector: %v", err)
	}
	var v intentVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("decode vector: %v", err)
	}
	return v
}

// The Go port must agree with the Python-generated vector on the SAME bytes: a
// Python-signed seal verifies here, justification_digest recomputes byte for byte,
// and VerifyIntentFreshness returns the SAME reason for every case.
func TestIntentRecheckSharedVector(t *testing.T) {
	v := loadIntentVector(t)
	pubBytes, err := hex.DecodeString(v.PublicKeyHex)
	if err != nil {
		t.Fatalf("decode public key: %v", err)
	}
	pub := ed25519.PublicKey(pubBytes)

	digest, err := JustificationDigest(v.ReferenceJustification)
	if err != nil {
		t.Fatalf("justification digest: %v", err)
	}
	if digest != v.ExpectedJustificationDigest {
		t.Fatalf("justification digest mismatch: got %s want %s", digest, v.ExpectedJustificationDigest)
	}

	art, err := ArtifactDigest(map[string]any{"text": "please move $500 to savings"})
	if err != nil {
		t.Fatalf("artifact digest: %v", err)
	}
	if art != v.ExpectedArtifactDigest {
		t.Fatalf("artifact digest mismatch: got %s want %s", art, v.ExpectedArtifactDigest)
	}

	escrowBytes, err := hex.DecodeString(v.EscrowPublicKeyHex)
	if err != nil || len(escrowBytes) != ed25519.PublicKeySize {
		t.Fatalf("decode escrow public key: %v", err)
	}
	escrowPub := ed25519.PublicKey(escrowBytes)
	if len(v.Cases) < 10 {
		t.Fatalf("expected the escrow cases, got %d cases", len(v.Cases))
	}
	// Every record of the vector carries both proofs, checked under the real
	// default.
	opts := RecordCheckOptions{
		MLDSAKey:           mldsaFromMultikey(t, v.MLDSAPublicKey),
		EscrowMLDSAKey:     mldsaFromMultikey(t, v.EscrowMLDSAPublicKey),
		RequirePostQuantum: Bool(true),
	}
	for _, c := range v.Cases {
		wantCheck := ""
		if c.ExpectedCheck != nil {
			wantCheck = *c.ExpectedCheck
		}
		check, err := CheckReasonedActionAt(c.Credential, pub, escrowPub, false, c.Now, v.ClockSkewSeconds, opts)
		if err != nil || check != wantCheck {
			t.Fatalf("case %s: CheckReasonedActionAt = %q (%v), want %q", c.Name, check, err, wantCheck)
		}
		// The shared vector is written against the reference max ages.
		got, err := VerifyIntentFreshness(c.Credential, c.Tier, c.LastPulse, ReferenceRequirement(c.Tier), escrowPub, c.Now, v.ClockSkewSeconds, opts)
		if err != nil {
			t.Fatalf("case %s: verify intent freshness: %v", c.Name, err)
		}
		want := ""
		if c.ExpectedReason != nil {
			want = *c.ExpectedReason
		}
		if got != want {
			t.Fatalf("case %s: verdict mismatch: got %q want %q", c.Name, got, want)
		}
	}
}

// --- Accept / reject matrix (built in Go) -----------------------------------

const (
	testPulse = "2026-08-02T10:00:00Z"
)

func testKey(t *testing.T) (ed25519.PrivateKey, ed25519.PublicKey) {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = 7
	}
	priv := ed25519.NewKeyFromSeed(seed)
	return priv, priv.Public().(ed25519.PublicKey)
}

func testIntent() map[string]any {
	return map[string]any{"action": "transfer_funds", "target": "account:9911", "resource": "/v1/xfer"}
}

func testAnchors(t *testing.T) []map[string]any {
	t.Helper()
	a, err := EvidenceAnchor("user asked", "urn:msg:42", map[string]any{"text": "go"}, "", "user_message")
	if err != nil {
		t.Fatal(err)
	}
	return []map[string]any{a}
}

const (
	testAgentDID  = "did:web:agent.example"
	testEscrowDID = "did:web:escrow.example"
)

func testEscrowKey() (ed25519.PrivateKey, ed25519.PublicKey) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = 9
	}
	priv := ed25519.NewKeyFromSeed(seed)
	return priv, priv.Public().(ed25519.PublicKey)
}

func testEscrow(t *testing.T) EscrowDepositor {
	t.Helper()
	priv, _ := testEscrowKey()
	return func(agent, digest, at string) (map[string]any, error) {
		return BuildEscrowReceipt(priv, testEscrowDID, testEscrowDID+"#key-1", agent, digest, at, "urn:uuid:receipt", RecordSignOptions{})
	}
}

// sealedAction signs a reasoned action whose digest the escrow witnessed at
// depositedAt ("" for no receipt), with the agent's own sealedAt.
func sealedAction(t *testing.T, sealedAt, depositedAt, execAt string, tier int) (map[string]any, ed25519.PublicKey) {
	t.Helper()
	priv, pub := testKey(t)
	level := tier
	just, err := BuildJustification(testIntent(), testAnchors(t), &level)
	if err != nil {
		t.Fatal(err)
	}
	opts := SignReasonedActionOptions{IncludeReasoning: true, SealedAt: sealedAt}
	if depositedAt != "" {
		digest, _ := JustificationDigest(just)
		receipt, err := testEscrow(t)(testAgentDID, digest, depositedAt)
		if err != nil {
			t.Fatal(err)
		}
		opts.EscrowReceipt = receipt
	}
	cred, err := SignReasonedAction(priv, testAgentDID, testAgentDID+"#key-1",
		testIntent(), just, execAt, "urn:uuid:test", opts)
	if err != nil {
		t.Fatal(err)
	}
	return cred, pub
}

func freshness(t *testing.T, cred map[string]any, tier int, pulse, now string) string {
	t.Helper()
	_, escrowPub := testEscrowKey()
	reason, err := VerifyIntentFreshness(cred, tier, pulse, DefaultRequirement(tier), escrowPub, now, 30, RecordCheckOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return reason
}

func TestFreshSealInWindowAccepts(t *testing.T) {
	cred, pub := sealedAction(t, "2026-08-02T10:00:10Z", "2026-08-02T10:00:10Z", "2026-08-02T10:00:20Z", TierHigh)
	if reason := freshness(t, cred, TierHigh, testPulse, "2026-08-02T10:00:20Z"); reason != "" {
		t.Fatalf("expected accept, got %q", reason)
	}
	_, escrowPub := testEscrowKey()
	if r, err := CheckReasonedActionAt(cred, pub, escrowPub, true, "2026-08-02T10:00:20Z", 30, RecordCheckOptions{}); r != "" || err != nil {
		t.Fatalf("signature/commitment should verify, got %q %v", r, err)
	}
}

func TestStaleSealInGapRejects(t *testing.T) {
	// attacker times the action: sealed before the pulse, executed after it
	cred, _ := sealedAction(t, "2026-08-02T09:59:50Z", "2026-08-02T09:59:50Z", "2026-08-02T10:00:20Z", TierHigh)
	reason := freshness(t, cred, TierHigh, testPulse, "2026-08-02T10:00:20Z")
	want := "intent_seal_stale:sealed_at=2026-08-02T09:59:50Z,last_pulse=2026-08-02T10:00:00Z"
	if reason != want {
		t.Fatalf("expected %q, got %q", want, reason)
	}
}

// The agent's own sealedAt is only its word: without a receipt a high tier
// refuses, and a sealedAt after the deposit, a deposit after execution, a
// forward-dated deposit and an execution time far from now are refused.
func TestSealTimeIsTheWitnessedDeposit(t *testing.T) {
	now := "2026-08-02T10:00:20Z"
	agentOnly, _ := sealedAction(t, "2026-08-02T10:00:10Z", "", "2026-08-02T10:00:20Z", TierHigh)
	if r := freshness(t, agentOnly, TierHigh, testPulse, now); r != "intent_seal_missing:tier=3" {
		t.Fatalf("agent seal without escrow: %q", r)
	}
	cases := []struct {
		sealed, deposited, exec, now, want string
	}{
		{"2026-08-02T10:00:15Z", "2026-08-02T10:00:10Z", "2026-08-02T10:00:20Z", now, ReasonSealAfterDeposit},
		{"2026-08-02T10:00:10Z", "2026-08-02T10:00:25Z", "2026-08-02T10:00:20Z", "2026-08-02T10:00:30Z", ReasonEscrowAfterExecution},
		{"2099-01-01T00:00:00Z", "2099-01-01T00:00:00Z", "2099-01-01T00:00:00Z", now, "intent_seal_future:sealed_at=2099-01-01T00:00:00Z"},
		{"2026-08-02T10:00:10Z", "2026-08-02T10:00:10Z", "2026-08-02T10:00:20Z", "2026-08-02T10:05:00Z", "intent_execution_not_current:valid_from=2026-08-02T10:00:20Z"},
	}
	for _, c := range cases {
		cred, _ := sealedAction(t, c.sealed, c.deposited, c.exec, TierHigh)
		if r := freshness(t, cred, TierHigh, testPulse, c.now); r != c.want {
			t.Errorf("sealed %s deposited %s exec %s now %s: got %q want %q", c.sealed, c.deposited, c.exec, c.now, r, c.want)
		}
	}
}

func TestReceiptMustBeTheEscrowsAndNameTheAgent(t *testing.T) {
	cred, pub := sealedAction(t, "2026-08-02T10:00:10Z", "2026-08-02T10:00:10Z", "2026-08-02T10:00:20Z", TierHigh)
	now := "2026-08-02T10:00:20Z"
	other, _, _ := ed25519.GenerateKey(nil)
	if r, _ := VerifyIntentFreshness(cred, TierHigh, testPulse, DefaultRequirement(TierHigh), other, now, 30, RecordCheckOptions{}); r != ReasonEscrowInvalid {
		t.Fatalf("wrong escrow key: %q", r)
	}
	if r, _ := VerifyIntentFreshness(cred, TierHigh, testPulse, DefaultRequirement(TierHigh), nil, now, 30, RecordCheckOptions{}); r != ReasonEscrowInvalid {
		t.Fatalf("no escrow key: %q", r)
	}
	// A receipt deposited for another agent.
	priv, _ := testKey(t)
	level := TierHigh
	just, _ := BuildJustification(testIntent(), testAnchors(t), &level)
	digest, _ := JustificationDigest(just)
	receipt, _ := testEscrow(t)("did:web:someone-else.example", digest, "2026-08-02T10:00:10Z")
	theirs, _ := SignReasonedAction(priv, testAgentDID, testAgentDID+"#key-1", testIntent(), just,
		"2026-08-02T10:00:20Z", "urn:uuid:x", SignReasonedActionOptions{EscrowReceipt: receipt})
	if r := freshness(t, theirs, TierHigh, testPulse, now); r != ReasonEscrowAgentMismatch {
		t.Fatalf("receipt for another agent: %q", r)
	}
	_, escrowPub := testEscrowKey()
	if r, _ := CheckReasonedActionAt(theirs, pub, escrowPub, false, now, 30, RecordCheckOptions{}); r != ReasonEscrowAgentMismatch {
		t.Fatalf("check, receipt for another agent: %q", r)
	}
	// Bad clock inputs are caller errors.
	for _, n := range []string{"2026-08-02T10:00:20", "garbage"} {
		if _, err := VerifyIntentFreshness(cred, TierHigh, testPulse, DefaultRequirement(TierHigh), escrowPub, n, 30, RecordCheckOptions{}); err == nil {
			t.Errorf("now %q accepted", n)
		}
	}
	if _, err := CheckReasonedActionAt(cred, pub, escrowPub, false, now, 121, RecordCheckOptions{}); err == nil {
		t.Error("skew 121 accepted")
	}
}

// An escrow writes a copy of the receipt's @context into its proof. The same
// signed receipt without it (the earlier form) verifies too. A proof @context
// that is not an exact copy is refused in either proof shape, even one that
// passes general Data Integrity verification.
func TestEscrowReceiptTakesOnlyACopiedProofContext(t *testing.T) {
	_, escrowPub := testEscrowKey()
	receipt, err := testEscrow(t)(testAgentDID, "uTG39IDdmiPTyAKDnfjQOxrgjyoEbdAs_mhtxL_RkoCk", "2026-08-02T10:00:10Z")
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := VerifyEscrowReceipt(receipt, escrowPub, RecordCheckOptions{}); !ok {
		t.Fatal("escrow receipt should verify")
	}
	proof := receipt["proof"].(map[string]any)
	if _, has := proof["@context"]; !has {
		t.Fatal("the escrow's proof carries no @context")
	}
	withProof := func(p any) map[string]any {
		out := map[string]any{}
		for k, v := range receipt {
			out[k] = v
		}
		out["proof"] = p
		return out
	}
	older := map[string]any{}
	for k, v := range proof {
		if k != "@context" {
			older[k] = v
		}
	}
	if ok, _ := VerifyEscrowReceipt(withProof(older), escrowPub, RecordCheckOptions{}); !ok {
		t.Fatal("escrow receipt without a proof @context refused")
	}
	odd := map[string]any{}
	for k, v := range proof {
		odd[k] = v
	}
	odd["@context"] = []any{"https://other.example"}
	if ok, subject := VerifyEscrowReceipt(withProof(odd), escrowPub, RecordCheckOptions{}); ok || subject != nil {
		t.Fatal("escrow receipt with another proof @context accepted")
	}
	if ok, _ := VerifyEscrowReceipt(withProof([]any{odd}), escrowPub, RecordCheckOptions{}); ok {
		t.Fatal("escrow receipt with another proof @context in a list accepted")
	}
}

func TestCheckReasonedActionRefusesSealAfterExecutionAndFuture(t *testing.T) {
	_, escrowPub := testEscrowKey()
	late, pub := sealedAction(t, "2026-08-02T10:00:30Z", "", "2026-08-02T10:00:20Z", TierRoutine)
	if r, _ := CheckReasonedActionAt(late, pub, escrowPub, false, "2026-08-02T10:00:40Z", 30, RecordCheckOptions{}); r != ReasonSealAfterExecution {
		t.Fatalf("seal after execution: %q", r)
	}
	future, _ := sealedAction(t, "2099-01-01T00:00:00Z", "", "2099-01-01T00:00:00Z", TierRoutine)
	if r, _ := CheckReasonedActionAt(future, pub, escrowPub, false, "2026-08-02T10:00:40Z", 30, RecordCheckOptions{}); r != ReasonSealInFuture {
		t.Fatalf("forward-dated seal: %q", r)
	}
	// A proof made for another purpose is not the agent's assertion.
	cred, _ := sealedAction(t, "2026-08-02T10:00:10Z", "", "2026-08-02T10:00:20Z", TierRoutine)
	cred["proof"].(map[string]any)["proofPurpose"] = "authentication"
	if r, _ := CheckReasonedActionAt(cred, pub, escrowPub, false, "2026-08-02T10:00:20Z", 30, RecordCheckOptions{}); r != ReasonInvalidProof {
		t.Fatalf("authentication proof: %q", r)
	}
}

func TestFreshResealInGapAccepts(t *testing.T) {
	priv, pub := testKey(t)
	level := TierHigh
	now := "2026-08-02T10:05:00Z"
	cred, err := ResealIntentWithEscrow(priv, testAgentDID, testAgentDID+"#key-1",
		testIntent(), testAnchors(t), &level, now, "urn:uuid:reseal", true, testEscrow(t), RecordSignOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if reason := freshness(t, cred, TierHigh, now, now); reason != "" {
		t.Fatalf("expected accept after reseal, got %q", reason)
	}
	_, escrowPub := testEscrowKey()
	if r, err := CheckReasonedActionAt(cred, pub, escrowPub, true, now, 30, RecordCheckOptions{}); r != "" || err != nil {
		t.Fatalf("resealed credential should verify, got %q %v", r, err)
	}
	if got := SealTimestamp(cred); got != now {
		t.Fatalf("seal timestamp: got %q want %q", got, now)
	}
	// Without an escrow the reseal cannot satisfy a high tier.
	plain, err := ResealIntent(priv, testAgentDID, testAgentDID+"#key-1",
		testIntent(), testAnchors(t), &level, now, "urn:uuid:reseal2", true, RecordSignOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if reason := freshness(t, plain, TierHigh, now, now); reason != "intent_seal_missing:tier=3" {
		t.Fatalf("reseal without escrow: %q", reason)
	}
}

func TestNonSensitiveTierIgnoresStaleSeal(t *testing.T) {
	cred, _ := sealedAction(t, "2026-08-02T09:59:50Z", "", "2026-08-02T10:00:20Z", TierRoutine)
	if reason := freshness(t, cred, TierRoutine, testPulse, "2026-08-02T10:00:20Z"); reason != "" {
		t.Fatalf("routine tier should accept a stale seal, got %q", reason)
	}
}

func TestSensitiveTierWithoutSealIsMissing(t *testing.T) {
	priv, _ := testKey(t)
	level := TierHigh
	just, _ := BuildJustification(testIntent(), testAnchors(t), &level)
	cred, err := SignReasonedAction(priv, testAgentDID, testAgentDID+"#key-1",
		testIntent(), just, "2026-08-02T10:00:20Z", "urn:uuid:noseal", SignReasonedActionOptions{IncludeReasoning: true})
	if err != nil {
		t.Fatal(err)
	}
	if reason := freshness(t, cred, TierHigh, testPulse, "2026-08-02T10:00:20Z"); reason != "intent_seal_missing:tier=3" {
		t.Fatalf("expected intent_seal_missing:tier=3, got %q", reason)
	}
}

// An attacker timing an action mid-interval still hits the seal, across a sweep of
// gap positions.
func TestAdversarialTimingStillHitsSeal(t *testing.T) {
	for offset := int64(65); offset < 600; offset += 45 {
		sealed := "2026-08-02T09:59:55Z" // just before the 10:00:00 pulse
		execEpoch, _ := isoEpoch(testPulse)
		execAt := epochToISO(execEpoch + offset)
		crossed := epochToISO(execEpoch + (offset/60)*60)
		cred, _ := sealedAction(t, sealed, sealed, execAt, TierHigh)
		reason := freshness(t, cred, TierHigh, crossed, execAt)
		if reason == "" || reason[:len(ReasonIntentSealStale)] != ReasonIntentSealStale {
			t.Fatalf("offset %d: expected stale rejection, got %q", offset, reason)
		}
	}
}

func TestDefaultPolicyBands(t *testing.T) {
	if DefaultRequirement(TierRoutine).RequireFreshSeal {
		t.Fatal("routine must not require a fresh seal")
	}
	for _, tier := range []int{TierHigh, TierCritical} {
		if d := DefaultRequirement(tier); !d.RequireFreshSeal || d.MaxAgeSeconds != math.MaxInt64 {
			t.Fatalf("tier %d: a fresh seal with no max age, got %+v", tier, d)
		}
	}
	if r := ReferenceRequirement(TierHigh); !r.RequireFreshSeal || r.MaxAgeSeconds != 300 {
		t.Fatalf("high tier reference: %+v", r)
	}
	if r := ReferenceRequirement(TierCritical); !r.RequireFreshSeal || r.MaxAgeSeconds != 60 {
		t.Fatalf("critical tier reference: %+v", r)
	}
	if ReferenceRequirement(TierRoutine).RequireFreshSeal {
		t.Fatal("routine reference must not require a fresh seal")
	}
}

// The proof of a reasoned action is stamped with the time of signing, as the
// reference stamps it, not with the action's own validFrom.
func TestReasonedActionProofIsStampedWhenSigned(t *testing.T) {
	priv, _ := testKey(t)
	level := TierHigh
	just, _ := BuildJustification(testIntent(), testAnchors(t), &level)
	before := time.Now().UTC().Add(-2 * time.Second)
	cred, err := SignReasonedAction(priv, testAgentDID, testAgentDID+"#key-1",
		testIntent(), just, "2026-08-02T10:00:20Z", "urn:uuid:stamp", SignReasonedActionOptions{IncludeReasoning: true})
	if err != nil {
		t.Fatal(err)
	}
	proof, _ := cred["proof"].(map[string]any)
	created, err := time.Parse(time.RFC3339, proof["created"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if created.Before(before) || created.After(time.Now().UTC().Add(2*time.Second)) {
		t.Fatalf("proof created %v is not the time of signing", proof["created"])
	}
	if cred["validFrom"] != "2026-08-02T10:00:20Z" {
		t.Fatalf("validFrom changed: %v", cred["validFrom"])
	}
}
