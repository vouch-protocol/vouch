package signer

import (
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign"
)

// Reasoned actions and escrow receipts carry two separate proofs, Ed25519 and
// ML-DSA, and every check needs both unless told otherwise. These tests run
// with the real defaults.

func mldsaFromMultikey(t *testing.T, text string) sign.PublicKey {
	t.Helper()
	_, raw, err := MultikeyDecode(text)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ParseMLDSAPublicKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

const pqAt = "2026-08-02T10:00:10Z"

type pqRecords struct {
	receipt, action           map[string]any
	agent, escrow             ed25519.PublicKey
	agentMLDSA, escrowMLDSA   sign.PublicKey
	agentSecret, escrowSecret sign.PrivateKey
}

// signedPair signs a receipt and the action that carries it, each with both
// proofs when postQuantum is nil.
func signedPair(t *testing.T, postQuantum *bool) pqRecords {
	t.Helper()
	priv, pub := testKey(t)
	escrowPriv, escrowPub := testEscrowKey()
	r := pqRecords{agent: pub, escrow: escrowPub, agentSecret: testMLDSAKey(t), escrowSecret: testMLDSAKey(t)}
	r.agentMLDSA, r.escrowMLDSA = mldsaPublicOf(r.agentSecret), mldsaPublicOf(r.escrowSecret)
	level := TierHigh
	just, err := BuildJustification(testIntent(), testAnchors(t), &level)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := JustificationDigest(just)
	if err != nil {
		t.Fatal(err)
	}
	r.receipt, err = BuildEscrowReceipt(escrowPriv, testEscrowDID, testEscrowDID+"#key-1", testAgentDID, digest, pqAt,
		"urn:uuid:receipt", RecordSignOptions{MLDSAKey: r.escrowSecret, PostQuantum: postQuantum})
	if err != nil {
		t.Fatal(err)
	}
	r.action, err = SignReasonedAction(priv, testAgentDID, testAgentDID+"#key-1", testIntent(), just, pqAt, "urn:uuid:action",
		SignReasonedActionOptions{SealedAt: pqAt, EscrowReceipt: r.receipt, MLDSAKey: r.agentSecret, PostQuantum: postQuantum})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// answers gives the reason of the action check and of the freshness check, and
// whether the receipt verifies.
func (r pqRecords) answers(t *testing.T, action map[string]any, opts RecordCheckOptions) (string, string, bool) {
	t.Helper()
	check, err := CheckReasonedActionAt(action, r.agent, r.escrow, true, pqAt, 30, opts)
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := VerifyIntentFreshness(action, TierHigh, testPulse, DefaultRequirement(TierHigh), r.escrow, pqAt, 30, opts)
	if err != nil {
		t.Fatal(err)
	}
	ok, _ := VerifyEscrowReceipt(r.receipt, r.escrow, opts)
	return check, fresh, ok
}

func recordProofs(record map[string]any) int {
	if set, ok := record["proof"].([]any); ok {
		return len(set)
	}
	return 1
}

// firstProofOnly is the record with its Ed25519 proof alone.
func firstProofOnly(t *testing.T, record map[string]any) map[string]any {
	t.Helper()
	set, ok := record["proof"].([]any)
	if !ok || len(set) != 2 {
		t.Fatalf("expected two proofs, got %v", record["proof"])
	}
	out := map[string]any{}
	for k, v := range record {
		out[k] = v
	}
	out["proof"] = set[0]
	return out
}

func TestRecordsCarryBothProofsByDefault(t *testing.T) {
	realPQDefaults(t)
	r := signedPair(t, nil)
	if recordProofs(r.receipt) != 2 || recordProofs(r.action) != 2 {
		t.Fatalf("receipt %d proofs, action %d", recordProofs(r.receipt), recordProofs(r.action))
	}
	both := RecordCheckOptions{MLDSAKey: r.agentMLDSA, EscrowMLDSAKey: r.escrowMLDSA}
	if check, fresh, ok := r.answers(t, r.action, both); check != "" || fresh != "" || !ok {
		t.Fatalf("got %q %q %v", check, fresh, ok)
	}
	// No ML-DSA keys: the proof sets cannot be checked.
	for _, opts := range []RecordCheckOptions{{}, {RequirePostQuantum: Bool(false)}} {
		if check, fresh, ok := r.answers(t, r.action, opts); check != ReasonInvalidProof || fresh != ReasonEscrowInvalid || ok {
			t.Fatalf("no keys: %q %q %v", check, fresh, ok)
		}
	}
	// The wrong ML-DSA keys.
	swapped := RecordCheckOptions{MLDSAKey: r.escrowMLDSA, EscrowMLDSAKey: r.agentMLDSA}
	if check, fresh, ok := r.answers(t, r.action, swapped); check != ReasonInvalidProof || fresh != ReasonEscrowInvalid || ok {
		t.Fatalf("swapped keys: %q %q %v", check, fresh, ok)
	}
}

func TestEd25519OnlyRecordsNeedTheOptOutAndNoKnownKey(t *testing.T) {
	realPQDefaults(t)
	r := signedPair(t, Bool(false))
	if recordProofs(r.receipt) != 1 || recordProofs(r.action) != 1 {
		t.Fatal("expected one proof each")
	}
	if check, fresh, ok := r.answers(t, r.action, RecordCheckOptions{}); check != ReasonInvalidProof || fresh != ReasonEscrowInvalid || ok {
		t.Fatalf("default: %q %q %v", check, fresh, ok)
	}
	off := RecordCheckOptions{RequirePostQuantum: Bool(false)}
	if check, fresh, ok := r.answers(t, r.action, off); check != "" || fresh != "" || !ok {
		t.Fatalf("opted out: %q %q %v", check, fresh, ok)
	}
	// A known ML-DSA key always needs its proof.
	known := RecordCheckOptions{MLDSAKey: r.agentMLDSA, EscrowMLDSAKey: r.escrowMLDSA, RequirePostQuantum: Bool(false)}
	if check, fresh, ok := r.answers(t, r.action, known); check != ReasonInvalidProof || fresh != ReasonEscrowInvalid || ok {
		t.Fatalf("known keys: %q %q %v", check, fresh, ok)
	}
}

func TestStrippedMLDSAProofIsRefused(t *testing.T) {
	realPQDefaults(t)
	r := signedPair(t, nil)
	both := RecordCheckOptions{MLDSAKey: r.agentMLDSA, EscrowMLDSAKey: r.escrowMLDSA}
	stripped := firstProofOnly(t, r.action)
	for _, opts := range []RecordCheckOptions{both, {}} {
		check, err := CheckReasonedActionAt(stripped, r.agent, r.escrow, true, pqAt, 30, opts)
		if err != nil || check != ReasonInvalidProof {
			t.Fatalf("stripped action: %q %v", check, err)
		}
		if ok, _ := VerifyReasonedAction(stripped, r.agent, r.escrow, true, opts); ok {
			t.Fatal("stripped action accepted")
		}
	}
	if ok, _ := VerifyEscrowReceipt(firstProofOnly(t, r.receipt), r.escrow, both); ok {
		t.Fatal("stripped receipt accepted")
	}
}

func TestSigningWithNoMLDSAKeyRefusesUnlessOptedOut(t *testing.T) {
	realPQDefaults(t)
	priv, _ := testKey(t)
	level := TierHigh
	just, err := BuildJustification(testIntent(), testAnchors(t), &level)
	if err != nil {
		t.Fatal(err)
	}
	refused := func(what string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "holds no post-quantum key") {
			t.Errorf("%s: %v", what, err)
		}
	}
	_, err = BuildEscrowReceipt(priv, testEscrowDID, testEscrowDID+"#key-1", testAgentDID, "uAAAA", pqAt, "urn:uuid:r", RecordSignOptions{})
	refused("receipt", err)
	_, err = SignReasonedAction(priv, testAgentDID, testAgentDID+"#key-1", testIntent(), just, pqAt, "urn:uuid:a", SignReasonedActionOptions{})
	refused("action", err)
	_, err = ResealIntent(priv, testAgentDID, testAgentDID+"#key-1", testIntent(), testAnchors(t), &level, pqAt, "urn:uuid:s", true, RecordSignOptions{})
	refused("reseal", err)
	_, err = ResealIntentWithEscrow(priv, testAgentDID, testAgentDID+"#key-1", testIntent(), testAnchors(t), &level, pqAt, "urn:uuid:s", true,
		func(string, string, string) (map[string]any, error) { return nil, nil }, RecordSignOptions{})
	refused("reseal with escrow", err)
	resealed, err := ResealIntent(priv, testAgentDID, testAgentDID+"#key-1", testIntent(), testAnchors(t), &level, pqAt, "urn:uuid:s", true,
		RecordSignOptions{MLDSAKey: testMLDSAKey(t)})
	if err != nil || recordProofs(resealed) != 2 {
		t.Fatalf("reseal with a key: %v %v", resealed["proof"], err)
	}
}

// The guard's seal check follows the policy's post-quantum rule, with the
// escrow's ML-DSA key taken from the pin of its Ed25519 key.
func TestGuardSealNeedsTheEscrowsPinnedMLDSAKey(t *testing.T) {
	realPQDefaults(t)
	r := signedPair(t, nil)
	escrowText, err := EncodeEd25519Public(r.escrow)
	if err != nil {
		t.Fatal(err)
	}
	agentText, err := EncodeEd25519Public(r.agent)
	if err != nil {
		t.Fatal(err)
	}
	refusal := func(pin string, require *bool, credential map[string]any) string {
		t.Helper()
		g, err := NewGuard(GuardPolicy{
			Target: "account:9911", Rules: allowRules("critical"), RequirePostQuantum: require,
			Keys: map[string]GuardKey{
				testAgentDID:  {Ed25519: agentText, MLDSA: mldsaText(r.agentMLDSA)},
				testEscrowDID: {Ed25519: escrowText, MLDSA: pin},
			},
			Tiers: map[string]GuardTier{"critical": {TrustThreshold: 0.9, IntentSealMaxAge: Seconds(60)}},
		}, WithGuardLog(nil), WithGuardEscrowKey(r.escrow),
			WithGuardClock(func() time.Time { at, _ := parseISO8601(pqAt); return at }))
		if err != nil {
			t.Fatal(err)
		}
		return g.sealRefusal("critical", credential, testAgentDID, revokedReading{}, &onePulse{})
	}
	stripped := firstProofOnly(t, r.receipt)
	// The same action with the receipt's ML-DSA proof taken off. The seal
	// check does not read the agent's own proofs.
	text, err := json.Marshal(r.action)
	if err != nil {
		t.Fatal(err)
	}
	var alone map[string]any
	if err := json.Unmarshal(text, &alone); err != nil {
		t.Fatal(err)
	}
	justificationBlock(alone)["escrowReceipt"] = stripped
	if got := refusal(mldsaText(r.escrowMLDSA), nil, r.action); got != "" {
		t.Fatalf("both proofs, pinned: %q", got)
	}
	for name, got := range map[string]string{
		"no pin":               refusal("", nil, r.action),
		"another key pinned":   refusal(mldsaText(r.agentMLDSA), nil, r.action),
		"stripped receipt":     refusal(mldsaText(r.escrowMLDSA), nil, alone),
		"stripped, opted out":  refusal(mldsaText(r.escrowMLDSA), Bool(false), alone),
		"stripped, not pinned": refusal("", nil, alone),
	} {
		if got != ReasonEscrowInvalid {
			t.Errorf("%s: %q", name, got)
		}
	}
	if got := refusal("", Bool(false), alone); got != "" {
		t.Fatalf("opted out with no pin: %q", got)
	}
}
