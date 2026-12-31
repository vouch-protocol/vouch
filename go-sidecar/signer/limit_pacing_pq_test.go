package signer

// Pacing records with one proof, the default, and with two.

import (
	"bytes"
	"encoding/json"
	"log"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign"
)

const (
	proofNeeded = "post_quantum_required"
	keyMissing  = "mldsa_key_missing"
)

// What a program written for sidecar 1.0.0 may hold these functions as.
var (
	_ func(*Signer, map[string]any) (map[string]any, error)                                  = EndorseEpoch
	_ func(*Signer, map[string]any) (map[string]any, error)                                  = EndorseAuthorization
	_ func(*Signer, string, map[string]any) (map[string]any, error)                          = RuntimeAttestation
	_ func(string, []map[string]any, map[string]any) (*Census, []string, error)              = BuildCensus
	_ func(map[string]any, []map[string]any, QuorumPolicy, map[string]any) ([]string, error) = VerifyEpoch
)

func TestPacingRecordsWithTwoProofs(t *testing.T) {
	a, bare := didKeySignerFor(t, 1, true), didKeySignerFor(t, 1, false)
	keys := map[string]any{a.DID(): a.PublicKeyEd25519()}
	known := PacingProofs{MLDSAKeys: map[string]sign.PublicKey{a.DID(): a.PublicKeyMLDSA()}}
	policy, err := NewQuorumPolicy([]string{a.DID()}, 1)
	if err != nil {
		t.Fatal(err)
	}
	record, err := PaceEpoch(PaceEpochOptions{Epoch: 1, PaceLambda: 0.001, EffectiveFrom: time.Now().Add(-time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	two := PacingSigning{PostQuantum: Bool(true)}
	both, err := EndorseEpochWith(a, record, two)
	if err != nil {
		t.Fatal(err)
	}
	if proofs, _ := both["proof"].([]any); len(proofs) != 2 {
		t.Fatalf("proof %v", both["proof"])
	}
	one, err := EndorseEpoch(a, record)
	if err != nil {
		t.Fatal(err)
	}
	if _, single := one["proof"].(map[string]any); !single {
		t.Fatalf("proof %v", one["proof"])
	}
	if _, err := EndorseEpochWith(bare, record, two); err == nil || !strings.Contains(err.Error(), "post-quantum") {
		t.Fatal(err)
	}

	var said bytes.Buffer
	before := log.Writer()
	log.SetOutput(&said)
	t.Cleanup(func() { log.SetOutput(before) })
	for _, c := range []struct {
		record map[string]any
		how    PacingProofs
		want   string // the reason, or "" for none
		line   string // what the log says, or "" for nothing
	}{
		{one, PacingProofs{}, "", "only the Ed25519 signature of a record from " + a.DID()},
		{one, PacingProofs{}, "", ""}, // said once for each signer
		{one, PacingProofs{RequirePostQuantum: Bool(false)}, "", ""},
		{one, PacingProofs{RequirePostQuantum: Bool(true)}, proofNeeded, ""},
		{one, known, proofNeeded, ""},
		{one, PacingProofs{MLDSAKeys: known.MLDSAKeys, RequirePostQuantum: Bool(false)}, proofNeeded, ""},
		{both, known, "", ""},
		{both, PacingProofs{}, keyMissing, "has two signatures, and no ML-DSA key was given"},
		{both, PacingProofs{RequirePostQuantum: Bool(false)}, "", ""},
	} {
		said.Reset()
		reasons, err := VerifyEpochWith(record, []map[string]any{c.record}, policy, keys, c.how)
		if err != nil {
			t.Fatal(err)
		}
		if (c.want == "" && len(reasons) != 0) || (c.want != "" && !slices.Contains(reasons, c.want)) {
			t.Errorf("%+v: %v", c, reasons)
		}
		if (c.line == "") != (said.Len() == 0) || !strings.Contains(said.String(), c.line) {
			t.Errorf("%+v: the log says %q", c, said.String())
		}
	}

	text, err := json.Marshal(map[string]any{"record": record, "endorsements": []any{both}})
	if err != nil {
		t.Fatal(err)
	}
	keep := func(opts PaceKeeperOptions) PaceAnswer {
		opts.Store, opts.NewKeeper = NewMemoryLimitStore(0), true
		answer, err := NewPaceKeeper(policy, keys, opts).Accept([]string{string(text)}, time.Time{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return answer
	}
	if got := keep(PaceKeeperOptions{MLDSAKeys: known.MLDSAKeys}); !got.Allowed {
		t.Fatal(got)
	}
	said.Reset()
	if got := keep(PaceKeeperOptions{}); got.Allowed {
		t.Fatal(got)
	}
	if lines := strings.Count(said.String(), "\n"); lines != 1 {
		t.Fatalf("%d lines: %s", lines, said.String())
	}
}

func TestAnOversightAuthorizationIsForOneStep(t *testing.T) {
	a := didKeySignerFor(t, 1, true)
	keys := map[string]any{a.DID(): a.PublicKeyEd25519()}
	known := map[string]sign.PublicKey{a.DID(): a.PublicKeyMLDSA()}
	receipt, err := OversightReceipt(a, OversightReceiptOptions{
		WorkClass: "human-review", Measure: 8, Period: "2027-01", ArtifactDigests: []string{"uA"}, Nonce: "n-1", PostQuantum: Bool(true),
	})
	if err != nil {
		t.Fatal(err)
	}
	found, err := AccumulateOversight(AccumulateOversightOptions{
		Receipts: []map[string]any{receipt}, StepArtifacts: []string{"uA"}, Period: "2027-01",
		PublicKeys: keys, MLDSAKeys: known,
	})
	if err != nil {
		t.Fatal(err)
	}
	made, err := AuthorizeOversightStep(a, AuthorizeOversightStepOptions{
		StepID: "step-1", ComputeMeasure: 1, Ratio: 1,
		Accumulation: found["accumulation"].(map[string]any), Ledger: found["ledger"].(map[string]any), PostQuantum: Bool(true),
	})
	if err != nil {
		t.Fatal(err)
	}
	for step, want := range map[string][]string{"": {}, "step-1": {}, "step-2": {"wrong_step"}} {
		got, err := VerifyOversightAuthorization(VerifyOversightAuthorizationOptions{
			Authorization: made["credential"], PublicKey: a.PublicKeyEd25519(), ExpectedStep: step, MLDSAKeys: known,
		})
		if err != nil || !slices.Equal(got, want) {
			t.Fatal(step, got, err)
		}
	}
}
