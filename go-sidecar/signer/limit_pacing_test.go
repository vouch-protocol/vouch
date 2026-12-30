package signer

import (
	"encoding/json"
	"math"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestPaceKeeperKeepsTheStricterPace(t *testing.T) {
	a, b := limitSigner(t), limitSigner(t)
	policy, err := NewQuorumPolicy([]string{a.DID(), b.DID()}, 2)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]any{a.DID(): a.PublicKeyEd25519(), b.DID(): b.PublicKeyEd25519()}
	candidate := func(epoch int64, rate float64, signers ...*Signer) string {
		record, err := PaceEpoch(PaceEpochOptions{Epoch: epoch, PaceLambda: rate, EffectiveFrom: time.Now().Add(-time.Minute)})
		if err != nil {
			t.Fatal(err)
		}
		endorsements := []map[string]any{}
		for _, signer := range signers {
			endorsement, err := EndorseEpoch(signer, record)
			if err != nil {
				t.Fatal(err)
			}
			endorsements = append(endorsements, endorsement)
		}
		text, err := json.Marshal(map[string]any{"record": record, "endorsements": endorsements})
		if err != nil {
			t.Fatal(err)
		}
		return string(text)
	}
	path := filepath.Join(t.TempDir(), "limits.json")
	accept := func(opts PaceKeeperOptions, candidates ...string) PaceAnswer {
		store, err := NewFileLimitStore(path)
		if err != nil {
			t.Fatal(err)
		}
		opts.Store = store
		answer, err := NewPaceKeeper(policy, keys, opts).Accept(candidates, time.Time{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return answer
	}
	older, newer := candidate(1, 0.001, a, b), candidate(2, 0.5, a, b)
	if got := accept(PaceKeeperOptions{}, newer); got.Allowed || !slices.Contains(got.Reasons, "floor_needed") {
		t.Fatal(got)
	}
	if got := accept(PaceKeeperOptions{NewKeeper: true}, newer); !got.Allowed || got.Pace["epoch"] != json.Number("2") {
		t.Fatal(got)
	}
	if got := accept(PaceKeeperOptions{}, older); got.Changed || got.Pace["paceLambda"] != json.Number("0.5") {
		t.Fatal(got)
	}
	// Signed by a key that is not the holder's, in the holder's name.
	imposter := newTestSigner(t, a.DID())
	got := accept(PaceKeeperOptions{}, candidate(3, 0.0001, imposter, imposter))
	if !slices.Contains(got.Candidates[0], "invalid_endorsement") || got.Pace["epoch"] != json.Number("2") {
		t.Fatal(got)
	}
}

func TestLoadAuthorizationBindsTheWeights(t *testing.T) {
	a := limitSigner(t)
	policy, err := NewQuorumPolicy([]string{a.DID()}, 1)
	if err != nil {
		t.Fatal(err)
	}
	tensors := []Tensor{{Name: "w", Bytes: []byte{1, 2, 3}}}
	identifier, err := IdentifierFor(tensors)
	if err != nil {
		t.Fatal(err)
	}
	record, err := LoadAuthorization(LoadAuthorizationOptions{
		WeightIdentifier: identifier, AnchoredAt: time.Now().Add(-time.Minute),
		Envelope: map[string]any{"maxConsequenceClass": "routine", "maxCalls": 10},
	})
	if err != nil {
		t.Fatal(err)
	}
	endorsement, err := EndorseAuthorization(a, record)
	if err != nil {
		t.Fatal(err)
	}
	opts := CheckLoadOptions{
		Record: record, Endorsements: []map[string]any{endorsement}, Policy: policy,
		HolderPublicKeys: map[string]any{a.DID(): a.PublicKeyEd25519()}, Tensors: tensors, DeploymentClass: "routine",
	}
	decision, err := CheckLoad(opts)
	if err != nil || !decision.Admitted {
		t.Fatal(decision, err)
	}
	opts.Tensors = []Tensor{{Name: "w", Bytes: []byte{9}}}
	decision, err = CheckLoad(opts)
	if err != nil || decision.Admitted {
		t.Fatal(decision, err)
	}
	if seconds, err := HalfLifeSeconds(0); err != nil || !math.IsInf(seconds, 1) {
		t.Fatal(seconds, err)
	}
}
