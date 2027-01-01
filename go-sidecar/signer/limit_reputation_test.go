package signer

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"testing"
	"time"
)

// holdsVector: every member want names is in got; numbers agree within 1e-12.
func holdsVector(want, got any) bool {
	number := func(v any) (float64, bool) {
		switch n := v.(type) {
		case json.Number:
			f, err := n.Float64()
			return f, err == nil
		case float64:
			return n, true
		}
		return 0, false
	}
	switch w := want.(type) {
	case map[string]any:
		g, ok := got.(map[string]any)
		if !ok {
			return false
		}
		for name, value := range w {
			have, there := g[name]
			if !there || !holdsVector(value, have) {
				return false
			}
		}
		return true
	case []any:
		g, ok := got.([]any)
		if !ok || len(g) != len(w) {
			return false
		}
		for i := range w {
			if !holdsVector(w[i], g[i]) {
				return false
			}
		}
		return true
	}
	if a, ok := number(want); ok {
		b, ok := number(got)
		return ok && math.Abs(a-b) <= 1e-12
	}
	return want == got
}

func TestSharedReputationVectors(t *testing.T) {
	raw, err := os.ReadFile("../../test-vectors/reputation/vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Cases []struct {
			Name, Store string
			Request     json.RawMessage
			Expect      json.RawMessage
		}
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	stores := map[string]LimitStore{}
	for _, c := range vector.Cases {
		var request map[string]any
		var want any
		if err := decodeExact(c.Request, &request); err != nil {
			t.Fatal(err)
		}
		if err := decodeExact(c.Expect, &want); err != nil {
			t.Fatal(err)
		}
		if fn, _ := request["fn"].(string); fn == "reputation.score" {
			request["requirePostQuantum"] = false // the vectors hold receipts with one signature
		}
		var got map[string]any
		if c.Store != "" {
			if stores[c.Store] == nil {
				stores[c.Store] = NewMemoryLimitStore(0)
			}
			answer, err := runLimit(stores[c.Store], request)
			if err != nil {
				t.Fatalf("%s: %v", c.Name, err)
			}
			got = answer
		} else if err := limitsCall(request, &got); err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if !holdsVector(want, any(got)) {
			t.Errorf("%s: want %s got %v", c.Name, c.Expect, got)
		}
	}
}

func TestReputationEngine(t *testing.T) {
	store := NewMemoryLimitStore(0)
	const did = "did:web:a.example"
	step := func(got ReputationScore, err error, want float64) {
		t.Helper()
		if err != nil || got.Score != want {
			t.Fatal(got, err)
		}
	}
	got, err := NewReputationEngine(store, nil).RecordSuccess(did)
	step(got, err, 51)
	engine := NewReputationEngine(store, nil)
	got, err = engine.RecordFailure(did)
	step(got, err, 49)
	got, err = engine.Slash(did, 40)
	step(got, err, 9)
	got, err = engine.Reset(did)
	step(got, err, 50)
	var refused *LimitRefusedError
	if _, err := NewReputationEngine(brokenStore{read: errors.New("down")}, nil).GetScore(did); !errors.As(err, &refused) {
		t.Fatal(err)
	}
}

func TestReputationRecordsAndLedger(t *testing.T) {
	bank, arbiter, agent := limitSigner(t), limitSigner(t), limitSigner(t)
	key := bank.PublicKeyEd25519()
	ledger := NewReputationLedger(func(did string) any {
		if did == bank.DID() {
			return key
		}
		return nil
	}, ScoreOptions{})
	must := func(record map[string]any, err error) map[string]any {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return record
	}
	check := func(c RecordCheck, err error, want bool) {
		t.Helper()
		if err != nil || c.Allowed != want {
			t.Fatal(c, err)
		}
	}
	met := true
	receipt := must(BuildStateReceipt(bank, StateReceiptOptions{
		Agent: agent.DID(), InteractionID: "i-1", Action: "pay", Result: "success", SLAMet: &met,
	}))
	c, err := VerifyStateReceipt(receipt, key)
	check(c, err, true)
	c, err = VerifyStateReceipt(receipt, arbiter.PublicKeyEd25519())
	check(c, err, false)
	for _, want := range []bool{true, false} {
		added, err := ledger.Append(receipt)
		if err != nil || added != want {
			t.Fatal(added, err)
		}
	}
	if count, err := ledger.Count(agent.DID()); err != nil || count != 1 {
		t.Fatal(count, err)
	}
	if root, err := ledger.Root(agent.DID()); err != nil || root == "" {
		t.Fatal(root, err)
	}
	snapshot := must(ledger.Snapshot(bank, agent.DID(), time.Time{}, 600))
	c, err = VerifyReputationCredential(snapshot, key, VerifyRecordOptions{Subject: agent.DID()})
	check(c, err, true)
	decision, err := EvaluateReputation(ReputationValue{Snapshot: snapshot, PublicKey: key}, PolicyForStakes("low"), agent.DID(), time.Time{})
	if err != nil || !decision.Allowed {
		t.Fatal(decision, err)
	}
	score, err := ledger.Score(agent.DID(), time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	full := score["score"].(map[string]any)
	value := map[string]any{"composite": full["composite"], "dimensions": full["dimensions"]}
	decision, err = EvaluateReputation(ReputationValue{Computed: value}, ReputationPolicy{MinDimensions: map[string]float64{"nothing": 1}}, agent.DID(), time.Time{})
	if err != nil || decision.Allowed {
		t.Fatal(decision, err)
	}
	proof := must(BuildReputationProof(bank, ReputationProofOptions{
		Agent: agent.DID(), Score: value, Predicates: []ScorePredicate{{Path: "composite", Op: ">=", Value: 50}},
	}))
	c, err = VerifyReputationProof(proof, key, VerifyRecordOptions{Subject: agent.DID()})
	check(c, err, true)

	dispute := must(BuildDispute(agent, receipt, "not mine", time.Time{}))
	digest, err := ReceiptDigest(receipt)
	if err != nil || dispute["credentialSubject"].(map[string]any)["receipt"].(map[string]any)["digest"] != digest {
		t.Fatal(digest, err)
	}
	resolution := must(BuildDisputeResolution(arbiter, dispute, true, "", time.Time{}))
	if left, err := ledger.ApplyResolution(resolution, arbiter.PublicKeyEd25519()); err != nil || !left {
		t.Fatal(left, err)
	}
	if count, err := ledger.Count(agent.DID()); err != nil || count != 0 {
		t.Fatal(count, err)
	}
	if _, err := ledger.ApplyResolution(resolution, key); err == nil {
		t.Fatal("a resolution was taken under another key")
	}
	if pointer, err := ReputationPointer("https://r.example", "", "", ""); err != nil || pointer["kind"] != "reputation" {
		t.Fatal(pointer, err)
	}
}

// A receipt that arrives while a snapshot is made never changes the count the
// snapshot signs: it is the number of receipts under its evidence root.
func TestSnapshotCountMatchesItsRoot(t *testing.T) {
	bank, agent := limitSigner(t), limitSigner(t)
	key := bank.PublicKeyEd25519()
	receipt := func(id string) map[string]any {
		record, err := BuildStateReceipt(bank, StateReceiptOptions{
			Agent: agent.DID(), InteractionID: id, Action: "pay", Result: "success",
		})
		if err != nil {
			t.Fatal(err)
		}
		return record
	}
	late := receipt("i-2")
	var ledger *ReputationLedger
	arrive := false
	ledger = NewReputationLedger(func(did string) any {
		if arrive {
			arrive = false
			if added, err := ledger.Append(late); err != nil || !added {
				t.Fatal(added, err)
			}
		}
		return key
	}, ScoreOptions{})
	if added, err := ledger.Append(receipt("i-1")); err != nil || !added {
		t.Fatal(added, err)
	}
	arrive = true
	snapshot, err := ledger.Snapshot(bank, agent.DID(), time.Time{}, 600)
	if err != nil {
		t.Fatal(err)
	}
	subject := snapshot["credentialSubject"].(map[string]any)
	if count := fmt.Sprint(subject["receiptCount"]); count != "1" {
		t.Fatalf("the snapshot signs %s receipts under a root of one", count)
	}
}

func TestDisputedReceiptSignedAgainIsLeftOutWhereTheOriginalNeverArrived(t *testing.T) {
	bank, shop, arbiter, agent := limitSigner(t), limitSigner(t), limitSigner(t), limitSigner(t)
	keys := map[string]any{bank.DID(): bank.PublicKeyEd25519(), shop.DID(): shop.PublicKeyEd25519()}
	ledger := NewReputationLedger(func(did string) any { return keys[did] }, ScoreOptions{})
	receipt := func(by *Signer, interaction string) map[string]any {
		record, err := BuildStateReceipt(by, StateReceiptOptions{
			Agent: agent.DID(), InteractionID: interaction, Action: "pay", Result: "failure",
		})
		if err != nil {
			t.Fatal(err)
		}
		return record
	}
	original := receipt(bank, "i-1")
	dispute, err := BuildDispute(agent, original, "not mine", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	resolution, err := BuildDisputeResolution(arbiter, dispute, true, "", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	again := receipt(bank, "i-1")
	if again["id"] == original["id"] {
		t.Fatal("the copy kept the id")
	}
	for _, one := range []map[string]any{again, receipt(bank, "i-2"), receipt(shop, "i-1")} {
		if added, err := ledger.Append(one); err != nil || !added {
			t.Fatal(added, err)
		}
	}
	if left, err := ledger.ApplyResolution(resolution, arbiter.PublicKeyEd25519()); err != nil || left {
		t.Fatal(left, err)
	}
	// Another receipt from the same issuer, and the other issuer's about the
	// same interaction, still count.
	if count, err := ledger.Count(agent.DID()); err != nil || count != 2 {
		t.Fatal(count, err)
	}
	score, err := ledger.Score(agent.DID(), time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	left, _ := json.Marshal(score["leftOut"])
	if string(left) != `[{"index":0,"reason":"reputation_receipt_excluded"}]` {
		t.Fatal(string(left))
	}
}
