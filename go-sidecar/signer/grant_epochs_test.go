package signer_test

// Grant epochs at the Go guard (tests/test_grant_epochs.py is the
// reference). The Go guard has no authority source, so the check runs only
// with WithGuardEpochs; then a delegated call is accepted only when its
// grant's intent.delegateeEpoch equals the epoch the source knows for the
// caller, and a refused call marks nothing used.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

const epochTool = "tool-call"

type epochWorld struct {
	owner, gov, worker party
	standing           map[string]any
	authority          ed25519.PrivateKey
	authorityDID       string
	epochs             *signer.AuthorityEpochs
}

func newEpochWorld(t *testing.T) epochWorld {
	t.Helper()
	w := epochWorld{owner: newParty(t), gov: newParty(t), worker: newParty(t)}
	var err error
	w.standing, err = w.owner.sign.Sign(signer.SignOptions{
		Intent:       map[string]any{"action": "pay", "target": "t", "resource": epochTool, "delegatee": w.gov.did},
		ValidSeconds: 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	w.authority = priv
	if w.authorityDID, err = signer.DIDKeyFromEd25519(pub); err != nil {
		t.Fatal(err)
	}
	if w.epochs, err = signer.NewAuthorityEpochs(map[string]ed25519.PublicKey{w.authorityDID: pub}); err != nil {
		t.Fatal(err)
	}
	return w
}

func signedState(t *testing.T, priv ed25519.PrivateKey, issuer, subject string, epoch int64) map[string]any {
	t.Helper()
	from := time.Now().Add(-time.Second)
	cred, err := signer.BuildAuthorityState(signer.BuildAuthorityStateOptions{
		IssuerDID: issuer, AuthorityEpoch: epoch, Status: signer.StatusActive, ValidSeconds: 300,
		ValidFrom: from, CredentialID: fmt.Sprintf("urn:uuid:%d", time.Now().UnixNano()), SubjectDID: subject,
	})
	if err != nil {
		t.Fatal(err)
	}
	proof, err := signer.BuildDataIntegrityProof(cred, signer.BuildProofOptions{
		PrivateKey: priv, VerificationMethod: issuer + "#key-1", Created: from,
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(proof)
	var pm map[string]any
	_ = json.Unmarshal(raw, &pm)
	cred["proof"] = pm
	return cred
}

func (w epochWorld) publish(t *testing.T, epoch int64) int64 {
	t.Helper()
	got, err := w.epochs.Publish(signedState(t, w.authority, w.authorityDID, w.worker.did, epoch))
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// task is gov's grant to the worker, recording epoch when it is not nil.
func (w epochWorld) task(t *testing.T, epoch any) []map[string]any {
	t.Helper()
	intent := map[string]any{"action": "pay", "target": "t", "resource": epochTool, "delegatee": w.worker.did}
	if epoch != nil {
		intent[signer.GrantEpochKey] = epoch
	}
	grant, err := w.gov.sign.Sign(signer.SignOptions{Intent: intent, ParentCredential: w.standing, ValidSeconds: 600})
	if err != nil {
		t.Fatal(err)
	}
	chain, err := signer.GrantChain([]map[string]any{w.standing}, grant)
	if err != nil {
		t.Fatal(err)
	}
	return chain
}

func (w epochWorld) call(t *testing.T, chain []map[string]any, name string) map[string]any {
	t.Helper()
	cred, err := w.worker.sign.Sign(signer.SignOptions{
		Intent:      map[string]any{"action": "pay", "target": "t", "resource": epochTool + "/" + name},
		ParentChain: chain, ValidSeconds: 60,
	})
	if err != nil {
		t.Fatal(err)
	}
	return cred
}

func (w epochWorld) guard(t *testing.T, opts ...signer.GuardOption) *signer.Guard {
	t.Helper()
	g, err := loadPolicy(t, map[string]any{
		"target": "t",
		"trust":  map[string]any{"roots": []any{w.owner.did}},
		"checks": map[string]any{"chain": "required", "revocation": false},
		"rules":  []any{map[string]any{"did": "*", "allow": []any{map[string]any{"action": "pay", "resource": epochTool + "/**"}}}},
	}).Guard(append([]signer.GuardOption{
		signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)),
		signer.WithGuardClock(time.Now),
		signer.WithGuardLog(nil),
	}, opts...)...)
	if err != nil {
		t.Fatalf("guard: %v", err)
	}
	return g
}

func epochCall(name string) signer.GuardCall {
	return signer.GuardCall{Action: "pay", Resource: epochTool + "/" + name}
}

func TestGrantEpochsAreOffWithoutASource(t *testing.T) {
	w := newEpochWorld(t)
	if d := w.guard(t).Check(w.call(t, w.task(t, nil), "x"), epochCall("x")); !d.Allowed {
		t.Fatalf("refused: %+v", d)
	}
}

func TestGrantEpochsRefuseAGrantThatRecordsNone(t *testing.T) {
	w := newEpochWorld(t)
	w.publish(t, 0)
	d := w.guard(t, signer.WithGuardEpochs(w.epochs)).Check(w.call(t, w.task(t, nil), "x"), epochCall("x"))
	if d.Allowed || d.Reason != signer.GuardReasonAuthorityNotFresh || d.Detail != signer.GuardDetailGrantEpoch || d.Note != "grant_epoch_missing" {
		t.Fatalf("got %+v", d)
	}
}

func TestGrantEpochsOnlyTheKnownEpochPasses(t *testing.T) {
	for i, tc := range []struct {
		recorded any
		note     string
	}{
		{0, ""},
		{1, "grant_epoch_ahead:grant=1,current=0"},
		{"0", "grant_epoch_malformed"},
		{true, "grant_epoch_malformed"},
		{-1, "grant_epoch_malformed"},
		{0.5, "grant_epoch_malformed"},
		{int64(1) << 53, "grant_epoch_malformed"},
	} {
		w := newEpochWorld(t)
		w.publish(t, 0)
		name := fmt.Sprintf("c%d", i)
		d := w.guard(t, signer.WithGuardEpochs(w.epochs)).Check(w.call(t, w.task(t, tc.recorded), name), epochCall(name))
		if d.Allowed != (tc.note == "") || d.Note != tc.note {
			t.Fatalf("%v: got %+v, want note %q", tc.recorded, d, tc.note)
		}
	}
}

func TestGrantEpochsACancelEndsOlderGrants(t *testing.T) {
	w := newEpochWorld(t)
	w.publish(t, 0)
	g := w.guard(t, signer.WithGuardEpochs(w.epochs))
	old := [][]map[string]any{w.task(t, 0), w.task(t, 0)}
	if d := g.Check(w.call(t, old[0], "a"), epochCall("a")); !d.Allowed {
		t.Fatalf("before the cancel: %+v", d)
	}
	if got := w.publish(t, 1); got != 1 {
		t.Fatalf("epoch %d", got)
	}
	if got := w.publish(t, 0); got != 1 {
		t.Fatalf("an old state lowered the epoch to %d", got)
	}
	for i, chain := range old {
		name := fmt.Sprintf("b%d", i)
		if d := g.Check(w.call(t, chain, name), epochCall(name)); d.Note != "grant_epoch_stale:grant=0,current=1" {
			t.Fatalf("after the cancel: %+v", d)
		}
	}
	if d := g.Check(w.call(t, w.task(t, 1), "c"), epochCall("c")); !d.Allowed {
		t.Fatalf("a grant under the new epoch: %+v", d)
	}
}

type failingEpochs struct{}

type unreachable struct{}

func (unreachable) Error() string { return "unreachable" }

func (failingEpochs) Epoch(string) (int64, bool, error) { return 0, false, unreachable{} }

func TestGrantEpochsUnknownWorkerAndFailingSource(t *testing.T) {
	w := newEpochWorld(t)
	if d := w.guard(t, signer.WithGuardEpochs(w.epochs)).Check(w.call(t, w.task(t, 0), "x"), epochCall("x")); d.Note != "authority_epoch_unknown" {
		t.Fatalf("unknown: %+v", d)
	}
	if d := w.guard(t, signer.WithGuardEpochs(failingEpochs{})).Check(w.call(t, w.task(t, 0), "y"), epochCall("y")); d.Note != "epoch_source_failed:unreachable" {
		t.Fatalf("failing: %+v", d)
	}
}

func TestGrantEpochsCannotBeEditedAfterSigning(t *testing.T) {
	w := newEpochWorld(t)
	w.publish(t, 0)
	cred := w.call(t, w.task(t, 1), "x")
	raw, _ := json.Marshal(cred)
	var edited map[string]any
	_ = json.Unmarshal(raw, &edited)
	chain := edited["credentialSubject"].(map[string]any)["delegationChain"].([]any)
	last := chain[len(chain)-1].(map[string]any)
	last["parentCredential"].(map[string]any)["credentialSubject"].(map[string]any)["intent"].(map[string]any)[signer.GrantEpochKey] = 0
	d := w.guard(t, signer.WithGuardEpochs(w.epochs)).Check(edited, epochCall("x"))
	if d.Allowed || d.Reason == signer.GuardReasonAuthorityNotFresh {
		t.Fatalf("an edited epoch: %+v", d)
	}
}

func TestGrantEpochsARefusedAheadCallUsesNothing(t *testing.T) {
	w := newEpochWorld(t)
	w.publish(t, 0)
	g := w.guard(t, signer.WithGuardEpochs(w.epochs))
	cred := w.call(t, w.task(t, 1), "x")
	if d := g.Check(cred, epochCall("x")); d.Note != "grant_epoch_ahead:grant=1,current=0" {
		t.Fatalf("ahead: %+v", d)
	}
	w.publish(t, 1)
	if d := g.Check(cred, epochCall("x")); !d.Allowed {
		t.Fatalf("after catching up: %+v", d)
	}
	if d := g.Check(cred, epochCall("x")); d.Reason != signer.GuardReasonAlreadyUsed {
		t.Fatalf("replay: %+v", d)
	}
}

// readings is a revoked list that says what is next, and counts.
type readings struct {
	texts []string
	read  int
}

func (r *readings) Read() (string, bool, error) {
	text := r.texts[min(r.read, len(r.texts)-1)]
	r.read++
	return text, true, nil
}

func stopping(t *testing.T, w epochWorld, list signer.GuardRevokedList, epochs signer.GuardEpochSource) *signer.Guard {
	t.Helper()
	p := loadPolicy(t, map[string]any{
		"target": "t",
		"trust":  map[string]any{"roots": []any{w.owner.did}},
		"checks": map[string]any{"chain": "required", "revocation": false},
		"rules":  []any{map[string]any{"did": "*", "allow": []any{map[string]any{"action": "pay", "resource": epochTool + "/**"}}}},
	}).GuardPolicy()
	p.Revoked = list
	g, err := signer.NewGuard(p, signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)),
		signer.WithGuardLog(nil), signer.WithGuardEpochs(epochs))
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func revokedText(dids ...string) string {
	entries := []map[string]any{}
	for _, did := range dids {
		entries = append(entries, map[string]any{"did": did})
	}
	raw, _ := json.Marshal(map[string]any{"version": 1, "revoked": entries})
	return string(raw)
}

func TestGrantEpochsWithoutWhatARevokedAuthoritySaid(t *testing.T) {
	w := newEpochWorld(t)
	w.publish(t, 5)
	list := &readings{texts: []string{revokedText()}}
	g := stopping(t, w, list, w.epochs)
	chain := w.task(t, 5)
	list.read = 0
	if d := g.Check(w.call(t, chain, "a"), epochCall("a")); !d.Allowed || list.read != 1 {
		t.Fatalf("want one reading and yes, got %d %+v", list.read, d)
	}
	list.texts = []string{revokedText(w.authorityDID)}
	w.publish(t, 6)
	for _, epoch := range []int64{5, 6} {
		d := g.Check(w.call(t, w.task(t, epoch), "b"), epochCall("b"))
		if d.Allowed || d.Note != "authority_epoch_unknown" {
			t.Fatalf("epoch %d of a revoked authority: %+v", epoch, d)
		}
	}
	// A list that is no list refuses the call, and a source of the host's own
	// is asked as it is.
	list.texts = []string{""}
	if d := g.Check(w.call(t, w.task(t, 6), "c"), epochCall("c")); d.Allowed || d.Detail != signer.GuardDetailRevokedList {
		t.Fatalf("a list that is no list: %+v", d)
	}
	list.texts = []string{revokedText(w.authorityDID)}
	own := stopping(t, w, list, sharedEpochs{w.epochs})
	if d := own.Check(w.call(t, w.task(t, 6), "d"), epochCall("d")); d.Allowed || d.Note != "grant_epoch_stale:grant=6,current=7" {
		t.Fatalf("a source of the host's own: %+v", d)
	}
}

// sharedEpochs learns of epochs elsewhere too.
type sharedEpochs struct{ *signer.AuthorityEpochs }

func (sharedEpochs) Epoch(string) (int64, bool, error) { return 7, true, nil }

func TestAuthorityEpochsRefusesAnUntrustedState(t *testing.T) {
	w := newEpochWorld(t)
	w.publish(t, 2)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	stranger, _ := signer.DIDKeyFromEd25519(pub)
	if _, err := w.epochs.Publish(signedState(t, priv, stranger, w.worker.did, 9)); err == nil {
		t.Fatal("an untrusted state was kept")
	}
	if epoch, known, err := w.epochs.Epoch(w.worker.did); err != nil || !known || epoch != 2 {
		t.Fatalf("epoch %d %v %v", epoch, known, err)
	}
	if _, known, _ := w.epochs.Epoch(w.owner.did); known {
		t.Fatal("an unpublished DID has an epoch")
	}
	if _, err := signer.NewAuthorityEpochs(map[string]ed25519.PublicKey{}); err == nil {
		t.Fatal("an empty map was accepted")
	}
}
