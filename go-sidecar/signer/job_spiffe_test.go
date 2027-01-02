package signer_test

import (
	"crypto/ed25519"
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
	"github.com/vouch-protocol/vouch/go-sidecar/spiffe"
)

// At a guard that pins the card's owner and checks the caller's workload, the
// binding is held to the rule the call was checked under: both proofs, with the
// lead's ML-DSA key named by the card, pinned, or published in its DID
// document. A lead whose ML-DSA key nothing names is refused.
func TestACallUnderAPinnedCardIsCheckedAgainstItsWorkload(t *testing.T) {
	const workload, other = "spiffe://example.org/lead", "spiffe://example.org/other"
	const no, named, pinned, published = "key not known", "key named by the card", "key pinned", "key published"
	for _, tc := range []struct {
		known                     string
		bothOnBinding, bothOnCall bool
		peer, detail              string
	}{
		{no, true, true, workload, signer.GuardDetailFailed},
		{named, true, true, workload, ""},
		{named, false, true, workload, spiffe.DetailBindingInvalid},
		{named, true, false, workload, signer.GuardDetailFailed},
		{named, true, true, other, spiffe.DetailMismatch},
		{named, true, true, "", spiffe.DetailNoPeer},
		{pinned, true, true, workload, ""},
		{pinned, false, true, workload, spiffe.DetailBindingInvalid},
		{pinned, true, false, workload, signer.GuardDetailFailed},
		{published, true, true, workload, ""},
		{published, false, true, workload, spiffe.DetailBindingInvalid},
		{published, true, false, workload, signer.GuardDetailFailed},
	} {
		f := newToolJob(t)
		made, err := signer.GenerateIdentity("")
		if err != nil {
			t.Fatal(err)
		}
		if tc.known == published {
			made.DID = "did:web:lead.example.com"
		}
		_, mldsa, err := signer.GenerateMLDSAKey(signer.AlgorithmMLDSA44)
		if err != nil {
			t.Fatal(err)
		}
		lead, err := signer.LoadAgentIdentity(signer.Config{DID: made.DID, Ed25519Seed: made.Seed, MLDSAPrivateKey: mldsa})
		if err != nil {
			t.Fatal(err)
		}
		to := lead.DID()
		if tc.known == named {
			if to, err = lead.AgentLine(); err != nil {
				t.Fatal(err)
			}
		}
		card, err := f.owner.JobCard(jobPrompt, signer.JobCardOptions{
			To: to, Tools: jobTools, Target: guardTarget, Store: f.store,
			Approve: func(string, map[string]any) bool { return true },
		})
		if err != nil {
			t.Fatal(err)
		}
		method := lead.Signer().VerificationMethodID()
		binding, err := spiffe.IssueBindingForID(lead.DID(), method, ed25519.NewKeyFromSeed(made.Seed), workload,
			spiffe.IssueOptions{MLDSAPrivateKey: mldsa, PostQuantum: signer.Bool(tc.bothOnBinding)})
		if err != nil {
			t.Fatal(err)
		}
		bindings, err := spiffe.NewBindings([]map[string]any{binding}, spiffe.BindingsOptions{})
		if err != nil {
			t.Fatal(err)
		}
		pin := func(agent *signer.AgentIdentity) map[string]any {
			ed, err := agent.Signer().PublicKeyMultikey()
			if err != nil {
				t.Fatal(err)
			}
			ml, err := agent.Signer().PublicKeyMLDSAMultikey()
			if err != nil {
				t.Fatal(err)
			}
			return map[string]any{"ed25519": ed, "mldsa": ml}
		}
		keys := map[string]any{f.owner.DID(): pin(f.owner)}
		options := []signer.GuardOption{
			signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)), signer.WithGuardLog(nil),
			signer.WithGuardJobStore(f.store), signer.WithGuardPeerCheck(bindings),
		}
		if tc.known == pinned {
			keys[lead.DID()] = pin(lead)
		}
		if tc.known == published {
			own, second := pin(lead), lead.Signer().MLDSAVerificationMethodID()
			key := func(id string, multikey any) any {
				return map[string]any{"id": id, "type": "Multikey", "controller": lead.DID(), "publicKeyMultibase": multikey}
			}
			document := map[string]any{
				"id":                 lead.DID(),
				"verificationMethod": []any{key(method, own["ed25519"]), key(second, own["mldsa"])},
				"assertionMethod":    []any{method, second},
			}
			options = append(options, signer.WithGuardDIDDocumentFetcher(func(string) (map[string]any, error) { return document, nil }))
		}
		guard, err := loadPolicy(t, map[string]any{
			"target": guardTarget, "rules": allowAll, "checks": map[string]any{"revocation": false}, "audit": false,
			"trust": map[string]any{"roots": []any{f.owner.DID()}, "keys": keys},
		}).Guard(options...)
		if err != nil {
			t.Fatal(err)
		}
		request, err := lead.SignCall("crm_lookup", map[string]any{"customer_id": "C1"},
			signer.SignCallOptions{ParentChain: []map[string]any{card}, PostQuantum: signer.Bool(tc.bothOnCall)})
		if err != nil {
			t.Fatal(err)
		}
		d := guard.CheckCall(request, signer.CheckCallOptions{PeerSpiffeID: tc.peer})
		if d.Allowed != (tc.detail == "") || d.Detail != tc.detail {
			t.Errorf("%+v: %+v", tc, d)
		}
	}
}
