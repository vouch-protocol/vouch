package signer

import (
	"testing"

	"github.com/cloudflare/circl/sign"
	circled "github.com/cloudflare/circl/sign/ed25519"
)

// pqFleetChain is a grant from root to a and a's leaf, both with both proofs.
func pqFleetChain(t *testing.T, p flatParties) []map[string]any {
	t.Helper()
	grant := mustSignHybrid(t, p.root, SignOptions{Intent: grantTo(p.a.DID(), nil), ValidSeconds: 3600})
	leaf := mustSignHybrid(t, p.a, SignOptions{Intent: readIntent(nil), ParentCredential: grant, ValidSeconds: 300})
	return []map[string]any{grant, leaf}
}

// classicalProof keeps only the Ed25519 proof of a credential with both.
func classicalProof(t *testing.T, cred map[string]any) map[string]any {
	t.Helper()
	proofs, ok := cred["proof"].([]any)
	if !ok || len(proofs) != 2 {
		t.Fatalf("not a proof set: %v", cred["proof"])
	}
	out := make(map[string]any, len(cred))
	for k, v := range cred {
		out[k] = v
	}
	out["proof"] = proofs[0]
	return out
}

func pins(signers ...*Signer) map[string]sign.PublicKey {
	out := make(map[string]sign.PublicKey, len(signers))
	for _, s := range signers {
		out[s.DID()] = s.PublicKeyMLDSA()
	}
	return out
}

func TestFleetPostQuantumByDefault(t *testing.T) {
	realPQDefaults(t)
	p := newFlatParties(t)
	roots := fleetRoots(p.root)
	creds := pqFleetChain(t, p)
	run := func(creds []map[string]any, keys map[string]sign.PublicKey, require *bool) FleetResult {
		return VerifyDelegatedChain(creds, VerifyDelegatedChainOptions{
			TrustedRoot: roots, WithoutReplay: true, MLDSAKeys: keys, RequirePostQuantum: require,
		})
	}

	// Both proofs, both keys pinned: accepted by default.
	if r := run(creds, pins(p.root, p.a), nil); !r.OK {
		t.Fatalf("a chain with both proofs and pinned keys was refused: %s (%s)", r.Reason, r.Code)
	}
	// Both proofs, no ML-DSA key known for the root.
	if r := run(creds, nil, nil); r.OK || r.Reason != "credential 0 needs an ML-DSA key" {
		t.Errorf("no pinned key: %v %q", r.OK, r.Reason)
	}
	// The wrong ML-DSA key for the root.
	wrong := pins(p.a)
	wrong[p.root.DID()] = p.b.PublicKeyMLDSA()
	if r := run(creds, wrong, nil); r.OK {
		t.Error("a chain was accepted with the wrong ML-DSA key")
	}
	// Ed25519 proofs only: refused by default, accepted with the opt-out.
	classical := []map[string]any{
		mustSign(t, p.root, SignOptions{Intent: grantTo(p.a.DID(), nil), ValidSeconds: 3600, PostQuantum: Bool(false)}),
	}
	classical = append(classical, mustSign(t, p.a, SignOptions{Intent: readIntent(nil), ParentCredential: classical[0], ValidSeconds: 300, PostQuantum: Bool(false)}))
	if r := run(classical, nil, nil); r.OK || r.Reason != "credential 0 failed verification" || r.Code != "link_signature_invalid" {
		t.Errorf("an Ed25519-only chain by default: %v %q %q", r.OK, r.Reason, r.Code)
	}
	if r := run(classical, nil, Bool(true)); r.OK {
		t.Error("an Ed25519-only chain passed with RequirePostQuantum true")
	}
	if r := run(classical, nil, Bool(false)); !r.OK {
		t.Errorf("an Ed25519-only chain with the opt-out: %s", r.Reason)
	}
	// A stripped ML-DSA proof is refused while it is required, and also with
	// the opt-out when the issuer's ML-DSA key is pinned.
	stripped := []map[string]any{classicalProof(t, creds[0]), creds[1]}
	if r := run(stripped, pins(p.root, p.a), nil); r.OK {
		t.Error("a grant with its ML-DSA proof stripped was accepted")
	}
	if r := run(stripped, pins(p.root, p.a), Bool(false)); r.OK {
		t.Error("a stripped grant was accepted with its ML-DSA key pinned and the opt-out")
	}
	strippedLeaf := []map[string]any{creds[0], classicalProof(t, creds[1])}
	if r := run(strippedLeaf, pins(p.root, p.a), Bool(false)); r.OK {
		t.Error("a stripped leaf was accepted with its ML-DSA key pinned and the opt-out")
	}
}

// A pinned key that cannot be written refuses the chain rather than dropping
// the requirement.
func TestFleetRefusesAnUnusableMLDSAPin(t *testing.T) {
	realPQDefaults(t)
	p := newFlatParties(t)
	creds := pqFleetChain(t, p)
	notMLDSA, _, err := circled.Scheme().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	keys := pins(p.a)
	keys[p.root.DID()] = notMLDSA
	r := VerifyDelegatedChain(creds, VerifyDelegatedChainOptions{
		TrustedRoot: fleetRoots(p.root), WithoutReplay: true, MLDSAKeys: keys, RequirePostQuantum: Bool(false),
	})
	if r.OK {
		t.Fatal("a chain was accepted with an unusable ML-DSA pin")
	}
}
