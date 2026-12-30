package signer

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign"
)

// pqTrustChain is a root, a recognized issuer and an agent identity, each
// signed with both proofs (the default).
type pqTrustChain struct {
	root, issuer, agent *Signer
	recognized, ident   map[string]any
}

func newPQTrustChain(t *testing.T) pqTrustChain {
	t.Helper()
	c := pqTrustChain{root: didKeySigner(t), issuer: didKeySigner(t), agent: didKeySigner(t)}
	var err error
	if c.recognized, err = BuildRecognizedIssuer(c.root, RecognizedIssuerOptions{IssuerDID: c.issuer.DID()}); err != nil {
		t.Fatal(err)
	}
	if c.ident, err = BuildAgentIdentityCredential(c.issuer, BuildAgentIdentityCredentialOptions{
		SubjectDID: c.agent.DID(), Attributes: map[string]any{"owner": "Acme"},
	}); err != nil {
		t.Fatal(err)
	}
	return c
}

func (c pqTrustChain) verify(recognized, ident, action map[string]any, keys map[string]sign.PublicKey, require *bool) IdentityChainResult {
	return VerifyIdentityChain(VerifyIdentityChainOptions{
		IdentityCredential: ident, RecognizedIssuerCredential: recognized, TrustedRoot: c.root.DID(),
		RequiredAction: ActionIssueAgentIdentity, ActionCredential: action, WithoutReplay: true,
		MLDSAKeys: keys, RequirePostQuantum: require,
	})
}

func TestRootOfTrustSignsBothProofsByDefault(t *testing.T) {
	realPQDefaults(t)
	c := newPQTrustChain(t)
	for name, cred := range map[string]map[string]any{"recognized": c.recognized, "identity": c.ident} {
		proofs, ok := cred["proof"].([]any)
		if !ok || len(proofs) != 2 {
			t.Fatalf("%s: %v", name, cred["proof"])
		}
		for i, suite := range []string{CryptosuiteEddsaJcs2022, CryptosuiteMLDSA44Jcs2024} {
			if got := proofs[i].(map[string]any)["cryptosuite"]; got != suite {
				t.Fatalf("%s proof %d is %v, want %s", name, i, got, suite)
			}
		}
	}
	root, err := BuildRootOfTrust(c.root, RootOfTrustOptions{Name: "Root"})
	if err != nil {
		t.Fatal(err)
	}
	if proofs, ok := root["proof"].([]any); !ok || len(proofs) != 2 {
		t.Fatalf("root: %v", root["proof"])
	}
	single, err := BuildRootOfTrust(c.root, RootOfTrustOptions{Name: "Root", PostQuantum: Bool(false)})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := single["proof"].(map[string]any); !ok {
		t.Fatalf("the opt-out made %v", single["proof"])
	}
}

func TestRootOfTrustNeedsAnMLDSAKeyToSignBoth(t *testing.T) {
	realPQDefaults(t)
	id, err := GenerateIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	classical, err := New(Config{DID: id.DID, Ed25519Seed: id.Seed})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := BuildRootOfTrust(classical, RootOfTrustOptions{Name: "Root"}); err == nil || !strings.Contains(err.Error(), "holds no post-quantum key") {
		t.Fatalf("no ML-DSA key: %v", err)
	}
	if _, err := BuildRootOfTrust(classical, RootOfTrustOptions{Name: "Root", PostQuantum: Bool(false)}); err != nil {
		t.Fatalf("no ML-DSA key, opt-out: %v", err)
	}

	// A key held elsewhere signs with the Ed25519 key alone, and says how.
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	backend, err := NewBackend("did:web:root.example", private.Public().(ed25519.PublicKey), func(d []byte) []byte { return ed25519.Sign(private, d) }, 300)
	if err != nil {
		t.Fatal(err)
	}
	_, err = BuildRecognizedIssuer(backend, RecognizedIssuerOptions{IssuerDID: "did:web:issuer.example"})
	if err == nil || !strings.Contains(err.Error(), "held elsewhere") || !strings.Contains(err.Error(), "PostQuantum: signer.Bool(false)") {
		t.Fatalf("held elsewhere: %v", err)
	}
	if _, err := BuildRecognizedIssuer(backend, RecognizedIssuerOptions{IssuerDID: "did:web:issuer.example", PostQuantum: Bool(false)}); err != nil {
		t.Fatalf("held elsewhere, opt-out: %v", err)
	}
	// postQuantum in a build request must be true or false.
	if _, err := BuildTrustCredential(classical, map[string]any{"kind": "root", "name": "R", "postQuantum": "no"}, 0, 3600, time.Time{}, time.Time{}, ""); err == nil {
		t.Fatal("a postQuantum that is not true or false was taken")
	}
}

func TestIdentityChainRequiresPostQuantumByDefault(t *testing.T) {
	realPQDefaults(t)
	c := newPQTrustChain(t)
	all := pins(c.root, c.issuer, c.agent)
	if r := c.verify(c.recognized, c.ident, nil, all, nil); !r.Ok {
		t.Fatalf("both proofs, pinned keys: %q", r.Reason)
	}
	// No ML-DSA key for the root.
	if r := c.verify(c.recognized, c.ident, nil, pins(c.issuer), nil); r.Ok || r.Reason != "recognized_issuer_mldsa_key_missing" {
		t.Errorf("no root key: %v %q", r.Ok, r.Reason)
	}
	// The wrong ML-DSA key for the issuer.
	wrong := pins(c.root)
	wrong[c.issuer.DID()] = c.agent.PublicKeyMLDSA()
	if r := c.verify(c.recognized, c.ident, nil, wrong, nil); r.Ok {
		t.Error("the chain verified with the wrong ML-DSA key")
	}
	// A stripped ML-DSA proof: refused while required, and with the opt-out
	// while the issuer's key is pinned.
	stripped := classicalProof(t, c.ident)
	for _, require := range []*bool{nil, Bool(false)} {
		if r := c.verify(c.recognized, stripped, nil, all, require); r.Ok || r.Reason != "identity_post_quantum_required" {
			t.Errorf("stripped identity (require %v): %v %q", require, r.Ok, r.Reason)
		}
	}
	// Ed25519-only credentials: refused by default, accepted with the opt-out.
	rec, err := BuildRecognizedIssuer(c.root, RecognizedIssuerOptions{IssuerDID: c.issuer.DID(), PostQuantum: Bool(false)})
	if err != nil {
		t.Fatal(err)
	}
	ident, err := BuildAgentIdentityCredential(c.issuer, BuildAgentIdentityCredentialOptions{
		SubjectDID: c.agent.DID(), Attributes: map[string]any{"owner": "Acme"}, PostQuantum: Bool(false),
	})
	if err != nil {
		t.Fatal(err)
	}
	if r := c.verify(rec, ident, nil, nil, nil); r.Ok || r.Reason != "recognized_issuer_post_quantum_required" {
		t.Errorf("Ed25519 only, by default: %v %q", r.Ok, r.Reason)
	}
	if r := c.verify(rec, ident, nil, nil, Bool(false)); !r.Ok {
		t.Errorf("Ed25519 only, with the opt-out: %q", r.Reason)
	}
}

func TestIdentityChainChecksTheActionWithTheAgentsMLDSAKey(t *testing.T) {
	realPQDefaults(t)
	c := newPQTrustChain(t)
	all := pins(c.root, c.issuer, c.agent)
	action := func(opts SignOptions) map[string]any {
		opts.Intent = map[string]any{"action": "buy", "target": "shop", "resource": "cart/1"}
		opts.ValidSeconds = 300
		return mustSign(t, c.agent, opts)
	}
	both := action(SignOptions{})
	if r := c.verify(c.recognized, c.ident, both, all, nil); !r.Ok || r.Action == nil {
		t.Fatalf("an action with both proofs and the agent's key: %q", r.Reason)
	}
	// The agent's ML-DSA key not known: the action is refused while required.
	if r := c.verify(c.recognized, c.ident, action(SignOptions{}), pins(c.root, c.issuer), nil); r.Ok {
		t.Error("an action was accepted with no ML-DSA key for the agent")
	}
	// The wrong key for the agent.
	wrong := pins(c.root, c.issuer)
	wrong[c.agent.DID()] = c.root.PublicKeyMLDSA()
	if r := c.verify(c.recognized, c.ident, action(SignOptions{}), wrong, nil); r.Ok {
		t.Error("an action was accepted with the wrong ML-DSA key")
	}
	// An Ed25519-only action: refused by default, accepted with the opt-out
	// when the agent's key is not pinned, refused when it is.
	classical := func() map[string]any { return action(SignOptions{PostQuantum: Bool(false)}) }
	if r := c.verify(c.recognized, c.ident, classical(), all, nil); r.Ok {
		t.Error("an Ed25519-only action was accepted by default")
	}
	if r := c.verify(c.recognized, c.ident, classical(), all, Bool(false)); r.Ok {
		t.Error("an Ed25519-only action was accepted with the agent's ML-DSA key pinned")
	}
	if r := c.verify(c.recognized, c.ident, classical(), pins(c.root, c.issuer), Bool(false)); !r.Ok {
		t.Errorf("an Ed25519-only action with the opt-out: %q", r.Reason)
	}
}
