package robotics

import (
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// withEd25519ProofOnly is cred with only its Ed25519 proof left.
func withEd25519ProofOnly(t *testing.T, cred map[string]any) map[string]any {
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

func TestRobotIdentityChainIsPostQuantumByDefault(t *testing.T) {
	s := buildRobotScenario(t, nil)
	for name, cred := range map[string]map[string]any{"recognized": s.recognized, "authority": s.authority} {
		if proofs, ok := cred["proof"].([]any); !ok || len(proofs) != 2 {
			t.Fatalf("the %s credential does not carry both proofs: %v", name, cred["proof"])
		}
	}
	run := func(authority, recognized map[string]any, keys map[string]sign.PublicKey, require *bool) RobotIdentityChainResult {
		return VerifyRobotIdentityChain(authority, recognized, s.robotHWCred, VerifyRobotIdentityChainOptions{
			TrustedRoot: s.root.DID(), RobotPublicKey: s.robot.PublicKeyEd25519(), MLDSAKeys: keys, RequirePostQuantum: require,
		})
	}
	if r := run(s.authority, s.recognized, s.pins(), nil); !r.Ok || !r.HardwareRooted {
		t.Fatalf("both proofs and pinned keys: %q", r.Reason)
	}
	// No ML-DSA key pinned for the root.
	if r := run(s.authority, s.recognized, mldsaPins(s.manufacturer), nil); r.Ok || r.Reason != "recognized_issuer_mldsa_key_missing" {
		t.Errorf("no pinned root key: %v %q", r.Ok, r.Reason)
	}
	// The wrong ML-DSA key for the manufacturer.
	wrong := mldsaPins(s.root)
	wrong[s.manufacturer.DID()] = s.robot.PublicKeyMLDSA()
	if r := run(s.authority, s.recognized, wrong, nil); r.Ok {
		t.Error("the chain verified with the wrong ML-DSA key")
	}
	// A stripped ML-DSA proof is refused, also with the opt-out while the
	// issuer's ML-DSA key is pinned.
	stripped := withEd25519ProofOnly(t, s.authority)
	for _, require := range []*bool{nil, signer.Bool(false)} {
		if r := run(stripped, s.recognized, s.pins(), require); r.Ok || r.Reason != "identity_post_quantum_required" {
			t.Errorf("stripped identity (require %v): %v %q", require, r.Ok, r.Reason)
		}
	}

	// Ed25519-only credentials: refused by default, accepted with the opt-out.
	recognized, err := signer.BuildRecognizedIssuer(s.root, signer.RecognizedIssuerOptions{
		IssuerDID: s.manufacturer.DID(), RecognizedActions: []string{ActionIssueRobotIdentity}, PostQuantum: signer.Bool(false),
	})
	if err != nil {
		t.Fatal(err)
	}
	authority, err := BuildRobotIdentityCredential(s.manufacturer, BuildRobotIdentityCredentialOptions{
		RobotDID: s.robot.DID(), HardwareKeyMultibase: s.robotKeyMB, Attributes: robotAttrs, PostQuantum: signer.Bool(false),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, single := authority["proof"].(map[string]any); !single {
		t.Fatalf("the opt-out made %v", authority["proof"])
	}
	if r := run(authority, recognized, nil, nil); r.Ok || r.Reason != "recognized_issuer_post_quantum_required" {
		t.Errorf("Ed25519 only, by default: %v %q", r.Ok, r.Reason)
	}
	if r := run(authority, recognized, nil, signer.Bool(false)); !r.Ok {
		t.Errorf("Ed25519 only, with the opt-out: %q", r.Reason)
	}
}

func TestRobotIdentityBuildNeedsAnMLDSAKeyByDefault(t *testing.T) {
	s := buildRobotScenario(t, nil)
	classical, err := signer.New(signer.Config{DID: s.manufacturer.DID(), Ed25519Seed: filled(0x12)})
	if err != nil {
		t.Fatal(err)
	}
	opts := BuildRobotIdentityCredentialOptions{RobotDID: s.robot.DID(), HardwareKeyMultibase: s.robotKeyMB, Attributes: robotAttrs}
	if _, err := BuildRobotIdentityCredential(classical, opts); err == nil || !strings.Contains(err.Error(), "holds no post-quantum key") {
		t.Fatalf("a signer with no ML-DSA key: %v", err)
	}
	opts.PostQuantum = signer.Bool(false)
	if _, err := BuildRobotIdentityCredential(classical, opts); err != nil {
		t.Fatalf("with the opt-out: %v", err)
	}
}
