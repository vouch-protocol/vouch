package policy

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// pqSigner is a did:key identity with an ML-DSA-44 key, and its two
// Multikeys.
func pqSigner(t *testing.T) (*signer.Signer, string, string) {
	t.Helper()
	id, err := signer.GenerateIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	_, mldsa, err := signer.GenerateMLDSAKey(signer.AlgorithmMLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	s, err := signer.New(signer.Config{DID: id.DID, Ed25519Seed: id.Seed, MLDSAPrivateKey: mldsa})
	if err != nil {
		t.Fatal(err)
	}
	ed, err := s.PublicKeyMultikey()
	if err != nil {
		t.Fatal(err)
	}
	ml, err := s.PublicKeyMLDSAMultikey()
	if err != nil {
		t.Fatal(err)
	}
	return s, ed, ml
}

func TestWithTrustKeyPinsBothKeys(t *testing.T) {
	s, ed, ml := pqSigner(t)
	rules := NewRules(WithTarget("crm"), WithIssuers(s.DID()), WithTrustKey(s.DID(), ed, ml)).Allow("read", "customers/**")
	p, err := rules.Policy()
	if err != nil {
		t.Fatal(err)
	}
	if got := p.Keys[s.DID()]; got.Ed25519 != ed || got.MLDSA != ml {
		t.Fatalf("pinned %+v", got)
	}
	text, err := json.Marshal(rules)
	if err != nil || !strings.Contains(string(text), `"mldsa":"`+ml+`"`) {
		t.Fatalf("the policy file: %s %v", text, err)
	}
	// Ed25519 only.
	p, err = NewRules(WithTarget("crm"), WithTrustKey(s.DID(), ed, "")).Policy()
	if err != nil || p.Keys[s.DID()].MLDSA != "" || p.Keys[s.DID()].Ed25519 != ed {
		t.Fatalf("Ed25519 only: %+v %v", p.Keys, err)
	}
}

func TestWithTrustKeyRefusesMistakes(t *testing.T) {
	s, ed, ml := pqSigner(t)
	twice := NewRules(WithTarget("crm"), WithTrustKey(s.DID(), ed, ml), WithTrustKey(s.DID(), ed, ""))
	if err := twice.Err(); err == nil || !strings.Contains(err.Error(), "the keys of "+s.DID()+" are pinned twice: pin them once") {
		t.Fatalf("pinned twice: %v", err)
	}
	// An ML-DSA key written as an Ed25519 Multikey, and the other way round.
	if err := NewRules(WithTarget("crm"), WithTrustKey(s.DID(), ed, ed)).Err(); err == nil {
		t.Fatal("an Ed25519 key was taken as the ML-DSA key")
	}
	if err := NewRules(WithTarget("crm"), WithTrustKey(s.DID(), ml, ml)).Err(); err == nil {
		t.Fatal("an ML-DSA key was taken as the Ed25519 key")
	}
	// trust.keys given twice.
	section := WithSection("trust", map[string]any{"keys": map[string]any{s.DID(): map[string]any{"ed25519": ed}}})
	if err := NewRules(WithTarget("crm"), section, WithTrustKey(s.DID(), ed, ml)).Err(); err == nil || !strings.Contains(err.Error(), "trust.keys is given twice") {
		t.Fatalf("trust.keys twice: %v", err)
	}
}

// A pinned ML-DSA key makes its proof required, even with post-quantum
// checking turned off for the policy.
func TestAPinnedMLDSAKeyIsRequiredByTheGuard(t *testing.T) {
	realPQDefaults(t)
	s, ed, ml := pqSigner(t)
	for name, required := range map[string]bool{"required": true, "turned off": false} {
		t.Run(name, func(t *testing.T) {
			gate, err := NewRules(WithTarget("crm"), WithIssuers(s.DID()), WithTrustKey(s.DID(), ed, ml),
				WithSection("credential", map[string]any{"requirePostQuantum": required}), WithSection("audit", false)).
				Allow("read", "customers/**").
				Guard(signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)), signer.WithGuardClock(time.Now), signer.WithGuardLog(nil))
			if err != nil {
				t.Fatal(err)
			}
			call := signer.GuardCall{Action: "read", Resource: "customers/7"}
			sign := func(postQuantum bool) map[string]any {
				made, err := s.Sign(signer.SignOptions{Action: "read", Target: "crm", Resource: "customers/7", PostQuantum: signer.Bool(postQuantum)})
				if err != nil {
					t.Fatal(err)
				}
				return made
			}
			if d := gate.Check(sign(true), call); !d.Allowed {
				t.Errorf("both proofs were refused: %+v", d)
			}
			if d := gate.Check(sign(false), call); d.Allowed {
				t.Error("an Ed25519-only credential was allowed with the ML-DSA key pinned")
			}
		})
	}
}
