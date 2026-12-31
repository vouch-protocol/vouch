package signer

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign"
)

// These tests run with the real defaults: a new identity signs two proofs,
// and every verify call refuses a credential with the Ed25519 proof alone
// unless it opts out.

func pqVectorKey(t *testing.T, text string) (sign.PublicKey, error) {
	t.Helper()
	alg, raw, err := MultikeyDecode(text)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(alg, "ML-DSA-") {
		return nil, errors.New("not an ML-DSA key: " + alg)
	}
	return ParseMLDSAPublicKey(raw)
}

// TestPQDefaultVector replays test-vectors/pq-default/vector.json through
// VerifyWithReason, with its defaults and with WithRequirePostQuantum(false).
func TestPQDefaultVector(t *testing.T) {
	realPQDefaults(t)
	raw, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "pq-default", "vector.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Cases []struct {
			Name       string         `json:"name"`
			Now        string         `json:"now"`
			Keys       map[string]any `json:"keys"`
			Credential map[string]any `json:"credential"`
			Expect     map[string]struct {
				Valid  *bool  `json:"valid"`
				Reason string `json:"reason"`
				Error  string `json:"error"`
			} `json:"expect"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	if len(vector.Cases) != 23 {
		t.Fatalf("the vector has %d cases, want 23", len(vector.Cases))
	}
	for _, c := range vector.Cases {
		edText, _ := c.Keys["ed25519"].(string)
		_, edRaw, err := MultikeyDecode(edText)
		if err != nil {
			t.Fatalf("%s: ed25519 key: %v", c.Name, err)
		}
		var mlKey sign.PublicKey
		if text, ok := c.Keys["mldsa"].(string); ok {
			mlKey, err = pqVectorKey(t, text)
			if err != nil {
				// A key Go cannot even read ("z" ML-DSA) is refused before any
				// verify call. The verdict under both policies is a refusal.
				for mode, want := range c.Expect {
					if want.Valid == nil || *want.Valid {
						t.Fatalf("%s/%s: the key %q is refused (%v), but the vector accepts it", c.Name, mode, text[:8], err)
					}
				}
				if !strings.Contains(err.Error(), ReasonPQKeyNotBase64URL) {
					t.Fatalf("%s: the key was refused for another reason: %v", c.Name, err)
				}
				// Every language gives the same words for this key.
				for mode, want := range c.Expect {
					if want.Reason != ReasonPQKeyNotBase64URL {
						t.Fatalf("%s/%s: the vector says %q, Go says %q", c.Name, mode, want.Reason, ReasonPQKeyNotBase64URL)
					}
				}
				continue
			}
		}
		for mode, want := range c.Expect {
			opts := []VerifyOption{WithPublicKey(ed25519.PublicKey(edRaw)), WithNow(c.Now), WithoutReplayStore()}
			if mlKey != nil {
				opts = append(opts, WithMLDSAPublicKey(mlKey))
			}
			switch mode {
			case "default":
			case "optOut":
				opts = append(opts, WithRequirePostQuantum(false))
			default:
				t.Fatalf("%s: unknown mode %q", c.Name, mode)
			}
			cred := deepCopyMap(t, c.Credential)
			ok, _, reason, err := VerifyWithReason(cred, opts...)
			switch {
			case want.Error == "missing_mldsa_key":
				if !errors.Is(err, ErrMissingMLDSAKey) {
					t.Errorf("%s/%s: want ErrMissingMLDSAKey, got ok=%v reason=%q err=%v", c.Name, mode, ok, reason, err)
				}
			case want.Error != "":
				t.Errorf("%s/%s: the vector names an error Go cannot map: %q", c.Name, mode, want.Error)
			case err != nil:
				t.Errorf("%s/%s: error %v, want valid=%v reason=%q", c.Name, mode, err, *want.Valid, want.Reason)
			case ok != *want.Valid || reason != want.Reason:
				t.Errorf("%s/%s: got valid=%v reason=%q, want valid=%v reason=%q", c.Name, mode, ok, reason, *want.Valid, want.Reason)
			}
		}
	}
}

// pqParty is an issuer with both keys, its Ed25519 public key and its ML-DSA
// public key.
type pqParty struct {
	s  *Signer
	ed ed25519.PublicKey
	ml sign.PublicKey
}

func newPQParty(t *testing.T, level string) pqParty {
	t.Helper()
	public, private, err := GenerateMLDSAKey(level)
	if err != nil {
		t.Fatal(err)
	}
	seed := make([]byte, ed25519.SeedSize)
	copy(seed, level)
	ed := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	did, err := DIDKeyFromEd25519(ed)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{DID: did, Ed25519Seed: seed, MLDSAPrivateKey: private})
	if err != nil {
		t.Fatal(err)
	}
	return pqParty{s: s, ed: ed, ml: public}
}

func (p pqParty) sign(t *testing.T, resource string, postQuantum *bool) map[string]any {
	t.Helper()
	cred, err := p.s.Sign(SignOptions{
		Intent:      map[string]any{"action": "read", "target": "crm", "resource": resource},
		PostQuantum: postQuantum,
	})
	if err != nil {
		t.Fatal(err)
	}
	return cred
}

func (p pqParty) verify(cred map[string]any, extra ...VerifyOption) (bool, string, error) {
	opts := append([]VerifyOption{WithPublicKey(p.ed), WithoutReplayStore()}, extra...)
	ok, _, reason, err := VerifyWithReason(cred, opts...)
	return ok, reason, err
}

func proofList(t *testing.T, cred map[string]any) []any {
	t.Helper()
	proofs, ok := cred["proof"].([]any)
	if !ok || len(proofs) != 2 {
		t.Fatalf("want a proof set of two, got %T %v", cred["proof"], cred["proof"])
	}
	return proofs
}

func TestANewSignerSignsBothProofsByDefault(t *testing.T) {
	realPQDefaults(t)
	p := newPQParty(t, AlgorithmMLDSA44)
	if got := strings.Join(ProofSuites(p.sign(t, "a", nil)), "+"); got != CryptosuiteEddsaJcs2022+"+"+CryptosuiteMLDSA44Jcs2024 {
		t.Fatalf("default sign made %s", got)
	}
	if got := strings.Join(ProofSuites(p.sign(t, "a", Bool(false))), "+"); got != CryptosuiteEddsaJcs2022 {
		t.Fatalf("PostQuantum false made %s", got)
	}
	// A signer without an ML-DSA key refuses the default, and never makes one up.
	seed := make([]byte, ed25519.SeedSize)
	plain, err := New(Config{DID: "did:web:plain.example", Ed25519Seed: seed})
	if err != nil {
		t.Fatal(err)
	}
	if plain.PublicKeyMLDSA() != nil {
		t.Fatal("New made up an ML-DSA key")
	}
	if _, err := plain.Sign(SignOptions{Intent: map[string]any{"action": "a", "target": "t", "resource": "r"}}); err == nil {
		t.Fatal("a signer with no ML-DSA key signed by default")
	}
}

func TestTheDefaultPolicyRefusesAnEd25519OnlyCredential(t *testing.T) {
	realPQDefaults(t)
	p := newPQParty(t, AlgorithmMLDSA44)
	classical := p.sign(t, "a", Bool(false))

	if ok, reason, err := p.verify(classical); ok || err != nil || reason != "a post-quantum proof is required" {
		t.Fatalf("default: ok=%v reason=%q err=%v", ok, reason, err)
	}
	// The opt-out accepts it when no ML-DSA key is pinned.
	if ok, reason, err := p.verify(classical, WithRequirePostQuantum(false)); !ok || err != nil {
		t.Fatalf("opt-out, no ML-DSA key: ok=%v reason=%q err=%v", ok, reason, err)
	}
	// A pinned ML-DSA key still requires its proof, even under the opt-out.
	if ok, reason, _ := p.verify(classical, WithRequirePostQuantum(false), WithMLDSAPublicKey(p.ml)); ok || reason != "a post-quantum proof is required" {
		t.Fatalf("opt-out, ML-DSA key known: ok=%v reason=%q", ok, reason)
	}
	// The two-proof credential passes both ways.
	both := p.sign(t, "b", nil)
	for _, extra := range [][]VerifyOption{{WithMLDSAPublicKey(p.ml)}, {WithMLDSAPublicKey(p.ml), WithRequirePostQuantum(false)}} {
		if ok, reason, err := p.verify(both, extra...); !ok || err != nil {
			t.Fatalf("good proof set: ok=%v reason=%q err=%v", ok, reason, err)
		}
	}
	// With no ML-DSA key, the two-proof credential cannot be checked.
	if _, _, err := p.verify(both); !errors.Is(err, ErrMissingMLDSAKey) {
		t.Fatalf("no ML-DSA key: %v", err)
	}
}

func TestEveryBrokenProofSetIsRefused(t *testing.T) {
	realPQDefaults(t)
	p := newPQParty(t, AlgorithmMLDSA44)
	other := newPQParty(t, AlgorithmMLDSA65)
	withKey := []VerifyOption{WithMLDSAPublicKey(p.ml)}
	refused := func(name string, cred map[string]any, extra ...VerifyOption) {
		t.Helper()
		for _, mode := range [][]VerifyOption{nil, {WithRequirePostQuantum(false)}} {
			opts := append(append([]VerifyOption{}, withKey...), extra...)
			// The vector replay pins each refusal's exact reason; here it is
			// enough that none passes.
			if ok, _, _ := p.verify(cred, append(opts, mode...)...); ok {
				t.Fatalf("%s: accepted (opt-out=%v)", name, mode != nil)
			}
		}
	}

	stripML := p.sign(t, "a", nil)
	stripML["proof"] = proofList(t, stripML)[:1]
	refused("ML-DSA proof stripped", stripML)

	stripED := p.sign(t, "a", nil)
	stripED["proof"] = proofList(t, stripED)[1:]
	refused("Ed25519 proof stripped", stripED)

	one, two := p.sign(t, "one", nil), p.sign(t, "two", nil)
	oneProofs, twoProofs := proofList(t, one), proofList(t, two)
	one["proof"] = []any{oneProofs[0], twoProofs[1]}
	refused("ML-DSA proofs swapped between two credentials", one)
	two["proof"] = []any{oneProofs[1], twoProofs[0]}
	refused("Ed25519 proofs swapped between two credentials", two)

	wrongKey := p.sign(t, "a", nil)
	if ok, _, _ := p.verify(wrongKey, WithMLDSAPublicKey(newPQParty(t, AlgorithmMLDSA44).ml)); ok {
		t.Fatal("a wrong ML-DSA key was accepted")
	}

	tampered := p.sign(t, "a", nil)
	tampered["credentialSubject"].(map[string]any)["intent"].(map[string]any)["resource"] = "b"
	refused("tampered byte", tampered)

	composite := p.sign(t, "a", nil)
	ml := proofList(t, composite)[1].(map[string]any)
	ml["cryptosuite"] = "hybrid-eddsa-mldsa44-jcs-2026"
	refused("the old composite suite", composite)

	// A 65 suite checked with a 44 key, and the other way.
	sixtyFive := other.sign(t, "a", nil)
	if ok, _, _ := other.verify(sixtyFive, WithMLDSAPublicKey(other.ml)); !ok {
		t.Fatal("a good ML-DSA-65 proof set was refused")
	}
	if ok, _, _ := other.verify(sixtyFive, WithMLDSAPublicKey(p.ml)); ok {
		t.Fatal("a 65 suite passed with a 44 key")
	}
	if ok, _, _ := p.verify(p.sign(t, "a", nil), WithMLDSAPublicKey(other.ml)); ok {
		t.Fatal("a 44 suite passed with a 65 key")
	}

	// ML-DSA-87 stays off: a key of that level does not sign, and a proof
	// naming its suite is refused.
	_, private87, err := GenerateMLDSAKey(AlgorithmMLDSA87)
	if err != nil {
		t.Fatal(err)
	}
	s87, err := New(Config{DID: "did:web:x.example", Ed25519Seed: make([]byte, 32), MLDSAPrivateKey: private87})
	if err == nil {
		_, err = s87.Sign(SignOptions{Intent: map[string]any{"action": "a", "target": "t", "resource": "r"}})
	}
	if err == nil || !strings.Contains(err.Error(), ReasonSuiteNotDefined) {
		t.Fatalf("an ML-DSA-87 key signed: %v", err)
	}
	named87 := p.sign(t, "a", nil)
	proofList(t, named87)[1].(map[string]any)["cryptosuite"] = "mldsa87-jcs-2024"
	refused("ML-DSA-87 suite", named87)
}

// A "z" ML-DSA key is refused wherever a key is read.
func TestABase58MLDSAKeyIsRefused(t *testing.T) {
	p := newPQParty(t, AlgorithmMLDSA44)
	raw := mldsaPublicBytes(p.ml)
	z := "z" + b58Encode(append(append([]byte{}, MLDSA44PubPrefix...), raw...))
	if _, _, err := MultikeyDecode(z); err == nil || !strings.Contains(err.Error(), ReasonPQKeyNotBase64URL) {
		t.Fatalf("a z ML-DSA key was read: %v", err)
	}
}
