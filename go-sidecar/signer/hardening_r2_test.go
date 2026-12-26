package signer

import (
	"errors"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
)

// A post-quantum key a lookup answers keeps its proof required even when the
// caller hands over the issuer's Ed25519 key; a lookup that fails, or answers
// a key of the wrong length, refuses rather than dropping the requirement.
func TestAResolverPostQuantumKeyStaysRequired(t *testing.T) {
	s := hybridSigner(t)
	ml := s.PublicKeyMLDSA44()
	res := func(did string) (*mldsa44.PublicKey, error) {
		if did == s.DID() {
			return ml, nil
		}
		return nil, nil
	}
	classical, err := s.Sign(SignOptions{Intent: validIntent()})
	if err != nil {
		t.Fatal(err)
	}
	hybrid, err := s.SignHybrid(SignOptions{Intent: validIntent()})
	if err != nil {
		t.Fatal(err)
	}
	refused := func(name string, cred map[string]any, opts ...VerifyOption) {
		t.Helper()
		if ok, _, reason, _ := VerifyWithReason(cred, append(opts, WithoutReplayStore())...); ok {
			t.Errorf("%s: accepted (%q)", name, reason)
		}
	}
	refused("resolver only, classical", classical, WithTrustedRoots(s.DID()), WithMLDSA44KeyResolver(res))
	refused("explicit Ed25519 key and resolver, classical", classical, WithPublicKey(s.PublicKeyEd25519()), WithMLDSA44KeyResolver(res))
	if ok, _, reason, err := VerifyWithReason(hybrid, WithoutReplayStore(), WithPublicKey(s.PublicKeyEd25519()), WithMLDSA44KeyResolver(res)); !ok || err != nil {
		t.Errorf("explicit Ed25519 key and resolver, proof set: %v %q %v", ok, reason, err)
	}
	boom := func(string) (*mldsa44.PublicKey, error) { return nil, errors.New("kms down") }
	refused("resolver error, classical", classical, WithTrustedRoots(s.DID()), WithMLDSA44KeyResolver(boom))
	short := func(string) ([]byte, error) { return []byte("short"), nil }
	refused("SLH-DSA resolver answers 5 bytes, classical", classical, WithTrustedRoots(s.DID()), WithSLHDSA128KeyResolver(short))
}

// A pinned post-quantum key that does not decode would never be required:
// the guard is refused instead.
func TestAGuardWithAnUndecodablePinnedPostQuantumKeyIsRefused(t *testing.T) {
	s := hybridSigner(t)
	edmk, _ := s.PublicKeyMultikey()
	p := GuardPolicy{
		Target: "api.example",
		Keys:   map[string]GuardKey{s.DID(): {Ed25519: edmk, MLDSA44: "zNOTAKEY"}},
		Rules: func(string, string, string, string) (bool, string, string, string) {
			return true, "", "r1", ""
		},
	}
	if _, err := NewGuard(p, WithGuardLog(nil)); err == nil || !strings.Contains(err.Error(), "mldsa44") {
		t.Fatalf("guard built: %v", err)
	}
	p.Keys = map[string]GuardKey{s.DID(): {Ed25519: edmk, SLHDSA128: "uNOTAKEY"}}
	if _, err := NewGuard(p, WithGuardLog(nil)); err == nil {
		t.Fatal("guard built with an undecodable SLH-DSA pin")
	}
}

// A status list with no validFrom could be any age: a tier's statusMaxAge
// refuses it, while the same list with a fresh validFrom is used.
func TestAStatusListWithNoValidFromIsRefusedByATier(t *testing.T) {
	id, err := GenerateIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{MLDSA44PrivateKey: testMLDSA44(), DID: id.DID, Ed25519Seed: id.Seed, DefaultExpirySeconds: 300})
	if err != nil {
		t.Fatal(err)
	}
	const url = "https://status.example/list/1"
	list, err := NewStatusList(url, "revocation", 0)
	if err != nil {
		t.Fatal(err)
	}
	index, err := list.AllocateIndex()
	if err != nil {
		t.Fatal(err)
	}
	entry, err := BuildStatusListEntry(BuildStatusListEntryOptions{StatusListCredential: url, StatusListIndex: index})
	if err != nil {
		t.Fatal(err)
	}
	signedList := func(dropValidFrom bool) map[string]any {
		doc, err := BuildStatusListCredential(BuildStatusListCredentialOptions{IssuerDID: s.DID(), StatusList: list})
		if err != nil {
			t.Fatal(err)
		}
		if dropValidFrom {
			delete(doc, "validFrom")
			delete(doc, "validUntil")
		}
		return resignWith(t, doc, id.Seed, s.VerificationMethodID())
	}
	intent := map[string]any{"action": "read", "target": "api.example", "resource": "db/x"}
	for _, drop := range []bool{false, true} {
		doc := signedList(drop)
		p := GuardPolicy{
			Target:     "api.example",
			Issuers:    []string{s.DID()},
			Revocation: true,
			Rules: func(string, string, string, string) (bool, string, string, string) {
				return true, "", "r1", "critical"
			},
		}
		g, err := NewGuard(p, WithGuardLog(nil), WithGuardReplayStore(NewMemoryReplayStore(100)),
			WithGuardStatusFetcher(func(string) (map[string]any, error) { return doc, nil }))
		if err != nil {
			t.Fatal(err)
		}
		cred, err := s.Sign(SignOptions{Intent: intent, CredentialStatus: entry})
		if err != nil {
			t.Fatal(err)
		}
		d := g.Check(cred, GuardCall{Action: "read", Resource: "db/x"})
		if d.Allowed == drop {
			t.Errorf("validFrom dropped=%v: allowed=%v %q %q", drop, d.Allowed, d.Reason, d.Detail)
		}
	}
}
