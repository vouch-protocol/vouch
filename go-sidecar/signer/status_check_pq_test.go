package signer

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
)

// pqStatusFixture is a did:key issuer with ML-DSA-44 and SLH-DSA keys, a
// credential carrying one status entry, and the unsigned list it points at.
type pqStatusFixture struct {
	id        *Identity
	vm        string
	cred      map[string]any
	list      map[string]any
	mlPub     *mldsa44.PublicKey
	mlPriv    *mldsa44.PrivateKey
	slhPub    []byte
	slhSecret []byte
	now       string
}

func newPQStatusFixture(t *testing.T) *pqStatusFixture {
	t.Helper()
	id, err := GenerateIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{DID: id.DID, Ed25519Seed: id.Seed, DefaultExpirySeconds: 300})
	if err != nil {
		t.Fatal(err)
	}
	const url = "https://status.example/list/pq"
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
	doc, err := BuildStatusListCredential(BuildStatusListCredentialOptions{IssuerDID: s.DID(), StatusList: list})
	if err != nil {
		t.Fatal(err)
	}
	cred, err := s.Sign(SignOptions{
		Intent:           map[string]any{"action": "read", "target": "api.example", "resource": "db/x"},
		CredentialStatus: entry,
	})
	if err != nil {
		t.Fatal(err)
	}
	mlPub, mlPriv, err := mldsa44.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	slhPub, slhSecret, err := GenerateSLHDSA128KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return &pqStatusFixture{
		id: id, vm: s.VerificationMethodID(), cred: cred, list: doc,
		mlPub: mlPub, mlPriv: mlPriv, slhPub: slhPub, slhSecret: slhSecret,
		now: formatProtocolTime(time.Now()),
	}
}

// signed is the list signed with the Ed25519 key and the post-quantum keys
// asked for.
func (f *pqStatusFixture) signed(t *testing.T, ml, slh bool) map[string]any {
	t.Helper()
	opts := BuildDualProofOptions{
		Ed25519PrivateKey:         ed25519.NewKeyFromSeed(f.id.Seed),
		Ed25519VerificationMethod: f.vm,
	}
	if !ml && !slh {
		return resignWith(t, deepCopyMap(t, f.list), f.id.Seed, f.vm)
	}
	if ml {
		opts.MLDSA44PrivateKey = f.mlPriv
	}
	if slh {
		opts.SLHDSA128SecretKey = f.slhSecret
	}
	out, err := SignProofSet(f.list, opts)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func (f *pqStatusFixture) check(list map[string]any, opts StatusCheckOptions) StatusCheckResult {
	opts.Fetch = func(string) (map[string]any, error) { return list, nil }
	opts.Now = f.now
	opts.ClockSkewSeconds = 30
	return CheckCredentialStatus(f.cred, opts)
}

func deepCopyMap(t *testing.T, m map[string]any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// tamperSuite changes one character in the middle of the proofValue of the
// list's proof of that cryptosuite.
func tamperSuite(t *testing.T, list map[string]any, suite string) map[string]any {
	t.Helper()
	out := deepCopyMap(t, list)
	proofs, _ := out["proof"].([]any)
	for _, p := range proofs {
		proof := p.(map[string]any)
		if proof["cryptosuite"] != suite {
			continue
		}
		value := []byte(proof["proofValue"].(string))
		i := len(value) / 2
		if value[i] == 'A' {
			value[i] = 'B'
		} else {
			value[i] = 'A'
		}
		proof["proofValue"] = string(value)
		return out
	}
	t.Fatalf("the list has no %s proof", suite)
	return nil
}

// An slhdsa128-jcs-2024 proof on a status list is checked with the
// issuer's SLH-DSA key: a list whose SLH-DSA proof does not verify is
// refused, even though its Ed25519 proof does.
func TestAStatusListSLHDSAProofIsChecked(t *testing.T) {
	f := newPQStatusFixture(t)
	good := f.signed(t, false, true)
	if got := f.check(good, StatusCheckOptions{IssuerSLHDSA128Key: f.slhPub}); !got.OK {
		t.Fatalf("a good SLH-DSA list: %+v", got)
	}
	bad := tamperSuite(t, good, CryptosuiteSLHDSA128Jcs2024)
	got := f.check(bad, StatusCheckOptions{IssuerSLHDSA128Key: f.slhPub})
	if got.OK || got.Reason != StatusCheckUnavailable {
		t.Fatalf("a list whose SLH-DSA proof does not verify: %+v", got)
	}
	// A key of the wrong length refuses rather than being dropped.
	if got := f.check(good, StatusCheckOptions{IssuerSLHDSA128Key: f.slhPub[:16]}); got.OK {
		t.Fatalf("a short SLH-DSA key: %+v", got)
	}
	// Another SLH-DSA key does not verify the list.
	other, _, err := GenerateSLHDSA128KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if got := f.check(good, StatusCheckOptions{IssuerSLHDSA128Key: other}); got.OK {
		t.Fatalf("another SLH-DSA key: %+v", got)
	}
}

// RequirePostQuantum refuses a list with the Ed25519 proof alone, and one
// whose post-quantum proof does not verify.
func TestAStatusListMustCarryPostQuantumWhenRequired(t *testing.T) {
	f := newPQStatusFixture(t)
	edOnly := f.signed(t, false, false)
	if got := f.check(edOnly, StatusCheckOptions{}); !got.OK {
		t.Fatalf("baseline: %+v", got)
	}
	if got := f.check(edOnly, StatusCheckOptions{RequirePostQuantum: true}); got.OK {
		t.Fatalf("an Ed25519-only list under requirePostQuantum: %+v", got)
	}
	ml := f.signed(t, true, false)
	if got := f.check(ml, StatusCheckOptions{IssuerMLDSA44Key: f.mlPub, RequirePostQuantum: true}); !got.OK {
		t.Fatalf("an ML-DSA-44 list under requirePostQuantum: %+v", got)
	}
	badML := tamperSuite(t, ml, CryptosuiteMLDSA44Jcs2024)
	if got := f.check(badML, StatusCheckOptions{IssuerMLDSA44Key: f.mlPub, RequirePostQuantum: true}); got.OK {
		t.Fatalf("a list whose ML-DSA-44 proof does not verify: %+v", got)
	}
}

// RequireSuites refuses a list that lacks a named suite.
func TestAStatusListMustCarryEveryRequiredSuite(t *testing.T) {
	t.Skip("needs the core's status list validation to read requireSuites")
	f := newPQStatusFixture(t)
	ml := f.signed(t, true, false)
	got := f.check(ml, StatusCheckOptions{
		IssuerMLDSA44Key: f.mlPub, RequireSuites: []string{CryptosuiteSLHDSA128Jcs2024},
	})
	if got.OK {
		t.Fatalf("an ML-DSA-44 list when slhdsa128-jcs-2024 is required: %+v", got)
	}
	if got.Reason != StatusCheckUnavailable {
		t.Fatalf("refusal: %+v", got)
	}
	slh := f.signed(t, false, true)
	if got := f.check(slh, StatusCheckOptions{
		IssuerSLHDSA128Key: f.slhPub, RequireSuites: []string{CryptosuiteSLHDSA128Jcs2024},
	}); !got.OK {
		t.Fatalf("an SLH-DSA list when slhdsa128-jcs-2024 is required: %+v", got)
	}
}
