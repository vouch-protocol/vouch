package signer

// The post-quantum suite vectors, read by Go:
//
//	test-vectors/slhdsa128-jcs-2024/vector.json   SLH-DSA-SHA2-128s
//	    signatures, Multikeys, credentials, and the W3C draft's own vector
//	test-vectors/proof-set/all-suites.json        a proof set of all three
//	    proofs
//	test-vectors/require-suites/vector.json       the requireSuites setting
//
// The Rust core wrote these files. Each decision case runs through the core
// call the verifier makes, and, where the request maps onto VerifyWith
// options, through VerifyWithReason itself. The primitives run through this
// package's own functions.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"

	"github.com/cloudflare/circl/sign"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
)

type pqCase struct {
	Name       string         `json:"name"`
	Credential string         `json:"credential"`
	Request    map[string]any `json:"request"`
	Expect     map[string]any `json:"expect"`
}

func loadPQVector(t *testing.T, rel string, out any) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		t.Fatal(err)
	}
}

func unb64(t *testing.T, text string) []byte {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// runDecisionCase checks one decision request against its expectation,
// through the core and, when the Go API can express it, through
// VerifyWithReason.
func runDecisionCase(t *testing.T, c pqCase, request map[string]any) {
	t.Helper()
	wantError, _ := c.Expect["error"].(string)
	answer, err := core.VerifyDecision(request)
	if wantError != "" {
		if err == nil {
			t.Fatalf("core: answered %s, want the error %s", answer, wantError)
		}
		if strings.Contains(err.Error(), "missing_mldsa_key") != (wantError == "missing_mldsa_key") {
			t.Fatalf("core: error %v, want %s", err, wantError)
		}
	} else {
		if err != nil {
			t.Fatalf("core: %v", err)
		}
		var got struct {
			Valid  bool    `json:"valid"`
			Reason *string `json:"reason"`
		}
		if err := core.Into(answer, &got); err != nil {
			t.Fatal(err)
		}
		reason := ""
		if got.Reason != nil {
			reason = *got.Reason
		}
		wantReason, _ := c.Expect["reason"].(string)
		if got.Valid != c.Expect["valid"] || reason != wantReason {
			t.Fatalf("core: valid=%v reason=%q, want %v", got.Valid, reason, c.Expect)
		}
	}

	opts, _, ok := apiOptions(request)
	if !ok {
		return
	}
	cred := request["credential"].(map[string]any)
	valid, _, reason, err := VerifyWithReason(cred, opts...)
	switch wantError {
	case "missing_mldsa_key":
		if !errors.Is(err, ErrMissingMLDSAKey) {
			t.Fatalf("VerifyWithReason: err = %v, want ErrMissingMLDSAKey", err)
		}
	case "invalid_request":
		if err == nil {
			t.Fatal("VerifyWithReason: a setting the reference refuses was accepted")
		}
	default:
		if err != nil {
			t.Fatalf("VerifyWithReason: %v", err)
		}
		wantReason, _ := c.Expect["reason"].(string)
		if valid != c.Expect["valid"] || reason != wantReason {
			t.Fatalf("VerifyWithReason: valid=%v reason=%q, want %v", valid, reason, c.Expect)
		}
	}
}

type slhVector struct {
	Cryptosuite string         `json:"cryptosuite"`
	Sizes       map[string]int `json:"sizes"`
	Keys        struct {
		PublicKey          string `json:"publicKey_b64"`
		SecretKey          string `json:"secretKey_b64"`
		PublicKeyMultibase string `json:"publicKeyMultibase"`
		SecretKeyMultibase string `json:"secretKeyMultibase"`
	} `json:"keys"`
	OtherKeys struct {
		PublicKey string `json:"publicKey_b64"`
	} `json:"otherKeys"`
	SignatureCases []struct {
		Name      string `json:"name"`
		PublicKey string `json:"publicKey_b64"`
		Message   string `json:"message_b64"`
		Signature string `json:"signature_b64"`
		Valid     bool   `json:"valid"`
	} `json:"signatureCases"`
	MultikeyCases []struct {
		Name     string `json:"name"`
		Multikey string `json:"multikey"`
		Valid    bool   `json:"valid"`
	} `json:"multikeyCases"`
	CredentialCases []pqCase `json:"credentialCases"`
	Draft           struct {
		PublicKeyHex       string         `json:"publicKeyHex"`
		PublicKeyMultibase string         `json:"publicKeyMultibase"`
		SignedCredential   map[string]any `json:"signedCredential"`
	} `json:"w3cDraftVector"`
}

func TestSLHDSA128Vector(t *testing.T) {
	var v slhVector
	loadPQVector(t, "slhdsa128-jcs-2024/vector.json", &v)
	if v.Cryptosuite != CryptosuiteSLHDSA128Jcs2024 {
		t.Fatalf("cryptosuite %q", v.Cryptosuite)
	}
	wantSizes := map[string]int{"publicKey": SLHDSA128PublicKeySize, "secretKey": SLHDSA128SecretKeySize, "signature": SLHDSA128SignatureSize}
	if !reflect.DeepEqual(v.Sizes, wantSizes) {
		t.Fatalf("sizes %v", v.Sizes)
	}
	if len(v.SignatureCases) < 10 || len(v.CredentialCases) < 10 || len(v.MultikeyCases) < 5 {
		t.Fatal("the vector is not the full one")
	}
	public, secret := unb64(t, v.Keys.PublicKey), unb64(t, v.Keys.SecretKey)

	for _, c := range v.SignatureCases {
		t.Run("signature/"+c.Name, func(t *testing.T) {
			got := SLHDSA128Verify(unb64(t, c.PublicKey), unb64(t, c.Message), unb64(t, c.Signature))
			if got != c.Valid {
				t.Fatalf("valid = %v, want %v", got, c.Valid)
			}
		})
	}

	t.Run("the saved key signs and its halves belong together", func(t *testing.T) {
		made, err := SLHDSA128PublicKey(secret)
		if err != nil || !bytes.Equal(made, public) {
			t.Fatalf("public key from the secret key: %v", err)
		}
		if mk, _ := EncodeSLHDSA128Public(public); mk != v.Keys.PublicKeyMultibase {
			t.Fatalf("Multikey %q", mk)
		}
		if smk, _ := EncodeSecretMultikey(AlgorithmSLHDSA128, secret); smk != v.Keys.SecretKeyMultibase {
			t.Fatal("secretKeyMultibase differs from the vector")
		}
		alg, raw, err := DecodeSecretMultikey(v.Keys.SecretKeyMultibase)
		if err != nil || alg != AlgorithmSLHDSA128 || !bytes.Equal(raw, secret) {
			t.Fatalf("DecodeSecretMultikey: %v", err)
		}
		message := []byte("a new message")
		signature, err := SLHDSA128Sign(secret, message)
		if err != nil || len(signature) != SLHDSA128SignatureSize {
			t.Fatalf("sign: %v", err)
		}
		if !SLHDSA128Verify(public, message, signature) || SLHDSA128Verify(public, []byte("another message"), signature) {
			t.Fatal("a fresh signature did not verify as it should")
		}
		again, _ := SLHDSA128Sign(secret, message)
		if bytes.Equal(again, signature) {
			t.Fatal("signing is hedged: two signatures must differ")
		}
		// A secret key whose public half was swapped for another key's.
		spliced := append(append([]byte{}, secret[:32]...), unb64(t, v.OtherKeys.PublicKey)...)
		if _, err := SLHDSA128PublicKey(spliced); err == nil {
			t.Fatal("a spliced secret key was accepted")
		}
		if _, err := SLHDSA128Sign(spliced, message); err == nil {
			t.Fatal("a spliced secret key signed")
		}
		if _, err := SLHDSA128PublicKey(secret[:63]); err == nil {
			t.Fatal("a short secret key was accepted")
		}
		freshPublic, freshSecret, err := GenerateSLHDSA128KeyPair()
		if err != nil || len(freshPublic) != 32 || len(freshSecret) != 64 || !bytes.Equal(freshSecret[32:], freshPublic) {
			t.Fatalf("generate: %v", err)
		}
	})

	for _, c := range v.MultikeyCases {
		t.Run("multikey/"+c.Name, func(t *testing.T) {
			alg, raw, err := MultikeyDecode(c.Multikey)
			if (err == nil) != c.Valid {
				t.Fatalf("decoded = %v (%v), want %v", err == nil, err, c.Valid)
			}
			if c.Valid && (alg != AlgorithmSLHDSA128 || !bytes.Equal(raw, public)) {
				t.Fatalf("decoded another key: %s", alg)
			}
		})
	}

	for _, c := range v.CredentialCases {
		t.Run("credential/"+c.Name, func(t *testing.T) { runDecisionCase(t, c, c.Request) })
	}

	t.Run("the W3C draft's own vector verifies", func(t *testing.T) {
		alg, key, err := MultikeyDecode(v.Draft.PublicKeyMultibase)
		if err != nil || alg != AlgorithmSLHDSA128 || hex.EncodeToString(key) != v.Draft.PublicKeyHex {
			t.Fatalf("the draft's Multikey: %s %v", alg, err)
		}
		proof := copyMap(v.Draft.SignedCredential["proof"].(map[string]any))
		if proof["cryptosuite"] != CryptosuiteSLHDSA128Jcs2024 {
			t.Fatalf("cryptosuite %v", proof["cryptosuite"])
		}
		signature, err := decodeSLHDSA128ProofValue(proof["proofValue"])
		if err != nil {
			t.Fatal(err)
		}
		delete(proof, "proofValue")
		input, err := HashData(unsecuredDocument(v.Draft.SignedCredential), proof)
		if err != nil {
			t.Fatal(err)
		}
		if !SLHDSA128Verify(key, input, signature) {
			t.Fatal("the draft's signature does not verify")
		}
		input[0] ^= 1
		if SLHDSA128Verify(key, input, signature) {
			t.Fatal("a changed signing input verified")
		}
	})
}

func TestProofSetOfAllThreeSuitesVector(t *testing.T) {
	var v struct {
		PublicKey  string         `json:"publicKey"`
		MLDSA44    string         `json:"mldsaPublicKey"`
		SLHDSA128  string         `json:"slhdsa128PublicKey"`
		Credential map[string]any `json:"credential"`
		Cases      []pqCase       `json:"cases"`
		Extra      map[string]any `json:"extraProofs"`
		SetCases   []struct {
			Name    string   `json:"name"`
			Members []string `json:"members"`
			Keys    []string `json:"keys"`
			Valid   bool     `json:"valid"`
			Dual    bool     `json:"dual"`
		} `json:"setCases"`
	}
	loadPQVector(t, "proof-set/all-suites.json", &v)
	if len(v.Cases) < 12 {
		t.Fatal("the vector is not the full one")
	}
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) { runDecisionCase(t, c, c.Request) })
	}

	_, edRaw, _ := MultikeyDecode(v.PublicKey)
	_, mlRaw, _ := MultikeyDecode(v.MLDSA44)
	_, slh, _ := MultikeyDecode(v.SLHDSA128)
	ed := ed25519.PublicKey(edRaw)
	ml := new(mldsa44.PublicKey)
	if err := ml.UnmarshalBinary(mlRaw); err != nil {
		t.Fatal(err)
	}
	if got := ProofSuites(v.Credential); !reflect.DeepEqual(got, allThreeSuites) {
		t.Fatalf("ProofSuites = %v", got)
	}
	check := func(name string, ml sign.PublicKey, slh []byte, want bool) {
		t.Helper()
		got, err := VerifyProofSet(v.Credential, ed, ml, slh)
		if err != nil || got != want {
			t.Fatalf("%s: %v %v, want %v", name, got, err, want)
		}
	}
	check("every key", ml, slh, true)
	// A post-quantum proof with no key to check it fails the set.
	check("no SLH-DSA key", ml, nil, false)
	check("no ML-DSA-44 key", nil, slh, false)
	if ok, _ := VerifyDualProof(v.Credential, ed, ml); ok {
		t.Fatal("the two-key call accepted a set with an SLH-DSA proof")
	}
	short := deepCopy(t, v.Credential)
	member := short["proof"].([]any)[2].(map[string]any)
	member["proofValue"] = member["proofValue"].(string)[:len(member["proofValue"].(string))-4]
	if ok, err := VerifyProofSet(short, ed, ml, slh); ok || err == nil {
		t.Fatalf("a truncated SLH-DSA proofValue: ok=%v err=%v", ok, err)
	}

	// Arrays that are and are not a proof set, through the set primitives.
	if len(v.SetCases) < 20 {
		t.Fatal("the set cases are not the full list")
	}
	own := map[string]any{}
	for _, p := range v.Credential["proof"].([]any) {
		own[p.(map[string]any)["cryptosuite"].(string)] = p
	}
	for _, c := range v.SetCases {
		t.Run("set case: "+c.Name, func(t *testing.T) {
			members := []any{}
			for _, m := range c.Members {
				if p, ok := own[m]; ok {
					members = append(members, p)
				} else if p, ok := v.Extra[m]; ok {
					members = append(members, p)
				} else {
					t.Fatalf("no proof named %q", m)
				}
			}
			candidate := deepCopy(t, v.Credential)
			candidate["proof"] = members
			candidate = deepCopy(t, candidate)
			has := func(suite string) bool {
				for _, k := range c.Keys {
					if k == suite {
						return true
					}
				}
				return false
			}
			var mlKey sign.PublicKey
			if has(CryptosuiteMLDSA44Jcs2024) {
				mlKey = ml
			}
			var slhKey []byte
			if has(CryptosuiteSLHDSA128Jcs2024) {
				slhKey = slh
			}
			got, err := VerifyProofSet(candidate, ed, mlKey, slhKey)
			if err != nil || got != c.Valid {
				t.Fatalf("VerifyProofSet = %v, %v; want %v", got, err, c.Valid)
			}
			dual, err := VerifyDualProof(candidate, ed, ml)
			if err != nil || dual != c.Dual {
				t.Fatalf("VerifyDualProof = %v, %v; want %v", dual, err, c.Dual)
			}
		})
	}
}

// The SLH-DSA key resolver: the caller's own source of an issuer's key.
func TestSLHDSA128KeyResolver(t *testing.T) {
	_, secret, err := GenerateSLHDSA128KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	seed := bytes.Repeat([]byte{9}, ed25519.SeedSize)
	s, err := New(Config{DID: "did:web:slh-resolver.example.com", Ed25519Seed: seed, SLHDSA128SecretKey: secret, MLDSAPrivateKey: testMLDSAKey(t)})
	if err != nil {
		t.Fatal(err)
	}
	full, err := s.SignPostQuantum(SignOptions{Intent: validIntent()})
	if err != nil {
		t.Fatal(err)
	}
	dual, err := s.SignPostQuantum(SignOptions{Intent: validIntent(), PostQuantumSuites: []string{CryptosuiteMLDSA44Jcs2024}})
	if err != nil {
		t.Fatal(err)
	}
	found := []VerifyOption{
		WithKeyResolver(func(string) (ed25519.PublicKey, error) { return s.PublicKeyEd25519(), nil }),
		WithMLDSAKeyResolver(func(string) (sign.PublicKey, error) { return s.PublicKeyMLDSA(), nil }),
		WithoutReplayStore(),
	}
	verify := func(cred map[string]any, opts ...VerifyOption) (bool, string) {
		t.Helper()
		valid, _, reason, err := VerifyWithReason(cred, append(opts, found...)...)
		if err != nil {
			t.Fatal(err)
		}
		return valid, reason
	}
	var asked []string
	resolver := func(key []byte, err error) VerifyOption {
		return WithSLHDSA128KeyResolver(func(did string) ([]byte, error) {
			asked = append(asked, did)
			return key, err
		})
	}
	if valid, reason := verify(full, resolver(s.PublicKeySLHDSA128(), nil)); !valid {
		t.Fatalf("the resolver's key: %s", reason)
	}
	if !reflect.DeepEqual(asked, []string{s.DID()}) {
		t.Fatalf("asked %v", asked)
	}
	// Without the resolver the set has a proof nobody can check.
	const noKey = "no SLH-DSA key to check the post-quantum proof with"
	if _, reason := verify(full); reason != noKey {
		t.Fatalf("no resolver: %q", reason)
	}
	// Another key does not verify. A key of the wrong length, no key, and a
	// resolver that fails are no key.
	other, _, err := GenerateSLHDSA128KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if _, reason := verify(full, resolver(other, nil)); reason != "the signature does not verify" {
		t.Fatalf("another key: %q", reason)
	}
	for name, opt := range map[string]VerifyOption{
		"31 bytes":           resolver(make([]byte, 31), nil),
		"nil":                resolver(nil, nil),
		"a failing resolver": resolver(s.PublicKeySLHDSA128(), errors.New("down")),
	} {
		if _, reason := verify(full, opt); reason != noKey {
			t.Fatalf("%s: %q", name, reason)
		}
	}
	// A resolved key makes its proof required, as a pinned or handed-over
	// key does: the SLH-DSA proof cannot be stripped from the credential.
	if _, reason := verify(dual, resolver(s.PublicKeySLHDSA128(), nil)); reason != ReasonRequiredSuiteMissing {
		t.Fatalf("a dual credential with a resolved SLH-DSA key: %q", reason)
	}
	if _, reason := verify(dual, resolver(s.PublicKeySLHDSA128(), nil), WithRequireSuites(CryptosuiteSLHDSA128Jcs2024)); reason != ReasonRequiredSuiteMissing {
		t.Fatalf("requireSuites: %q", reason)
	}
	if _, reason := verify(dual, WithSLHDSA128PublicKey(s.PublicKeySLHDSA128())); reason != ReasonRequiredSuiteMissing {
		t.Fatalf("the explicit key: %q", reason)
	}
}

func TestRequireSuitesVector(t *testing.T) {
	var v struct {
		Reason      string                    `json:"reason"`
		Suites      []string                  `json:"suites"`
		Credentials map[string]map[string]any `json:"credentials"`
		Cases       []pqCase                  `json:"cases"`
	}
	loadPQVector(t, "require-suites/vector.json", &v)
	if v.Reason != ReasonRequiredSuiteMissing || !reflect.DeepEqual(v.Suites, allThreeSuites) || len(v.Cases) < 30 {
		t.Fatalf("unexpected vector header: %q %v %d", v.Reason, v.Suites, len(v.Cases))
	}
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			credential, ok := v.Credentials[c.Credential]
			if !ok {
				t.Fatalf("no credential named %q", c.Credential)
			}
			request := map[string]any{"credential": credential}
			for k, value := range c.Request {
				request[k] = value
			}
			runDecisionCase(t, c, request)
		})
	}
}

// A Signer that holds an SLH-DSA key signs three proofs, the post-quantum
// proofs can be chosen, and a secret key that does not hold its own public
// key is refused.
func TestSignerWithAnSLHDSAKey(t *testing.T) {
	_, secret, err := GenerateSLHDSA128KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	seed := bytes.Repeat([]byte{7}, ed25519.SeedSize)
	s, err := New(Config{DID: "did:web:slh.example.com", Ed25519Seed: seed, SLHDSA128SecretKey: secret, MLDSAPrivateKey: testMLDSAKey(t)})
	if err != nil {
		t.Fatal(err)
	}
	suitesOf := func(cred map[string]any) []string {
		var out []string
		for _, p := range cred["proof"].([]any) {
			out = append(out, p.(map[string]any)["cryptosuite"].(string))
		}
		return out
	}
	full, err := s.SignPostQuantum(SignOptions{Intent: validIntent()})
	if err != nil {
		t.Fatal(err)
	}
	if got := suitesOf(full); !reflect.DeepEqual(got, allThreeSuites) {
		t.Fatalf("suites %v", got)
	}
	if vm := full["proof"].([]any)[2].(map[string]any)["verificationMethod"]; vm != s.DID()+"#key-3" {
		t.Fatalf("SLH-DSA verificationMethod %v", vm)
	}
	verify := func(cred map[string]any, opts ...VerifyOption) (bool, string) {
		t.Helper()
		opts = append(opts, WithPublicKey(s.PublicKeyEd25519()), WithoutReplayStore())
		valid, _, reason, err := VerifyWithReason(cred, opts...)
		if err != nil {
			t.Fatal(err)
		}
		return valid, reason
	}
	both := []VerifyOption{WithMLDSAPublicKey(s.PublicKeyMLDSA()), WithSLHDSA128PublicKey(s.PublicKeySLHDSA128())}
	if valid, reason := verify(full, both...); !valid {
		t.Fatalf("three proofs: %s", reason)
	}
	if _, reason := verify(full, WithMLDSAPublicKey(s.PublicKeyMLDSA())); reason != "no SLH-DSA key to check the post-quantum proof with" {
		t.Fatalf("no SLH-DSA key: %q", reason)
	}
	// Stripping the SLH-DSA proof while its key is handed over is refused.
	stripped := deepCopy(t, full)
	stripped["proof"] = stripped["proof"].([]any)[:2]
	if _, reason := verify(stripped, both...); reason != ReasonRequiredSuiteMissing {
		t.Fatalf("stripped: %q", reason)
	}
	tampered := deepCopy(t, full)
	tampered["credentialSubject"].(map[string]any)["intent"].(map[string]any)["action"] = "write"
	if _, reason := verify(tampered, both...); reason != "the signature does not verify" {
		t.Fatalf("tampered: %q", reason)
	}

	only, err := s.SignPostQuantum(SignOptions{Intent: validIntent(), PostQuantumSuites: []string{CryptosuiteSLHDSA128Jcs2024}})
	if err != nil {
		t.Fatal(err)
	}
	if got := suitesOf(only); !reflect.DeepEqual(got, []string{CryptosuiteEddsaJcs2022, CryptosuiteSLHDSA128Jcs2024}) {
		t.Fatalf("suites %v", got)
	}
	if valid, reason := verify(only, WithSLHDSA128PublicKey(s.PublicKeySLHDSA128())); !valid {
		t.Fatalf("Ed25519 and SLH-DSA: %s", reason)
	}
	if _, reason := verify(only, WithSLHDSA128PublicKey(s.PublicKeySLHDSA128()), WithRequireSuites(CryptosuiteMLDSA44Jcs2024)); reason != ReasonRequiredSuiteMissing {
		t.Fatalf("requireSuites: %q", reason)
	}
	for _, bad := range [][]string{{}, {CryptosuiteEddsaJcs2022}, {CryptosuiteMLDSA44Jcs2024, CryptosuiteMLDSA44Jcs2024}, {"x"}} {
		if _, err := s.SignPostQuantum(SignOptions{Intent: validIntent(), PostQuantumSuites: bad}); err == nil {
			t.Fatalf("PostQuantumSuites %v was accepted", bad)
		}
	}
	attached, err := s.AttachProofSet(unsecuredDocument(full), CryptosuiteSLHDSA128Jcs2024)
	if err != nil || !reflect.DeepEqual(suitesOf(attached), []string{CryptosuiteEddsaJcs2022, CryptosuiteSLHDSA128Jcs2024}) {
		t.Fatalf("AttachProofSet: %v", err)
	}
	// AttachHybridProof stays the Ed25519 and ML-DSA-44 pair.
	dual, err := s.AttachHybridProof(unsecuredDocument(full))
	if err != nil || !reflect.DeepEqual(suitesOf(dual), []string{CryptosuiteEddsaJcs2022, CryptosuiteMLDSA44Jcs2024}) {
		t.Fatalf("AttachHybridProof: %v", err)
	}

	plain := newTestSigner(t, "")
	if plain.HasSLHDSA128Key() || plain.PublicKeySLHDSA128() != nil {
		t.Fatal("a signer made an SLH-DSA key up")
	}
	if _, err := plain.SignPostQuantum(SignOptions{Intent: validIntent(), PostQuantumSuites: []string{CryptosuiteSLHDSA128Jcs2024}}); err == nil {
		t.Fatal("a signer without the key signed an SLH-DSA proof")
	}
	otherPublic, _, _ := GenerateSLHDSA128KeyPair()
	spliced := append(append([]byte{}, secret[:32]...), otherPublic...)
	if _, err := New(Config{DID: "did:web:slh.example.com", Ed25519Seed: seed, SLHDSA128SecretKey: spliced, MLDSAPrivateKey: testMLDSAKey(t)}); err == nil {
		t.Fatal("a spliced SLH-DSA secret key was accepted")
	}
}

// Every suite of a full proof set is one ProofSetSuites names, in that order.
func TestProofSetSuitesNameEveryLevel(t *testing.T) {
	want := []string{CryptosuiteEddsaJcs2022, CryptosuiteMLDSA44Jcs2024, CryptosuiteMLDSA65Jcs2024, CryptosuiteMLDSA87Jcs2024, CryptosuiteSLHDSA128Jcs2024}
	if !reflect.DeepEqual(ProofSetSuites, want) {
		t.Fatalf("ProofSetSuites = %v", ProofSetSuites)
	}
}
