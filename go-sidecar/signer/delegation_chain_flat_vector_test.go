package signer

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/attenuation"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/jcs"
)

// The Go side of test-vectors/delegation-chain/flat.json, the flat delegation
// chain contract. The Python reference, the Rust core and the TypeScript SDK
// read the same file and must agree on every digest, verdict and fleet result.

const flatVectorCAL = "https://calendar.example.com/team"

// flatVectorT0 is when every generated credential starts, its proof created
// at the same moment.
var flatVectorT0 = time.Date(2026, 11, 10, 0, 0, 0, 0, time.UTC)

type flatVector struct {
	Digests []struct {
		Name   string         `json:"name"`
		Grant  map[string]any `json:"grant"`
		Digest string         `json:"digest"`
	} `json:"digests"`
	Cases []struct {
		Name         string         `json:"name"`
		Now          string         `json:"now"`
		TrustedRoots []string       `json:"trustedRoots"`
		Credential   map[string]any `json:"credential"`
		Expected     *string        `json:"expected"`
	} `json:"cases"`
	Generated []struct {
		Name                     string   `json:"name"`
		Form                     string   `json:"form"`
		Links                    int      `json:"links"`
		Now                      string   `json:"now"`
		TrustedRoots             []string `json:"trustedRoots"`
		ExpectedChainBytes       int      `json:"expectedChainBytes"`
		ExpectedCredentialDigest string   `json:"expectedCredentialDigest"`
		Expected                 *string  `json:"expected"`
	} `json:"generated"`
	Fleet []struct {
		Name         string            `json:"name"`
		TrustedRoots map[string]string `json:"trustedRoots"`
		Credentials  []map[string]any  `json:"credentials"`
		Expected     *string           `json:"expected"`
		Index        *int              `json:"index"`
		// RequirePostQuantum is the case's choice, passed to the verifier.
		RequirePostQuantum *bool `json:"requirePostQuantum"`
	} `json:"fleet"`
}

func flatVectorBytes(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "delegation-chain", "flat.json"))
	if err != nil {
		t.Fatalf("read vector: %v", err)
	}
	return raw
}

func loadFlatVector(t *testing.T) flatVector {
	t.Helper()
	var v flatVector
	if err := json.Unmarshal(flatVectorBytes(t), &v); err != nil {
		t.Fatalf("parse vector: %v", err)
	}
	if len(v.Digests) == 0 || len(v.Cases) == 0 || len(v.Generated) == 0 || len(v.Fleet) == 0 {
		t.Fatalf("a section is empty: %d digests, %d cases, %d generated, %d fleet",
			len(v.Digests), len(v.Cases), len(v.Generated), len(v.Fleet))
	}
	return v
}

func orEmpty(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func TestFlatVectorLayout(t *testing.T) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(flatVectorBytes(t), &top); err != nil {
		t.Fatal(err)
	}
	keys := make([]string, 0, len(top))
	for k := range top {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	want := []string{"cases", "description", "digests", "fleet", "generated", "generator", "spec", "version"}
	if fmt.Sprint(keys) != fmt.Sprint(want) {
		t.Fatalf("keys %v, want %v", keys, want)
	}
	// Long chains are described generatively; the concrete cases stay small.
	if size := len(flatVectorBytes(t)); size >= 450*1024 {
		t.Fatalf("flat.json is %d bytes, not under 450 KiB", size)
	}
}

// The fleet and credential binding cases are in the file, with the outcomes
// the Python reference gives: the verified credential's own binding fields,
// and fleet credentials that embed a chain.
func TestFlatVectorCarriesTheRound1Cases(t *testing.T) {
	v := loadFlatVector(t)
	cases := map[string]string{}
	for _, c := range v.Cases {
		cases[c.Name] = orEmpty(c.Expected)
	}
	for name, want := range map[string]string{
		"top_level_sub_grant_alone":  "",
		"top_level_digest_null":      ReasonMalformedDelegation,
		"top_level_digest_number":    ReasonMalformedDelegation,
		"top_level_digest_and_chain": ReasonMalformedDelegation,
	} {
		got, ok := cases[name]
		if !ok || got != want {
			t.Fatalf("case %s: present %v, expected %q, want %q", name, ok, got, want)
		}
	}
	fleet := map[string]string{}
	for _, c := range v.Fleet {
		fleet[c.Name] = "valid"
		if c.Expected != nil && c.Index != nil {
			fleet[c.Name] = fmt.Sprintf("%d %s", *c.Index, *c.Expected)
		}
	}
	for name, want := range map[string]string{
		"fleet_nested_sub_grant_from_another_root": "1 " + ReasonParentMismatch,
		"fleet_nested_sub_grant_first":             "0 " + ReasonParentMismatch,
		"fleet_leaf_embeds_another_chain":          "2 " + ReasonParentMismatch,
		"fleet_digest_and_chain":                   "1 " + ReasonMalformedDelegation,
		"fleet_chain_not_a_list":                   "1 " + ReasonMalformedDelegation,
		"fleet_older_nested_two_hops":              "valid",
	} {
		if got := fleet[name]; got != want {
			t.Fatalf("fleet %s: %q, want %q", name, got, want)
		}
	}
}

// digests: grant JSON -> digest, read both as plain doubles and with every
// number kept as written.
func TestFlatVectorDigests(t *testing.T) {
	v := loadFlatVector(t)
	var exact struct {
		Digests []struct {
			Grant map[string]any `json:"grant"`
		} `json:"digests"`
	}
	dec := json.NewDecoder(bytes.NewReader(flatVectorBytes(t)))
	dec.UseNumber()
	if err := dec.Decode(&exact); err != nil {
		t.Fatal(err)
	}
	for i, c := range v.Digests {
		t.Run(c.Name, func(t *testing.T) {
			got, err := GrantDigest(c.Grant)
			if err != nil {
				t.Fatal(err)
			}
			if got != c.Digest {
				t.Fatalf("digest %s, want %s", got, c.Digest)
			}
			if got, err = GrantDigest(exact.Digests[i].Grant); err != nil || got != c.Digest {
				t.Fatalf("digest (numbers as written) %s %v, want %s", got, err, c.Digest)
			}
		})
	}
}

// cases: the chain verdict, and the full verifier agrees.
func TestFlatVectorCases(t *testing.T) {
	v := loadFlatVector(t)
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			want := orEmpty(c.Expected)
			if got := VerifyDelegationChain(c.Credential, c.Now, 30, nil, c.TrustedRoots); got != want {
				t.Fatalf("chain verdict %q, want %q", got, want)
			}
			key, err := Ed25519FromDIDKey(issuerOf(c.Credential))
			if err != nil {
				t.Fatalf("leaf key: %v", err)
			}
			subject := subjectOf(c.Credential)
			// A sub-grant names its parent by digest and carries no chain:
			// with roots named, from a non-root, the full verifier refuses it
			// for having no chain (the grant chain is checked apart). Without
			// roots it verifies on its own.
			_, namesParent := subject[ParentGrantDigestField].(string)
			roots := c.TrustedRoots
			if namesParent && want == "" && !chainIsPresent(subject) && !containsDID(roots, issuerOf(c.Credential)) {
				ok, _, reason, _ := VerifyWithReason(c.Credential, WithPublicKey(key), WithNow(c.Now),
					namedRoots(roots), WithoutReplayStore())
				if ok || reason != "delegation_chain_required" {
					t.Fatalf("sub-grant with roots: %v %q", ok, reason)
				}
				roots = nil
			}
			ok, passport, err := VerifyWith(c.Credential, WithPublicKey(key), WithNow(c.Now),
				namedRoots(roots), WithoutReplayStore())
			if err != nil {
				t.Fatalf("verify: %v", err)
			}
			if ok != (want == "") {
				t.Fatalf("full verify = %v, want %v", ok, want == "")
			}
			if ok {
				// The passport names the parent grant of a sub-grant, and only
				// of a sub-grant.
				if digest, _ := subject[ParentGrantDigestField].(string); passport.ParentGrantDigest != digest {
					t.Fatalf("passport digest %q, credential %q", passport.ParentGrantDigest, digest)
				}
			}
			if bindingFieldsProblem(subject) != "" {
				// The credential's own binding fields are refused before the
				// trusted roots are asked for.
				ok, _, err := VerifyWith(c.Credential, WithPublicKey(key), WithNow(c.Now), WithoutReplayStore())
				if ok || err != nil {
					t.Fatalf("without roots: %v, %v", ok, err)
				}
			}
		})
	}
}

// The concrete flat_N cases are the generator's construction, rebuilt here
// through the Go signer: the same bytes, digest for digest.
func TestFlatVectorConcreteCasesAreTheGeneratorConstruction(t *testing.T) {
	v := loadFlatVector(t)
	seen := 0
	for _, c := range v.Cases {
		var n int
		if _, err := fmt.Sscanf(c.Name, "flat_%d_link", &n); err != nil {
			continue
		}
		seen++
		t.Run(c.Name, func(t *testing.T) {
			built := generatedChainCredential(t, "flat", n)
			if !sameJCS(t, built, c.Credential) {
				t.Fatalf("the Go construction of %d flat links differs from the vector", n)
			}
		})
	}
	if seen < 5 {
		t.Fatalf("only %d flat_N cases", seen)
	}
}

// generated: chains rebuilt from the `generator` entry.
func TestFlatVectorGenerated(t *testing.T) {
	v := loadFlatVector(t)
	for _, c := range v.Generated {
		t.Run(c.Name, func(t *testing.T) {
			leaf := generatedChainCredential(t, c.Form, c.Links)
			links, _ := leaf["credentialSubject"].(map[string]any)["delegationChain"].([]any)
			if len(links) != c.Links {
				t.Fatalf("%d links, want %d", len(links), c.Links)
			}
			size, err := attenuation.EncodedSize(links)
			if err != nil || size != c.ExpectedChainBytes {
				t.Fatalf("chain bytes %d (%v), want %d", size, err, c.ExpectedChainBytes)
			}
			digest, err := GrantDigest(leaf)
			if err != nil || digest != c.ExpectedCredentialDigest {
				t.Fatalf("credential digest %s (%v), want %s", digest, err, c.ExpectedCredentialDigest)
			}
			want := orEmpty(c.Expected)
			// As built, and as a receiver reads it off the wire.
			for form, cred := range map[string]map[string]any{"built": leaf, "wire": jsonRoundTrip(t, leaf)} {
				if got := VerifyDelegationChain(cred, c.Now, 30, nil, c.TrustedRoots); got != want {
					t.Fatalf("%s: chain verdict %q, want %q", form, got, want)
				}
			}
			if want == "" {
				key, err := Ed25519FromDIDKey(issuerOf(leaf))
				if err != nil {
					t.Fatal(err)
				}
				ok, _, err := VerifyWith(leaf, WithPublicKey(key), WithNow(c.Now),
					namedRoots(c.TrustedRoots), WithoutReplayStore())
				if err != nil || !ok {
					t.Fatalf("full verify = %v, %v", ok, err)
				}
			}
		})
	}
}

// The older nested form crosses the guard at ten links; the same ten hops
// flat are a small fraction of it.
func TestFlatVectorTenFlatLinksAreSmall(t *testing.T) {
	leaf := generatedChainCredential(t, "flat", 10)
	size, err := attenuation.EncodedSize(leaf["credentialSubject"].(map[string]any)["delegationChain"])
	if err != nil {
		t.Fatal(err)
	}
	if size >= MaxEncodedChainBytes/50 {
		t.Fatalf("10 flat links are %d bytes, not under %d", size, MaxEncodedChainBytes/50)
	}
	if attenuation.MaxChainBytes != MaxEncodedChainBytes {
		t.Fatalf("guard %d vs %d", attenuation.MaxChainBytes, MaxEncodedChainBytes)
	}
}

// fleet: credentials presented one by one, root first.
func TestFlatVectorFleet(t *testing.T) {
	v := loadFlatVector(t)
	for _, c := range v.Fleet {
		t.Run(c.Name, func(t *testing.T) {
			wantIndex, wantCode := -1, ""
			if c.Expected != nil {
				if c.Index == nil {
					t.Fatal("an expected code without an index")
				}
				wantIndex, wantCode = *c.Index, *c.Expected
			}
			if index, code := presentedChainProblem(c.Credentials); index != wantIndex || code != wantCode {
				t.Fatalf("presentedChainProblem = (%d, %q), want (%d, %q)", index, code, wantIndex, wantCode)
			}
			roots := map[string][]byte{}
			for did, mk := range c.TrustedRoots {
				alg, raw, err := MultikeyDecode(mk)
				if err != nil || alg != "Ed25519" {
					t.Fatalf("root key %s: %s %v", did, alg, err)
				}
				roots[did] = raw
			}
			if c.RequirePostQuantum == nil {
				t.Fatal("the case does not say requirePostQuantum")
			}
			r := VerifyDelegatedChain(c.Credentials, VerifyDelegatedChainOptions{TrustedRoot: roots, WithoutReplay: true, RequirePostQuantum: c.RequirePostQuantum})
			if r.OK != (c.Expected == nil) {
				t.Fatalf("ok = %v (%s), want %v", r.OK, r.Reason, c.Expected == nil)
			}
			if c.Expected != nil {
				if want := fmt.Sprintf("credential %d: %s", wantIndex, wantCode); r.Reason != want {
					t.Fatalf("reason %q, want %q", r.Reason, want)
				}
			}
		})
	}
}

// ---------------------------------------------------------------------------
// The generator construction (the `generator` entry of flat.json)
// ---------------------------------------------------------------------------

// vectorSigner is identity `name`: the did:key of the Ed25519 seed
// SHA-256(UTF-8("vouch-delegation-chain-vector:" + name)).
func vectorSigner(t *testing.T, name string) *Signer {
	t.Helper()
	seed := sha256.Sum256([]byte("vouch-delegation-chain-vector:" + name))
	pub := ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey)
	did, err := DIDKeyFromEd25519(pub)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{DID: did, Ed25519Seed: seed[:], DefaultExpirySeconds: 300, MLDSAPrivateKey: testMLDSAKey(t)})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func vectorGrantIntent(delegatee string) map[string]any {
	return map[string]any{"action": "read", "target": "calendar", "resource": flatVectorCAL, "delegatee": delegatee}
}

func vectorLeafIntent() map[string]any {
	return map[string]any{"action": "read", "target": "calendar", "resource": flatVectorCAL}
}

// buildAtT0 is a credential exactly as Sign builds it, valid from T0, with its
// proof created at T0.
func buildAtT0(t *testing.T, s *Signer, intent map[string]any, id string, chain []map[string]any, digest string, validSeconds int) map[string]any {
	t.Helper()
	cred, err := BuildVouchCredential(BuildVouchCredentialOptions{
		IssuerDID:         s.DID(),
		Intent:            intent,
		ValidSeconds:      validSeconds,
		DelegationChain:   chain,
		CredentialID:      id,
		ValidFrom:         flatVectorT0,
		ParentGrantDigest: digest,
	})
	if err != nil {
		t.Fatal(err)
	}
	proof, err := BuildDataIntegrityProof(cred, BuildProofOptions{
		PrivateKey:         s.ed25519Private,
		VerificationMethod: s.VerificationMethodID(),
		Created:            flatVectorT0,
	})
	if err != nil {
		t.Fatal(err)
	}
	cred["proof"] = proofToMap(proof)
	return cred
}

// issueUnderAtT0 signs under a grant chain through the Go signer's own checks
// and output: a bare sub-grant naming its parent by digest, or a credential
// with one link per grant.
func issueUnderAtT0(t *testing.T, s *Signer, intent map[string]any, id string, grants []map[string]any) map[string]any {
	t.Helper()
	signed, err := s.signUnderAt(grants, intent, flatVectorT0, 86400, id)
	if err != nil {
		t.Fatal(err)
	}
	if signed["validFrom"] != formatISO8601(flatVectorT0) {
		t.Fatalf("validFrom moved to %v", signed["validFrom"])
	}
	subject := subjectOf(signed)
	var chain []map[string]any
	for _, l := range maps(subject["delegationChain"]) {
		chain = append(chain, l)
	}
	digest, _ := subject[ParentGrantDigestField].(string)
	from, _ := parseISO8601(asString(signed["validFrom"]))
	until, _ := parseISO8601(asString(signed["validUntil"]))
	return buildAtT0(t, s, intent, id, chain, digest, int(until.Sub(from).Seconds()))
}

// handLink is a delegation link in the exact shape signers build, put
// together by hand.
func handLink(parent map[string]any, subject string, childIntent map[string]any) map[string]any {
	proofValue := asString(parent["proof"].(map[string]any)["proofValue"])
	if len(proofValue) > 64 {
		proofValue = proofValue[:64]
	}
	return map[string]any{
		"issuer":           parent["issuer"],
		"subject":          subject,
		"intent":           childIntent,
		"validFrom":        parent["validFrom"],
		"validUntil":       parent["validUntil"],
		"parentProofValue": proofValue,
		"parentCredential": parent,
	}
}

// nestedChain is the older nested form: the parent grant's own embedded
// chain, then a link to the parent.
func nestedChain(s *Signer, parent map[string]any, intent map[string]any) []map[string]any {
	var chain []map[string]any
	own, _ := jsonList(subjectOf(parent)["delegationChain"])
	for _, l := range own {
		chain = append(chain, l.(map[string]any))
	}
	return append(chain, handLink(parent, s.DID(), intent))
}

// generatedChainCredential is the n-link construction of the `generator`
// entry: identity j is vectorSigner("gen-j"), gen-0 the root.
func generatedChainCredential(t *testing.T, form string, n int) map[string]any {
	t.Helper()
	people := make([]*Signer, n+1)
	for j := range people {
		people[j] = vectorSigner(t, fmt.Sprintf("gen-%d", j))
	}
	prefix := "9"
	if form != "flat" {
		prefix = "a"
	}
	id := func(j int) string { return fmt.Sprintf("urn:uuid:00000000-0000-4000-%s%03d-%012d", prefix, n, j) }

	var grants []map[string]any
	for j := 1; j <= n; j++ {
		intent := vectorGrantIntent(people[j].DID())
		var grant map[string]any
		switch {
		case j == 1:
			grant = buildAtT0(t, people[0], intent, id(1), nil, "", 86400)
		case form == "flat":
			grant = issueUnderAtT0(t, people[j-1], intent, id(j), grants)
		default:
			grant = buildAtT0(t, people[j-1], intent, id(j), nestedChain(people[j-1], grants[len(grants)-1], intent), "", 86400)
		}
		grants = append(grants, grant)
	}
	leafIntent := vectorLeafIntent()
	if form == "flat" {
		return issueUnderAtT0(t, people[n], leafIntent, id(0), grants)
	}
	return buildAtT0(t, people[n], leafIntent, id(0), nestedChain(people[n], grants[len(grants)-1], leafIntent), "", 86400)
}

func jsonRoundTrip(t *testing.T, v map[string]any) map[string]any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func sameJCS(t *testing.T, a, b any) bool {
	t.Helper()
	x, err := jcs.Canonicalize(a)
	if err != nil {
		t.Fatal(err)
	}
	y, err := jcs.Canonicalize(b)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Equal(x, y)
}
