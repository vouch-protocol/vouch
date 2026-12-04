package signer

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
)

// The Go side of the shared delegation-chain vector. The Python reference,
// the Rust core, and the TypeScript SDK read the same file and must return the
// same verdict for every case.
func loadDelegationChainCases(t *testing.T) []map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "delegation-chain", "vector.json"))
	if err != nil {
		t.Fatalf("read vector: %v", err)
	}
	var v struct {
		Cases []map[string]any `json:"cases"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parse vector: %v", err)
	}
	if len(v.Cases) < 16 {
		t.Fatalf("expected at least 16 cases, got %d", len(v.Cases))
	}
	return v.Cases
}

func TestDelegationChainVector(t *testing.T) {
	for _, c := range loadDelegationChainCases(t) {
		name, _ := c["name"].(string)
		now, _ := c["now"].(string)
		cred, _ := c["credential"].(map[string]any)
		expected, _ := c["expected"].(string)
		var roots []string
		if raw, ok := c["trustedRoots"].([]any); ok {
			for _, r := range raw {
				roots = append(roots, asString(r))
			}
		} else {
			roots = []string{chainRootDID(cred)}
		}
		t.Run(name, func(t *testing.T) {
			if got := VerifyDelegationChain(cred, now, 30, nil, roots); got != expected {
				t.Fatalf("chain verdict: got %q, want %q", got, expected)
			}
			key, err := Ed25519FromDIDKey(issuerOf(cred))
			if err != nil {
				t.Fatalf("leaf key: %v", err)
			}
			// The full verifier needs the chain's trusted starting point: a
			// chain (a non-empty list) without roots is a caller error, once
			// the credential's own shape and window pass (the reference's
			// order).
			ok0, _, err := VerifyCredential(cred, key, now, 30)
			if ok0 {
				t.Fatal("verified without trusted roots")
			}
			if chainRootDID(cred) != "" && err != nil && !errors.Is(err, ErrChainRootsRequired) {
				t.Fatalf("verify without roots: err = %v, want ErrChainRootsRequired", err)
			}
			ok, _, err := VerifyWith(cred, WithPublicKey(key), WithNow(now), WithTrustedRoots(roots...), WithoutReplayStore())
			if err != nil {
				t.Fatalf("verify: %v", err)
			}
			if ok != (expected == "") {
				t.Fatalf("full verify = %v, want %v", ok, expected == "")
			}
		})
	}
}

func TestDelegationChainPinnedRootRefusesOtherRoots(t *testing.T) {
	for _, c := range loadDelegationChainCases(t) {
		if c["name"] != "valid_two_hop" {
			continue
		}
		cred, _ := c["credential"].(map[string]any)
		got := VerifyDelegationChain(cred, c["now"].(string), 30, nil, []string{"did:key:z6MkNotTheRoot"})
		if got != "untrusted_principal" {
			t.Fatalf("got %q, want untrusted_principal", got)
		}
		return
	}
	t.Fatal("valid_two_hop case missing")
}

func TestSignerRefusesWidenedChild(t *testing.T) {
	principal := newTestSigner(t, "did:web:principal.example.com")
	worker := newTestSigner(t, "did:web:worker.example.com")
	grant, err := principal.Sign(SignOptions{Intent: map[string]any{
		"action": "charge", "target": "api.bank", "resource": "https://api.bank/invoices",
		"delegatee": worker.DID(),
	}})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ dim, action, target, resource string }{
		{"action", "refund", "api.bank", "https://api.bank/invoices/42"},
		{"target", "charge", "api.payroll", "https://api.bank/invoices/42"},
		{"resource", "charge", "api.bank", "https://api.bank/payroll"},
	} {
		_, err := worker.Sign(SignOptions{Action: c.action, Target: c.target, Resource: c.resource, ParentCredential: grant})
		if err == nil {
			t.Fatalf("widened %s was signed", c.dim)
		}
	}
	child, err := worker.Sign(SignOptions{
		Action: "charge", Target: "api.bank", Resource: "https://api.bank/invoices/42", ParentCredential: grant,
	})
	if err != nil {
		t.Fatalf("in-scope child refused: %v", err)
	}
	roots := map[string]ed25519.PublicKey{principal.DID(): principal.PublicKeyEd25519()}
	if got := VerifyDelegationChain(child, formatISO8601(time.Now()), 30, roots, nil); got != "untrusted_principal" {
		t.Fatalf("a chain checked with no trusted roots: %q", got)
	}
	if got := VerifyDelegationChain(child, formatISO8601(time.Now()), 30, roots, []string{}); got != "untrusted_principal" {
		t.Fatalf("a chain checked with an empty root list: %q", got)
	}
	if got := VerifyDelegationChain(child, formatISO8601(time.Now()), 30, roots, []string{principal.DID()}); got != "" {
		t.Fatalf("in-scope chain refused: %s", got)
	}
}

func TestFleetNarrowsActionAndTarget(t *testing.T) {
	root, device, rootDID, deviceDID := rootAndDeviceSigners(t)
	grant, err := EnrollDevice(root, EnrollDeviceOptions{
		DeviceDID: deviceDID, Action: "deploy", Target: "k8s.staging", Resource: "https://k8s.example/apps",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ action, target string }{{"deploy", "k8s.prod"}, {"delete", "k8s.staging"}} {
		leaf, err := device.Sign(SignOptions{Action: c.action, Target: c.target, Resource: "https://k8s.example/apps"})
		if err != nil {
			t.Fatal(err)
		}
		r := VerifyDelegatedChain([]map[string]any{grant, leaf}, VerifyDelegatedChainOptions{
			TrustedRoots: map[string][]byte{rootDID: root.PublicKeyEd25519()},
		})
		if r.OK || !strings.Contains(r.Reason, "not within the granted") {
			t.Fatalf("%s/%s: expected refusal, got ok=%v reason=%q", c.action, c.target, r.OK, r.Reason)
		}
	}
}

// chainRootDID returns the first link's issuer, or "" when there is no chain.
func chainRootDID(cred map[string]any) string {
	subject, _ := cred["credentialSubject"].(map[string]any)
	chain, _ := subject["delegationChain"].([]any)
	if len(chain) == 0 {
		return ""
	}
	link, _ := chain[0].(map[string]any)
	return asString(link["issuer"])
}

// test-vectors/delegation-chain/size-guard.json: a chain over 1 MiB is refused
// before any signature is checked; just under, the padded grant's signature is
// what fails.
func TestDelegationChainSizeGuardVector(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "delegation-chain", "size-guard.json"))
	if err != nil {
		t.Fatalf("read vector: %v", err)
	}
	var v struct {
		MaxChainBytes int `json:"maxChainBytes"`
		Cases         []struct {
			Name     string `json:"name"`
			BaseCase string `json:"baseCase"`
			Inflate  struct {
				Path  []any  `json:"path"`
				Char  string `json:"char"`
				Count int    `json:"count"`
			} `json:"inflate"`
			Expected string `json:"expected"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parse vector: %v", err)
	}
	if v.MaxChainBytes != MaxEncodedChainBytes || len(v.Cases) == 0 {
		t.Fatalf("limit %d (Go %d), %d cases", v.MaxChainBytes, MaxEncodedChainBytes, len(v.Cases))
	}
	base := map[string]map[string]any{}
	for _, c := range loadDelegationChainCases(t) {
		base[c["name"].(string)] = c
	}
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			bc, ok := base[c.BaseCase]
			if !ok {
				t.Fatalf("base case %q missing", c.BaseCase)
			}
			// A fresh copy of the base credential, padded at the path.
			b, _ := json.Marshal(bc["credential"])
			var cred map[string]any
			_ = json.Unmarshal(b, &cred)
			var node any = cred
			for i, step := range c.Inflate.Path {
				last := i == len(c.Inflate.Path)-1
				switch key := step.(type) {
				case string:
					m := node.(map[string]any)
					if last {
						m[key] = strings.Repeat(c.Inflate.Char, c.Inflate.Count)
					} else {
						node = m[key]
					}
				case float64:
					arr := node.([]any)
					if last {
						arr[int(key)] = strings.Repeat(c.Inflate.Char, c.Inflate.Count)
					} else {
						node = arr[int(key)]
					}
				}
			}
			var roots []string
			for _, r := range bc["trustedRoots"].([]any) {
				roots = append(roots, r.(string))
			}
			if got := VerifyDelegationChain(cred, bc["now"].(string), 30, nil, roots); got != c.Expected {
				t.Fatalf("got %q, want %q", got, c.Expected)
			}
		})
	}
}

// test-vectors/delegation-chain/grant-proofs-pq.json: a grant's ML-DSA-44
// member is checked whenever its key is known and required when post-quantum
// is required; a composite grant is accepted only with the ML-DSA-44 key.
func TestDelegationChainPostQuantumGrantVector(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "delegation-chain", "grant-proofs-pq.json"))
	if err != nil {
		t.Fatalf("read vector: %v", err)
	}
	var v struct {
		Cases []struct {
			Name               string            `json:"name"`
			Now                string            `json:"now"`
			TrustedRoots       []string          `json:"trustedRoots"`
			MLDSA44Keys        map[string]string `json:"mldsa44Keys"`
			RequirePostQuantum bool              `json:"requirePostQuantum"`
			Credential         map[string]any    `json:"credential"`
			Expected           *string           `json:"expected"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parse vector: %v", err)
	}
	if len(v.Cases) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			keys := map[string]*mldsa44.PublicKey{}
			for did, mk := range c.MLDSA44Keys {
				alg, rawKey, err := MultikeyDecode(mk)
				if err != nil || alg != "ML-DSA-44" {
					t.Fatalf("ML-DSA-44 key for %s: %s %v", did, alg, err)
				}
				var k mldsa44.PublicKey
				if err := k.UnmarshalBinary(rawKey); err != nil {
					t.Fatal(err)
				}
				keys[did] = &k
			}
			now, err := ParseProtocolTime(c.Now)
			if err != nil {
				t.Fatal(err)
			}
			got, _ := verifyDelegationChainCfg(c.Credential, chainConfig{
				now: now, skew: 30, rootDIDs: c.TrustedRoots, requirePQ: c.RequirePostQuantum,
				mldsaResolver: func(did string) (*mldsa44.PublicKey, error) {
					if k, ok := keys[did]; ok {
						return k, nil
					}
					return nil, errors.New("no key known")
				},
			})
			want := ""
			if c.Expected != nil {
				want = *c.Expected
			}
			// Release 4.0 refuses the earlier composite proof everywhere; the
			// Rust, Python and TypeScript runners override this case the same
			// way until the vector is regenerated.
			if c.Name == "composite_grant_ml_key_known" {
				want = reasonSignatureInvalid
			}
			if got != want {
				t.Fatalf("got %q, want %q", got, want)
			}
		})
	}
}
