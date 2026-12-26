package signer

// The issuance vector (test-vectors/issuance) through Signer.Sign, for the
// cases a Signer can express (its own key and #key-1 method, no status, a
// fixed credential id). Every case also runs through the core in
// internal/core.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestIssuanceVectorThroughSign(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "issuance", "vector.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Cases []struct {
			Name    string         `json:"name"`
			Request map[string]any `json:"request"`
			Expect  struct {
				Credential map[string]any `json:"credential"`
				Error      *string        `json:"error"`
			} `json:"expect"`
		} `json:"cases"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		t.Fatal(err)
	}
	defer func() { timeNow = time.Now }()
	ran := 0
	for _, c := range v.Cases {
		r := c.Request
		skip := false
		for _, k := range []string{"postQuantum", "prepare", "verificationMethod", "credentialStatus"} {
			if _, ok := r[k]; ok {
				skip = true
			}
		}
		seedText, _ := r["ed25519Seed"].(string)
		issuer, _ := r["issuer"].(string)
		id, _ := r["credentialId"].(string)
		now, err := ParseProtocolTime(asString(r["now"]))
		if skip || seedText == "" || issuer == "" || id == "" || err != nil {
			continue
		}
		seed, err := base64.StdEncoding.DecodeString(seedText)
		if err != nil || len(seed) != 32 {
			continue
		}
		opts := SignOptions{CredentialID: id}
		opts.Intent, _ = r["intent"].(map[string]any)
		if opts.Intent == nil {
			continue
		}
		if raw, ok := r["validSeconds"]; ok {
			n, isNum := raw.(json.Number)
			i, err := n.Int64()
			if !isNum || err != nil || i == 0 {
				continue
			}
			opts.ValidSeconds = int(i)
		}
		if raw, ok := r["reputationScore"]; ok {
			n, _ := raw.(json.Number)
			i, err := n.Int64()
			if err != nil {
				continue
			}
			score := int(i)
			opts.ReputationScore = &score
		}
		if raw, ok := r["validFrom"]; ok {
			from, err := ParseProtocolTime(asString(raw))
			if err != nil {
				continue
			}
			opts.ValidFrom = from
		}
		switch p := r["parentCredential"].(type) {
		case nil:
		case map[string]any:
			opts.ParentCredential = p
		case []any:
			opts.ParentChain = maps(p)
		default:
			continue
		}
		opts.GrantKeys = knownInRequest(r)
		if raw, ok := r["delegationChain"]; ok {
			list, isList := raw.([]any)
			if !isList {
				continue
			}
			opts.DelegationChain = maps(list)
		}
		ran++
		t.Run(c.Name, func(t *testing.T) {
			timeNow = func() time.Time { return now }
			s, err := New(Config{MLDSA44PrivateKey: testMLDSA44(), DID: issuer, Ed25519Seed: seed})
			if err != nil {
				t.Fatal(err)
			}
			got, err := s.Sign(opts)
			if err != nil {
				if c.Expect.Error == nil || err.Error() != *c.Expect.Error {
					t.Fatalf("refused %q, want %v", err, c.Expect.Error)
				}
				return
			}
			if c.Expect.Error != nil {
				t.Fatalf("signed, want refusal %q", *c.Expect.Error)
			}
			a, _ := json.Marshal(got)
			b, _ := json.Marshal(c.Expect.Credential)
			var x, y any
			_ = json.Unmarshal(a, &x)
			_ = json.Unmarshal(b, &y)
			if !reflect.DeepEqual(x, y) {
				t.Fatalf("credential differs:\n got  %s\n want %s", a, b)
			}
		})
	}
	if ran < 10 {
		t.Fatalf("only %d cases map onto Signer.Sign", ran)
	}
}

// knownInRequest is what a vector's request has at hand to check its parent
// grants with, as SignOptions takes it.
func knownInRequest(r map[string]any) GrantKeys {
	known := GrantKeys{Keys: map[string]GuardKey{}, Documents: map[string]map[string]any{}}
	ed, _ := r["resolvedKeys"].(map[string]any)
	ml, _ := r["mldsa44Keys"].(map[string]any)
	for did, key := range ed {
		known.Keys[did] = GuardKey{Ed25519: asString(key)}
	}
	for did, key := range ml {
		pinned := known.Keys[did]
		pinned.MLDSA44 = asString(key)
		known.Keys[did] = pinned
	}
	documents, _ := r["documents"].(map[string]any)
	for did, document := range documents {
		known.Documents[did], _ = document.(map[string]any)
	}
	return known
}
