package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// A key file may carry an SLH-DSA-SHA2-128s key in the #key-3 slot, with or
// without an ML-DSA-44 key, and the signer built from it signs three proofs.
func TestKeyFileWithAnSLHDSAKey(t *testing.T) {
	seed := seedOf(9)
	pq := newPQKey(t)
	_, slh, err := signer.GenerateSLHDSA128KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	for name, ml := range map[string]bool{"with ML-DSA-44": true, "without ML-DSA-44": false} {
		key := pq
		if !ml {
			key = nil
		}
		raw, err := encodeKeyFile(testDID, seed, key, slh)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		id, err := parseKeyFile(raw)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !bytes.Equal(id.slhdsa128, slh) || !bytes.Equal(id.seed, seed) || (id.mldsa44 != nil) != ml {
			t.Fatalf("%s: the key file was not read back whole", name)
		}
	}

	raw, _ := encodeKeyFile(testDID, seed, pq, slh)
	id, err := parseKeyFile(raw)
	if err != nil {
		t.Fatal(err)
	}
	s, source, err := newSigner(id, 300, true)
	if err != nil || source != pqSaved {
		t.Fatalf("newSigner: %v (%s)", err, source)
	}
	cred, err := s.SignPostQuantum(signer.SignOptions{Intent: map[string]any{
		"action": "read", "target": "t", "resource": "https://x.example/a",
	}})
	if err != nil {
		t.Fatal(err)
	}
	var suites []string
	for _, p := range cred["proof"].([]any) {
		suites = append(suites, p.(map[string]any)["cryptosuite"].(string))
	}
	if strings.Join(suites, " ") != "eddsa-jcs-2022 mldsa44-jcs-2024 slhdsa128-jcs-2024" {
		t.Fatalf("suites %v", suites)
	}
}

func TestBadSLHDSAKeyFilesAreRefused(t *testing.T) {
	seed := seedOf(9)
	_, slh, _ := signer.GenerateSLHDSA128KeyPair()
	otherPublic, otherSecret, _ := signer.GenerateSLHDSA128KeyPair()
	u := func(prefix, raw []byte) string {
		return "u" + base64.RawURLEncoding.EncodeToString(append(append([]byte{}, prefix...), raw...))
	}
	edits := map[string]func(doc map[string]any, m map[string]any){
		"wrong slot": func(_ map[string]any, m map[string]any) { m["id"] = testDID + "#key-2" },
		"public key of another pair": func(_ map[string]any, m map[string]any) {
			m["publicKeyMultibase"], _ = signer.EncodeSLHDSA128Public(otherPublic)
		},
		"secret key of another pair": func(_ map[string]any, m map[string]any) {
			m["secretKeyMultibase"], _ = signer.EncodeSecretMultikey(signer.AlgorithmSLHDSA128, otherSecret)
		},
		"secret key holding another public half": func(_ map[string]any, m map[string]any) {
			spliced := append(append([]byte{}, slh[:32]...), otherPublic...)
			m["secretKeyMultibase"], _ = signer.EncodeSecretMultikey(signer.AlgorithmSLHDSA128, spliced)
		},
		"secret key in base58btc": func(_ map[string]any, m map[string]any) {
			m["secretKeyMultibase"] = "z" + strings.Repeat("1", 10)
		},
		"public key where the secret key goes": func(_ map[string]any, m map[string]any) {
			m["secretKeyMultibase"] = m["publicKeyMultibase"]
		},
		"padded secret key": func(_ map[string]any, m map[string]any) {
			m["secretKeyMultibase"] = m["secretKeyMultibase"].(string) + "="
		},
		"short secret key": func(_ map[string]any, m map[string]any) {
			m["secretKeyMultibase"] = u(signer.SLHDSA128PrivPrefix, slh[:63])
		},
		"two SLH-DSA keys": func(doc map[string]any, m map[string]any) {
			doc["verificationMethod"] = append(doc["verificationMethod"].([]any), m)
		},
	}
	for name, edit := range edits {
		raw, err := encodeKeyFile(testDID, seed, nil, slh)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		methods := doc["verificationMethod"].([]any)
		edit(doc, methods[len(methods)-1].(map[string]any))
		changed, _ := json.Marshal(doc)
		if _, err := parseKeyFile(changed); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
