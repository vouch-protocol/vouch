package robotics

// VerifyRobotPostQuantum against test-vectors/proof-set/issuer.json, the same loop as the
// Python and TypeScript tests: a proof set passes only when every proof in
// it names a key of the credential's issuer.

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

func TestVerifyPqGivesTheIssuerVectorAnswer(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "proof-set", "issuer.json"))
	if err != nil {
		t.Fatalf("read vector: %v", err)
	}
	var v struct {
		PublicKey string `json:"publicKey"`
		MLDSA44   string `json:"mldsa44PublicKey"`
		Cases     []struct {
			Name       string         `json:"name"`
			Credential map[string]any `json:"credential"`
			Dual       bool           `json:"dual"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatalf("parse vector: %v", err)
	}
	if len(v.Cases) < 40 {
		t.Fatal("the vector is not the full one")
	}
	_, edRaw, err := signer.MultikeyDecode(v.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	ed := ed25519.PublicKey(edRaw)
	passed := 0
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			before, err := json.Marshal(c.Credential)
			if err != nil {
				t.Fatal(err)
			}
			var want map[string]any
			if err := json.Unmarshal(before, &want); err != nil {
				t.Fatal(err)
			}
			if got := VerifyRobotPostQuantum(c.Credential, ed, v.MLDSA44); got != c.Dual {
				t.Errorf("VerifyRobotPostQuantum = %v; want %v", got, c.Dual)
			}
			if !reflect.DeepEqual(c.Credential, want) {
				t.Error("VerifyRobotPostQuantum changed the credential")
			}
		})
		if c.Dual {
			passed++
		}
	}
	if passed == 0 {
		t.Fatal("the vector has no case that passes, so the loop proves nothing")
	}
}
