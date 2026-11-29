package signer

import (
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
)

func readVector(t *testing.T, parts ...string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(append([]string{"..", "..", "test-vectors"}, parts...)...))
	if err != nil {
		t.Fatalf("read vector: %v", err)
	}
	return raw
}

// test-vectors/proof-set: every case verified at `now` with both keys, so the
// post-quantum profile is required.
func TestProofSetVector(t *testing.T) {
	var v struct {
		Now              string `json:"now"`
		PublicKey        string `json:"publicKey"`
		MLDSA44PublicKey string `json:"mldsa44PublicKey"`
		Cases            []struct {
			Name       string         `json:"name"`
			Credential map[string]any `json:"credential"`
			Valid      bool           `json:"valid"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(readVector(t, "proof-set", "vector.json"), &v); err != nil {
		t.Fatalf("parse vector: %v", err)
	}
	if len(v.Cases) < 16 {
		t.Fatalf("expected at least 16 cases, got %d", len(v.Cases))
	}
	alg, edKey, err := MultikeyDecode(v.PublicKey)
	if err != nil || alg != "Ed25519" {
		t.Fatalf("publicKey: %s %v", alg, err)
	}
	alg, mlRaw, err := MultikeyDecode(v.MLDSA44PublicKey)
	if err != nil || alg != "ML-DSA-44" {
		t.Fatalf("mldsa44PublicKey: %s %v", alg, err)
	}
	var mlKey mldsa44.PublicKey
	if err := mlKey.UnmarshalBinary(mlRaw); err != nil {
		t.Fatal(err)
	}
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			ok, _, err := VerifyWith(c.Credential, WithPublicKey(edKey), WithMLDSA44PublicKey(&mlKey), WithNow(v.Now), WithoutReplayStore())
			if err != nil {
				t.Fatalf("caller error: %v", err)
			}
			if ok != c.Valid {
				t.Fatalf("valid = %v, want %v", ok, c.Valid)
			}
		})
	}
}

// test-vectors/ed25519-strict: public keys, signatures and did:key
// credentials that the strict check must accept or refuse.
func TestEd25519StrictVector(t *testing.T) {
	var v struct {
		P          string `json:"p"`
		L          string `json:"l"`
		PublicKeys []struct {
			Name  string `json:"name"`
			Hex   string `json:"hex"`
			Valid bool   `json:"valid"`
		} `json:"publicKeys"`
		Signatures []struct {
			Name      string `json:"name"`
			PublicKey string `json:"publicKey"`
			Message   string `json:"message"`
			Signature string `json:"signature"`
			Valid     bool   `json:"valid"`
		} `json:"signatures"`
		Credentials []struct {
			Name       string         `json:"name"`
			Now        string         `json:"now"`
			Credential map[string]any `json:"credential"`
			Valid      bool           `json:"valid"`
		} `json:"credentials"`
	}
	if err := json.Unmarshal(readVector(t, "ed25519-strict", "vector.json"), &v); err != nil {
		t.Fatalf("parse vector: %v", err)
	}
	// The field prime agrees with the one the strict check computes.
	if p, ok := new(big.Int).SetString(v.P, 10); !ok || p.Cmp(edP) != 0 {
		t.Fatalf("p differs: %s", v.P)
	}
	// The group order the small-order-R test builds its signature with.
	order := new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 252), mustBig("27742317777372353535851937790883648493"))
	if l, ok := new(big.Int).SetString(v.L, 10); !ok || l.Cmp(order) != 0 {
		t.Fatalf("l differs: %s", v.L)
	}
	if len(v.PublicKeys) == 0 || len(v.Signatures) == 0 || len(v.Credentials) == 0 {
		t.Fatal("vector has empty sections")
	}
	for _, c := range v.PublicKeys {
		raw, err := hex.DecodeString(c.Hex)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if got := CheckEd25519PublicKey(raw) == nil; got != c.Valid {
			t.Errorf("public key %s: accepted=%v, want %v", c.Name, got, c.Valid)
		}
		mk := "z" + b58Encode(append(append([]byte{}, Ed25519PubPrefix...), raw...))
		if _, _, err := MultikeyDecode(mk); (err == nil) != c.Valid {
			t.Errorf("multikey %s: decoded=%v, want %v", c.Name, err == nil, c.Valid)
		}
	}
	for _, c := range v.Signatures {
		pub, err1 := hex.DecodeString(c.PublicKey)
		msg, err2 := hex.DecodeString(c.Message)
		sig, err3 := hex.DecodeString(c.Signature)
		if err1 != nil || err2 != nil || err3 != nil {
			t.Fatalf("%s: bad hex", c.Name)
		}
		if got := verifyEd25519Strict(pub, msg, sig); got != c.Valid {
			t.Errorf("signature %s: verified=%v, want %v", c.Name, got, c.Valid)
		}
	}
	for _, c := range v.Credentials {
		ok, _, _ := VerifyWith(c.Credential, WithNow(c.Now), WithoutReplayStore())
		if ok != c.Valid {
			t.Errorf("credential %s: valid=%v, want %v", c.Name, ok, c.Valid)
		}
		ok, _, _ = Verify(c.Credential, nil, 30)
		if ok && !c.Valid {
			t.Errorf("credential %s: Verify with no key accepted it", c.Name)
		}
	}
}
