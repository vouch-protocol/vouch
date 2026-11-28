package signer

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
)

func freshMLDSA44(t *testing.T) (public, secret []byte) {
	t.Helper()
	pk, sk, err := mldsa44.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, _ = pk.MarshalBinary()
	secret, _ = sk.MarshalBinary()
	return public, secret
}

func flipped(data []byte, at int, mask byte) []byte {
	out := append([]byte{}, data...)
	out[at] ^= mask
	return out
}

func TestFreshMLDSA44KeysMatch(t *testing.T) {
	if MLDSA44PublicKeyBytes != mldsa44.PublicKeySize || MLDSA44SecretKeyBytes != mldsa44.PrivateKeySize {
		t.Fatal("sizes differ from the library's")
	}
	for i := 0; i < 10; i++ {
		public, secret := freshMLDSA44(t)
		if !MLDSA44KeysMatch(public, secret) {
			t.Fatal("a fresh key pair was refused")
		}
	}
}

func TestHybridVectorMLDSA44KeyMatches(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "hybrid-eddsa-mldsa44", "vector.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		MLDSA44 struct {
			Public string `json:"public_key_b64"`
			Secret string `json:"secret_key_b64"`
		} `json:"mldsa44"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	public, _ := base64.StdEncoding.DecodeString(v.MLDSA44.Public)
	secret, _ := base64.StdEncoding.DecodeString(v.MLDSA44.Secret)
	if !MLDSA44KeysMatch(public, secret) {
		t.Fatal("the vector key was refused")
	}
}

func TestAnotherKeysHalfIsRefused(t *testing.T) {
	public, secret := freshMLDSA44(t)
	otherPublic, otherSecret := freshMLDSA44(t)
	if MLDSA44KeysMatch(public, otherSecret) || MLDSA44KeysMatch(otherPublic, secret) {
		t.Fatal("halves of two different keys were accepted")
	}
}

// Every bit of rho, tr, s1, s2 and t0 is checked, every time.
func TestDamageAnywhereButKIsRefusedEveryTime(t *testing.T) {
	public, secret := freshMLDSA44(t)
	for _, at := range []int{0, 31, 64, 127, 128, 511, 512, 895, 896, 2000, 2559} {
		for bit := 0; bit < 8; bit++ {
			damaged := flipped(secret, at, 1<<bit)
			for try := 0; try < 3; try++ {
				if MLDSA44KeysMatch(public, damaged) {
					t.Fatalf("byte %d bit %d: accepted", at, bit)
				}
			}
		}
	}
	// Every byte of t0, the part a signing probe could miss.
	for at := 896; at < MLDSA44SecretKeyBytes; at++ {
		if MLDSA44KeysMatch(public, flipped(secret, at, 0x10)) {
			t.Fatalf("t0 byte %d: accepted", at)
		}
	}
}

func TestKIsTheSigningSeedAndAnyKIsAWorkingKey(t *testing.T) {
	public, secret := freshMLDSA44(t)
	if !MLDSA44KeysMatch(public, flipped(secret, 40, 0xFF)) {
		t.Fatal("a different K was refused")
	}
}

func TestPublicKeyDamageIsRefused(t *testing.T) {
	public, secret := freshMLDSA44(t)
	for _, at := range []int{0, 31, 32, 700, MLDSA44PublicKeyBytes - 1} {
		if MLDSA44KeysMatch(flipped(public, at, 1), secret) {
			t.Fatalf("public byte %d: accepted", at)
		}
	}
}

func TestOutOfRangeSecretCoefficientIsRefused(t *testing.T) {
	public, secret := freshMLDSA44(t)
	damaged := append([]byte{}, secret...)
	damaged[512] |= 0x07 // the first s2 field becomes 7, above 2 * eta
	if MLDSA44KeysMatch(public, damaged) {
		t.Fatal("accepted")
	}
}

func TestWrongLengthsAreRefused(t *testing.T) {
	for _, n := range [][2]int{{0, MLDSA44SecretKeyBytes}, {MLDSA44PublicKeyBytes - 1, MLDSA44SecretKeyBytes}, {MLDSA44PublicKeyBytes, 4032}} {
		if MLDSA44KeysMatch(make([]byte, n[0]), make([]byte, n[1])) {
			t.Fatalf("%v: accepted", n)
		}
	}
	if MLDSA44KeysMatch(nil, nil) {
		t.Fatal("nil accepted")
	}
}
