package signer

// Go against test-vectors/proof-set/issuer.json (who a proof speaks for).
// Every signature in the file is a real one. A proof set verifies only when
// every proof in it names a key of the credential's issuer, in the low-level
// checks as in the full one. The one-proof check answers for the signature
// and the key it is given, whoever the issuer is.

import (
	"crypto/ed25519"
	"testing"

	"github.com/cloudflare/circl/sign"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
)

type proofSetIssuerVector struct {
	Now       string `json:"now"`
	PublicKey string `json:"publicKey"`
	MLDSA44   string `json:"mldsaPublicKey"`
	SLHDSA128 string `json:"slhdsa128PublicKey"`
	Cases     []struct {
		Name       string         `json:"name"`
		Keys       []string       `json:"keys"`
		Credential map[string]any `json:"credential"`
		Valid      bool           `json:"valid"`
		Dual       bool           `json:"dual"`
	} `json:"cases"`
	SingleCases []struct {
		Name       string         `json:"name"`
		Credential map[string]any `json:"credential"`
		Valid      bool           `json:"valid"`
	} `json:"singleCases"`
}

func TestAProofSetSpeaksForTheIssuerItNames(t *testing.T) {
	var v proofSetIssuerVector
	loadPQVector(t, "proof-set/issuer.json", &v)
	if len(v.Cases) < 40 || len(v.SingleCases) < 6 {
		t.Fatal("the vector is not the full one")
	}
	_, edRaw, _ := MultikeyDecode(v.PublicKey)
	_, mlRaw, _ := MultikeyDecode(v.MLDSA44)
	_, slh, _ := MultikeyDecode(v.SLHDSA128)
	ed := ed25519.PublicKey(edRaw)
	ml := new(mldsa44.PublicKey)
	if err := ml.UnmarshalBinary(mlRaw); err != nil {
		t.Fatal(err)
	}

	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			var mlKey sign.PublicKey
			var slhKey []byte
			full := []VerifyOption{WithPublicKey(ed), WithNow(v.Now), WithoutReplayStore()}
			for _, suite := range c.Keys {
				switch suite {
				case CryptosuiteMLDSA44Jcs2024:
					mlKey = ml
					full = append(full, WithMLDSAPublicKey(ml))
				case CryptosuiteSLHDSA128Jcs2024:
					slhKey = slh
					full = append(full, WithSLHDSA128PublicKey(slh))
				}
			}
			if got, err := VerifyProofSet(c.Credential, ed, mlKey, slhKey); err != nil || got != c.Valid {
				t.Errorf("VerifyProofSet = %v, %v; want %v", got, err, c.Valid)
			}
			if got, err := VerifyDualProof(c.Credential, ed, ml); err != nil || got != c.Dual {
				t.Errorf("VerifyDualProof = %v, %v; want %v", got, err, c.Dual)
			}
			if got, err := VerifyProof(c.Credential, ed, ml); err != nil || got != c.Dual {
				t.Errorf("VerifyProof = %v, %v; want %v", got, err, c.Dual)
			}
			if got, _, reason, err := VerifyWithReason(c.Credential, full...); err != nil || got != c.Valid {
				t.Errorf("VerifyWithReason = %v (%s), %v; want %v", got, reason, err, c.Valid)
			}
		})
	}
	for _, c := range v.SingleCases {
		t.Run("one proof: "+c.Name, func(t *testing.T) {
			if got, err := VerifyDataIntegrityProof(c.Credential, ed); err != nil || got != c.Valid {
				t.Fatalf("VerifyDataIntegrityProof = %v, %v; want %v", got, err, c.Valid)
			}
		})
	}
}
