package media_test

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/media"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// mldsaKeyB64 is a fresh ML-DSA-44 key pair as standard base64 of the raw
// bytes: the secret key, then the public key.
func mldsaKeyB64(t *testing.T) (string, string) {
	t.Helper()
	public, secret, err := signer.GenerateMLDSAKey(signer.AlgorithmMLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	s, err := secret.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	p, err := public.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(s), base64.StdEncoding.EncodeToString(p)
}

// assertionProofs is how many proofs the credential in a bind answer has.
func assertionProofs(t *testing.T, answer media.Members) int {
	t.Helper()
	text, _ := answer["assertion"].(string)
	var assertion map[string]any
	if err := json.Unmarshal([]byte(text), &assertion); err != nil {
		t.Fatalf("assertion: %v", err)
	}
	data, _ := assertion["data"].(map[string]any)
	credential, _ := data["vouch_credential"].(map[string]any)
	switch proof := credential["proof"].(type) {
	case []any:
		return len(proof)
	case map[string]any:
		return 1
	}
	t.Fatalf("no proof in %v", assertion)
	return 0
}

func TestBindMediaIdentitySignsBothProofsByDefault(t *testing.T) {
	made, err := signer.GenerateIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	members := func(extra media.Members) media.Members {
		m := media.Members{
			"did": made.DID, "displayName": "Ana", "media": "audio",
			"claimSigner": "sha256:" + strings.Repeat("ab", 32),
		}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	seed := base64.StdEncoding.EncodeToString(made.Seed)
	secret, public := mldsaKeyB64(t)

	// No ML-DSA key: refused, and the refusal names the way out.
	if _, err := media.BindMediaIdentity(members(media.Members{"seedB64": seed})); err == nil ||
		!strings.Contains(err.Error(), "holds no post-quantum key") || !strings.Contains(err.Error(), `"postQuantum": false`) {
		t.Fatalf("no ML-DSA key: %v", err)
	}
	// Both keys: two proofs.
	answer, err := media.BindMediaIdentity(members(media.Members{"seedB64": seed, "mldsaSecretKey": secret, "mldsaPublicKey": public}))
	if err != nil {
		t.Fatal(err)
	}
	if n := assertionProofs(t, answer); n != 2 {
		t.Fatalf("%d proofs, want 2", n)
	}
	// The secret of one key with the public key of another.
	_, otherPublic := mldsaKeyB64(t)
	if _, err := media.BindMediaIdentity(members(media.Members{"seedB64": seed, "mldsaSecretKey": secret, "mldsaPublicKey": otherPublic})); err == nil {
		t.Fatal("a mismatched ML-DSA key pair was taken")
	}
	// Half a key pair.
	if _, err := media.BindMediaIdentity(members(media.Members{"seedB64": seed, "mldsaSecretKey": secret})); err == nil {
		t.Fatal("an ML-DSA secret key with no public key was taken")
	}
	// The opt-out: the Ed25519 proof alone.
	answer, err = media.BindMediaIdentity(members(media.Members{"seedB64": seed, "postQuantum": false}))
	if err != nil {
		t.Fatal(err)
	}
	if n := assertionProofs(t, answer); n != 1 {
		t.Fatalf("%d proofs with the opt-out, want 1", n)
	}
	// postQuantum must be true or false.
	if _, err := media.BindMediaIdentity(members(media.Members{"seedB64": seed, "postQuantum": "no"})); err == nil {
		t.Fatal("a postQuantum that is not true or false was taken")
	}

	// A key held elsewhere: refused by default, with the opt-out named.
	key := base64.StdEncoding.EncodeToString(made.PublicKey)
	if _, err := media.BindMediaIdentity(members(media.Members{"publicKeyB64": key})); err == nil ||
		!strings.Contains(err.Error(), "held elsewhere") || !strings.Contains(err.Error(), `"postQuantum": false`) {
		t.Fatalf("held elsewhere: %v", err)
	}
	answer, err = media.BindMediaIdentity(members(media.Members{"publicKeyB64": key, "postQuantum": false}))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := answer["signingInput"]; !ok {
		t.Fatalf("held elsewhere with the opt-out: %v", answer)
	}
}

func TestC2paStepReadsThePostQuantumMembersStrictly(t *testing.T) {
	base := media.Members{"report": nil, "mime": "image/png", "media": "image", "canFetch": false, "checkStatus": false, "answers": map[string]any{}}
	with := func(name string, value any) media.Members {
		m := media.Members{}
		for k, v := range base {
			m[k] = v
		}
		m[name] = value
		return m
	}
	if _, err := media.C2paStep(with("requirePostQuantum", "yes")); err == nil {
		t.Error("a requirePostQuantum that is not true or false was taken")
	}
	if _, err := media.C2paStep(with("mldsaKeys", map[string]any{"did:key:z6Mk": "zNotAnMLDSAKey"})); err == nil {
		t.Error("an mldsaKeys entry that is not a \"u\" Multikey was taken")
	}
	if _, err := media.C2paStep(with("mldsaKeys", []any{})); err == nil {
		t.Error("an mldsaKeys that is not an object was taken")
	}
	if _, err := media.C2paStep(with("requirePostQuantum", false)); err != nil {
		t.Errorf("requirePostQuantum false: %v", err)
	}
}
