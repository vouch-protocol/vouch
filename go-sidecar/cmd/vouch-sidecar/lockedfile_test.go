package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// The locked identity these tests open is the "locked-both" base of the
// shared identity-file vector, written by the Python reference (KeyManager in
// vouch/keys.py) with its ML-DSA key in base64url ("u"). Its keys are test
// keys. The older files in testdata hold their ML-DSA key in base58btc ("z"),
// which every reader now refuses.
const fixturePassphrase = "python fixture passphrase"

// lockedFixture is the locked identity and what opening it gives.
type lockedFixture struct {
	DID         string
	Text        []byte
	SeedHex     string
	MLDSAPublic string
}

// identityFileVector is test-vectors/identity-file/vector.json.
func identityFileVector(t *testing.T) (bases map[string]struct {
	Text       string `json:"text"`
	DID        string `json:"did"`
	Passphrase string `json:"passphrase"`
}, open []struct {
	Name   string `json:"name"`
	Expect struct {
		Keys    map[string]string `json:"keys"`
		Problem *struct {
			Kind string `json:"kind"`
			Text string `json:"text"`
		} `json:"problem"`
	} `json:"expect"`
}) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "test-vectors", "identity-file", "vector.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Bases    json.RawMessage `json:"bases"`
		OpenFile json.RawMessage `json:"openFile"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(v.Bases, &bases); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(v.OpenFile, &open); err != nil {
		t.Fatal(err)
	}
	return bases, open
}

// lockedBoth is the locked identity with an Ed25519, an ML-DSA-44 and an
// SLH-DSA key, from the shared vector.
func lockedBoth(t *testing.T) lockedFixture {
	t.Helper()
	bases, open := identityFileVector(t)
	base := bases["locked-both"]
	if base.Passphrase != fixturePassphrase {
		t.Fatalf("the vector's locked-both passphrase is %q", base.Passphrase)
	}
	for _, c := range open {
		if c.Name != "locked-both: unchanged" {
			continue
		}
		seed, _ := base64.StdEncoding.DecodeString(c.Expect.Keys["ed25519Seed"])
		public, _ := base64.StdEncoding.DecodeString(c.Expect.Keys["mldsaPublicKey"])
		encoded, err := signer.EncodeMLDSAPublic(public)
		if err != nil || len(seed) != 32 {
			t.Fatalf("the vector's locked-both keys: %v", err)
		}
		return lockedFixture{DID: base.DID, Text: []byte(base.Text), SeedHex: hex.EncodeToString(seed), MLDSAPublic: encoded}
	}
	t.Fatal("the vector has no locked-both case")
	return lockedFixture{}
}

// loadBindings reads the row bindings Python computed.
func loadBindings(t *testing.T) []struct {
	In  [4]string `json:"in"`
	Hex string    `json:"hex"`
} {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "locked-expected.json"))
	if err != nil {
		t.Fatal(err)
	}
	var all map[string]json.RawMessage
	if err := json.Unmarshal(raw, &all); err != nil {
		t.Fatal(err)
	}
	var bindings []struct {
		In  [4]string `json:"in"`
		Hex string    `json:"hex"`
	}
	if err := json.Unmarshal(all["bindings"], &bindings); err != nil {
		t.Fatal(err)
	}
	return bindings
}

// keystoreWith puts an identity file into a fresh keystore under the name
// `vouch init` gives it, optionally changed by edit first.
func keystoreWith(t *testing.T, raw []byte, did string, edit func(map[string]any)) string {
	t.Helper()
	if edit != nil {
		var data map[string]any
		if err := json.Unmarshal(raw, &data); err != nil {
			t.Fatal(err)
		}
		edit(data)
		raw = mustJSON(t, data)
	}
	dir := t.TempDir()
	path, err := keystorePath(dir, did)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestLockedIdentityFromPythonOpensWithThePassphrase(t *testing.T) {
	want := lockedBoth(t)
	dir := keystoreWith(t, want.Text, want.DID, nil)
	id, err := resolveIdentity(keyOptions{keystoreDir: dir, passphrase: fixturePassphrase})
	if err != nil {
		t.Fatal(err)
	}
	if id.did != want.DID || hex.EncodeToString(id.seed) != want.SeedHex || id.source != keyFromKeystore {
		t.Fatalf("opened the wrong identity: %s %x", id.did, id.seed)
	}
	if id.mldsa == nil || id.slhdsa128 == nil {
		t.Fatal("the saved post-quantum keys were not read")
	}
	public, _ := id.mldsa.Public().(interface{ MarshalBinary() ([]byte, error) }).MarshalBinary()
	if encoded, err := signer.EncodeMLDSAPublic(public); err != nil || encoded != want.MLDSAPublic {
		t.Fatal("post-quantum key differs from the one Python saved")
	}
}

// A saved file whose ML-DSA key is written in base58btc ("z"), or under the
// retired multicodec, is damaged: the reader refuses it with the words of the
// shared vector and never quietly drops the key.
func TestSavedMLDSAKeyInBase58IsRefused(t *testing.T) {
	bases, open := identityFileVector(t)
	for _, name := range []string{"go-locked-identity", "go-locked-identity-unicode", "go-locked-identity-retired-code", "locked", "unlocked", "ts-locked"} {
		var want string
		for _, c := range open {
			if c.Name == name+": unchanged" && c.Expect.Problem != nil && c.Expect.Problem.Kind == "damaged" {
				want = c.Expect.Problem.Text
			}
		}
		if want == "" {
			t.Fatalf("%s: the vector has no damaged case", name)
		}
		base := bases[name]
		passphrase := base.Passphrase
		if passphrase == "None" {
			passphrase = ""
		}
		dir := keystoreWith(t, []byte(base.Text), base.DID, nil)
		id, err := resolveIdentity(keyOptions{keystoreDir: dir, passphrase: passphrase})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: want %q, got %v (post-quantum key present: %v)", name, want, err, id.mldsa != nil)
		}
	}
}

func TestLockedIdentityAsksAtTheTerminal(t *testing.T) {
	want := lockedBoth(t)
	dir := keystoreWith(t, want.Text, want.DID, nil)
	asked := ""
	id, err := resolveIdentity(keyOptions{keystoreDir: dir, askPassphrase: func(did string) (string, error) {
		asked = did
		return fixturePassphrase, nil
	}})
	if err != nil || asked != want.DID || hex.EncodeToString(id.seed) != want.SeedHex {
		t.Fatalf("asked %q, got %v", asked, err)
	}
}

func TestLockedIdentityWithoutAPassphraseSaysWhatToDo(t *testing.T) {
	want := lockedBoth(t)
	dir := keystoreWith(t, want.Text, want.DID, nil)
	for _, ask := range []func(string) (string, error){nil, func(string) (string, error) { return "", nil }} {
		_, err := resolveIdentity(keyOptions{keystoreDir: dir, askPassphrase: ask})
		if err == nil || !strings.Contains(err.Error(), "locked with a passphrase") || !strings.Contains(err.Error(), passphraseEnv) {
			t.Fatalf("a locked identity without a passphrase should say what to do: %v", err)
		}
	}
}

func TestWrongPassphraseIsRefused(t *testing.T) {
	want := lockedBoth(t)
	dir := keystoreWith(t, want.Text, want.DID, nil)
	for _, wrong := range []string{"python fixture passphras", "Python fixture passphrase", fixturePassphrase + " "} {
		_, err := resolveIdentity(keyOptions{keystoreDir: dir, passphrase: wrong})
		if err == nil || !strings.Contains(err.Error(), "wrong passphrase") {
			t.Fatalf("%q should be refused as a wrong passphrase: %v", wrong, err)
		}
	}
}

func TestPassphraseGivenForAnUnlockedFileIsRefused(t *testing.T) {
	dir := t.TempDir()
	saveIdentity(t, dir, testDID, seedOf(7))
	_, err := resolveIdentity(keyOptions{did: testDID, keystoreDir: dir, passphrase: fixturePassphrase})
	if err == nil || !strings.Contains(err.Error(), "not locked") {
		t.Fatalf("an unlocked file must be refused when a passphrase is set: %v", err)
	}
}

// Every way of altering a locked file is refused, and none of them quietly
// drops or replaces the post-quantum key.
func TestAlteredLockedFileIsRefused(t *testing.T) {
	want := lockedBoth(t)
	row := func(data map[string]any) map[string]any {
		return data["keys"].([]any)[0].(map[string]any)
	}
	flip := func(text string) string {
		raw, _ := base64.StdEncoding.DecodeString(text)
		raw[len(raw)-1] ^= 1
		return base64.StdEncoding.EncodeToString(raw)
	}
	other := MustOtherMLDSAPublic(t)
	cases := map[string]func(map[string]any){
		"row public key replaced": func(d map[string]any) { row(d)["public_key"] = other },
		"row sealed key altered": func(d map[string]any) {
			c := row(d)["cipher"].(map[string]any)
			c["ciphertext"] = flip(c["ciphertext"].(string))
		},
		"row nonce altered": func(d map[string]any) {
			c := row(d)["cipher"].(map[string]any)
			c["nonce"] = flip(c["nonce"].(string))
		},
		"row sealed key removed": func(d map[string]any) { delete(row(d), "cipher") },
		"clear key added to row": func(d map[string]any) { row(d)["private_key"] = "AAAA" },
		"check value added":      func(d map[string]any) { row(d)["private_key_sha256"] = "00" },
		"row slot changed":       func(d map[string]any) { row(d)["id"] = "#key-3" },
		"key list removed":       func(d map[string]any) { delete(d, "keys") },
		"main key altered": func(d map[string]any) {
			c := d["cipher"].(map[string]any)
			c["ciphertext"] = flip(c["ciphertext"].(string))
		},
		"scrypt cost too high": func(d map[string]any) {
			d["kdf"].(map[string]any)["params"].(map[string]any)["n"] = 1 << 30
		},
		"scrypt cost not a power of two": func(d map[string]any) {
			d["kdf"].(map[string]any)["params"].(map[string]any)["n"] = 16383
		},
		"scrypt cost written as a fraction": func(d map[string]any) {
			d["kdf"].(map[string]any)["params"].(map[string]any)["n"] = 16384.5
		},
		"scrypt settings removed": func(d map[string]any) { delete(d, "kdf") },
	}
	for name, edit := range cases {
		dir := keystoreWith(t, want.Text, want.DID, edit)
		id, err := resolveIdentity(keyOptions{keystoreDir: dir, passphrase: fixturePassphrase})
		if err == nil {
			t.Fatalf("%s: was accepted (post-quantum key present: %v)", name, id.mldsa != nil)
		}
	}
}

// A row moved into another identity's file does not open there, because its
// encryption is bound to the DID it was saved for.
func TestLockedRowIsBoundToItsIdentity(t *testing.T) {
	want := lockedBoth(t)
	moved := "did:web:someone-else.example"
	dir := keystoreWith(t, want.Text, moved, func(d map[string]any) { d["id"] = moved })
	_, err := resolveIdentity(keyOptions{keystoreDir: dir, passphrase: fixturePassphrase})
	if err == nil || !strings.Contains(err.Error(), "ML-DSA-44") {
		t.Fatalf("a row moved to %s instead of %s must not open: %v", moved, want.DID, err)
	}
}

func TestRowBindingMatchesTheReferenceBytes(t *testing.T) {
	bindings := loadBindings(t)
	for _, b := range bindings {
		got := hex.EncodeToString(rowBinding(b.In[0], b.In[1], b.In[2], b.In[3]))
		if got != b.Hex {
			t.Fatalf("binding for %q differs from Python:\n got %s\nwant %s", b.In, got, b.Hex)
		}
	}
}

func TestLockedIdentitySignsHybridWithItsSavedKey(t *testing.T) {
	want := lockedBoth(t)
	dir := keystoreWith(t, want.Text, want.DID, nil)
	id, err := resolveIdentity(keyOptions{keystoreDir: dir, passphrase: fixturePassphrase})
	if err != nil {
		t.Fatal(err)
	}
	s, postQuantum, err := newSigner(id, 300, true)
	if err != nil || postQuantum != pqSaved {
		t.Fatalf("hybrid signing should use the saved key: %v %v", postQuantum, err)
	}
	credential, err := s.SignPostQuantum(signer.SignOptions{Action: "read", Target: "t", Resource: "https://x/y"})
	if err != nil {
		t.Fatal(err)
	}
	_, raw, err := signer.MultikeyDecode(want.MLDSAPublic)
	if err != nil {
		t.Fatal(err)
	}
	mldsaPublic, err := signer.ParseMLDSAPublicKey(raw)
	if err != nil {
		t.Fatal(err)
	}
	// The saved identity holds an SLH-DSA key too, so the set has three proofs.
	slhPublic, err := signer.SLHDSA128PublicKey(id.slhdsa128)
	if err != nil {
		t.Fatal(err)
	}
	ok, err := signer.VerifyProofSet(credential, ed25519.NewKeyFromSeed(id.seed).Public().(ed25519.PublicKey), mldsaPublic, slhPublic)
	if !ok || err != nil || len(signer.ProofSuites(credential)) != 3 {
		t.Fatalf("both proofs must verify with the published keys: %v", err)
	}
}

// MustOtherMLDSAPublic is a valid ML-DSA-44 public key that belongs to a
// different identity.
func MustOtherMLDSAPublic(t *testing.T) string {
	t.Helper()
	public, _, err := signer.GenerateMLDSAKey(signer.AlgorithmMLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	packed, _ := public.MarshalBinary()
	encoded, err := signer.EncodeMLDSAPublic(packed)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}
