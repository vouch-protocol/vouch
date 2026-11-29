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

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// The files in testdata were written by the Python reference, KeyManager in
// vouch/keys.py, with the passphrase below. Their keys are test keys.
const fixturePassphrase = "correct horse battery staple"

type lockedFixture struct {
	DID           string `json:"did"`
	SeedHex       string `json:"seed_hex"`
	MLDSA44Public string `json:"mldsa44_public"`
}

func loadFixtures(t *testing.T) (map[string]lockedFixture, []struct {
	In  [4]string `json:"in"`
	Hex string    `json:"hex"`
}) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "locked-expected.json"))
	if err != nil {
		t.Fatal(err)
	}
	var all map[string]json.RawMessage
	if err := json.Unmarshal(raw, &all); err != nil {
		t.Fatal(err)
	}
	fixtures := map[string]lockedFixture{}
	for _, name := range []string{"locked-identity.json", "locked-identity-unicode.json"} {
		var f lockedFixture
		if err := json.Unmarshal(all[name], &f); err != nil {
			t.Fatal(err)
		}
		fixtures[name] = f
	}
	var bindings []struct {
		In  [4]string `json:"in"`
		Hex string    `json:"hex"`
	}
	if err := json.Unmarshal(all["bindings"], &bindings); err != nil {
		t.Fatal(err)
	}
	return fixtures, bindings
}

// keystoreWith puts a fixture into a fresh keystore under the name `vouch init`
// gives it, optionally changed by edit first.
func keystoreWith(t *testing.T, fixture, did string, edit func(map[string]any)) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", fixture))
	if err != nil {
		t.Fatal(err)
	}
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
	fixtures, _ := loadFixtures(t)
	for name, want := range fixtures {
		dir := keystoreWith(t, name, want.DID, nil)
		id, err := resolveIdentity(keyOptions{keystoreDir: dir, passphrase: fixturePassphrase})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if id.did != want.DID || hex.EncodeToString(id.seed) != want.SeedHex || id.source != keyFromKeystore {
			t.Fatalf("%s: opened the wrong identity: %s %x", name, id.did, id.seed)
		}
		if id.mldsa44 == nil {
			t.Fatalf("%s: the saved post-quantum key was not read", name)
		}
		public, _ := id.mldsa44.Public().(interface{ MarshalBinary() ([]byte, error) }).MarshalBinary()
		if encoded, err := signer.EncodeMLDSA44Public(public); err != nil || encoded != want.MLDSA44Public {
			t.Fatalf("%s: post-quantum key differs from the one Python saved", name)
		}
	}
}

// An identity file saved before the move to the registered ML-DSA-44
// multicodec (0x1210) holds its key under the retired code. The reader opens
// the row under the text it was saved with, then reads the key in the current
// form, as the Python reference reader does.
func TestLockedIdentityWithTheRetiredMLDSA44CodeStillOpens(t *testing.T) {
	fixtures, _ := loadFixtures(t)
	want := fixtures["locked-identity.json"]
	raw, err := os.ReadFile(filepath.Join("testdata", "locked-identity-retired-code.json"))
	if err != nil {
		t.Fatal(err)
	}
	var data map[string]any
	if err := json.Unmarshal(raw, &data); err != nil {
		t.Fatal(err)
	}
	rows, _ := data["keys"].([]any)
	row, _ := rows[0].(map[string]any)
	saved, _ := row["public_key"].(string)
	if _, _, err := signer.MultikeyDecode(saved); err == nil {
		t.Fatal("the retired-code fixture decodes as a key; it should not")
	}
	if signer.CurrentMLDSA44Multikey(saved) != want.MLDSA44Public {
		t.Fatal("the retired-code key does not translate to the saved key")
	}
	dir := keystoreWith(t, "locked-identity-retired-code.json", want.DID, nil)
	id, err := resolveIdentity(keyOptions{keystoreDir: dir, passphrase: fixturePassphrase})
	if err != nil || id.mldsa44 == nil || hex.EncodeToString(id.seed) != want.SeedHex {
		t.Fatalf("the retired-code identity did not open: %v", err)
	}
	public, _ := id.mldsa44.Public().(interface{ MarshalBinary() ([]byte, error) }).MarshalBinary()
	if encoded, _ := signer.EncodeMLDSA44Public(public); encoded != want.MLDSA44Public {
		t.Fatal("the retired-code identity opened with a different post-quantum key")
	}
}

func TestLockedIdentityAsksAtTheTerminal(t *testing.T) {
	fixtures, _ := loadFixtures(t)
	want := fixtures["locked-identity.json"]
	dir := keystoreWith(t, "locked-identity.json", want.DID, nil)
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
	fixtures, _ := loadFixtures(t)
	want := fixtures["locked-identity.json"]
	dir := keystoreWith(t, "locked-identity.json", want.DID, nil)
	for _, ask := range []func(string) (string, error){nil, func(string) (string, error) { return "", nil }} {
		_, err := resolveIdentity(keyOptions{keystoreDir: dir, askPassphrase: ask})
		if err == nil || !strings.Contains(err.Error(), "locked with a passphrase") || !strings.Contains(err.Error(), passphraseEnv) {
			t.Fatalf("a locked identity without a passphrase should say what to do: %v", err)
		}
	}
}

func TestWrongPassphraseIsRefused(t *testing.T) {
	fixtures, _ := loadFixtures(t)
	want := fixtures["locked-identity.json"]
	dir := keystoreWith(t, "locked-identity.json", want.DID, nil)
	for _, wrong := range []string{"correct horse battery stapl", "Correct horse battery staple", fixturePassphrase + " "} {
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

func TestLockedKeyFileIsSentToTheKeystore(t *testing.T) {
	path := filepath.Join("testdata", "locked-identity.json")
	_, err := resolveIdentity(keyOptions{keyPath: path})
	// The Python and TypeScript sidecars give the same text.
	const want = "the key file is locked with a passphrase. Keep it in the keystore and start " +
		"the sidecar with --did, which asks for the passphrase"
	if err == nil || err.Error() != want {
		t.Fatalf("a locked --key file should point to the keystore: %v", err)
	}
}

// Every way of altering a locked file is refused, and none of them quietly
// drops or replaces the post-quantum key.
func TestAlteredLockedFileIsRefused(t *testing.T) {
	fixtures, _ := loadFixtures(t)
	want := fixtures["locked-identity.json"]
	row := func(data map[string]any) map[string]any {
		return data["keys"].([]any)[0].(map[string]any)
	}
	flip := func(text string) string {
		raw, _ := base64.StdEncoding.DecodeString(text)
		raw[len(raw)-1] ^= 1
		return base64.StdEncoding.EncodeToString(raw)
	}
	other := MustOtherMLDSA44Public(t)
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
		dir := keystoreWith(t, "locked-identity.json", want.DID, edit)
		id, err := resolveIdentity(keyOptions{keystoreDir: dir, passphrase: fixturePassphrase})
		if err == nil {
			t.Fatalf("%s: was accepted (post-quantum key present: %v)", name, id.mldsa44 != nil)
		}
	}
}

// A row moved into another identity's file does not open there, because its
// encryption is bound to the DID it was saved for.
func TestLockedRowIsBoundToItsIdentity(t *testing.T) {
	fixtures, _ := loadFixtures(t)
	want := fixtures["locked-identity.json"]
	moved := "did:web:someone-else.example"
	dir := keystoreWith(t, "locked-identity.json", moved, func(d map[string]any) { d["id"] = moved })
	_, err := resolveIdentity(keyOptions{keystoreDir: dir, passphrase: fixturePassphrase})
	if err == nil || !strings.Contains(err.Error(), "ML-DSA-44") {
		t.Fatalf("a row moved to %s instead of %s must not open: %v", moved, want.DID, err)
	}
}

func TestRowBindingMatchesTheReferenceBytes(t *testing.T) {
	_, bindings := loadFixtures(t)
	for _, b := range bindings {
		got := hex.EncodeToString(rowBinding(b.In[0], b.In[1], b.In[2], b.In[3]))
		if got != b.Hex {
			t.Fatalf("binding for %q differs from Python:\n got %s\nwant %s", b.In, got, b.Hex)
		}
	}
}

func TestLockedIdentitySignsHybridWithItsSavedKey(t *testing.T) {
	fixtures, _ := loadFixtures(t)
	want := fixtures["locked-identity.json"]
	dir := keystoreWith(t, "locked-identity.json", want.DID, nil)
	id, err := resolveIdentity(keyOptions{keystoreDir: dir, passphrase: fixturePassphrase})
	if err != nil {
		t.Fatal(err)
	}
	s, postQuantum, err := newSigner(id, 300, true)
	if err != nil || postQuantum != pqSaved {
		t.Fatalf("hybrid signing should use the saved key: %v %v", postQuantum, err)
	}
	credential, err := s.SignHybrid(signer.SignOptions{Action: "read", Target: "t", Resource: "https://x/y"})
	if err != nil {
		t.Fatal(err)
	}
	_, raw, err := signer.MultikeyDecode(want.MLDSA44Public)
	if err != nil {
		t.Fatal(err)
	}
	var mldsaPublic mldsa44.PublicKey
	if err := mldsaPublic.UnmarshalBinary(raw); err != nil {
		t.Fatal(err)
	}
	ok, err := signer.VerifyDualProof(credential, ed25519.NewKeyFromSeed(id.seed).Public().(ed25519.PublicKey), &mldsaPublic)
	if !ok || err != nil {
		t.Fatalf("both proofs must verify with the published keys: %v", err)
	}
}

// MustOtherMLDSA44Public is the public key of the second fixture, a valid
// ML-DSA-44 key that belongs to a different identity.
func MustOtherMLDSA44Public(t *testing.T) string {
	fixtures, _ := loadFixtures(t)
	return fixtures["locked-identity-unicode.json"].MLDSA44Public
}
