package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// pastedKeys are keys a person may paste after --did or into VOUCH_DID by
// mistake: a private JWK, a private Multikey, a did:key made from it, and a
// seed of 64 hex letters. Each comes with a piece that must never be shown.
func pastedKeys(t *testing.T) map[string]string {
	t.Helper()
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i*37 + 11)
	}
	d := base64.RawURLEncoding.EncodeToString(seed)
	multikey := privateMultikey(seed)
	return map[string]string{
		`{"crv":"Ed25519","d":"` + d + `","kty":"OKP","x":"AAAA"}`: d[:10],
		multikey:                 multikey[4:14],
		"did:key:" + multikey:    multikey[4:14],
		hex.EncodeToString(seed): hex.EncodeToString(seed)[:10],
	}
}

// privateMultikey is the private Ed25519 Multikey of a seed ("z3u2...").
func privateMultikey(seed []byte) string {
	return "z" + base58(append([]byte{0x80, 0x26}, seed...))
}

func base58(data []byte) string {
	const letters = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	digits := []byte{0}
	for _, b := range data {
		carry := int(b)
		for i := range digits {
			carry += int(digits[i]) << 8
			digits[i] = byte(carry % 58)
			carry /= 58
		}
		for carry > 0 {
			digits = append(digits, byte(carry%58))
			carry /= 58
		}
	}
	var out strings.Builder
	for _, b := range data {
		if b != 0 {
			break
		}
		out.WriteByte('1')
	}
	for i := len(digits) - 1; i >= 0; i-- {
		out.WriteByte(letters[digits[i]])
	}
	return out.String()
}

func TestAPrivateMultikeyStartsAsExpected(t *testing.T) {
	for key := range pastedKeys(t) {
		if strings.HasPrefix(key, "z") && !strings.HasPrefix(key, "z3u2") {
			t.Fatalf("not a private Multikey: %s", key[:4])
		}
	}
}

func TestADIDIsShownAndAKeyIsNot(t *testing.T) {
	for _, did := range []string{"did:web:agent.example.com", "did:web:localhost%3A8080:a", "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"} {
		if shownDID(did) != did {
			t.Errorf("a DID is not shown: %s", did)
		}
	}
	for key, piece := range pastedKeys(t) {
		if shown := shownDID(key); strings.Contains(shown, piece) {
			t.Errorf("a key is shown: %s", shown)
		}
	}
}

func TestNoMessageRepeatsAKeyPastedAsTheDID(t *testing.T) {
	keystore := t.TempDir()
	// A saved identity, so a key file and a DID that names another can meet.
	seed := make([]byte, 32)
	seed[0] = 7
	own, err := signer.DIDKeyFromEd25519(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "agent.json")
	if err := os.WriteFile(keyFile, identityFile(t, own, seed), 0o600); err != nil {
		t.Fatal(err)
	}
	for key, piece := range pastedKeys(t) {
		cases := map[string]keyOptions{
			"--did, keystore":     {did: key, keystoreDir: keystore},
			"VOUCH_DID, keystore": {envDID: key, keystoreDir: keystore},
			"--did, key file":     {did: key, keyPath: keyFile},
			"--did, ephemeral":    {did: key, ephemeral: true, ephemeralDomain: "a.example", random: rand.Reader},
			"--did, keyring":      {did: key, keyPath: "keyring:did:web:a.example"},
		}
		for name, options := range cases {
			_, err := resolveIdentity(options)
			if err == nil {
				t.Errorf("%s: a key as the DID was taken", name)
				continue
			}
			if strings.Contains(err.Error(), piece) {
				t.Errorf("%s: the message repeats the key: %v", name, err)
			}
		}
	}
	// The messages that name a DID still do.
	if _, err := identityFromKeystore(keystore, "did:web:agent.example.com", "", nil); err == nil ||
		!strings.Contains(err.Error(), "did:web:agent.example.com") {
		t.Errorf("a DID is not named: %v", err)
	}
	if _, err := reconcileDID(own, "did:web:other.example"); err == nil ||
		!strings.Contains(err.Error(), "did:web:other.example") {
		t.Errorf("a DID is not named: %v", err)
	}
}

func TestASettingThatMayHoldAKeyIsNotShown(t *testing.T) {
	for _, path := range []string{"/etc/vouch/grant.json", "~/grants/agent-a.json", `C:\grants\agent.json`} {
		if shownSetting(path) != path {
			t.Errorf("a plain path is not shown: %s", path)
		}
	}
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i*37 + 11)
	}
	pasted := pastedKeys(t)
	pasted["/tmp/ED25519_SEED="+hex.EncodeToString(seed)] = hex.EncodeToString(seed)[:10]
	pasted["/tmp/"+base64.RawURLEncoding.EncodeToString(seed)+".json"] = base64.RawURLEncoding.EncodeToString(seed)[:10]
	// Standard base64, with and without "=", and a key of 64 bytes.
	std := base64.StdEncoding.EncodeToString(seed)
	pasted[std] = std[:10]
	pasted["/tmp/"+std] = std[:10]
	pasted["grant="+strings.TrimRight(std, "=")] = std[:10]
	long := append(append([]byte{}, seed...), seed...)
	pasted[base64.StdEncoding.EncodeToString(long)] = base64.StdEncoding.EncodeToString(long)[:10]
	pasted[hex.EncodeToString(long)] = hex.EncodeToString(long)[:10]
	for value, piece := range pasted {
		if shown := shownSetting(value); strings.Contains(shown, piece) {
			t.Errorf("a key is shown: %s", shown)
		}
	}
}
