package signer

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type recoveryCase struct {
	Name  string `json:"name"`
	Input struct {
		Shares []string `json:"shares"`
		DID    string   `json:"did"`
	} `json:"input"`
	Expected struct {
		Error     bool    `json:"error"`
		DID       *string `json:"did"`
		Seed      string  `json:"seed"`
		PublicKey string  `json:"public_key"`
		Keys      []struct {
			ID         string `json:"id"`
			Alg        string `json:"alg"`
			PublicKey  string `json:"public_key"`
			PrivateKey string `json:"private_key"`
		} `json:"keys"`
	} `json:"expected"`
}

func recoveryVector(t *testing.T) []recoveryCase {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "recovery", "vector.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Cases []recoveryCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v.Cases
}

// TestRecoveryVector recovers every case written by the Python reference.
func TestRecoveryVector(t *testing.T) {
	cases := recoveryVector(t)
	if len(cases) < 10 {
		t.Fatalf("only %d cases", len(cases))
	}
	for _, c := range cases {
		got, err := RecoverBackup(c.Input.Shares, c.Input.DID)
		if c.Expected.Error {
			if err == nil {
				t.Fatalf("%s: expected an error", c.Name)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if base64.StdEncoding.EncodeToString(got.Seed) != c.Expected.Seed ||
			base64.StdEncoding.EncodeToString(got.PublicKey) != c.Expected.PublicKey {
			t.Fatalf("%s: wrong key", c.Name)
		}
		wantDID := ""
		if c.Expected.DID != nil {
			wantDID = *c.Expected.DID
		} else {
			wantDID, _ = DIDKeyFromEd25519(got.PublicKey)
		}
		if got.DID != wantDID {
			t.Fatalf("%s: did %s, want %s", c.Name, got.DID, wantDID)
		}
		if len(got.Keys) != len(c.Expected.Keys) {
			t.Fatalf("%s: %d further keys, want %d", c.Name, len(got.Keys), len(c.Expected.Keys))
		}
		for i, k := range got.Keys {
			w := c.Expected.Keys[i]
			if k.ID != w.ID || k.Alg != w.Alg || k.PublicKey != w.PublicKey ||
				base64.StdEncoding.EncodeToString(k.PrivateKey) != w.PrivateKey {
				t.Fatalf("%s: further key %d differs", c.Name, i)
			}
		}
	}
}

func TestSplitBackupRoundTripsWithThePostQuantumKey(t *testing.T) {
	full := recoveryVector(t)[0].Expected
	seed, _ := base64.StdEncoding.DecodeString(full.Seed)
	private, _ := base64.StdEncoding.DecodeString(full.Keys[0].PrivateKey)
	key := BackupKey{ID: full.Keys[0].ID, Alg: full.Keys[0].Alg, PublicKey: full.Keys[0].PublicKey, PrivateKey: private}
	shares, err := SplitBackup(seed, *full.DID, []BackupKey{key}, 2, 3)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range shares {
		if !strings.HasPrefix(s, SharePrefix) {
			t.Fatalf("share %q is not in the backup format", s[:20])
		}
	}
	got, err := RecoverBackup([]string{shares[2], shares[1]}, "")
	if err != nil || got.DID != *full.DID || len(got.Keys) != 1 || got.Keys[0].PublicKey != key.PublicKey {
		t.Fatalf("round trip: %v", err)
	}
	if _, err := RecoverBackup(shares[:2], "did:web:someone-else.example"); err == nil {
		t.Fatal("a DID that disagrees with the shares must be refused")
	}
	if _, err := RecoverBackup(shares[:1], ""); err == nil {
		t.Fatal("too few shares must be refused")
	}
	damaged := append([]byte{}, private...)
	damaged[100] ^= 0xff
	if _, err := SplitBackup(seed, "", []BackupKey{{ID: key.ID, Alg: key.Alg, PublicKey: key.PublicKey, PrivateKey: damaged}}, 2, 3); err == nil {
		t.Fatal("a key whose halves do not match must be refused")
	}
}

func TestOldSharesNeedTheDID(t *testing.T) {
	seed := make([]byte, 32)
	seed[0] = 7
	pieces, err := SplitIdentity(seed, 2, 3)
	if err != nil {
		t.Fatal(err)
	}
	shares := make([]string, len(pieces))
	for i, p := range pieces {
		shares[i] = base64.StdEncoding.EncodeToString(p)
	}
	if _, err := RecoverBackup(shares[:2], ""); err != ErrOldSharesNeedDID || err.Error() !=
		"these shares come from an older backup that does not hold the DID; pass the DID to recover them" {
		t.Fatalf("no DID: %v", err)
	}
	// The DID is asked for before the shares are read, as in Python.
	if _, err := RecoverBackup([]string{"not base64!", "x"}, ""); err != ErrOldSharesNeedDID {
		t.Fatalf("damaged old shares with no DID: %v", err)
	}
	got, err := RecoverBackup(shares[1:], "did:web:old.example")
	if err != nil || got.DID != "did:web:old.example" || got.Seed[0] != 7 {
		t.Fatalf("with the DID: %v", err)
	}
}

// craftedShares splits a backup body the way SplitBackup does, without its
// checks, so the reader's answers can be tested.
func craftedShares(t *testing.T, body []byte) []string {
	t.Helper()
	sum := sha256.Sum256(body)
	pieces, err := SplitSecret(append(sum[:], body...), 2, 3)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]string, len(pieces))
	for i, piece := range pieces {
		raw := append([]byte("setid-01"), 2)
		out[i] = SharePrefix + base64.StdEncoding.EncodeToString(append(raw, piece...))
	}
	return out
}

// The reference's order: every share is read, then the shares must come from
// one backup, then none may be given twice. Then the backup's own texts.
func TestRecoveryAnswersInTheReferenceOrder(t *testing.T) {
	full := recoveryVector(t)[0].Expected
	seed, _ := base64.StdEncoding.DecodeString(full.Seed)
	a, err := SplitBackup(seed, *full.DID, nil, 2, 3)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := SplitBackup(seed, *full.DID, nil, 2, 3)
	bad := SharePrefix + "!!!"
	seedText := full.Seed
	for name, c := range map[string]struct {
		shares []string
		want   string
	}{
		"a1 a1 b2":  {[]string{a[0], a[0], b[1]}, "these shares come from different backups, or one of them is damaged; use shares from one backup"},
		"a1 b2 bad": {[]string{a[0], b[1], bad}, "a recovery share is damaged: it is not canonical base64"},
		"a1 a1 bad": {[]string{a[0], a[0], bad}, "a recovery share is damaged: it is not canonical base64"},
		"a1 a1":     {[]string{a[0], a[0]}, "the same share was given twice"},
		"seed null": {craftedShares(t, []byte(`{"keys":[],"seed":null,"v":2}`))[:2],
			"the recovered backup cannot be read: the seed is not canonical base64"},
		"seed number": {craftedShares(t, []byte(`{"keys":[],"seed":5,"v":2}`))[:2],
			"the recovered backup cannot be read: the seed is not canonical base64"},
		"keys [1]": {craftedShares(t, []byte(`{"keys":[1],"seed":"`+seedText+`","v":2}`))[:2],
			"the recovered backup cannot be read: a key entry is malformed"},
		"keys [\"x\"]": {craftedShares(t, []byte(`{"keys":["x"],"seed":"`+seedText+`","v":2}`))[:2],
			"the recovered backup cannot be read: a key entry is malformed"},
		"keys {}": {craftedShares(t, []byte(`{"keys":{},"seed":"`+seedText+`","v":2}`))[:2],
			"the recovered backup cannot be read: its key list is not a list"},
		"keys null": {craftedShares(t, []byte(`{"keys":null,"seed":"`+seedText+`","v":2}`))[:2],
			"the recovered backup cannot be read: its key list is not a list"},
		"bad ML-DSA-44 row": {craftedShares(t, []byte(`{"keys":[{"alg":"ML-DSA-44","id":"#key-2","private_key":"AAAA","public_key":"zX"}],"seed":"`+seedText+`","v":2}`))[:2],
			"the recovered backup cannot be read: saved ML-DSA-44 public key is not a Multikey"},
	} {
		_, err := RecoverBackup(c.shares, "")
		if err == nil || err.Error() != c.want {
			t.Errorf("%s: %v\n want %s", name, err, c.want)
		}
	}
	// Each row is checked before the set is checked for repeats.
	row := full.Keys[0]
	good := `{"alg":"` + row.Alg + `","id":"` + row.ID + `","private_key":"` + row.PrivateKey + `","public_key":"` + row.PublicKey + `"}`
	damaged := `{"alg":"` + row.Alg + `","id":"` + row.ID + `","private_key":"AAAA","public_key":"` + row.PublicKey + `"}`
	body := []byte(`{"keys":[` + good + `,` + damaged + `],"seed":"` + seedText + `","v":2}`)
	if _, err := RecoverBackup(craftedShares(t, body)[:2], ""); err == nil ||
		err.Error() != "the recovered backup cannot be read: saved ML-DSA-44 private key is the wrong size" {
		t.Fatalf("a repeated slot with a damaged second row: %v", err)
	}
}
