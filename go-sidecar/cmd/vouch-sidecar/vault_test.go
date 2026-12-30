package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

func fakeVaultHere(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in vault is a shell script")
	}
	tools := t.TempDir()
	for _, name := range []string{"secret-tool", "systemd-creds"} {
		text, err := os.ReadFile(filepath.Join("..", "..", "..", "test-vectors", "fake-vault", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(tools, name), text, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", tools+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("VOUCH_VAULT", "secret-service")
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent-test-bus")
	return tools
}

func askVault(t *testing.T, request string) (map[string]any, string, int) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := runVault(strings.NewReader(request), &out, &errOut)
	var answer map[string]any
	if code == 0 {
		if err := json.Unmarshal(out.Bytes(), &answer); err != nil {
			t.Fatalf("%s: %v", out.String(), err)
		}
	}
	return answer, errOut.String(), code
}

// The vault subcommand keeps a lock, gives it back, and takes it out; it runs
// nothing but those three rules.
func TestTheVaultSubcommand(t *testing.T) {
	fakeVaultHere(t)
	did := "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
	put, _, code := askVault(t, `{"fn":"vaultPut","did":"`+did+`"}`)
	lock, _ := put["lock"].(map[string]any)
	if code != 0 || lock == nil || lock["keyB64"] == "" {
		t.Fatalf("vaultPut: %v %d", put, code)
	}
	params, _ := json.Marshal(lock["params"])
	got, _, code := askVault(t, `{"fn":"vaultGet","did":"`+did+`","params":`+string(params)+`}`)
	if code != 0 || got["keyB64"] != lock["keyB64"] {
		t.Fatalf("vaultGet: %v", got)
	}
	gone, _, code := askVault(t, `{"fn":"vaultForget","params":`+string(params)+`}`)
	if code != 0 || gone["forgotten"] != true {
		t.Fatalf("vaultForget: %v", gone)
	}
	if again, _, _ := askVault(t, `{"fn":"vaultGet","did":"`+did+`","params":`+string(params)+`}`); again["keyB64"] != nil {
		t.Fatal("a forgotten lock came back")
	}
	for _, bad := range []string{`{"fn":"load"}`, `{"fn":"save","keys":{}}`, `[]`, `nope`, `{}`, strings.Repeat(" ", 70000) + "{}"} {
		if _, said, code := askVault(t, bad); code == 0 || said == "" {
			t.Fatalf("%.40q was run", bad)
		}
	}
	t.Setenv("VOUCH_VAULT", "none")
	none, _, code := askVault(t, `{"fn":"vaultPut","did":"`+did+`"}`)
	if code != 0 || none["lock"] != nil || !strings.Contains(none["why"].(string), "VOUCH_VAULT is none") {
		t.Fatalf("no vault: %v", none)
	}
}

// An identity `vouch init` saved with its lock in the OS vault (the default
// with no passphrase) opens in the sidecar with nothing to type, with its
// post-quantum key. A vault that refuses, or a file changed after it was
// locked, is an error that says so, and no passphrase is asked for.
func TestTheSidecarOpensAVaultLockedIdentity(t *testing.T) {
	realPQDefaults(t)
	tools := fakeVaultHere(t)
	dir := t.TempDir()
	made, err := signer.NewAgentIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := made.Save("", dir); err != nil {
		t.Fatal(err)
	}
	asked := func(string) (string, error) {
		t.Fatal("a vault-locked identity must not ask for a passphrase")
		return "", nil
	}
	id, err := identityFromKeystore(dir, made.DID(), "", asked)
	if err != nil {
		t.Fatal(err)
	}
	if id.did != made.DID() || id.mldsa == nil {
		t.Fatalf("opened %s, post-quantum key %v", id.did, id.mldsa != nil)
	}
	// A passphrase in the environment is not used for it.
	if _, err := identityFromKeystore(dir, made.DID(), "some passphrase", asked); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tools, "refuse"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = identityFromKeystore(dir, made.DID(), "", asked)
	if err == nil || !strings.Contains(err.Error(), "Secret Service") {
		t.Fatalf("a vault that refuses: %v", err)
	}
	os.Remove(filepath.Join(tools, "refuse"))
	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	text, _ := os.ReadFile(files[0])
	var data map[string]any
	if err := json.Unmarshal(text, &data); err != nil {
		t.Fatal(err)
	}
	box := data["cipher"].(map[string]any)
	sealed := []byte(box["ciphertext"].(string))
	if sealed[3] == 'A' {
		sealed[3] = 'B'
	} else {
		sealed[3] = 'A'
	}
	box["ciphertext"] = string(sealed)
	changed, _ := json.Marshal(data)
	if err := os.WriteFile(files[0], changed, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := identityFromKeystore(dir, made.DID(), "", asked); err == nil {
		t.Fatal("a changed file must not open")
	}
}
