package signer

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeVault gives the test the stand-in OS vault of test-vectors/fake-vault
// (a secret-tool that keeps its secrets in a temporary folder), so a save
// with no passphrase never reaches the real keychain.
func fakeVault(t *testing.T) string {
	t.Helper()
	tools := t.TempDir()
	for _, name := range []string{"secret-tool", "systemd-creds"} {
		text, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "fake-vault", name))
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

// With no passphrase the lock goes to the vault, and the file opens again with
// no passphrase. With no vault and no passphrase nothing is saved.
func TestSaveKeepsTheLockInTheVault(t *testing.T) {
	for _, name := range []string{"VOUCH_KEY", "VOUCH_DID", "VOUCH_GRANT", "VOUCH_KEY_PASSPHRASE"} {
		t.Setenv(name, "")
		os.Unsetenv(name)
	}
	folder := t.TempDir()
	t.Setenv("VOUCH_DIR", folder)
	tools := fakeVault(t)
	made, err := NewAgentIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	where, err := made.Save("", "")
	if err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(filepath.Join(folder, "keys", "*.json"))
	if len(files) != 1 {
		t.Fatalf("saved %v (%s)", files, where)
	}
	text, _ := os.ReadFile(files[0])
	if !bytesContain(text, `"os-vault"`) || bytesContain(text, `"private_key"`) {
		t.Fatalf("not locked by the vault: %s", text)
	}
	loaded, err := LoadAgentIdentity(Config{UseSaved: true})
	if err != nil || loaded.DID() != made.DID() {
		t.Fatal("it must open again", err)
	}
	// The vault says no: the error says so, and nothing else opens it.
	if err := os.WriteFile(filepath.Join(tools, "refuse"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAgentIdentity(Config{UseSaved: true}); err == nil {
		t.Fatal("a vault that refuses must be an error")
	}
	os.Remove(filepath.Join(tools, "refuse"))

	t.Setenv("VOUCH_VAULT", "none")
	other, _ := NewAgentIdentity("")
	if _, err := other.Save("", t.TempDir()); err == nil || !bytesContain([]byte(err.Error()), "--no-passphrase") {
		t.Fatal("with no vault and no passphrase nothing is saved", err)
	}
}

func bytesContain(b []byte, s string) bool {
	return strings.Contains(string(b), s)
}
