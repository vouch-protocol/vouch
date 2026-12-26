package signer

import (
	"os"
	"path/filepath"
	"testing"
)

// TestMain gives the package's tests a home folder of their own, so nothing a
// test saves reaches the real ~/.vouch, and unsets the settings that would
// point a test at a real identity. Programs a test starts inherit it. A
// helper process a test starts keeps the home its parent gave it.
func TestMain(m *testing.M) {
	if os.Getenv("VOUCH_TEST_OWN_HOME") == "" {
		home, err := os.MkdirTemp("", "vouch-test-home-")
		if err != nil {
			panic(err)
		}
		for name, value := range map[string]string{
			"HOME":                home,
			"USERPROFILE":         home,
			"XDG_CONFIG_HOME":     filepath.Join(home, ".config"),
			"XDG_DATA_HOME":       filepath.Join(home, ".local", "share"),
			"VOUCH_TEST_OWN_HOME": home,
		} {
			os.Setenv(name, value)
		}
		for _, name := range []string{"VOUCH_DIR", "VOUCH_KEY", "VOUCH_DID", "VOUCH_KEY_PASSPHRASE", "VOUCH_POLICY", "VOUCH_GRANT"} {
			os.Unsetenv(name)
		}
		code := m.Run()
		os.RemoveAll(home)
		os.Exit(code)
	}
	os.Exit(m.Run())
}
