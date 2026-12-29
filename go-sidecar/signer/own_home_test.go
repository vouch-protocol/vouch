package signer

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestMain gives the package's tests a home folder of their own, so nothing a
// test saves reaches the real ~/.vouch, and unsets the settings that would
// point a test at a real identity. Programs a test starts inherit it. A
// helper process a test starts keeps the home its parent gave it: the
// parent sets VOUCH_TEST_OWN_HOME, which is believed only when it names a
// folder in the temporary folder.
func TestMain(m *testing.M) {
	if given := os.Getenv("VOUCH_TEST_OWN_HOME"); given != "" && insideTemp(given) {
		os.Exit(m.Run())
	}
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
		"VOUCH_VAULT":         testVault(),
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

// testVault is the OS vault a test may use unless it asks for the stand-in
// one: none, so a test that forgets the stand-in never reaches the real Keychain or
// Secret Service. On Windows it is DPAPI, which keeps nothing outside the
// identity file.
func testVault() string {
	if runtime.GOOS == "windows" {
		return "dpapi"
	}
	return "none"
}

// insideTemp says whether path is a folder in the system's temporary folder.
func insideTemp(path string) bool {
	rel, err := filepath.Rel(filepath.Clean(os.TempDir()), filepath.Clean(path))
	return err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}
