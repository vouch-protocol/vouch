package signer

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/pqdefault"
)

// TestMain gives the package's tests a home folder of their own, so nothing a
// test saves reaches the real ~/.vouch, and unsets the settings that would
// point a test at a real identity. Programs a test starts inherit it. A
// helper process a test starts keeps the home its parent gave it: the
// parent sets VOUCH_TEST_OWN_HOME, which is believed only when it names a
// folder in the temporary folder.
func TestMain(m *testing.M) {
	// The older tests here sign and check Ed25519-only credentials, so they
	// run with post-quantum signing and checking off unless a test asks for
	// it. The shared vectors say what they want case by case, and the tests
	// of the real defaults live in internal/pqdefault, where nothing turns
	// them off.
	pqdefault.Classical = true
	if given := os.Getenv("VOUCH_TEST_OWN_HOME"); given != "" && insideTemp(given) {
		workingFolder = awayFromTheSource(given)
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
	// A guard with no policy file records in the working folder: while that
	// is the package's source folder, the temporary home is used instead.
	workingFolder = awayFromTheSource(home)
	_, before := os.Stat(auditTrailHere)
	code := m.Run()
	os.RemoveAll(home)
	if _, after := os.Stat(auditTrailHere); os.IsNotExist(before) && after == nil {
		os.Remove(auditTrailHere)
		os.Remove(auditTrailHere + ".lock")
		println("a test wrote " + auditTrailHere + " into the source folder")
		code = 1
	}
	os.Exit(code)
}

// auditTrailHere is the trail a guard would leave in the package's folder.
const auditTrailHere = "vouch-audit.jsonl"

// awayFromTheSource is the working folder, or instead when that is the
// folder the tests started in (the package's source folder).
func awayFromTheSource(instead string) func() (string, error) {
	start, _ := os.Getwd()
	return func() (string, error) {
		here, err := os.Getwd()
		if err == nil && here == start {
			return instead, nil
		}
		return here, err
	}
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
