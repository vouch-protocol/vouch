package policy

import (
	"os"
	"path/filepath"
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
	} {
		os.Setenv(name, value)
	}
	for _, name := range []string{"VOUCH_DIR", "VOUCH_KEY", "VOUCH_DID", "VOUCH_KEY_PASSPHRASE", "VOUCH_POLICY", "VOUCH_GRANT"} {
		os.Unsetenv(name)
	}
	code := strayTrail(m.Run())
	os.RemoveAll(home)
	os.Exit(code)
}

// strayTrail fails the run when a test left the guard's audit trail in the
// package's source folder: a guard records next to its policy file, or in
// the working folder when it has none, so tests give it a temporary one.
func strayTrail(code int) int {
	const trail = "vouch-audit.jsonl"
	if _, err := os.Stat(trail); err == nil {
		os.Remove(trail)
		os.Remove(trail + ".lock")
		println("a test wrote " + trail + " into the source folder")
		return 1
	}
	return code
}


// insideTemp says whether path is a folder in the system's temporary folder.
func insideTemp(path string) bool {
	rel, err := filepath.Rel(filepath.Clean(os.TempDir()), filepath.Clean(path))
	return err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}
