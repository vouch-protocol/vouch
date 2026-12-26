package paths

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTestsRunWithAHomeOfTheirOwn(t *testing.T) {
	home := os.Getenv("HOME")
	if !insideTemp(home) {
		t.Fatalf("HOME %q is not a temporary folder", home)
	}
	for _, name := range []string{"VOUCH_DIR", "VOUCH_KEY", "VOUCH_DID", "VOUCH_KEY_PASSPHRASE", "VOUCH_POLICY", "VOUCH_GRANT"} {
		if _, set := os.LookupEnv(name); set {
			t.Fatalf("%s is set", name)
		}
	}
	for path, want := range map[string]bool{
		filepath.Join(os.TempDir(), "a"):  true,
		os.TempDir():                      false,
		filepath.Join(os.TempDir(), ".."): false,
		"/home/someone":                   false,
	} {
		if insideTemp(path) != want {
			t.Fatalf("insideTemp(%q) = %v", path, !want)
		}
	}
}
