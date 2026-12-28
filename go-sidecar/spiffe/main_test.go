package spiffe_test

import (
	"os"
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/pqdefault"
)

// TestMain runs these tests, which are about SPIFFE bindings, with
// post-quantum signing and checking off unless a test asks for it. The real
// defaults are tested in internal/pqdefault.
func TestMain(m *testing.M) {
	pqdefault.Classical = true
	os.Exit(strayTrail(m.Run()))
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

