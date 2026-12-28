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
	os.Exit(m.Run())
}
