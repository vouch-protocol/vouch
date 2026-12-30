package policy

import (
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/pqdefault"
)

// realPQDefaults runs the rest of a test with the real post-quantum defaults
// (TestMain turns them off for the older tests). The shared vectors are
// written with the real defaults.
func realPQDefaults(t testing.TB) {
	t.Helper()
	before := pqdefault.Classical
	pqdefault.Classical = false
	t.Cleanup(func() { pqdefault.Classical = before })
}
