package robotics

import (
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/pqdefault"
)

// realDefaults runs the rest of t under the real post-quantum defaults:
// signing adds the ML-DSA proof and checks require it. TestMain turns them
// off for the rest of this package. No test here runs in parallel, so the
// switch is safe to flip.
func realDefaults(t testing.TB) {
	t.Helper()
	before := pqdefault.Classical
	pqdefault.Classical = false
	t.Cleanup(func() { pqdefault.Classical = before })
}

// classicalFor runs the rest of t with the Ed25519 proof alone, whatever
// TestMain says: the shared vectors it replays (vector.json and the binding,
// parity, DTN and segment vectors) hold credentials with the Ed25519 proof
// alone, as the other SDKs' harnesses check them with the opt-out.
func classicalFor(t testing.TB) {
	t.Helper()
	before := pqdefault.Classical
	pqdefault.Classical = true
	t.Cleanup(func() { pqdefault.Classical = before })
}
