// Package pqdefault holds the one switch behind the post-quantum defaults of
// this module's tests.
//
// Signing adds the post-quantum proof by default, and verifying requires it
// by default. Many tests of this module were written for Ed25519-only
// credentials; their TestMain sets Classical so a signature or a check that
// does not say otherwise runs Ed25519 only, as the Python reference's tests
// do. Production code never sets it, and only this module can import it.
// A call that names its choice (PostQuantum, RequirePostQuantum,
// WithRequirePostQuantum) is never changed by it.
package pqdefault

// Classical makes an unset post-quantum choice mean false, for tests only.
var Classical bool

// On is the post-quantum default: true, unless a test set Classical.
func On() bool { return !Classical }

// Resolve is a choice that may be unset: the value when set, else On().
func Resolve(choice *bool) bool {
	if choice != nil {
		return *choice
	}
	return On()
}
