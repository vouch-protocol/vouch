package robotics

import (
	"fmt"
	"log/slog"
)

// String shows the robot's DID. Printing the guard, whatever the verb, never
// prints its seed or its ML-DSA secret key, and slog logs the same text. Hold
// it by pointer: a copied value, or one kept in an unexported field of another
// struct, prints its raw fields.
func (r *RobotTools) String() string {
	if r == nil {
		return "RobotTools(nil)"
	}
	return fmt.Sprintf("RobotTools(robotDid: %q, secret keys: hidden)", r.robotDID)
}

// GoString is String, for %#v.
func (r *RobotTools) GoString() string { return r.String() }

// Format prints String for every verb.
func (r *RobotTools) Format(f fmt.State, _ rune) { _, _ = fmt.Fprint(f, r.String()) }

// LogValue is what slog logs: String.
func (r *RobotTools) LogValue() slog.Value { return slog.StringValue(r.String()) }
