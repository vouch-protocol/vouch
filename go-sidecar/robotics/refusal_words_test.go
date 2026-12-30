package robotics

import (
	"strings"
	"testing"
)

// A refusal is the core's words, with no kind of error in front.
func TestRefusalsArePlainWords(t *testing.T) {
	_, buildErr := rcall("no_such_builder", map[string]any{})
	for name, err := range map[string]error{
		"motion digest":  ValidateMotionDigest(map[string]any{}),
		"safety summary": ValidateSafetySummary(map[string]any{}),
		"core call":      buildErr,
	} {
		if err == nil {
			t.Fatalf("%s: not refused", name)
		}
		if strings.Contains(err.Error(), "json error") {
			t.Errorf("%s: %q", name, err)
		}
	}
}
