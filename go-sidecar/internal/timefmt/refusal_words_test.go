package timefmt

import (
	"errors"
	"strings"
	"testing"
)

// A time that cannot be read is refused in the core's words, with no kind of
// error in front.
func TestRefusalIsPlainWords(t *testing.T) {
	_, err := Parse("yesterday")
	if !errors.Is(err, ErrProtocolTime) {
		t.Fatalf("Parse: %v", err)
	}
	if strings.Contains(err.Error(), "json error") {
		t.Errorf("Parse: %q", err)
	}
}
