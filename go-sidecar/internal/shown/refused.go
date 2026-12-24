package shown

import (
	"crypto/sha256"
	"encoding/hex"
)

// The longest text on a trace span, in characters.
const maxSpanText = 160

// ActionStandIn is what a trace span shows for an action it may not show.
const ActionStandIn = "<action>"

// Digest is text a caller chose, as a log line for a refused call shows it:
// "sha256:" and the first 16 hex digits of the SHA-256 of its bytes. The same
// text always gives the same digest, so repeated tries can be matched up, and
// the text itself never reaches the log. "-" when there is no text. The
// Python and TypeScript guards write the same (text read from JSON holds
// U+FFFD for a lone surrogate in all three).
func Digest(text string) string {
	if text == "" {
		return "-"
	}
	sum := sha256.Sum256([]byte(text))
	return "sha256:" + hex.EncodeToString(sum[:])[:16]
}

// OnSpan reports whether text may go on a trace span as it is: plain
// printable text of 1 to 160 characters.
func OnSpan(text string) bool {
	if text == "" || len(text) > maxSpanText {
		return false
	}
	for i := 0; i < len(text); i++ {
		if text[i] < 0x20 || text[i] > 0x7e {
			return false
		}
	}
	return true
}

// SpanText is text as a trace span may show it: as it is when OnSpan, else
// standIn.
func SpanText(text, standIn string) string {
	if OnSpan(text) {
		return text
	}
	return standIn
}
