package shown

import (
	"strings"
	"testing"
)

// The digest is the one the Python and TypeScript guards write:
// hashlib.sha256(b"did:web:stranger.example:hello").hexdigest()[:16].
func TestDigest(t *testing.T) {
	if got := Digest("did:web:stranger.example:hello"); got != "sha256:d33131b390862765" {
		t.Fatalf("Digest = %q", got)
	}
	if Digest("") != "-" {
		t.Fatal("no text is -")
	}
	if a, b := Digest("read"), Digest("read\n"); a == b || strings.ContainsAny(a+b, "\nr") {
		t.Fatalf("%q %q", a, b)
	}
}

func TestSpanText(t *testing.T) {
	for _, bad := range []string{"", "a\nb", strings.Repeat("a", 161), "é"} {
		if SpanText(bad, "<x>") != "<x>" {
			t.Errorf("%q was shown", bad)
		}
	}
	if SpanText("urn:uuid:1", "<x>") != "urn:uuid:1" || SpanText(strings.Repeat("a", 160), "<x>") == "<x>" {
		t.Fatal("plain text was not shown")
	}
}
