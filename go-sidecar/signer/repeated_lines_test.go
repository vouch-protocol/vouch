package signer

import (
	"strings"
	"testing"
	"time"
)

// A refusal said in full five times in one window prints in full again once
// a new window starts, whether or not anything was counted in the last one.
func TestRepeatedLinesStartAFreshWindowEveryTenSeconds(t *testing.T) {
	var lines []string
	at := time.Unix(1_800_000_000, 0)
	r := newRepeatedLines()
	r.write = func(line string) { lines = append(lines, line) }
	r.now = func() time.Time { return at }
	refuse := func(n int) {
		for range n {
			r.say("did:key:z6MkA", "sha256:a", "sha256:r", "job limit reached", "DENY   did:key:z6MkA  sha256:a  sha256:r  job limit reached")
		}
	}
	refuse(5)
	if len(lines) != 5 {
		t.Fatalf("five in full: %q", lines)
	}
	// Nothing counted, and the window ends: the next five print in full.
	at = at.Add(repeatedWindow)
	refuse(6)
	if len(lines) != 10 {
		t.Fatalf("a new window: %q", lines)
	}
	// The count line ends that window, and the next one prints in full again.
	r.sayCount(repeatedKey{"did:key:z6MkA", "sha256:a", "sha256:r", "job limit reached"})
	if len(lines) != 11 || !strings.HasPrefix(lines[10], "DENY x1  did:key:z6MkA  sha256:a  sha256:r  job limit reached") {
		t.Fatalf("the count line: %q", lines)
	}
	refuse(1)
	if len(lines) != 12 || !strings.HasPrefix(lines[11], "DENY   ") {
		t.Fatalf("after the count line: %q", lines)
	}
	r.flush()
}

// Another caller, resource or reason is another refusal.
func TestRepeatedLinesKeepEachCallerAndResourceApart(t *testing.T) {
	var lines []string
	r := newRepeatedLines()
	r.write = func(line string) { lines = append(lines, line) }
	for range 10 {
		r.say("did:key:z6MkA", "sha256:a", "sha256:r", "w", "DENY   A")
	}
	r.say("did:key:z6MkB", "sha256:a", "sha256:r", "w", "DENY   B")
	r.say("did:key:z6MkA", "sha256:a", "sha256:other", "w", "DENY   A other")
	if len(lines) != 7 || lines[5] != "DENY   B" || lines[6] != "DENY   A other" {
		t.Fatalf("lines: %q", lines)
	}
	r.flush()
	if len(lines) != 8 || !strings.HasPrefix(lines[7], "DENY x5  did:key:z6MkA  ") {
		t.Fatalf("the count line: %q", lines)
	}
}
