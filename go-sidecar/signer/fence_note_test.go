package signer

import (
	"fmt"
	"testing"
)

// A note the rules give is shown as written in the log only when it has a
// shape policy.Decision.FenceNote writes, and a guard keeps a bounded number.
func TestTheGuardKeepsOnlyFenceNotesItsPolicyWrites(t *testing.T) {
	g := &Guard{}
	g.keepFenceNote("an except in rule keep-out")
	g.keepFenceNote("the resource is not in a strict form, which the except in rule keep-out needs: x")
	g.keepFenceNote("reports/private/q3 from the caller")
	g.keepFenceNote("")
	for note, want := range map[string]bool{
		"an except in rule keep-out": true,
		"the resource is not in a strict form, which the except in rule keep-out needs: x": true,
		"reports/private/q3 from the caller":                                               false,
	} {
		if _, kept := g.fenceNotes.Load(note); kept != want {
			t.Errorf("%q kept %v, want %v", note, kept, want)
		}
	}
	for i := 0; i < maxFenceNotes+10; i++ {
		g.keepFenceNote(fmt.Sprintf("an except in rule r%d", i))
	}
	if n := g.fenceNoteCount.Load(); n != maxFenceNotes {
		t.Fatalf("kept %d notes, want at most %d", n, maxFenceNotes)
	}
	if _, kept := g.fenceNotes.Load(fmt.Sprintf("an except in rule r%d", maxFenceNotes+5)); kept {
		t.Fatal("a note past the bound was kept")
	}
}
