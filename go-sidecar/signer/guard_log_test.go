package signer

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/shown"
)

// The same cases as the Python and TypeScript guards' note tests.
func TestRefusedNote(t *testing.T) {
	for _, note := range []string{
		"replica_chain_too_long",
		"panic",
		"ValueError",
		"live_pass_malformed:KeyError",
		"grant_epoch_stale:link=1,grant=3,current=4",
		"host not in fetchHosts",
		"rules before verification: no matching rule",
	} {
		if got := refusedNote(note); got != note {
			t.Errorf("refusedNote(%q) = %q", note, got)
		}
	}
	for note, want := range map[string]string{
		"CALL 555-0100 NOW":                  shown.Digest("CALL 555-0100 NOW"),
		"CALLME":                             shown.Digest("CALLME"),
		"revoked_list:urn:chosen:CALL-ME":    "revoked_list:" + shown.Digest("urn:chosen:CALL-ME"),
		"live_pass_unverified:CALLME":        "live_pass_unverified:" + shown.Digest("CALLME"),
		"rules before verification: CALL ME": shown.Digest("rules before verification: CALL ME"),
		"did:web:stranger.example":           "did:" + shown.Digest("web:stranger.example"),
	} {
		if got := refusedNote(note); got != want {
			t.Errorf("refusedNote(%q) = %q, want %q", note, got, want)
		}
	}
}

// Go reads a lone surrogate in JSON as U+FFFD, so the digest is the one
// Python and TypeScript write for the same JSON text.
func TestDigestOfALoneSurrogate(t *testing.T) {
	if got := shown.Digest("a\ufffd"); got != "sha256:51d277510ba4bf97" {
		t.Fatalf("Digest = %q", got)
	}
}

// test-vectors/guard-log: what a refused line shows for a note and a detail,
// the same in every SDK.
func TestGuardLogVector(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "guard-log", "vector.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Notes []struct {
			Note  string `json:"note"`
			Shown string `json:"shown"`
		} `json:"notes"`
		Details []struct {
			Reason string  `json:"reason"`
			Detail string  `json:"detail"`
			Shown  *string `json:"shown"`
		} `json:"details"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	if len(vector.Notes) == 0 || len(vector.Details) == 0 {
		t.Fatal("empty vector")
	}
	for _, c := range vector.Notes {
		if got := refusedNote(c.Note); got != c.Shown {
			t.Errorf("refusedNote(%q) = %q, want %q", c.Note, got, c.Shown)
		}
	}
	for _, c := range vector.Details {
		want := ""
		if c.Shown != nil {
			want = *c.Shown
		}
		if got := refusedDetail(c.Reason, c.Detail); got != want {
			t.Errorf("refusedDetail(%q, %q) = %q, want %q", c.Reason, c.Detail, got, want)
		}
	}
}
