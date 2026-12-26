package signer

import (
	"strings"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/help"
)

// helpOf is the table's help for one case of "credential did not verify".
func helpOf(t *testing.T, name string) string {
	t.Helper()
	h, ok := help.ForCase(GuardReasonDidNotVerify, GuardDetailFailed, name)
	if !ok || h == "" {
		t.Fatalf("no help for case %q", name)
	}
	return h
}

func copyCredential(c map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range c {
		if inner, ok := v.(map[string]any); ok {
			v = copyCredential(inner)
		}
		out[k] = v
	}
	return out
}

// A refused credential's help says which check failed, and for a window
// refusal whose signature holds, the signed time. The reason, detail and
// code stay as they were, and so does whether the call is allowed.
func TestTheHelpSaysWhichCheckFailed(t *testing.T) {
	a, b := didKeySigner(t), didKeySigner(t)
	start := time.Now()
	var lines []string
	guardAt := func(at time.Time) *Guard {
		g, err := NewGuard(GuardPolicy{Target: "files", Issuers: []string{a.DID()}, Rules: allowRules("")},
			WithGuardReplayStore(NewMemoryReplayStore(100)),
			WithGuardClock(func() time.Time { return at }),
			WithGuardLog(func(line string, _ GuardDecision) { lines = append(lines, line) }))
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	intent := SignOptions{Action: "read", Target: "files", Resource: "db/x", ValidSeconds: 60}
	cred, err := a.Sign(intent)
	if err != nil {
		t.Fatal(err)
	}
	other, err := b.Sign(intent)
	if err != nil {
		t.Fatal(err)
	}
	call := GuardCall{Action: "read", Resource: "db/x"}

	changed := copyCredential(cred)
	changed["credentialSubject"].(map[string]any)["intent"].(map[string]any)["resource"] = "db/y"
	wrongKey := copyCredential(cred)
	wrongKey["proof"].(map[string]any)["proofValue"] = other["proof"].(map[string]any)["proofValue"]
	notSigners := copyCredential(other)
	notSigners["issuer"] = a.DID()
	notSigners["credentialSubject"].(map[string]any)["id"] = a.DID()
	movedEnd := copyCredential(cred)
	movedEnd["validUntil"] = start.Add(90 * time.Second).UTC().Format("2006-01-02T15:04:05Z")

	// The signed times, shown only when the signature holds.
	until, _ := cred["validUntil"].(string)
	from, _ := cred["validFrom"].(string)
	timed := func(name, at string) string {
		h, ok := help.ForCaseAt(GuardReasonDidNotVerify, GuardDetailFailed, name, at)
		if !ok || h == helpOf(t, name) {
			t.Fatalf("no time in the help for case %q at %q", name, at)
		}
		return h
	}
	for _, tc := range []struct {
		name string
		cred map[string]any
		call GuardCall
		at   time.Time
		want string
		note string
	}{
		{"changed request", changed, GuardCall{Action: "read", Resource: "db/y"}, start, helpOf(t, "signature"), ""},
		{"wrong key", wrongKey, call, start, helpOf(t, "signature"), ""},
		{"key not the signer's", notSigners, call, start, helpOf(t, "key_not_signers"), ""},
		{"expired", cred, call, start.Add(time.Hour), timed("expired", until), "the signature holds"},
		{"not yet valid", cred, call, start.Add(-time.Hour), timed("not_yet_valid", from), "the signature holds"},
		{"expired and changed", movedEnd, call, start.Add(time.Hour), helpOf(t, "signature"), "the signature does not hold"},
	} {
		lines = nil
		d := guardAt(tc.at).Check(tc.cred, tc.call)
		if d.Allowed || d.Reason != GuardReasonDidNotVerify || d.Detail != GuardDetailFailed || d.Code != "" {
			t.Errorf("%s: refusal changed: %+v", tc.name, d)
		}
		if d.Help != tc.want {
			t.Errorf("%s: help %q, want %q", tc.name, d.Help, tc.want)
		}
		// A time is named only when the signature holds, and it is the signed one.
		named := strings.Contains(d.Help, "valid until") || strings.Contains(d.Help, "valid from")
		if named != (tc.note == "the signature holds") {
			t.Errorf("%s: help %q names a time: %v", tc.name, d.Help, named)
		}
		if tc.name == "expired and changed" && strings.Contains(d.Help, movedEnd["validUntil"].(string)) {
			t.Errorf("%s: help names the changed end time: %q", tc.name, d.Help)
		}
		if tc.note != "" && (len(lines) != 1 || !strings.Contains(lines[0], "["+tc.note+"]")) {
			t.Errorf("%s: log %q, want the note %q", tc.name, lines, tc.note)
		}
	}
	// The same credential in time is still allowed.
	if d := guardAt(start).Check(cred, call); !d.Allowed {
		t.Errorf("an in-time credential was refused: %+v", d)
	}
}
