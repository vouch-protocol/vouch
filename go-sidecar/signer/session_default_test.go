package signer

import (
	"strings"
	"testing"
)

func ptrTrue() *bool  { v := true; return &v }
func ptrFalse() *bool { v := false; return &v }

// A GuardTier built in code that leaves RequireSession out asks for a live
// pass once the policy names a vitals service; one that says false does not,
// and the start-up line names it through the guard's own log.
func TestATierLeftOutAsksForALivePassWhenVitalsAreNamed(t *testing.T) {
	vitals := "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
	p := GuardPolicy{TrustedVitals: []string{vitals}, Tiers: map[string]GuardTier{
		"routine":  {TrustThreshold: 0.5},
		"critical": {RequireSession: ptrFalse(), TrustThreshold: 0.9},
	}}
	for name, want := range map[string]bool{"routine": true, "sensitive": true, "critical": false} {
		got, _ := p.tierSettings(name)
		if got.requiresSession(p) != want {
			t.Errorf("%s: requiresSession = %v, want %v", name, !want, want)
		}
	}
	none := GuardPolicy{Tiers: map[string]GuardTier{"routine": {}}}
	if got, _ := none.tierSettings("routine"); got.requiresSession(none) {
		t.Error("with no vitals service, a tier left out must not ask for a live pass")
	}
	var lines []string
	g := &Guard{policy: p}
	WithGuardLog(func(line string, _ GuardDecision) { lines = append(lines, line) })(g)
	g.sayNoLivePass()
	if len(lines) != 1 || !strings.HasSuffix(lines[0], "take calls with no live pass: critical") {
		t.Fatalf("start-up line: %q", lines)
	}
	lines = nil
	WithGuardLog(nil)(g)
	g.sayNoLivePass()
	if len(lines) != 0 {
		t.Fatal("a guard with logging off says nothing")
	}
}
