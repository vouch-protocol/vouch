package signer

import (
	"math"
	"strings"
	"testing"
)

// A value with no JSON form in the intent is refused, and the refusal names
// the intent (not the parent grant, which may not exist at all).
func TestANonFiniteNumberInTheIntentBlamesTheIntent(t *testing.T) {
	p := newFlatParties(t)
	for name, bad := range map[string]float64{"NaN": math.NaN(), "Infinity": math.Inf(1), "-Infinity": math.Inf(-1)} {
		intent := map[string]any{"action": "read", "target": "calendar", "resource": "calendar/alice", "note": bad}
		_, err := p.a.Sign(SignOptions{Intent: intent, ValidSeconds: 60})
		if err == nil {
			t.Fatalf("%s: a non-finite number in the intent was signed", name)
		}
		want := "vouch: the intent is not plain JSON: NaN and Infinity are not permitted"
		if err.Error() != want {
			t.Fatalf("%s: got %q, want %q", name, err.Error(), want)
		}
		if strings.Contains(err.Error(), "parent grant") {
			t.Fatalf("%s: the refusal blames the parent grant: %q", name, err.Error())
		}
		if _, err := p.a.SignPostQuantum(SignOptions{Intent: intent, ValidSeconds: 60}); err == nil || err.Error() != want {
			t.Fatalf("%s: SignPostQuantum got %v, want %q", name, err, want)
		}
	}
}

// A non-finite field outside the intent names the request.
func TestANonFiniteStatusEntryBlamesTheRequest(t *testing.T) {
	p := newFlatParties(t)
	status := map[string]any{"type": "BitstringStatusListEntry", "statusListIndex": math.NaN()}
	_, err := p.a.Sign(SignOptions{Intent: readIntent(nil), CredentialStatus: status, ValidSeconds: 60})
	want := "vouch: the request is not plain JSON: NaN and Infinity are not permitted"
	if err == nil || err.Error() != want {
		t.Fatalf("got %v, want %q", err, want)
	}
}
