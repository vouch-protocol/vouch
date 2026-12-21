package signer

import (
	"math"
	"strings"
	"testing"
)

// What was sent is read with the same limits, and refused in the same words,
// as in Python and TypeScript.
func TestUnreadableCredentialsGetFixedDetails(t *testing.T) {
	g, err := NewGuard(GuardPolicy{Target: "files", AllowAnyIssuer: true, Rules: allowRules("")},
		WithGuardReplayStore(NewMemoryReplayStore(10)))
	if err != nil {
		t.Fatal(err)
	}
	nested := func(levels int) string {
		return strings.Repeat(`{"a":`, levels) + "1" + strings.Repeat("}", levels)
	}
	for _, tc := range []struct {
		sent           any
		reason, detail string
	}{
		{nil, GuardReasonNoCredential, ""},
		{map[string]any(nil), GuardReasonNoCredential, ""},
		{"", GuardReasonNoCredential, ""},
		{nested(64), GuardReasonDidNotVerify, GuardDetailNoIssuer},
		{nested(65), GuardReasonNotReadable, GuardDetailTooDeep},
		{`{"issuer": ["did:key:z6Mk"]}`, GuardReasonDidNotVerify, GuardDetailNoIssuer},
		{`{"issuer": NaN}`, GuardReasonNotReadable, GuardDetailNotJSON},
		{`{"a": 1e400}`, GuardReasonNotReadable, GuardDetailNotJSON},
		{`{"a": 1` + strings.Repeat("0", 400) + `}`, GuardReasonNotReadable, GuardDetailNotJSON},
		{`{"a": 1` + strings.Repeat("0", 5000) + `}`, GuardReasonNotReadable, GuardDetailNotJSON},
		{map[string]any{"a": math.Inf(1)}, GuardReasonNotReadable, GuardDetailNotObject},
		{map[string]any{"a": strings.Repeat("x", 300_000)}, GuardReasonNotReadable, GuardDetailTooLarge},
	} {
		d := g.Check(tc.sent, GuardCall{Action: "read", Resource: "db/x"})
		if d.Allowed || d.Reason != tc.reason || d.Detail != tc.detail {
			t.Errorf("%.40v: got %q %q, want %q %q", tc.sent, d.Reason, d.Detail, tc.reason, tc.detail)
		}
	}
}
