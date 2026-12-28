package signer

import (
	"strings"
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/help"
)

// The reasons and details people match on keep today's text.
func TestGuardReasonAndDetailTextIsUnchanged(t *testing.T) {
	want := map[string]string{
		GuardReasonNoCredential:           "no credential",
		GuardReasonNotReadable:            "credential not readable",
		GuardReasonUntrustedIssuer:        "untrusted issuer",
		GuardReasonDidNotVerify:           "credential did not verify",
		GuardReasonMismatch:               "credential does not match request",
		GuardReasonAlreadyUsed:            "credential already used",
		GuardReasonRevoked:                "credential revoked",
		GuardReasonSuspended:              "credential suspended",
		GuardReasonStatusUnavailable:      "revocation status unavailable",
		GuardReasonGrantRevoked:           "grant revoked",
		GuardReasonGrantSuspended:         "grant suspended",
		GuardReasonGrantStatusUnavailable: "grant status unavailable",
		GuardReasonNoSession:              "no live session",
		GuardReasonLowTrust:               "trust below threshold",
		GuardReasonIntentNotFresh:         "intent not fresh",
		GuardReasonAuthorityNotFresh:      "authority not fresh",
		GuardDetailNotJSON:                "not valid JSON",
		GuardDetailTooDeep:                "nested too deeply",
		GuardDetailNotObject:              "credential must be a JSON object",
		GuardDetailTooLarge:               "credential too large",
		GuardDetailNoIssuer:               "no issuer",
		GuardDetailFailed:                 "signature, issuer binding, or validity window failed",
		GuardDetailChainRequired:          "delegation chain required",
		GuardDetailChainUntrusted:         "delegation chain is not trusted",
		GuardDetailScope:                  "scope exceeds the delegating grant",
		GuardDetailStoreUnavailable:       "replay store unavailable",
		GuardDetailRevokedAgent:           "this server revoked the agent, or one above it",
		GuardDetailRevokedGrant:           "this server revoked it",
		GuardDetailRevokedList:            "this server's revoked list cannot be used",
	}
	for got, text := range want {
		if got != text {
			t.Errorf("constant is %q, want %q", got, text)
		}
	}
}

// Every guard reason has help, and so does every reason with its details.
func TestEveryGuardReasonHasHelp(t *testing.T) {
	reasons := []string{
		GuardReasonNoCredential, GuardReasonNotReadable, GuardReasonUntrustedIssuer,
		GuardReasonDidNotVerify, GuardReasonMismatch, GuardReasonAlreadyUsed,
		GuardReasonRevoked, GuardReasonSuspended, GuardReasonStatusUnavailable,
		GuardReasonGrantRevoked, GuardReasonGrantSuspended, GuardReasonGrantStatusUnavailable,
		GuardReasonNoSession, GuardReasonLowTrust, GuardReasonIntentNotFresh,
		GuardReasonAuthorityNotFresh,
	}
	for _, r := range reasons {
		h, ok := help.For(r, "")
		if !ok || h == "" {
			t.Errorf("no help for reason %q", r)
		}
	}
	details := []string{
		GuardDetailNotJSON, GuardDetailTooDeep, GuardDetailNotObject, GuardDetailTooLarge,
		GuardDetailNoIssuer, GuardDetailFailed, GuardDetailChainRequired,
		GuardDetailChainUntrusted, GuardDetailScope, GuardDetailStoreUnavailable,
	}
	for _, d := range details {
		for _, r := range []string{GuardReasonNotReadable, GuardReasonDidNotVerify} {
			if h, ok := help.For(r, d); !ok || h == "" {
				t.Errorf("no help for %q (%q)", r, d)
			}
		}
	}
}

func TestGuardDecisionHelp(t *testing.T) {
	g, err := NewGuard(GuardPolicy{
		Issuers: []string{"did:key:z6Mkx"},
		Rules:   func(string, string, string, string) (bool, string, string, string) { return true, "", "", "" },
	}, WithGuardLog(nil))
	if err != nil {
		t.Fatal(err)
	}
	d := g.Check(nil, GuardCall{})
	if d.Allowed {
		t.Fatal("a call with no credential was allowed")
	}
	if d.Reason != GuardReasonNoCredential {
		t.Fatalf("reason changed: %q", d.Reason)
	}
	want, _ := help.For(GuardReasonNoCredential, d.Detail)
	if d.Help != want || d.Help == "" {
		t.Errorf("help %q, want %q", d.Help, want)
	}
	if strings.ContainsAny(d.Help, "\r\n") {
		t.Error("help has a line break")
	}
}
