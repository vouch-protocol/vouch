package signer

import (
	"testing"
	"time"
)

// futureChain builds a recognition and identity that become valid a few
// seconds from now: only a clock skew allowance accepts them today.
func futureChain(t *testing.T) (root *Signer, rec, ident map[string]any) {
	t.Helper()
	root, issuer, agent := fixedSigner(t, 0x61), fixedSigner(t, 0x62), fixedSigner(t, 0x63)
	from := time.Now().UTC().Add(10 * time.Second)
	rec, err := BuildRecognizedIssuer(root, RecognizedIssuerOptions{IssuerDID: issuer.DID(), ValidFrom: from})
	if err != nil {
		t.Fatal(err)
	}
	ident, err = BuildAgentIdentityCredential(issuer, BuildAgentIdentityCredentialOptions{SubjectDID: agent.DID(), Attributes: map[string]any{"owner": "Acme"}, ValidFrom: from})
	if err != nil {
		t.Fatal(err)
	}
	return root, rec, ident
}

// A ClockSkewSeconds of 0 means exactly zero, never "the default": a chain
// valid ten seconds from now passes the default 30 s allowance and fails at 0.
func TestIdentityChainZeroSkewMeansZero(t *testing.T) {
	root, rec, ident := futureChain(t)
	opts := VerifyIdentityChainOptions{
		IdentityCredential:         ident,
		RecognizedIssuerCredential: rec,
		TrustedRoot:                root.DID(),
		RequiredAction:             ActionIssueAgentIdentity,
	}
	if res := VerifyIdentityChain(opts); !res.Ok {
		t.Fatalf("default skew (nil = 30 s) should accept, got %s", res.Reason)
	}
	opts.ClockSkewSeconds = ClockSkew(DefaultIdentityChainClockSkew)
	if res := VerifyIdentityChain(opts); !res.Ok {
		t.Fatalf("an explicit 30 s should accept, got %s", res.Reason)
	}
	opts.ClockSkewSeconds = ClockSkew(0)
	if res := VerifyIdentityChain(opts); res.Ok {
		t.Fatal("a skew of exactly zero should refuse a chain that is not valid yet")
	}
}

// An empty required action is refused, as in Python; it never falls back to
// issue_agent_identity.
func TestIdentityChainEmptyActionFails(t *testing.T) {
	vec := loadRootOfTrustVector(t)
	res := VerifyIdentityChain(VerifyIdentityChainOptions{
		IdentityCredential:         vec.AgentIdentity,
		RecognizedIssuerCredential: vec.RecognizedIssuer,
		RootCredential:             vec.RootOfTrust,
		TrustedRoot:                vec.TrustedRoot,
	})
	if res.Ok || res.Reason != "issuer_not_recognized_for_action" {
		t.Fatalf("empty action: got ok=%v reason=%q", res.Ok, res.Reason)
	}
}
