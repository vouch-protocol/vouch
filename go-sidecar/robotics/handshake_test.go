package robotics

import (
	"encoding/json"
	"testing"
	"time"
)

const (
	didA = "did:web:robot-a.example.com"
	didB = "did:web:robot-b.example.com"
)

// TestHandshakeFullFlow runs HELLO -> ACCEPT -> CONFIRM end to end and checks the
// session scope is the intersection of the two offers.
func TestHandshakeFullFlow(t *testing.T) {
	a := newRobot(t, didA)
	b := newRobot(t, didB)
	policyB := NewTrustPolicy([]string{"robot-a.example.com"}, false)

	hello, err := BuildHello(a, BuildHelloOptions{ProposedScope: []string{"lift", "carry", "scan"}, PeerDID: didB})
	if err != nil {
		t.Fatal(err)
	}
	nonce, _ := hello["nonce"].(string)
	if nonce == "" {
		t.Fatal("hello has no nonce")
	}

	accept, err := BuildAccept(b, BuildAcceptOptions{
		Hello: hello, HelloKeys: KeyFor(didA, a.PublicKeyEd25519()), Policy: policyB,
		OfferedScope: []string{"carry", "scan", "weld"},
	})
	if err != nil {
		t.Fatalf("accept failed: %v", err)
	}

	ok, session := VerifyAccept(accept, KeyFor(didB, b.PublicKeyEd25519()), VerifyAcceptOptions{Hello: hello, ExpectedNonce: nonce})
	if !ok {
		t.Fatal("A failed to verify B's ACCEPT")
	}
	// Intersection of {lift,carry,scan} and {carry,scan,weld}, sorted.
	want := []string{"carry", "scan"}
	if len(session.Scope) != len(want) || session.Scope[0] != want[0] || session.Scope[1] != want[1] {
		t.Fatalf("bounded scope = %v, want %v", session.Scope, want)
	}
	if session.Initiator != didA || session.Responder != didB {
		t.Fatalf("session parties wrong: %s / %s", session.Initiator, session.Responder)
	}

	confirm, err := BuildConfirm(a, *session)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyConfirm(confirm, KeyFor(didA, a.PublicKeyEd25519()), accept, noTime) {
		t.Fatal("B failed to verify A's CONFIRM")
	}
}

func TestUntrustedPeerRejected(t *testing.T) {
	a := newRobot(t, didA)
	b := newRobot(t, didB)
	policyB := NewTrustPolicy([]string{"someone-else.example.com"}, false)

	hello, err := BuildHello(a, BuildHelloOptions{ProposedScope: []string{"lift"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := BuildAccept(b, BuildAcceptOptions{
		Hello: hello, HelloKeys: KeyFor(didA, a.PublicKeyEd25519()), Policy: policyB, OfferedScope: []string{"lift"},
	}); err == nil {
		t.Fatal("expected an untrusted initiator to be rejected")
	} else if _, isHS := err.(*HandshakeError); !isHS {
		t.Fatalf("expected HandshakeError, got %T", err)
	}
}

func TestAcceptUnknownPolicy(t *testing.T) {
	a := newRobot(t, didA)
	b := newRobot(t, didB)
	open := NewTrustPolicy(nil, true)

	hello, _ := BuildHello(a, BuildHelloOptions{ProposedScope: []string{"lift"}})
	if _, err := BuildAccept(b, BuildAcceptOptions{
		Hello: hello, HelloKeys: KeyFor(didA, a.PublicKeyEd25519()), Policy: open, OfferedScope: []string{"lift"},
	}); err != nil {
		t.Fatalf("an open policy should accept any peer: %v", err)
	}
}

func TestTamperedHelloRejected(t *testing.T) {
	a := newRobot(t, didA)
	b := newRobot(t, didB)
	policyB := NewTrustPolicy([]string{"robot-a.example.com"}, false)

	hello, _ := BuildHello(a, BuildHelloOptions{ProposedScope: []string{"lift"}})
	// Broaden the scope after signing; the signature no longer covers it.
	hello["proposedScope"] = []any{"lift", "weld", "drive"}
	if _, err := BuildAccept(b, BuildAcceptOptions{
		Hello: hello, HelloKeys: KeyFor(didA, a.PublicKeyEd25519()), Policy: policyB, OfferedScope: []string{"lift", "weld"},
	}); err == nil {
		t.Fatal("expected a tampered HELLO to fail signature verification")
	}
}

func TestVerifyAcceptNonceMismatch(t *testing.T) {
	a := newRobot(t, didA)
	b := newRobot(t, didB)
	policyB := NewTrustPolicy([]string{"robot-a.example.com"}, false)

	hello, _ := BuildHello(a, BuildHelloOptions{ProposedScope: []string{"lift"}})
	accept, err := BuildAccept(b, BuildAcceptOptions{
		Hello: hello, HelloKeys: KeyFor(didA, a.PublicKeyEd25519()), Policy: policyB, OfferedScope: []string{"lift"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := VerifyAccept(accept, KeyFor(didB, b.PublicKeyEd25519()), VerifyAcceptOptions{Hello: hello, ExpectedNonce: "deadbeef", Policy: NewTrustPolicy(nil, true)}); ok {
		t.Fatal("expected a nonce mismatch to fail")
	}
}

func TestVerifyConfirmWrongSession(t *testing.T) {
	a := newRobot(t, didA)
	b := newRobot(t, didB)
	hello, _ := BuildHello(a, BuildHelloOptions{ProposedScope: []string{"lift"}, PeerDID: didB})
	accept, err := BuildAccept(b, BuildAcceptOptions{
		Hello: hello, HelloKeys: KeyFor(didA, a.PublicKeyEd25519()), Policy: NewTrustPolicy(nil, true), OfferedScope: []string{"lift"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(BoundedSession) BoundedSession{
		func(s BoundedSession) BoundedSession { s.SessionID = "urn:uuid:other"; return s },
		func(s BoundedSession) BoundedSession { s.Nonce = "n2"; return s },
		func(s BoundedSession) BoundedSession { s.Scope = []string{"lift", "weld"}; return s },
	} {
		session := mutate(BoundedSession{
			SessionID: accept["sessionId"].(string), Responder: didB, Nonce: accept["nonce"].(string),
			Scope: []string{"lift"}, ValidUntil: accept["validUntil"].(string),
		})
		confirm, err := BuildConfirm(a, session)
		if err != nil {
			t.Fatal(err)
		}
		if VerifyConfirm(confirm, KeyFor(didA, a.PublicKeyEd25519()), accept, noTime) {
			t.Fatalf("a CONFIRM that does not match the ACCEPT verified: %+v", session)
		}
	}
}

func TestDidWebDomain(t *testing.T) {
	cases := map[string]string{
		"did:web:example.com":             "example.com",
		"did:web:robot.example.com:agent": "robot.example.com:agent",
		"did:web:robot.example.com:":      "",
		"did:key:z6Mk":                    "",
	}
	for in, want := range cases {
		got, ok := didWebDomain(in)
		if want == "" {
			if ok {
				t.Fatalf("%s: expected no domain, got %s", in, got)
			}
			continue
		}
		if !ok || got != want {
			t.Fatalf("%s: got %q (ok=%v), want %q", in, got, ok, want)
		}
	}
}

// TestHandshakeAfterJSONRoundTrip exercises the cross-language path: A's HELLO is
// serialized and decoded (as it would arrive over the wire from a Python or
// TypeScript robot) before B accepts it. The scope, decoded as []any, must still
// intersect correctly and the signature must still verify.
func TestHandshakeAfterJSONRoundTrip(t *testing.T) {
	a := newRobot(t, didA)
	b := newRobot(t, didB)
	policyB := NewTrustPolicy([]string{"robot-a.example.com"}, false)

	hello, err := BuildHello(a, BuildHelloOptions{ProposedScope: []string{"lift", "carry"}, PeerDID: didB})
	if err != nil {
		t.Fatal(err)
	}
	blob, err := json.Marshal(hello)
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]any
	if err := json.Unmarshal(blob, &wire); err != nil {
		t.Fatal(err)
	}

	accept, err := BuildAccept(b, BuildAcceptOptions{
		Hello: wire, HelloKeys: KeyFor(didA, a.PublicKeyEd25519()), Policy: policyB, OfferedScope: []string{"carry", "weld"},
	})
	if err != nil {
		t.Fatalf("accept of a JSON-decoded HELLO failed: %v", err)
	}
	nonce, _ := wire["nonce"].(string)
	ok, session := VerifyAccept(accept, KeyFor(didB, b.PublicKeyEd25519()), VerifyAcceptOptions{Hello: hello, ExpectedNonce: nonce})
	if !ok {
		t.Fatal("verify of accept failed")
	}
	if len(session.Scope) != 1 || session.Scope[0] != "carry" {
		t.Fatalf("bounded scope = %v, want [carry]", session.Scope)
	}
}

// A message proof must be bound to the DID in its from field: a HELLO that
// claims another sender is refused even when the key verifies the signature.
func TestHandshakeBindsMessagesToFrom(t *testing.T) {
	a := newRobot(t, didA)
	b := newRobot(t, didB)
	open := NewTrustPolicy(nil, true)
	hello, _ := BuildHello(a, BuildHelloOptions{ProposedScope: []string{"lift"}, PeerDID: didB})
	forged := map[string]any{}
	for k, v := range hello {
		forged[k] = v
	}
	forged["from"] = "did:web:someone-else.example.com"
	if _, err := BuildAccept(b, BuildAcceptOptions{
		Hello: forged, HelloKeys: AnyDID(a.PublicKeyEd25519()), Policy: open, OfferedScope: []string{"lift"},
	}); err == nil {
		t.Fatal("a HELLO whose proof is not by its from DID was accepted")
	}
	// A HELLO addressed to another node is refused.
	other, _ := BuildHello(a, BuildHelloOptions{ProposedScope: []string{"lift"}, PeerDID: "did:web:c.example.com"})
	if _, err := BuildAccept(b, BuildAcceptOptions{
		Hello: other, HelloKeys: KeyFor(didA, a.PublicKeyEd25519()), Policy: open, OfferedScope: []string{"lift"},
	}); err == nil {
		t.Fatal("a HELLO addressed to another node was accepted")
	}
	// A stale HELLO is refused.
	if _, err := BuildAccept(b, BuildAcceptOptions{
		Hello: hello, HelloKeys: KeyFor(didA, a.PublicKeyEd25519()), Policy: open, OfferedScope: []string{"lift"},
		Now: HostNow().Add(time.Hour),
	}); err == nil {
		t.Fatal("a stale HELLO was accepted")
	}
	// An ACCEPT is checked against the HELLO A sent: a different HELLO fails.
	accept, err := BuildAccept(b, BuildAcceptOptions{
		Hello: hello, HelloKeys: KeyFor(didA, a.PublicKeyEd25519()), Policy: open, OfferedScope: []string{"lift"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := VerifyAccept(accept, KeyFor(didB, b.PublicKeyEd25519()), VerifyAcceptOptions{Hello: other}); ok {
		t.Fatal("an ACCEPT verified against a HELLO it does not answer")
	}
	if ok, _ := VerifyAccept(accept, KeyFor(didB, b.PublicKeyEd25519()), VerifyAcceptOptions{}); ok {
		t.Fatal("an ACCEPT verified with no HELLO")
	}
	// An expired session cannot be confirmed.
	_, session := VerifyAccept(accept, KeyFor(didB, b.PublicKeyEd25519()), VerifyAcceptOptions{Hello: hello})
	if session == nil {
		t.Fatal("the honest ACCEPT did not verify")
	}
	session.ValidUntil = "2020-01-01T00:00:00Z"
	if _, err := BuildConfirm(a, *session); err == nil {
		t.Fatal("an expired session was confirmed")
	}
}
