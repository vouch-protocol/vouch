package robotics

import (
	"crypto/ed25519"
	"time"
)

func zeroTime() time.Time { return time.Time{} }

// kd trusts pub for the DID the credential names as issuer: the test shape of
// "the caller knows this issuer's key".
func kd(cred map[string]any, pub ed25519.PublicKey) Keys {
	return KeyFor(IssuerID(cred["issuer"]), pub)
}

// noTime is the zero time: "use the host clock".
var noTime = zeroTime()

// quorumNow is the verifier time the shared vector's short-lived approvals are
// valid at.
func quorumNow(t interface{ Fatalf(string, ...any) }, v map[string]any) time.Time {
	tm, ok := TimeOf(v["quorum_now"])
	if !ok {
		t.Fatalf("vector has no quorum_now")
	}
	return tm
}
