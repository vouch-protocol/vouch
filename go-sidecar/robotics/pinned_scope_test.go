package robotics

import (
	"strings"
	"testing"
)

// A scope credential is someone else's authority over a robot, so naming its
// issuer is not enough: the caller must give the issuer's key. Every SDK
// refuses this. Go has PinnedDID, so it also says what to pass instead.
func TestSignedScopeUnderPinnedDIDAloneSaysWhatToPass(t *testing.T) {
	maker := didKeySigner(t, 0x66)
	cred := snBuildScope(t, maker, 50)
	act := PhysicalAction{ForceN: fptr(1), SpeedMps: fptr(0.1), Zone: "cell-1", TimeHm: "07:30"}

	got := CheckSignedPhysicalAction(cred, act, PinnedDID(maker.DID()), "", snNow)
	if got.OK || len(got.Reasons) != 2 || got.Reasons[0] != ReasonScopeNotVerified {
		t.Fatalf("want a refusal with its reason, got %+v", got)
	}
	if !strings.Contains(got.Reasons[1], "BareKey") || !strings.Contains(got.Reasons[1], "KeyFor") {
		t.Fatalf("the refusal does not say what to pass: %q", got.Reasons[1])
	}
	for label, keys := range map[string]Keys{
		"bare key": BareKey(maker.PublicKeyEd25519()),
		"key for":  KeyFor(maker.DID(), maker.PublicKeyEd25519()),
	} {
		if r := CheckSignedPhysicalAction(cred, act, keys, "", snNow); !r.OK {
			t.Fatalf("%s: %+v", label, r)
		}
	}
}
