package robotics

import (
	"math"
	"reflect"
	"testing"
	"time"
)

// With no Now, the verifier checks the window against the host clock, so the
// shared vector's long-expired lease is refused.
func TestExpiredVectorLeaseRefusedWithoutAClock(t *testing.T) {
	v := loadVector(t)
	pub := ed25519FromJWK(t, v["robot_public_key_jwk"].(map[string]any))
	lease := v["delegation_lease_expired_credential"].(map[string]any)
	if ok, _ := VerifyDelegationLease(lease, kd(lease, pub), VerifyLeaseOptions{ExpectedRobot: "did:web:robot.example.com"}); ok {
		t.Fatal("expired lease accepted with no clock")
	}
	inside := time.Date(2026, 1, 1, 0, 30, 0, 0, time.UTC)
	if ok, _ := VerifyDelegationLease(lease, kd(lease, pub), VerifyLeaseOptions{ExpectedRobot: "did:web:robot.example.com", Now: inside}); !ok {
		t.Fatal("lease refused inside its window")
	}
}

// One malformed approval from a listed approver is skipped; the good ones still
// authorize (shared vector).
func TestMalformedApprovalsAreSkipped(t *testing.T) {
	v := loadVector(t)
	raw := v["quorum_approvals_with_malformed"].([]any)
	approvals := make([]map[string]any, len(raw))
	for i, a := range raw {
		approvals[i] = a.(map[string]any)
	}
	ok, who, err := VerifyActionAuthorization(approvals, VerifyAuthorizationOptions{
		ActionID:     v["quorum_action_id"].(string),
		RobotDID:     "did:web:robot.example.com",
		ApproverKeys: v["quorum_approver_keys"].(map[string]any),
		Threshold:    2,
		Now:          quorumNow(t, v),
	})
	if err != nil {
		t.Fatal(err)
	}
	expected := v["expected_quorum_with_malformed"].(map[string]any)
	if ok != expected["authorized"].(bool) {
		t.Fatalf("authorized = %v", ok)
	}
	want := []string{}
	for _, a := range expected["approvers"].([]any) {
		want = append(want, a.(string))
	}
	if !reflect.DeepEqual(who, want) {
		t.Fatalf("approvers = %v, want %v", who, want)
	}
}

// A validity bound that is present must be a string that parses.
func TestNonStringOrUnparseableWindowBoundsAreInvalid(t *testing.T) {
	moment := time.Date(2026, 1, 1, 0, 30, 0, 0, time.UTC)
	cases := []struct {
		key string
		val any
	}{
		{"validFrom", float64(5)},
		{"validFrom", nil},
		{"validUntil", []any{"2099-01-01T00:00:00Z"}},
		{"validUntil", float64(4102444800)},
		{"validUntil", ""},
		{"validUntil", "not-a-date"},
		{"validUntil", "2026-01-01T24:00:00Z"},
	}
	for _, c := range cases {
		cred := map[string]any{"validFrom": "2026-01-01T00:00:00Z", "validUntil": "2026-01-01T01:00:00Z"}
		cred[c.key] = c.val
		for _, w := range []Window{WindowRequired, WindowFromRequired, WindowIfPresent} {
			if WindowReason(cred, w, moment, 0) == "" {
				t.Errorf("window mode %d accepted %s=%v", w, c.key, c.val)
			}
		}
	}
}

// A malformed scope field the action is checked against is a violation.
func TestMalformedScopeFieldsAreViolations(t *testing.T) {
	force := 5000.0
	for _, cap := range []any{"100", nil, true, []any{100.0}, math.NaN()} {
		r := CheckPhysicalAction(map[string]any{"maxForceN": cap}, PhysicalAction{ForceN: &force})
		if r.OK {
			t.Errorf("maxForceN=%v allowed 5000 N", cap)
		}
	}
	speed := 9.0
	r := CheckPhysicalAction(
		map[string]any{"maxSpeedMps": 1.0, "maxSpeedNearHumansMps": nil},
		PhysicalAction{SpeedMps: &speed, NearHumans: true},
	)
	if r.OK {
		t.Error("null near-humans cap allowed 9 m/s")
	}
	for _, zones := range []any{"A", map[string]any{"A": true}, 7.0} {
		r := CheckPhysicalAction(map[string]any{"allowedZones": zones}, PhysicalAction{Zone: "A"})
		if r.OK {
			t.Errorf("allowedZones=%v allowed zone A", zones)
		}
	}
	for _, ws := range []any{
		"08:00-18:00",
		map[string]any{"start": "08:00", "end": "18:00"},
		[]any{"08:00"},
		[]any{map[string]any{"start": 800.0, "end": "18:00"}},
	} {
		r := CheckPhysicalAction(map[string]any{"shiftWindows": ws}, PhysicalAction{TimeHm: "23:00"})
		if r.OK {
			t.Errorf("shiftWindows=%v allowed 23:00", ws)
		}
	}
	nan := math.NaN()
	if CheckPhysicalAction(map[string]any{"maxForceN": 10.0}, PhysicalAction{ForceN: &nan}).OK {
		t.Error("NaN force passed a cap")
	}
}

func TestMalformedChildFieldsNeverAttenuate(t *testing.T) {
	parent := map[string]any{
		"maxForceN":    80.0,
		"allowedZones": []any{"A", "B"},
		"shiftWindows": []any{map[string]any{"start": "08:00", "end": "18:00"}},
	}
	good := func() map[string]any {
		return map[string]any{
			"maxForceN":    50.0,
			"allowedZones": []any{"A"},
			"shiftWindows": []any{map[string]any{"start": "09:00", "end": "17:00"}},
		}
	}
	if !Attenuates(parent, good()) {
		t.Fatal("well-formed child should attenuate")
	}
	cases := []struct {
		key string
		val any
	}{
		{"shiftWindows", "00:00-23:59"},
		{"shiftWindows", map[string]any{"start": "00:00"}},
		{"shiftWindows", []any{map[string]any{"start": 0.0, "end": "23:59"}}},
		{"maxForceN", "50"},
		{"maxForceN", nil},
		{"allowedZones", "A"},
		{"allowedZones", []any{"A", 7.0}},
		{"maxSpeedMps", "unlimited"},
	}
	for _, c := range cases {
		child := good()
		child[c.key] = c.val
		if Attenuates(parent, child) {
			t.Errorf("child %s=%v attenuated", c.key, c.val)
		}
	}
	if Attenuates(map[string]any{"maxForceN": "80"}, good()) {
		t.Error("malformed parent cap was skipped")
	}
}

func TestNaNWearLevelIsRefused(t *testing.T) {
	if _, err := AttenuateForWear(map[string]any{"maxForceN": 80.0}, math.NaN()); err == nil {
		t.Fatal("NaN wear level accepted")
	}
}
