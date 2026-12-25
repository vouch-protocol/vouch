// Robot limits are read strictly, everywhere they enter. Mirrors
// tests/test_robot_limits_strict.py.
package robotics

import (
	"encoding/json"
	"testing"
	"time"
)

func TestAnUnsaidPersonNearGetsTheNearHumanCap(t *testing.T) {
	scope := map[string]any{"maxSpeedNearHumansMps": 0.1}
	r := CheckPhysicalAction(scope, PhysicalAction{SpeedMps: f64(3.0)})
	if r.OK || len(r.Reasons) != 1 || r.Reasons[0] != "near_humans speed_exceeded: 3 m/s > 0.1 m/s" {
		t.Fatalf("an unsaid person near must get the near-human cap, got %+v", r)
	}
	if !CheckPhysicalAction(scope, PhysicalAction{SpeedMps: f64(3.0), NoHumansNear: true}).OK {
		t.Fatal("saying no person is near must get the plain cap")
	}
	if CheckPhysicalAction(scope, PhysicalAction{SpeedMps: f64(3.0), NearHumans: true}).OK {
		t.Fatal("saying a person is near must get the near-human cap")
	}
	if CheckPhysicalAction(scope, PhysicalAction{SpeedMps: f64(3.0), NearHumans: true, NoHumansNear: true}).OK {
		t.Fatal("saying both must be checked as near")
	}
}

func TestTheCollectorCountsAnUnsaidSampleAsNear(t *testing.T) {
	c := NewMotionCollector(map[string]any{"maxSpeedNearHumansMps": 0.1})
	if err := c.Record(MotionRecord{SpeedMps: f64(3.0)}); err != nil {
		t.Fatal(err)
	}
	if err := c.Record(MotionRecord{SpeedMps: f64(3.0), NoHumansNear: true}); err != nil {
		t.Fatal(err)
	}
	d := c.Digest()
	if n, _ := FiniteNumber(d["breachCount"]); n != 1 {
		t.Fatalf("want one breach, got %v", d)
	}
	if d["withinEnvelope"] != false {
		t.Fatalf("an unsaid sample over the near-human cap is a breach, got %v", d)
	}
}

func TestADigestSaysCheckedOnlyForAReadableScope(t *testing.T) {
	for _, scope := range []map[string]any{{"maxForceNN": 1.0}, {}, {"maxForceN": "20"}} {
		if d := NewMotionCollector(scope).Digest(); d["scopeChecked"] != false {
			t.Fatalf("scope %v must not count as checked, got %v", scope, d)
		}
	}
	if d := NewMotionCollector(map[string]any{"maxForceN": 20.0}).Digest(); d["scopeChecked"] != true {
		t.Fatalf("a readable scope is checked, got %v", d)
	}
}

func TestAScopeCredentialVerifiesThroughOneCoreCall(t *testing.T) {
	a := didKeySigner(t, 0x65)
	other := didKeySigner(t, 0x66)
	cred, err := BuildPhysicalScopeCredential(a, BuildPhysicalScopeOptions{SubjectDID: "did:web:robot.example.com", MaxForceN: f64(20), ValidSeconds: 600})
	if err != nil {
		t.Fatal(err)
	}
	keys := KeyFor(a.DID(), a.PublicKeyEd25519())
	ok, scope := VerifyPhysicalScopeCredential(cred, keys, "did:web:robot.example.com", time.Time{})
	if !ok || scope["maxForceN"] == nil {
		t.Fatalf("a good credential must verify, got %v %v", ok, scope)
	}
	if ok, _ := VerifyPhysicalScopeCredential(cred, KeyFor(a.DID(), other.PublicKeyEd25519()), "", time.Time{}); ok {
		t.Fatal("a wrong key verified")
	}
	if ok, _ := VerifyPhysicalScopeCredential(cred, keys, "did:web:other.example.com", time.Time{}); ok {
		t.Fatal("another robot verified")
	}
	bad := deepCopyMap(t, cred)
	bad["credentialSubject"].(map[string]any)["physicalScope"].(map[string]any)["maxForceN"] = 1000.0
	if ok, _ := VerifyPhysicalScopeCredential(bad, keys, "", time.Time{}); ok {
		t.Fatal("a tampered scope verified")
	}
}

func TestAGeoscopedSubGrantIsCheckedAgainstItsSignedParent(t *testing.T) {
	m := didKeySigner(t, 0x67)
	keys := KeyFor(m.DID(), m.PublicKeyEd25519())
	outer := map[string]any{"type": "sphere", "centerM": []any{0.0, 0.0, 0.0}, "radiusM": 50.0}
	inner := map[string]any{"type": "sphere", "centerM": []any{0.0, 0.0, 0.0}, "radiusM": 10.0}
	grant := func(id, parentID string, seconds int) map[string]any {
		region, scope := inner, map[string]any{"maxForceN": 5.0}
		if id == "p" {
			region, scope = outer, map[string]any{"maxForceN": 10.0}
		}
		g, err := BuildGeoscopedGrant(m, BuildGeoscopedGrantOptions{HolderDID: "did:web:rover", GrantID: id, Region: region, PhysicalScope: scope, ParentGrantID: parentID, ValidSeconds: seconds})
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	parent := grant("p", "", 600)
	if VerifyGeoscopedSubGrant(grant("a", "p", 600), keys, parent, time.Time{}) == nil {
		t.Fatal("a good sub-grant was refused")
	}
	for name, child := range map[string]map[string]any{
		"outlives its parent": grant("b", "p", 30*24*3600),
		"names another":       grant("c", "OTHER", 600),
		"names no parent":     grant("d", "", 600),
	} {
		if VerifyGeoscopedSubGrant(child, keys, parent, time.Time{}) != nil {
			t.Fatalf("a sub-grant that %s verified", name)
		}
	}
	if VerifyGeoscopedSubGrant(grant("e", "p", 600), keys, parent["credentialSubject"].(map[string]any), time.Time{}) != nil {
		t.Fatal("a bare parent subject was taken as the parent grant")
	}
}

func TestGrantAttenuationNeedsTwoRealGrants(t *testing.T) {
	door := func() map[string]any { return map[string]any{"resource": "door-7", "operations": []any{"open"}} }
	if AttenuatesGrant(map[string]any{}, map[string]any{}) {
		t.Fatal("two objects with no subject attenuate")
	}
	parent := door()
	parent["zone"] = "bay-A"
	if AttenuatesGrant(parent, door()) {
		t.Fatal("two bare subjects attenuate")
	}
	if !AttenuatesGrant(map[string]any{"credentialSubject": door()}, map[string]any{"credentialSubject": door()}) {
		t.Fatal("a real grant must attenuate itself")
	}
}

func deepCopyMap(t *testing.T, m map[string]any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}
