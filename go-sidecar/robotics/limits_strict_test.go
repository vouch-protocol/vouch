// Robot limits are read strictly, everywhere they enter. Mirrors
// tests/test_robot_limits_strict.py.
package robotics

import (
	"crypto/ed25519"
	"encoding/json"
	"math"
	"reflect"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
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
	if VerifyGeoscopedSubGrant(grant("a", "p", 600), parent, keys, Keys{}, time.Time{}) == nil {
		t.Fatal("a good sub-grant was refused")
	}
	for name, child := range map[string]map[string]any{
		"outlives its parent": grant("b", "p", 30*24*3600),
		"names another":       grant("c", "OTHER", 600),
		"names no parent":     grant("d", "", 600),
	} {
		if VerifyGeoscopedSubGrant(child, parent, keys, Keys{}, time.Time{}) != nil {
			t.Fatalf("a sub-grant that %s verified", name)
		}
	}
	if VerifyGeoscopedSubGrant(grant("e", "p", 600), parent["credentialSubject"].(map[string]any), keys, Keys{}, time.Time{}) != nil {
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

func TestOnlyTheParentHolderOrIssuerCanSignASubGrant(t *testing.T) {
	auth := didKeySigner(t, 0x68)
	holder := didKeySigner(t, 0x69)
	mallory := didKeySigner(t, 0x6a)
	keys := KeyMap(map[string]ed25519.PublicKey{
		auth.DID(): auth.PublicKeyEd25519(), holder.DID(): holder.PublicKeyEd25519(), mallory.DID(): mallory.PublicKeyEd25519(),
	})
	outer := map[string]any{"type": "sphere", "centerM": []any{0.0, 0.0, 0.0}, "radiusM": 50.0}
	inner := map[string]any{"type": "sphere", "centerM": []any{0.0, 0.0, 0.0}, "radiusM": 10.0}
	parent, err := BuildGeoscopedGrant(auth, BuildGeoscopedGrantOptions{HolderDID: holder.DID(), GrantID: "g1", Region: outer, PhysicalScope: map[string]any{"maxForceN": 10.0}, ValidSeconds: 600})
	if err != nil {
		t.Fatal(err)
	}
	// Only the authority may issue a root grant. The holder is a did:key, so
	// its key needs no entry of its own.
	roots := KeyFor(auth.DID(), auth.PublicKeyEd25519())
	sub := func(s *signer.Signer, holderDID string) map[string]any {
		g, err := BuildGeoscopedGrant(s, BuildGeoscopedGrantOptions{HolderDID: holderDID, GrantID: "g2", Region: inner, PhysicalScope: map[string]any{"maxForceN": 5.0}, ParentGrantID: "g1", ValidSeconds: 300})
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	if got := VerifyGeoscopedSubGrant(sub(holder, "did:web:helper"), parent, roots, Keys{}, time.Time{}); got == nil || got["id"] != "did:web:helper" {
		t.Fatalf("the holder's sub-grant was refused: %v", got)
	}
	if VerifyGeoscopedSubGrant(sub(auth, holder.DID()), parent, roots, Keys{}, time.Time{}) == nil {
		t.Fatal("the parent issuer's sub-grant was refused")
	}
	forged := sub(mallory, mallory.DID())
	if VerifyGeoscopedSubGrant(forged, parent, roots, Keys{}, time.Time{}) != nil {
		t.Fatal("a third key in the key map made a sub-grant")
	}
	if VerifyGeoscopedGrant(forged, keys, nil, time.Time{}) == nil {
		t.Fatal("the forged grant's own signature should still verify")
	}
	if VerifyGeoscopedSubGrant(sub(mallory, holder.DID()), parent, roots, Keys{}, time.Time{}) != nil {
		t.Fatal("a third key made a sub-grant for the holder")
	}
}

func TestAReissueComparesValuesAsJSONValues(t *testing.T) {
	base := func(sub map[string]any) map[string]any {
		return map[string]any{"type": []any{"VerifiableCredential", "X"}, "issuer": "did:web:a", "credentialSubject": sub}
	}
	original := base(map[string]any{"id": "did:web:r", "tier": 1.0, "ops": []any{"a", "b"}})
	if !PreservesOrNarrows(original, base(map[string]any{"id": "did:web:r", "tier": 1.0, "ops": []any{"a"}}), "") {
		t.Fatal("a narrower list was refused")
	}
	if PreservesOrNarrows(original, base(map[string]any{"id": "did:web:r", "tier": true, "ops": []any{"a"}}), "") {
		t.Fatal("true stood in for 1")
	}
}

func TestTheCollectorDigestIsTheCoreDigest(t *testing.T) {
	samples := []MotionRecord{
		{ForceN: f64(5), SpeedMps: f64(0.2), NearHumans: true, Zone: "a"},
		{ForceN: f64(30), SpeedMps: f64(0.5), Zone: "b"},
		{SpeedMps: f64(0.8), NoHumansNear: true, Zone: "a", TimeHm: "10:00"},
		{},
	}
	for _, scope := range []map[string]any{
		nil,
		{"maxForceN": 20.0, "maxSpeedMps": 1.0, "maxSpeedNearHumansMps": 0.25, "allowedZones": []any{"a"}},
		{"maxForceNN": 20.0},
		{},
	} {
		c := NewMotionCollector(scope)
		var sent []any
		for _, r := range samples {
			if err := c.Record(r); err != nil {
				t.Fatal(err)
			}
			s, _ := actionJSON(PhysicalAction{
				ForceN: r.ForceN, SpeedMps: r.SpeedMps, NearHumans: r.NearHumans,
				Zone: r.Zone, TimeHm: r.TimeHm, NoHumansNear: r.NoHumansNear,
			})
			sent = append(sent, s)
		}
		want, err := rcallObject("motion_digest", map[string]any{"params": map[string]any{"scope": jsonOrEmpty(scope), "samples": sent}})
		if err != nil {
			t.Fatal(err)
		}
		if got := jsonRoundTrip(t, c.Digest()); !reflect.DeepEqual(got, jsonRoundTrip(t, want)) {
			t.Fatalf("scope %v: got %v, want %v", scope, got, want)
		}
	}
}

func TestALongIntervalStillGivesADigest(t *testing.T) {
	c := NewMotionCollector(map[string]any{"maxForceN": 20.0, "maxSpeedMps": 1.0, "allowedZones": []any{"a"}})
	for i := 0; i < 30000; i++ {
		if err := c.Record(MotionRecord{ForceN: f64(5), SpeedMps: f64(0.5), NoHumansNear: true, Zone: "a"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.Record(MotionRecord{ForceN: f64(50), SpeedMps: f64(0.5), NoHumansNear: true, Zone: "b"}); err != nil {
		t.Fatal(err)
	}
	d := c.Digest()
	if d == nil || d["samples"] != 30001 || d["breachCount"] != 1 || d["zoneBreaches"] != 1 || d["scopeChecked"] != true || d["maxForceN"] != 50.0 {
		t.Fatalf("a long interval gave %v", d)
	}
}

func TestAScopeWithNoJSONFormIsNotChecked(t *testing.T) {
	c := NewMotionCollector(map[string]any{"maxForceN": math.NaN()})
	if err := c.Record(MotionRecord{ForceN: f64(1)}); err != nil {
		t.Fatal(err)
	}
	d := c.Digest()
	if d["scopeChecked"] != false || d["breachCount"] != 1 {
		t.Fatalf("a scope with no JSON form gave %v", d)
	}
}
