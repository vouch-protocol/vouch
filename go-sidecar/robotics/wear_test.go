package robotics

import (
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

var (
	wearT0 = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	wearT1 = time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
)

var wearScope = map[string]any{
	"maxForceN":             80.0,
	"maxSpeedMps":           1.5,
	"maxSpeedNearHumansMps": 0.25,
	"allowedZones":          []any{"cell-3"},
	"shiftWindows":          []any{map[string]any{"start": "08:00", "end": "18:00"}},
}

func newWearAttestation(t *testing.T, robot *signer.Signer, level float64, prev string) map[string]any {
	t.Helper()
	att, err := BuildWearAttestation(robot, BuildWearAttestationOptions{
		RobotDID:   robot.DID(),
		WearLevel:  level,
		Metrics:    map[string]any{"actuatorWear": level, "cycleCount": 120000},
		PrevProof:  prev,
		AttestedAt: wearT0,
		ValidFrom:  wearT0,
	})
	if err != nil {
		t.Fatal(err)
	}
	return att
}

// TestWearInteropVector is the cross-language interop proof: Go verifies the
// robot-signed wear history minted by the Python module and pinned in the shared
// interop vector, and reproduces the wear-narrowed physical scope.
func TestWearInteropVector(t *testing.T) {
	v := loadVector(t)

	rawChain, ok := v["wear_chain"].([]any)
	if !ok || len(rawChain) == 0 {
		t.Fatal("vector is missing wear_chain")
	}
	chain := make([]map[string]any, len(rawChain))
	for i, c := range rawChain {
		chain[i] = c.(map[string]any)
	}

	pub := ed25519FromJWK(t, v["robot_public_key_jwk"].(map[string]any))
	wearNow, ok := TimeOf(v["wear_now"].(string))
	if !ok {
		t.Fatal("vector has a bad wear_now")
	}
	chainOK, latest := VerifyWearChain(chain, AnyDID(pub), VerifyWearChainOptions{Now: wearNow})
	if !chainOK {
		t.Fatal("expected the Python-minted wear chain to verify in Go")
	}
	if level, _ := scopeNum(latest, "wearLevel"); level != 0.3 {
		t.Fatalf("latest wear level = %v, want 0.3", level)
	}

	inputScope := v["wear_input_scope"].(map[string]any)
	level := v["wear_attenuation_level"].(float64)
	expected := v["expected_attenuated_scope"].(map[string]any)

	narrowed, err := AttenuateForWear(inputScope, level)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range deratedCaps {
		want, _ := scopeNum(expected, key)
		got, ok := scopeNum(narrowed, key)
		if !ok || got != want {
			t.Fatalf("attenuated %s = %v, want %v", key, got, want)
		}
	}
	if !Attenuates(inputScope, narrowed) {
		t.Fatal("expected the reproduced scope to attenuate the input scope")
	}
}

func TestWearAttestationVerifies(t *testing.T) {
	robot := newRobot(t, "did:web:robot-a.example.com")
	att := newWearAttestation(t, robot, 0.2, "")

	ok, subject := VerifyWearAttestation(att, kd(att, robot.PublicKeyEd25519()), time.Time{})
	if !ok {
		t.Fatal("expected the wear attestation to verify")
	}
	if level, _ := scopeNum(subject, "wearLevel"); level != 0.2 {
		t.Fatalf("unexpected wear level: %v", level)
	}
	metrics, _ := subject["metrics"].(map[string]any)
	if cycles, _ := scopeNum(metrics, "cycleCount"); cycles != 120000 {
		t.Fatalf("unexpected cycle count: %v", cycles)
	}
}

func TestWearAttestationWrongKeyRejected(t *testing.T) {
	robot := newRobot(t, "did:web:robot-a.example.com")
	other := newRobot(t, "did:web:robot-b.example.com")
	att := newWearAttestation(t, robot, 0.2, "")

	if ok, _ := VerifyWearAttestation(att, kd(att, other.PublicKeyEd25519()), time.Time{}); ok {
		t.Fatal("expected an attestation checked under the wrong key to be rejected")
	}
}

func TestWearAttestationOutOfRangeRejected(t *testing.T) {
	robot := newRobot(t, "did:web:robot-a.example.com")
	if _, err := BuildWearAttestation(robot, BuildWearAttestationOptions{
		RobotDID:  robot.DID(),
		WearLevel: 1.5,
	}); err == nil {
		t.Fatal("expected an out-of-range wear level to be rejected")
	}
}

func TestWearAttestationTamperedLevelRejected(t *testing.T) {
	robot := newRobot(t, "did:web:robot-a.example.com")
	att := newWearAttestation(t, robot, 0.2, "")

	subject := att["credentialSubject"].(map[string]any)
	subject["wearLevel"] = 0.9

	if ok, _ := VerifyWearAttestation(att, kd(att, robot.PublicKeyEd25519()), time.Time{}); ok {
		t.Fatal("expected a tampered wear level to fail verification")
	}
}

func TestWearChainLinksByProof(t *testing.T) {
	robot := newRobot(t, "did:web:robot-a.example.com")
	a := newWearAttestation(t, robot, 0.1, "")
	proof := a["proof"].(map[string]any)["proofValue"].(string)
	b, err := BuildWearAttestation(robot, BuildWearAttestationOptions{
		RobotDID:   robot.DID(),
		WearLevel:  0.3,
		PrevProof:  proof,
		AttestedAt: wearT1,
		ValidFrom:  wearT1,
	})
	if err != nil {
		t.Fatal(err)
	}

	ok, latest := VerifyWearChain([]map[string]any{a, b}, AnyDID(robot.PublicKeyEd25519()), VerifyWearChainOptions{Now: wearT1})
	if !ok {
		t.Fatal("expected the wear chain to verify")
	}
	if level, _ := scopeNum(latest, "wearLevel"); level != 0.3 {
		t.Fatalf("latest wear level = %v, want 0.3", level)
	}
}

func TestWearChainBrokenLinkRejected(t *testing.T) {
	robot := newRobot(t, "did:web:robot-a.example.com")
	a := newWearAttestation(t, robot, 0.1, "")
	b, err := BuildWearAttestation(robot, BuildWearAttestationOptions{
		RobotDID:   robot.DID(),
		WearLevel:  0.3,
		PrevProof:  "uWRONG",
		AttestedAt: wearT1,
		ValidFrom:  wearT1,
	})
	if err != nil {
		t.Fatal(err)
	}

	if ok, _ := VerifyWearChain([]map[string]any{a, b}, AnyDID(robot.PublicKeyEd25519()), VerifyWearChainOptions{Now: wearT1}); ok {
		t.Fatal("expected a broken chain link to be rejected")
	}
}

func TestAttenuateForWearNarrowsCaps(t *testing.T) {
	narrowed, err := AttenuateForWear(wearScope, 0.25)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := scopeNum(narrowed, "maxForceN"); got != 60.0 {
		t.Fatalf("maxForceN = %v, want 60.0", got)
	}
	if got, _ := scopeNum(narrowed, "maxSpeedMps"); got != 1.125 {
		t.Fatalf("maxSpeedMps = %v, want 1.125", got)
	}
	if got, _ := scopeNum(narrowed, "maxSpeedNearHumansMps"); got != 0.1875 {
		t.Fatalf("maxSpeedNearHumansMps = %v, want 0.1875", got)
	}
	if zones := toStrSlice(narrowed["allowedZones"]); len(zones) != 1 || zones[0] != "cell-3" {
		t.Fatalf("allowedZones = %v, want [cell-3]", zones)
	}
	if !Attenuates(wearScope, narrowed) {
		t.Fatal("expected the narrowed scope to attenuate the original")
	}
}

func TestAttenuateForWearZeroIsIdentityOnCaps(t *testing.T) {
	narrowed, err := AttenuateForWear(wearScope, 0.0)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := scopeNum(narrowed, "maxForceN"); got != 80.0 {
		t.Fatalf("maxForceN = %v, want 80.0", got)
	}
	if !Attenuates(wearScope, narrowed) {
		t.Fatal("expected the zero-wear scope to attenuate the original")
	}
}

func TestAttenuateForWearFullStillAttenuates(t *testing.T) {
	narrowed, err := AttenuateForWear(wearScope, 1.0)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := scopeNum(narrowed, "maxForceN"); got != 0.0 {
		t.Fatalf("maxForceN = %v, want 0.0", got)
	}
	if !Attenuates(wearScope, narrowed) {
		t.Fatal("expected the full-wear scope to attenuate the original")
	}
}

func TestAttenuateForWearOutOfRangeRejected(t *testing.T) {
	if _, err := AttenuateForWear(wearScope, 1.5); err == nil {
		t.Fatal("expected an out-of-range wear level to be rejected")
	}
}

// wearHistory builds three linked readings: a and b at wearT0, c at wearT1
// (carrying challenge when given).
func wearHistory(t *testing.T, robot *signer.Signer, challenge string) (a, b, c map[string]any) {
	t.Helper()
	proofOf := func(m map[string]any) string { return m["proof"].(map[string]any)["proofValue"].(string) }
	build := func(level float64, prev string, at time.Time, ch string) map[string]any {
		cred, err := BuildWearAttestation(robot, BuildWearAttestationOptions{
			RobotDID: robot.DID(), WearLevel: level, PrevProof: prev, AttestedAt: at, ValidFrom: at, Challenge: ch,
		})
		if err != nil {
			t.Fatal(err)
		}
		return cred
	}
	a = build(0.1, "", wearT0, "")
	b = build(0.2, proofOf(a), wearT0, "")
	c = build(0.3, proofOf(b), wearT1, challenge)
	return a, b, c
}

func TestWearChainWholeAtBothEnds(t *testing.T) {
	robot := newRobot(t, "did:web:robot-a.example.com")
	keys := AnyDID(robot.PublicKeyEd25519())
	a, b, c := wearHistory(t, robot, "")
	opts := VerifyWearChainOptions{Now: wearT1}

	if ok, _ := VerifyWearChain([]map[string]any{a, b, c}, keys, opts); !ok {
		t.Fatal("expected the full history to verify")
	}
	// Cut at the start: the first reading is not the start of the history.
	if ok, _ := VerifyWearChain([]map[string]any{b, c}, keys, opts); ok {
		t.Fatal("expected a history missing its start to be refused")
	}
	// A cut-down history is fine when it links to the part already held.
	from := a["proof"].(map[string]any)["proofValue"].(string)
	if ok, _ := VerifyWearChain([]map[string]any{b, c}, keys, VerifyWearChainOptions{Now: wearT1, FromProof: from}); !ok {
		t.Fatal("expected a history linking to FromProof to verify")
	}
	// Cut at the end: the newest reading is too old.
	if ok, _ := VerifyWearChain([]map[string]any{a, b}, keys, opts); ok {
		t.Fatal("expected a history missing its newest readings to be refused")
	}
	// A reading older than MaxAgeSeconds is refused until the caller widens it.
	later := wearT1.Add(72 * time.Hour)
	if ok, _ := VerifyWearChain([]map[string]any{a, b, c}, keys, VerifyWearChainOptions{Now: later}); ok {
		t.Fatal("expected a stale newest reading to be refused")
	}
	if ok, _ := VerifyWearChain([]map[string]any{a, b, c}, keys, VerifyWearChainOptions{Now: later, MaxAgeSeconds: 5 * 86400}); !ok {
		t.Fatal("expected a wider MaxAgeSeconds to accept it")
	}
}

func TestWearChainChallenge(t *testing.T) {
	robot := newRobot(t, "did:web:robot-a.example.com")
	keys := AnyDID(robot.PublicKeyEd25519())
	a, b, c := wearHistory(t, robot, "buyer-1")
	if ok, _ := VerifyWearChain([]map[string]any{a, b, c}, keys, VerifyWearChainOptions{Now: wearT1, Challenge: "buyer-1"}); !ok {
		t.Fatal("expected the matching challenge to verify")
	}
	if ok, _ := VerifyWearChain([]map[string]any{a, b, c}, keys, VerifyWearChainOptions{Now: wearT1, Challenge: "buyer-2"}); ok {
		t.Fatal("expected a challenge mismatch to be refused")
	}
	a2, b2, c2 := wearHistory(t, robot, "")
	if ok, _ := VerifyWearChain([]map[string]any{a2, b2, c2}, keys, VerifyWearChainOptions{Now: wearT1, Challenge: "buyer-1"}); ok {
		t.Fatal("expected a reading with no challenge to be refused when one is asked for")
	}
}
