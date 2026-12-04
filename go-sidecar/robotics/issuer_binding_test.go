package robotics

import (
	"crypto/ed25519"
	"math"
	"testing"
	"time"
)

var bindNow = time.Date(2026, 1, 1, 0, 30, 0, 0, time.UTC)

func clone(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		if sub, ok := v.(map[string]any); ok {
			out[k] = clone(sub)
		} else {
			out[k] = v
		}
	}
	return out
}

// The proof must be an assertion by the issuer: a did:web issuer never
// verifies under a bare key, a proof from another DID's key is refused, and an
// authentication proof is refused.
func TestBindingRefusesUnboundProofs(t *testing.T) {
	op := newRobot(t, "did:web:operator.example.com")
	grant, err := BuildAccessGrant(op, BuildAccessGrantOptions{RobotDID: "did:web:r.example.com", Resource: "door", Operations: []string{"open"}, ValidSeconds: 3600, GrantedAt: bindNow})
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := VerifyAccessGrant(grant, KeyFor(op.DID(), op.PublicKeyEd25519()), VerifyAccessGrantOptions{Now: bindNow}); !ok {
		t.Fatal("the honest grant did not verify")
	}
	if ok, _ := VerifyAccessGrant(grant, BareKey(op.PublicKeyEd25519()), VerifyAccessGrantOptions{Now: bindNow}); ok {
		t.Fatal("a did:web issuer verified under a bare key")
	}
	relabeled := clone(grant)
	relabeled["issuer"] = "did:web:someone-else.example.com"
	if ok, _ := VerifyAccessGrant(relabeled, AnyDID(op.PublicKeyEd25519()), VerifyAccessGrantOptions{Now: bindNow}); ok {
		t.Fatal("a proof by another DID's key verified")
	}
	purpose := clone(grant)
	purpose["proof"].(map[string]any)["proofPurpose"] = "authentication"
	if r := VerifyRoboticsCredential(purpose, KeyFor(op.DID(), op.PublicKeyEd25519()), AccessGrantType, VerifyOptions{Now: bindNow}); r.OK {
		t.Fatal("an authentication proof verified")
	}
	// A did:key issuer verifies from its own DID, and refuses any other key.
	dk := didKeySigner(t, 0x31)
	g2, _ := BuildAccessGrant(dk, BuildAccessGrantOptions{RobotDID: "did:web:r.example.com", Resource: "door", Operations: []string{"open"}, ValidSeconds: 3600, GrantedAt: bindNow})
	// With no key source the operator must be named: any did:key could grant.
	if ok, _ := VerifyAccessGrant(g2, Keys{}, VerifyAccessGrantOptions{Now: bindNow}); ok {
		t.Fatal("a did:key operator verified with no key source")
	}
	if ok, _ := VerifyAccessGrant(g2, Keys{}, VerifyAccessGrantOptions{Now: bindNow, TrustedOperators: map[string]bool{dk.DID(): true}}); !ok {
		t.Fatal("a named did:key operator did not verify from its DID")
	}
	if ok, _ := VerifyAccessGrant(g2, BareKey(op.PublicKeyEd25519()), VerifyAccessGrantOptions{Now: bindNow}); ok {
		t.Fatal("a did:key issuer verified under a different key")
	}
}

// Malformed input never panics and never verifies: deep nesting, booleans as
// integers, non-string windows.
func TestBindingRefusesMalformedInput(t *testing.T) {
	deep := map[string]any{}
	cur := deep
	for i := 0; i < 200; i++ {
		next := map[string]any{}
		cur["x"] = next
		cur = next
	}
	cred := map[string]any{"type": "X", "issuer": "did:web:a", "credentialSubject": deep, "proof": map[string]any{}}
	if r := VerifyRoboticsCredential(cred, Keys{}, "", VerifyOptions{}); r.OK || r.Reason != "input nests more than 128 levels" {
		t.Fatalf("deep input: %+v", r)
	}
	if _, ok := StrictInt(true); ok {
		t.Fatal("a boolean read as an integer")
	}
	if _, ok := StrictInt(1.5); ok {
		t.Fatal("a fraction read as an integer")
	}
	if _, ok := FiniteNumber(math.Inf(1)); ok {
		t.Fatal("infinity read as a finite number")
	}
}

// Self-attestations: a heartbeat, wear or perception attestation about
// another robot is refused even with a good signature.
func TestSelfAttestationsNameTheirIssuer(t *testing.T) {
	r := newRobot(t, "did:web:robot.example.com")
	w, err := BuildWearAttestation(r, BuildWearAttestationOptions{RobotDID: "did:web:other.example.com", WearLevel: 0.2, ValidFrom: bindNow})
	if err != nil {
		t.Fatal(err)
	}
	w["issuer"] = r.DID()
	if ok, _ := VerifyWearAttestation(w, kd(w, r.PublicKeyEd25519()), bindNow); ok {
		t.Fatal("a wear attestation about another robot verified")
	}
}

// Black box 1.1: the entry header is AES-GCM associated data, so a relabelled
// entry no longer opens; a log cut short no longer matches its signed head.
func TestBlackboxHeaderBoundAndHeadAnchored(t *testing.T) {
	key := filled(9)
	log, err := NewBlackBoxLog(key, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range []string{"start", "stop"} {
		if _, err := log.Append(ev, map[string]any{"v": ev}, "2026-01-01T00:00:00Z"); err != nil {
			t.Fatal(err)
		}
	}
	entries := log.Entries()
	if p, err := OpenEntry(entries[0], key); err != nil || p["v"] != "start" {
		t.Fatalf("open: %v %v", p, err)
	}
	relabel := clone(entries[0])
	relabel["event"] = "harmless"
	if _, err := OpenEntry(relabel, key); err == nil {
		t.Fatal("a relabelled 1.1 entry opened")
	}
	r := newRobot(t, "did:web:robot.example.com")
	head, err := BuildBlackboxHead(r, log.Head(), log.Count(), bindNow, 0)
	if err != nil {
		t.Fatal(err)
	}
	keys := KeyFor(r.DID(), r.PublicKeyEd25519())
	if res := VerifyBlackboxHead(head, keys, entries, "", bindNow); !res.OK {
		t.Fatalf("the full log did not match its head: %s", res.Reason)
	}
	if res := VerifyBlackboxHead(head, keys, entries[:1], "", bindNow); res.OK {
		t.Fatal("a truncated log matched the signed head")
	}
}

// A perception segment is anchored by a signed head and count.
func TestPerceptionSegmentAnchored(t *testing.T) {
	r := newRobot(t, "did:web:robot.example.com")
	plog := NewPerceptionLog("")
	for i := 0; i < 3; i++ {
		if _, err := plog.Record(RecordOptions{SensorID: "cam", Modality: "camera", FrameHash: HashFrame([]byte{byte(i)})}); err != nil {
			t.Fatal(err)
		}
	}
	n := plog.Count()
	att, err := BuildPerceptionAttestation(r, BuildPerceptionOptions{RobotDID: r.DID(), SensorID: "cam", Modality: "camera", FrameHash: HashFrame([]byte{2}), LogHead: plog.Head(), LogCount: &n, ValidFrom: bindNow})
	if err != nil {
		t.Fatal(err)
	}
	keys := KeyFor(r.DID(), r.PublicKeyEd25519())
	if res := VerifyPerceptionSegment(plog.Entries(), att, keys, "", bindNow); !res.OK {
		t.Fatalf("segment: %s", res.Reason)
	}
	if res := VerifyPerceptionSegment(plog.Entries()[:2], att, keys, "", bindNow); res.OK {
		t.Fatal("a truncated segment verified")
	}
}

// Physical limits: strict readers, empty lists allow nothing, the near-human
// cap is the lower one, and attenuation needs every parent dimension.
func TestPhysicalScopeStrict(t *testing.T) {
	f := func(v float64) *float64 { return &v }
	if CheckPhysicalAction(map[string]any{"allowedZones": []any{}}, PhysicalAction{Zone: "a"}).OK {
		t.Fatal("an empty zone list allowed a zone")
	}
	if CheckPhysicalAction(map[string]any{"shiftWindows": []any{}}, PhysicalAction{TimeHm: "10:00"}).OK {
		t.Fatal("an empty window list allowed a time")
	}
	if CheckPhysicalAction(map[string]any{"shiftWindows": []any{map[string]any{"start": "9:00", "end": "17:00"}}}, PhysicalAction{TimeHm: "10:00"}).OK {
		t.Fatal("a non-HH:MM window was read")
	}
	if CheckPhysicalAction(map[string]any{"shiftWindows": []any{map[string]any{"start": "17:00", "end": "09:00"}}}, PhysicalAction{TimeHm: "18:00"}).OK {
		t.Fatal("an inverted window was read")
	}
	if CheckPhysicalAction(map[string]any{"maxSpeedMps": 0.2, "maxSpeedNearHumansMps": 1.0}, PhysicalAction{SpeedMps: f(0.5), NearHumans: true}).OK {
		t.Fatal("the near-human cap exceeded the general cap")
	}
	if CheckPhysicalAction(map[string]any{"maxForceN": 10.0}, PhysicalAction{ForceN: f(-1)}).OK {
		t.Fatal("a negative force was accepted")
	}
	if CheckPhysicalAction(map[string]any{"maxForceN": true}, PhysicalAction{}).OK {
		t.Fatal("a boolean cap was read")
	}
	parent := map[string]any{"maxForceN": 50.0, "allowedZones": []any{"a", "b"}}
	if Attenuates(parent, map[string]any{"maxForceN": 40.0}) {
		t.Fatal("a child dropping a zone limit attenuated")
	}
	if Attenuates(parent, map[string]any{"maxForceN": 40.0, "allowedZones": []any{}}) {
		t.Fatal("an empty zone list attenuated")
	}
	if !Attenuates(parent, map[string]any{"maxForceN": 40.0, "allowedZones": []any{"a"}}) {
		t.Fatal("a real narrowing did not attenuate")
	}
	if _, err := AttenuateForWear(map[string]any{"maxForceN": "100"}, 0.1); err == nil {
		t.Fatal("a malformed scope was derated")
	}
	// A signed scope with an unknown dimension is refused.
	op := newRobot(t, "did:web:operator.example.com")
	cred, _ := BuildPhysicalScopeCredential(op, BuildPhysicalScopeOptions{SubjectDID: "did:web:r.example.com", MaxForceN: f(10), ValidFrom: bindNow})
	keys := KeyFor(op.DID(), op.PublicKeyEd25519())
	if ok, _ := VerifyPhysicalScopeCredential(cred, keys, "did:web:r.example.com", bindNow); !ok {
		t.Fatal("the honest scope did not verify")
	}
	if ok, _ := VerifyPhysicalScopeCredential(cred, keys, "did:web:other.example.com", bindNow); ok {
		t.Fatal("a scope for another robot verified")
	}
}

// A lease chain: root from a trusted issuer, each child sub-granted by the
// previous holder inside its window and scope.
func TestLeaseChain(t *testing.T) {
	auth := newRobot(t, "did:web:authority.example.com")
	mid := newRobot(t, "did:web:mid.example.com")
	leaf := "did:web:leaf.example.com"
	root, _ := BuildDelegationLease(auth, BuildLeaseOptions{RobotDID: mid.DID(), LeaseID: "l1", Scope: map[string]any{"maxForceN": 50.0}, ValidSeconds: 3600, ValidFrom: bindNow.Add(-time.Minute)})
	child, _ := BuildDelegationLease(mid, BuildLeaseOptions{RobotDID: leaf, LeaseID: "l2", Scope: map[string]any{"maxForceN": 20.0}, ValidSeconds: 600, ValidFrom: bindNow.Add(-time.Minute), ParentLeaseID: "l1"})
	keys := KeyMap(map[string]ed25519.PublicKey{auth.DID(): auth.PublicKeyEd25519(), mid.DID(): mid.PublicKeyEd25519()})
	if ok, sub := VerifyLeaseChain([]map[string]any{root, child}, keys, leaf, map[string]bool{auth.DID(): true}, bindNow); !ok || sub["leaseId"] != "l2" {
		t.Fatal("the honest lease chain did not verify")
	}
	if ok, _ := VerifyLeaseChain([]map[string]any{root, child}, keys, leaf, map[string]bool{"did:web:x": true}, bindNow); ok {
		t.Fatal("a chain from an untrusted root verified")
	}
	wide, _ := BuildDelegationLease(mid, BuildLeaseOptions{RobotDID: leaf, LeaseID: "l3", Scope: map[string]any{"maxForceN": 80.0}, ValidSeconds: 600, ValidFrom: bindNow.Add(-time.Minute), ParentLeaseID: "l1"})
	if ok, _ := VerifyLeaseChain([]map[string]any{root, wide}, keys, leaf, map[string]bool{auth.DID(): true}, bindNow); ok {
		t.Fatal("a widening sub-lease verified")
	}
	if ok, _ := VerifyDelegationLease(child, keys, VerifyLeaseOptions{ExpectedRobot: "did:web:other.example.com", Now: bindNow}); ok {
		t.Fatal("a lease verified for the wrong robot")
	}
	if LeasePermits(child["credentialSubject"].(map[string]any), PhysicalAction{}, nil, LeasePermitsOptions{Now: bindNow}) {
		t.Fatal("a lease permitted without its credential")
	}
}

// Edge replay: a freshness token is for one subject and one nonce; presence
// and beam caps never widen past the verifier's limit.
func TestEdgeReplayRules(t *testing.T) {
	relay := newRobot(t, "did:web:relay.example.com")
	keys := KeyFor(relay.DID(), relay.PublicKeyEd25519())
	tok, _ := BuildFreshnessToken(relay, "did:web:r.example.com", 10, "n1")
	if s, _ := VerifyFreshnessToken(tok, keys, "did:web:r.example.com", ExpectingNonce(10, "n1"), bindNow); s == nil {
		t.Fatal("the honest token did not verify")
	}
	if s, _ := VerifyFreshnessToken(tok, keys, "did:web:thief.example.com", ExpectingNonce(10, "n1"), bindNow); s != nil {
		t.Fatal("a token verified for another subject")
	}
	if _, err := VerifyFreshnessToken(tok, keys, "did:web:r.example.com", &Replay{VerifierEpoch: 10}, bindNow); err == nil {
		t.Fatal("no nonce rule was accepted")
	}
	seen := map[string]bool{}
	if s, _ := VerifyFreshnessToken(tok, keys, "did:web:r.example.com", RememberingNonces(10, seen), bindNow); s == nil {
		t.Fatal("first use refused")
	}
	if s, _ := VerifyFreshnessToken(tok, keys, "did:web:r.example.com", RememberingNonces(10, seen), bindNow); s != nil {
		t.Fatal("a replayed token verified")
	}
	seenEpoch := int64(11)
	if s, _ := VerifyFreshnessToken(tok, keys, "did:web:r.example.com", &Replay{VerifierEpoch: 12, Tier: ConsequenceRoutine, ExpectedNonce: "n1", SeenEpoch: &seenEpoch}, bindNow); s != nil {
		t.Fatal("an epoch rollback verified")
	}
	pres, _ := BuildPresenceAttestation(relay, BuildPresenceOptions{PeerDID: "did:web:p", Nonce: "np", ClaimedPosition: [3]float64{100, 0, 0}, MeasuredRangeM: 140, ToleranceM: 50})
	if s, _ := VerifyPresenceAttestation(pres, keys, [3]float64{}, 0, ExpectingNonce(0, "np"), bindNow); s != nil {
		t.Fatal("a 50 m signed tolerance widened past the 10 m verifier cap")
	}
	beam, _ := BuildBeamPresence(relay, "did:web:p", "nb", [3]float64{1, 0, 0}, math.Pi)
	if s, _ := VerifyBeamPresence(beam, keys, [3]float64{0.5, 0.5, 0}, 0, ExpectingNonce(0, "nb"), bindNow); s != nil {
		t.Fatal("a full-circle beam widened past the 10 degree verifier cap")
	}
	b, _ := BindCredentialToBundle(relay, "bundle-1", "sha256:x", map[string]any{}, BundleBindOptions{Epoch: 5, Nonce: "bn"})
	rr := ExpectingNonce(5, "bn")
	rr.Tier = ConsequenceRoutine
	if s, _ := VerifyBundleTrust(b, keys, "sha256:x", rr, bindNow); s == nil {
		t.Fatal("the honest bundle did not verify")
	}
	if s, _ := VerifyBundleTrust(b, keys, "sha256:x", &Replay{VerifierEpoch: 500, Tier: ConsequenceRoutine, ExpectedNonce: "bn"}, bindNow); s != nil {
		t.Fatal("a stale bundle verified")
	}
}

// Integrity chain, schedules and the dead-man renewal.
func TestEdgeChainsAndRenewals(t *testing.T) {
	node := newRobot(t, "did:web:node.example.com")
	keys := KeyFor(node.DID(), node.PublicKeyEd25519())
	a1, _ := BuildIntegrityRiskAttestation(node, 0.1, 1, "i1", nil, "")
	h1, _ := IntegrityAttestationHash(a1)
	a2, _ := BuildIntegrityRiskAttestation(node, 0.2, 2, "i2", nil, h1)
	if s, err := VerifyIntegrityChain([]map[string]any{a1, a2}, keys, 2, node.DID(), ConsequenceCritical, nil, bindNow); s == nil || err != nil {
		t.Fatalf("the honest integrity chain did not verify: %v", err)
	}
	down, _ := BuildIntegrityRiskAttestation(node, 0.05, 2, "i3", nil, h1)
	if s, _ := VerifyIntegrityChain([]map[string]any{a1, down}, keys, 2, node.DID(), ConsequenceCritical, nil, bindNow); s != nil {
		t.Fatal("a chain whose risk went down verified")
	}
	if IntegrityAuthorityLevel(math.NaN(), 0.3, 0.7) != IntegritySuspect {
		t.Fatal("a NaN risk was not suspect")
	}
	steps := []map[string]any{
		{"maxStalenessEpochs": 1, "physicalScope": map[string]any{"maxForceN": 50.0}},
		{"maxStalenessEpochs": 5, "physicalScope": map[string]any{"maxForceN": 10.0}},
	}
	sched, err := BuildAutonomySchedule(node, "did:web:r.example.com", steps)
	if err != nil {
		t.Fatal(err)
	}
	sub, _ := VerifyAutonomySchedule(sched, keys, "did:web:r.example.com", bindNow)
	if sub == nil {
		t.Fatal("the honest schedule did not verify")
	}
	if s, _ := VerifyAutonomySchedule(sched, keys, "did:web:other.example.com", bindNow); s != nil {
		t.Fatal("a schedule verified for another subject")
	}
	if SelectEnvelope(sub, 9, false) != nil || SelectEnvelope(sub, 9, true) == nil || SelectEnvelope(sub, -1, true) != nil {
		t.Fatal("past-the-last-step and negative staleness rules")
	}
	dm, _ := BuildConditionalRevocation(node, "urn:cred:1", "did:web:r.example.com", 10)
	dmSub := VerifyConditionalRevocation(dm, keys, bindNow)
	renewal, _ := BuildRevocationRenewal(node, "urn:cred:1", "did:web:r.example.com", 12)
	pairs := CollectVerified([]map[string]any{renewal}, keys, RevocationRenewalType, bindNow, WindowIfPresent, "", nil)
	if active, _ := ConditionalRevocationActive(dmSub, 15, node.DID(), pairs); active {
		t.Fatal("a signed renewal past the deadline did not cancel the revocation")
	}
	if active, _ := ConditionalRevocationActive(dmSub, 15, "did:web:someone-else", pairs); !active {
		t.Fatal("a renewal by another authority cancelled the revocation")
	}
	if _, err := ConditionalRevocationActive(dmSub, 15, "", pairs); err == nil {
		t.Fatal("renewals were weighed with no authority")
	}
}

// Fusion: digest v2 by default, v1 refuses a newline, an empty input list is
// never "all inputs logged".
func TestFusionDigestVersions(t *testing.T) {
	if _, err := FusionInputsDigestVersion([]string{"a\nb"}, InputsDigestV1); err == nil {
		t.Fatal("a v1 digest accepted a newline")
	}
	if d1, _ := FusionInputsDigestVersion([]string{"a", "b"}, InputsDigestV1); d1 == "" {
		t.Fatal("v1 digest")
	}
	if ok, _ := VerifyFusionInputs(map[string]any{"credentialSubject": map[string]any{"inputFrameHashes": []any{}}}, nil); ok {
		t.Fatal("an empty input list passed the log check")
	}
}

// Liveness: the digest must be self-consistent and the cadence capped.
func TestLivenessStrict(t *testing.T) {
	d := map[string]any{"samples": 1, "maxForceN": 0.0, "maxSpeedMps": 0.0, "maxSpeedNearHumansMps": 0.0, "zoneBreaches": 0, "breachCount": 2, "withinEnvelope": true}
	if ValidateMotionDigest(d) == nil {
		t.Fatal("withinEnvelope true with breaches validated")
	}
	nan := math.NaN()
	if err := NewMotionCollector(nil).Record(MotionRecord{ForceN: &nan}); err == nil {
		t.Fatal("a NaN sample was recorded")
	}
	hb := map[string]any{"validFrom": "2026-01-01T00:00:00Z", "credentialSubject": map[string]any{
		"intervalSeconds": 1e9,
		"motionDigest":    map[string]any{"samples": 1, "maxForceN": 0.0, "maxSpeedMps": 0.0, "maxSpeedNearHumansMps": 0.0, "zoneBreaches": 0, "breachCount": 0, "withinEnvelope": true},
	}}
	if live, _ := IsLive(hb, IsLiveOptions{Now: time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)}); live {
		t.Fatal("a heartbeat declaring a huge interval stayed live for a day")
	}
}

// Conformance: the summary must match the embedded report.
func TestConformanceSummaryMatchesReport(t *testing.T) {
	a := newRobot(t, "did:web:assessor.example.com")
	report, err := CheckConformance(nil, "iso-10218")
	if err != nil {
		t.Fatal(err)
	}
	cred, _ := BuildConformanceAttestation(a, BuildConformanceAttestationOptions{RobotDID: "did:web:r.example.com", Report: report, AttestedAt: bindNow})
	keys := KeyFor(a.DID(), a.PublicKeyEd25519())
	if ok, _ := VerifyConformanceAttestation(cred, keys, VerifyConformanceAttestationOptions{Now: bindNow, RobotDID: "did:web:r.example.com"}); !ok {
		t.Fatal("the honest attestation did not verify")
	}
	if ok, _ := VerifyConformanceAttestation(cred, keys, VerifyConformanceAttestationOptions{Now: bindNow, RobotDID: "did:web:other.example.com"}); ok {
		t.Fatal("an attestation verified for another robot")
	}
}
