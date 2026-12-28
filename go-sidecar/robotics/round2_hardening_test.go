package robotics

// Round-2 hardening: each test names the finding it covers and fails on the
// code before this round (the attack succeeded, or the API did not exist).

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

func r2resign(t *testing.T, s *signer.Signer, cred map[string]any) map[string]any {
	t.Helper()
	delete(cred, "proof")
	out, err := s.AttachProof(cred)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// H1: with no key source an authority credential from a fresh did:key is refused.
func TestR2NoKeySourceRefusesAuthority(t *testing.T) {
	atk := didKeySigner(t, 0x61)
	ks, err := BuildKillswitchCredential(atk, BuildKillswitchOptions{Target: "did:web:r.example.com", Reason: "x", ValidFrom: bindNow})
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := VerifyKillswitchCredential(ks, Keys{}, nil, bindNow); ok {
		t.Fatal("kill switch from an unnamed did:key verified")
	}
	if ok, _ := VerifyKillswitchCredential(ks, KeyMap(nil), nil, bindNow); ok {
		t.Fatal("an empty key map acted as a key source")
	}
	if ok, _ := VerifyKillswitchCredential(ks, Keys{}, map[string]bool{}, bindNow); ok {
		t.Fatal("an empty trusted set trusted the issuer")
	}
	if ok, _ := VerifyKillswitchCredential(ks, Keys{}, map[string]bool{atk.DID(): true}, bindNow); !ok {
		t.Fatal("a named did:key authority did not verify")
	}
	opts := VerifyOptions{Window: WindowFromRequired, Now: bindNow}
	if r := VerifyRoboticsCredential(ks, PinnedDID(atk.DID()), KillSwitchType, opts); !r.OK {
		t.Fatalf("a pinned did:key issuer did not verify: %s", r.Reason)
	}
	if r := VerifyRoboticsCredential(ks, PinnedDID("did:web:other.example.com"), KillSwitchType, opts); r.OK {
		t.Fatal("a pin for another DID verified")
	}
	pinWithKey := BareKey(atk.PublicKeyEd25519())
	pinWithKey.Pinned = "did:web:other.example.com"
	if r := VerifyRoboticsCredential(ks, pinWithKey, KillSwitchType, opts); r.OK {
		t.Fatal("a pin that differs from the issuer verified with a key")
	}
}

// H1 + L2: thresholds need a key map or member set; forged evidence counts for nobody.
func TestR2ThresholdsNeedKnownParties(t *testing.T) {
	var claims []map[string]any
	var members []string
	for i := byte(0); i < 3; i++ {
		s := didKeySigner(t, 0x70+i)
		c, err := BuildPerceptionClaim(s, "scene", "f", 42.0, 1)
		if err != nil {
			t.Fatal(err)
		}
		claims = append(claims, c)
		members = append(members, s.DID())
	}
	if p := CollectVerified(claims, Keys{}, PerceptionClaimType, bindNow, WindowIfPresent, "id", nil); len(p) != 0 {
		t.Fatalf("collected %d did:key claims with no key source", len(p))
	}
	p := CollectVerified(claims, Keys{}, PerceptionClaimType, bindNow, WindowIfPresent, "id", StringSet(members))
	if len(p) != 3 {
		t.Fatalf("named members: collected %d, want 3", len(p))
	}
	// Distress written by hand, with no valid proof, from named members.
	forge := func(issuer string) map[string]any {
		return map[string]any{
			"@context":          []any{"https://www.w3.org/ns/credentials/v2"},
			"type":              []any{"VerifiableCredential", DistressType},
			"issuer":            issuer,
			"credentialSubject": map[string]any{"id": "did:web:bad", "observer": issuer, "epoch": 5.0},
			"proof": map[string]any{"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022",
				"proofPurpose": "assertionMethod", "verificationMethod": issuer + "#key-1", "proofValue": "z1111"},
		}
	}
	forged := Evidence{
		Credentials:    []map[string]any{forge("did:web:a"), forge("did:web:b")},
		TrustedIssuers: map[string]bool{"did:web:a": true, "did:web:b": true},
		Now:            bindNow,
	}
	q, _ := IsQuarantined(forged, "did:web:bad", 2, map[string]bool{"did:web:a": true, "did:web:b": true}, [2]int64{0, 10}, false)
	if q {
		t.Fatal("forged distress quarantined a node")
	}
}

// M1: chains need their origin.
func TestR2ChainsNeedOrigin(t *testing.T) {
	m := didKeySigner(t, 0x62)
	robot := "did:web:robot.example.com"
	tr, err := BuildOwnershipTransfer(m, BuildOwnershipTransferOptions{RobotDID: robot, ToOwner: m.DID(), TransferredAt: bindNow})
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := VerifyOwnershipChain([]map[string]any{tr}, nil, VerifyOwnershipChainOptions{RobotDID: robot, Now: bindNow}); ok {
		t.Fatal("ownership chain with no origin verified")
	}
	// Links alone verify for a did:key owner with no key map, but name no current owner.
	ok, res := VerifyOwnershipChain([]map[string]any{tr}, nil, VerifyOwnershipChainOptions{RobotDID: robot, OriginOwner: m.DID(), HistoryOnly: true, Now: bindNow})
	if !ok || res.CurrentOwner != "" || res.LastOwner != m.DID() {
		t.Fatal("the pinned origin owner did not verify with no key map")
	}
	if ok, _ := VerifyOwnershipChain([]map[string]any{tr}, nil, VerifyOwnershipChainOptions{RobotDID: robot, OriginOwner: m.DID(), Now: bindNow}); ok {
		t.Fatal("a chain with no robot head confirmed a current owner")
	}
	h, err := BuildControlHandoff(m, BuildControlHandoffOptions{RobotDID: robot, FromController: "did:web:auto", Mode: "teleoperated", HandoffAt: bindNow})
	if err != nil {
		t.Fatal(err)
	}
	keys := KeyFor(m.DID(), m.PublicKeyEd25519())
	if ok, _ := VerifyControlChain([]map[string]any{h}, keys, robot, "", bindNow); ok {
		t.Fatal("control chain with no origin verified")
	}
	if ok, _ := VerifyControlChain([]map[string]any{h}, keys, robot, "did:web:auto", bindNow); !ok {
		t.Fatal("control chain with its origin did not verify")
	}
	if ok, _ := VerifyHandoffChain(nil, nil, VerifyHandoffChainOptions{TaskID: "t", Now: bindNow}); ok {
		t.Fatal("custody handoff chain with no origin verified")
	}
}

// M2: preserve-or-narrow.
func TestR2PreservesOrNarrows(t *testing.T) {
	o := map[string]any{
		"id": "urn:old", "issuer": "did:x:auth", "type": []any{"VerifiableCredential", "X"},
		"validFrom":         "2026-06-01T00:00:00Z",
		"credentialStatus":  map[string]any{"type": "BitstringStatusListEntry"},
		"credentialSubject": map[string]any{"id": "did:x:r", "role": "low"},
	}
	same := clone(o)
	same["id"] = "urn:new"
	if !PreservesOrNarrows(o, same, "") {
		t.Fatal("an identical re-issue was refused")
	}
	for name, mutate := range map[string]func(m map[string]any){
		"backdated":      func(m map[string]any) { m["validFrom"] = "2000-01-01T00:00:00Z" },
		"no validFrom":   func(m map[string]any) { delete(m, "validFrom") },
		"other issuer":   func(m map[string]any) { m["issuer"] = "did:x:else" },
		"status dropped": func(m map[string]any) { delete(m, "credentialStatus") },
		"status null":    func(m map[string]any) { m["credentialStatus"] = nil },
		"extra key":      func(m map[string]any) { m["evidence"] = []any{"x"} },
	} {
		r := clone(same)
		mutate(r)
		if PreservesOrNarrows(o, r, "") {
			t.Errorf("%s: accepted", name)
		}
	}
	r := clone(same)
	r["issuer"] = "did:x:auth2"
	if !PreservesOrNarrows(o, r, "did:x:auth2") {
		t.Fatal("the pre-delegating authority as issuer was refused")
	}
}

// L3: malformed control links never panic.
func TestR2ControlShapes(t *testing.T) {
	odd := map[string]any{"validFrom": "2026-01-01T00:00:00Z", "credentialSubject": []any{"x"}}
	if got := ControllerAt([]map[string]any{odd}, "2026-06-01T00:00:00Z"); got != "" {
		t.Fatalf("controller from a malformed link: %q", got)
	}
	if ok, _ := CheckControlContinuity([]map[string]any{odd}); ok {
		t.Fatal("a malformed link left the timeline continuous")
	}
}

// L4: unknown ODD dimension.
func TestR2UnknownODDDimension(t *testing.T) {
	r := CheckInDomain(map[string]any{"maxPayloadKg": 1.0}, map[string]any{"maxPayloadKg": 500.0})
	// Its only member is unknown, so it also sets no limit the check can read.
	want := []string{"unknown_dimension: maxPayloadKg", "domain_malformed: the domain sets no limit"}
	if r.OK || !reflect.DeepEqual(r.Reasons, want) {
		t.Fatalf("got %+v", r)
	}
}

// L5: claims with no scene take no part.
func TestR2CrossCheckNeedsScene(t *testing.T) {
	var creds []map[string]any
	set := map[string]bool{}
	for i := byte(0); i < 3; i++ {
		s := didKeySigner(t, 0x80+i)
		c, _ := BuildPerceptionClaim(s, "scene", "f", 1.0, 1)
		c["credentialSubject"].(map[string]any)["sceneNonce"] = nil
		creds = append(creds, r2resign(t, s, c))
		set[s.DID()] = true
	}
	corr, flag, err := CrossCheckPerception(Evidence{Credentials: creds, TrustedIssuers: set, Now: bindNow}, 1, 1, "", "")
	if err != nil || len(corr) != 0 || len(flag) != 0 {
		t.Fatalf("claims with a null scene took part: %v %v %v", corr, flag, err)
	}
}

// L6: integer grammar.
func TestR2StrictInt(t *testing.T) {
	if _, ok := StrictInt(float64(9007199254740991)); !ok {
		t.Fatal("2^53 - 1 refused")
	}
	if _, ok := StrictInt(float64(9007199254740992)); ok {
		t.Fatal("2^53 accepted")
	}
	if _, ok := StrictInt(json.Number("9.0")); ok {
		t.Fatal("json 9.0 accepted as an integer")
	}
	if v, ok := StrictInt(json.Number("9")); !ok || v != 9 {
		t.Fatal("json 9 refused")
	}
}

// L7: ACCEPT needs issuedAt and a bounded session.
func TestR2AcceptIssuedAtAndSession(t *testing.T) {
	a, b := didKeySigner(t, 0x63), didKeySigner(t, 0x64)
	pol := &TrustPolicy{AcceptUnknown: true}
	hello, _ := BuildHello(a, BuildHelloOptions{ProposedScope: []string{"move"}})
	acc, err := BuildAccept(b, BuildAcceptOptions{Hello: hello, Policy: pol, OfferedScope: []string{"move"}})
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := VerifyAccept(acc, Keys{}, VerifyAcceptOptions{Hello: hello, Policy: pol}); !ok {
		t.Fatal("a good ACCEPT was refused")
	}
	noIssued := clone(acc)
	delete(noIssued, "issuedAt")
	if ok, _ := VerifyAccept(r2resign(t, b, noIssued), Keys{}, VerifyAcceptOptions{Hello: hello, Policy: pol}); ok {
		t.Fatal("an ACCEPT without issuedAt verified")
	}
	long, _ := BuildAccept(b, BuildAcceptOptions{Hello: hello, Policy: pol, OfferedScope: []string{"move"}, ValidSeconds: 7200})
	if ok, _ := VerifyAccept(long, Keys{}, VerifyAcceptOptions{Hello: hello, Policy: pol}); ok {
		t.Fatal("a two-hour session verified")
	}
}

// L10: a rejection dated slightly ahead still vetoes; H1: approvers must be named.
func TestR2QuorumVetoAndApproverSet(t *testing.T) {
	a1, a2 := didKeySigner(t, 0x65), didKeySigner(t, 0x66)
	keys := map[string]any{a1.DID(): a1.PublicKeyEd25519(), a2.DID(): a2.PublicKeyEd25519()}
	mk := func(s *signer.Signer, decision string, at time.Time) map[string]any {
		c, err := BuildActionApproval(s, BuildApprovalOptions{ActionID: "cut", RobotDID: "did:web:r", Decision: decision, ValidSeconds: 300, ValidFrom: at})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	aps := []map[string]any{mk(a1, Approve, bindNow), mk(a2, Approve, bindNow)}
	opts := VerifyAuthorizationOptions{ActionID: "cut", RobotDID: "did:web:r", ApproverKeys: keys, Threshold: 2, Now: bindNow.Add(time.Second)}
	if ok, _, _ := VerifyActionAuthorization(aps, opts); !ok {
		t.Fatal("two approvals did not authorize")
	}
	ahead := mk(a2, Reject, bindNow.Add(6*time.Second))
	if ok, _, _ := VerifyActionAuthorization(append(aps, ahead), opts); ok {
		t.Fatal("a rejection dated just ahead lost its veto")
	}
	early := mk(a1, Approve, bindNow.Add(6*time.Second))
	if ok, _, _ := VerifyActionAuthorization([]map[string]any{early, aps[1]}, opts); ok {
		t.Fatal("an approval dated ahead counted")
	}
	noKeys := opts
	noKeys.ApproverKeys = map[string]any{}
	if ok, _, _ := VerifyActionAuthorization(aps, noKeys); ok {
		t.Fatal("unnamed did:key approvers authorized")
	}
	noKeys.ApproverSet = map[string]bool{a1.DID(): true, a2.DID(): true}
	if ok, who, _ := VerifyActionAuthorization(aps, noKeys); !ok || len(who) != 2 {
		t.Fatal("a named approver set did not authorize")
	}
}

// L11: the chain must continue from the verifier's last head.
func TestR2IntegrityChainPriorHead(t *testing.T) {
	n := didKeySigner(t, 0x67)
	a1, _ := BuildIntegrityRiskAttestation(n, 0.6, 1, "n1", nil, "")
	h1, _ := IntegrityAttestationHash(a1)
	a2, _ := BuildIntegrityRiskAttestation(n, 0.7, 2, "n2", nil, h1)
	h2, _ := IntegrityAttestationHash(a2)
	fresh, _ := BuildIntegrityRiskAttestation(n, 0.0, 3, "n3", nil, "")
	seen := int64(2)
	if s, _ := VerifyIntegrityChainSince([]map[string]any{a1, a2}, Keys{}, 3, n.DID(), "", nil, "", nil, bindNow); s == nil {
		t.Fatal("a pinned chain did not verify with no key")
	}
	if s, _ := VerifyIntegrityChainSince([]map[string]any{fresh}, Keys{}, 3, n.DID(), "", nil, h2, &seen, bindNow); s != nil {
		t.Fatal("a fresh zero-risk chain ignored the prior head")
	}
	a3, _ := BuildIntegrityRiskAttestation(n, 0.8, 3, "n4", nil, h2)
	if s, _ := VerifyIntegrityChainSince([]map[string]any{a2, a3}, Keys{}, 3, n.DID(), "", nil, h2, &seen, bindNow); s == nil {
		t.Fatal("a chain continuing from the prior head was refused")
	}
	if s, _ := VerifyIntegrityChainSince([]map[string]any{a1, a2}, Keys{}, 3, n.DID(), "", nil, "", &seen, bindNow); s != nil {
		t.Fatal("a link older than the seen epoch verified")
	}
}

// W5 L5: a conformance report is about one robot.
func TestR2ConformanceBoundToRobot(t *testing.T) {
	other := map[string]any{
		"type":              []any{"VerifiableCredential", "RobotSafetyRecordCredential"},
		"credentialSubject": map[string]any{"id": "did:x:other", "totalEvents": 1.0, "logHead": "u"},
	}
	mine, err := CheckConformanceFor([]map[string]any{other}, "ul-3300", "did:x:robot")
	if err != nil {
		t.Fatal(err)
	}
	anyone, _ := CheckConformance([]map[string]any{other}, "ul-3300")
	if mine["robotDid"] != "did:x:robot" || mine["satisfiedCount"].(int) >= anyone["satisfiedCount"].(int) {
		t.Fatalf("another robot's credential counted: %v vs %v", mine["satisfiedCount"], anyone["satisfiedCount"])
	}
	s := didKeySigner(t, 0x68)
	att, err := BuildConformanceAttestation(s, BuildConformanceAttestationOptions{RobotDID: "did:x:other", Report: mine, AttestedAt: bindNow})
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := VerifyConformanceAttestation(att, KeyFor(s.DID(), s.PublicKeyEd25519()), VerifyConformanceAttestationOptions{Now: bindNow}); ok {
		t.Fatal("a report about one robot was attested as another's")
	}
}

// Collective action with a named coordinator and no key.
func TestR2CollectiveActionNamedCoordinator(t *testing.T) {
	c := didKeySigner(t, 0x69)
	act, err := BuildCollectiveAction(c, "swarm-1", "lift", []string{"did:web:r"}, bindNow, 3600)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := VerifyCollectiveAction(act, Keys{}, nil, bindNow); ok {
		t.Fatal("an unnamed did:key coordinator verified")
	}
	if ok, _ := VerifyCollectiveActionFor(act, Keys{}, nil, c.DID(), bindNow); !ok {
		t.Fatal("a named did:key coordinator did not verify")
	}
}

// A geoscoped sub-grant checked against its parent keeps the parent's
// physical limits: a wider or dropped physicalScope, or a wider region, is
// refused.
func TestGeoscopedSubGrantKeepsTheParentLimits(t *testing.T) {
	m := didKeySigner(t, 0x64)
	keys := KeyFor(m.DID(), m.PublicKeyEd25519())
	outer := map[string]any{"type": "sphere", "centerM": []any{0.0, 0.0, 0.0}, "radiusM": 50.0}
	inner := map[string]any{"type": "sphere", "centerM": []any{0.0, 0.0, 0.0}, "radiusM": 10.0}
	far := map[string]any{"type": "sphere", "centerM": []any{0.0, 0.0, 0.0}, "radiusM": 500.0}
	grant := func(id string, region, scope map[string]any) map[string]any {
		// The parent lasts longer than its sub-grants, so a second ticking
		// over between two signatures cannot put a sub-grant outside it.
		parentID, seconds := "p", 3600
		if id == "p" {
			parentID, seconds = "", 7200
		}
		g, err := BuildGeoscopedGrant(m, BuildGeoscopedGrantOptions{HolderDID: "did:web:rover", GrantID: id, Region: region, PhysicalScope: scope, ParentGrantID: parentID, ValidSeconds: seconds})
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	parent := grant("p", outer, map[string]any{"maxForceN": 10.0})
	if VerifyGeoscopedGrant(parent, keys, nil, time.Time{}) == nil {
		t.Fatal("the parent grant did not verify")
	}
	if VerifyGeoscopedSubGrant(grant("a", inner, map[string]any{"maxForceN": 5.0}), parent, keys, Keys{}, time.Time{}) == nil {
		t.Fatal("a narrower sub-grant was refused")
	}
	for name, child := range map[string]map[string]any{
		"wider force":   grant("b", inner, map[string]any{"maxForceN": 1000.0}),
		"dropped scope": grant("c", inner, nil),
		"wider region":  grant("d", far, map[string]any{"maxForceN": 5.0}),
	} {
		if VerifyGeoscopedSubGrant(child, parent, keys, Keys{}, time.Time{}) != nil {
			t.Fatalf("a sub-grant with a %s verified", name)
		}
	}
	if VerifyGeoscopedSubGrant(grant("e", inner, map[string]any{"maxForceN": 5.0}), nil, keys, Keys{}, time.Time{}) != nil {
		t.Fatal("a sub-grant verified with no parent")
	}
}

// Geoscoped grants end in time: validSeconds is required, and a grant with no
// validUntil is refused.
func TestGeoscopedGrantNeedsExpiry(t *testing.T) {
	m := didKeySigner(t, 0x63)
	region := map[string]any{"type": "sphere", "centerM": []any{0.0, 0.0, 0.0}, "radiusM": 50.0}
	for _, bad := range []int{0, -5} {
		if _, err := BuildGeoscopedGrant(m, BuildGeoscopedGrantOptions{HolderDID: "did:web:rover", GrantID: "g", Region: region, ValidSeconds: bad}); err == nil {
			t.Fatalf("a grant with validSeconds %d was built", bad)
		}
	}
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	g, err := BuildGeoscopedGrant(m, BuildGeoscopedGrantOptions{HolderDID: "did:web:rover", GrantID: "g", Region: region, ValidSeconds: 3600, ValidFrom: from})
	if err != nil {
		t.Fatal(err)
	}
	if g["validUntil"] != "2026-01-01T01:00:00Z" {
		t.Fatalf("unexpected validUntil: %v", g["validUntil"])
	}
	keys := KeyFor(m.DID(), m.PublicKeyEd25519())
	if VerifyGeoscopedGrant(g, keys, nil, from.Add(30*time.Minute)) == nil {
		t.Fatal("a live grant was refused")
	}
	if VerifyGeoscopedGrant(g, keys, nil, from.Add(2*time.Hour)) != nil {
		t.Fatal("an expired grant verified")
	}
	open := jsonRoundTrip(t, g)
	delete(open, "validUntil")
	open = r2resign(t, m, open)
	if VerifyGeoscopedGrant(open, keys, nil, from.Add(30*time.Minute)) != nil {
		t.Fatal("a grant with no validUntil verified")
	}
}
