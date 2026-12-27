package robotics

// The robotics names every Vouch Protocol SDK shares. Each shared name either
// calls an earlier name, or is a check that is stricter than the earlier one
// (it always checks a signature). The tests run both names on the shared
// vectors, with at least one case that passes and one that fails, and attack
// the two checks that are new.

import (
	"crypto/ed25519"
	"encoding/json"
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

var (
	snT0    = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	snNow   = snT0.Add(5 * time.Minute)
	snRobot = "did:web:robot.example.com"
)

// snCases reads the cases of one kind from a shared robotics vector.
func snCases(t *testing.T, file, kind string) []map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "robotics", file))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, raw := range doc["cases"].([]any) {
		c := raw.(map[string]any)
		if c["kind"] == kind {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		t.Fatalf("%s holds no %s case", file, kind)
	}
	return out
}

// snNowOf is a case's clock, as the vector runners read it.
func snNowOf(t *testing.T, c map[string]any) time.Time {
	t.Helper()
	s, _ := c["now"].(string)
	if s == "" {
		s = "2026-01-01T00:02:00Z"
	}
	now, ok := TimeOf(s)
	if !ok {
		t.Fatalf("bad now %q", s)
	}
	return now
}

// snSame fails unless both answers carry the same JSON.
func snSame(t *testing.T, label string, a, b any) {
	t.Helper()
	x, err1 := signer.Canonicalize(a)
	y, err2 := signer.Canonicalize(b)
	if err1 != nil || err2 != nil || string(x) != string(y) {
		t.Errorf("%s: %s and %s differ", label, x, y)
	}
}

// ---------------------------------------------------------------------------
// One function, two names
// ---------------------------------------------------------------------------

func TestSharedNameOwnershipChainVectors(t *testing.T) {
	seen := map[bool]bool{}
	for _, c := range snCases(t, "binding_vector.json", "ownership_chain") {
		now := snNowOf(t, c)
		origin, _ := c["originOwner"].(string)
		head, _ := c["custodyHead"].(map[string]any)
		historyOnly, _ := c["historyOnly"].(bool)
		opts := VerifyOwnershipChainOptions{
			RobotDID: c["robotDid"].(string), OriginOwner: origin, CustodyHead: head, HistoryOnly: historyOnly, Now: now,
		}
		keys := bindingKeyMap(t, c["keys"])
		okNew, resNew := VerifyOwnershipChain(bindingList(c["transfers"]), keys, opts)
		okOld, resOld := VerifyCustodyChain(bindingList(c["transfers"]), keys, opts)
		if okNew != okOld || resNew != resOld {
			t.Errorf("%v: the two names differ", c["name"])
		}
		got := map[string]any{"ok": okNew, "currentOwner": nilIfEmpty(resNew.CurrentOwner), "lastOwner": nilIfEmpty(resNew.LastOwner)}
		for k, want := range c["expect"].(map[string]any) {
			snSame(t, c["name"].(string)+" "+k, got[k], want)
		}
		seen[okNew] = true
	}
	if !seen[true] || !seen[false] {
		t.Fatal("the ownership cases need a pass and a refusal")
	}
}

func TestSharedNameBundleCustodyVectors(t *testing.T) {
	seen := map[bool]bool{}
	for _, c := range snCases(t, "binding_vector.json", "bundle_custody") {
		now := snNowOf(t, c)
		keys := bindingKeyMap(t, c["keys"])
		set := bindingTrusted(c["trustedIssuers"])
		if set == nil && len(keys) == 0 {
			set = map[string]bool{}
		}
		ev := Evidence{Credentials: bindingList(c["transfers"]), Keys: KeyMap(keys), TrustedIssuers: set, Now: now}
		bundle, origin := c["bundleId"].(string), c["originator"].(string)
		got := BundleCustodyChainOk(ev, bundle, origin)
		if got != CustodyChainOk(ev, bundle, origin) {
			t.Errorf("%v: the two names differ", c["name"])
		}
		snSame(t, c["name"].(string), map[string]any{"ok": got}, c["expect"])
		seen[got] = true
	}
	if !seen[true] || !seen[false] {
		t.Fatal("the bundle cases need a pass and a refusal")
	}
}

func TestSharedNamePostQuantumVector(t *testing.T) {
	v := loadVector(t)
	pub := ed25519FromJWK(t, v["robot_public_key_jwk"].(map[string]any))
	cred := v["pq_robot_identity_credential"].(map[string]any)
	ml := v["robot_mldsa44_public_multikey"].(string)
	if !IsPostQuantum(cred) || !IsPq(cred) {
		t.Fatal("the vector's credential carries two signatures")
	}
	if !VerifyRobotPostQuantum(cred, pub, ml) || !VerifyPq(cred, pub, ml) {
		t.Fatal("the vector's credential verifies under both names")
	}
	bad := jsonRoundTrip(t, cred)
	bad["credentialSubject"].(map[string]any)["make"] = "Other"
	if VerifyRobotPostQuantum(bad, pub, ml) || VerifyPq(bad, pub, ml) {
		t.Fatal("a changed credential verified")
	}
	plain := jsonRoundTrip(t, cred)
	delete(plain, "proof")
	if IsPostQuantum(plain) {
		t.Fatal("a credential with no proof is not post-quantum")
	}
}

func TestSharedNameSignRobotPostQuantum(t *testing.T) {
	s := newRobot(t, "did:web:robot.example.com")
	base := func() map[string]any {
		return map[string]any{
			"@context":          []any{vcContextV2, vouchContextV1},
			"type":              []any{"VerifiableCredential", RobotIdentityType},
			"issuer":            s.DID(),
			"validFrom":         "2026-01-01T00:00:00Z",
			"credentialSubject": map[string]any{"id": s.DID(), "make": "Acme"},
		}
	}
	ml, err := s.PublicKeyMLDSA44Multikey()
	if err != nil {
		t.Fatal(err)
	}
	for name, sign := range map[string]func(map[string]any, *signer.Signer) (map[string]any, error){
		"SignRobotPostQuantum": SignRobotPostQuantum, "MigrateToPostQuantum": MigrateToPostQuantum,
	} {
		signed, err := sign(base(), s)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		proofs, _ := signed["proof"].([]any)
		if len(proofs) != 2 || !IsPostQuantum(signed) {
			t.Fatalf("%s: want two signatures, got %v", name, signed["proof"])
		}
		if !VerifyRobotPostQuantum(signed, s.PublicKeyEd25519(), ml) || !VerifyPq(signed, s.PublicKeyEd25519(), ml) {
			t.Fatalf("%s: the credential does not verify", name)
		}
		other := newRobot(t, "did:web:robot.example.com")
		if VerifyRobotPostQuantum(signed, other.PublicKeyEd25519(), ml) {
			t.Fatalf("%s: verified under the wrong key", name)
		}
	}
}

func TestSharedNameBundleCustodyTransfer(t *testing.T) {
	relay := newRobot(t, "did:web:relay.example.com")
	tr, err := BuildBundleCustodyTransfer(relay, "bundle-1", nil, 3)
	if err != nil {
		t.Fatal(err)
	}
	keys := KeyFor(relay.DID(), relay.PublicKeyEd25519())
	now := time.Now().UTC()
	got := VerifyBundleCustodyTransfer(tr, keys, now)
	if got == nil || got["id"] != "bundle-1" {
		t.Fatalf("the transfer did not verify: %v", got)
	}
	snSame(t, "verify", got, VerifyCustodyTransfer(tr, keys, now))
	bad := jsonRoundTrip(t, tr)
	bad["credentialSubject"].(map[string]any)["epoch"] = 4
	if VerifyBundleCustodyTransfer(bad, keys, now) != nil || VerifyCustodyTransfer(bad, keys, now) != nil {
		t.Fatal("a changed transfer verified")
	}
	stranger := newRobot(t, "did:web:relay.example.com")
	if VerifyBundleCustodyTransfer(tr, KeyFor(relay.DID(), stranger.PublicKeyEd25519()), now) != nil {
		t.Fatal("a transfer verified under the wrong key")
	}
}

func TestSharedNameOwnershipHead(t *testing.T) {
	a := newRobot(t, "did:web:owner-a.example.com")
	robotSigner := newRobot(t, snRobot)
	tr, err := BuildOwnershipTransfer(a, BuildOwnershipTransferOptions{RobotDID: snRobot, ToOwner: "did:web:owner-b.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	head, err := BuildOwnershipHead(robotSigner, BuildOwnershipHeadOptions{
		RobotDID: snRobot, Owner: "did:web:owner-b.example.com", HeadTransferID: tr["id"].(string),
	})
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]ed25519.PublicKey{a.DID(): a.PublicKeyEd25519(), snRobot: robotSigner.PublicKeyEd25519()}
	opts := VerifyOwnershipChainOptions{OriginOwner: a.DID(), RobotDID: snRobot, CustodyHead: head}
	ok, res := VerifyOwnershipChain([]map[string]any{tr}, keys, opts)
	if !ok || res.CurrentOwner != "did:web:owner-b.example.com" {
		t.Fatalf("the owner was not confirmed: %v %+v", ok, res)
	}
	// A head the robot did not sign is refused.
	forged, err := BuildOwnershipHead(a, BuildOwnershipHeadOptions{RobotDID: snRobot, Owner: a.DID(), HeadTransferID: tr["id"].(string)})
	if err != nil {
		t.Fatal(err)
	}
	opts.CustodyHead = forged
	if ok, _ := VerifyOwnershipChain([]map[string]any{tr}, keys, opts); ok {
		t.Fatal("a head the robot did not sign was accepted")
	}
	if _, err := BuildOwnershipHead(robotSigner, BuildOwnershipHeadOptions{RobotDID: snRobot}); err == nil {
		t.Fatal("a head with no owner was built")
	}
}

func TestSharedNamePerceptionAppend(t *testing.T) {
	frames := []RecordOptions{
		{SensorID: "cam-1", Modality: "camera", Frame: []byte("frame-a"), Timestamp: "2026-01-01T00:00:00Z"},
		{SensorID: "lidar-1", Modality: "lidar", FrameHash: HashFrame([]byte("scan")), Timestamp: "2026-01-01T00:00:01Z"},
	}
	byAppend, byRecord := NewPerceptionLog(""), NewPerceptionLog("")
	for _, f := range frames {
		x, err1 := byAppend.Append(f)
		y, err2 := byRecord.Record(f)
		if err1 != nil || err2 != nil {
			t.Fatal(err1, err2)
		}
		snSame(t, "entry", x, y)
	}
	if !reflect.DeepEqual(byAppend.Entries(), byRecord.Entries()) {
		t.Fatal("the two logs differ")
	}
	if r := VerifyPerceptionLog(byAppend.Entries(), ""); !r.OK {
		t.Fatal("the appended log does not verify")
	}
	for _, bad := range []RecordOptions{
		{SensorID: "cam", Modality: "sonar", Frame: []byte("x")},
		{Modality: "camera", Frame: []byte("x")},
		{SensorID: "cam", Modality: "camera"},
		{SensorID: "cam", Modality: "camera", Frame: []byte("x"), FrameHash: HashFrame([]byte("x"))},
	} {
		l := NewPerceptionLog("")
		if _, err := l.Append(bad); err == nil {
			t.Fatalf("Append took %+v", bad)
		}
		if l.Count() != 0 {
			t.Fatal("a refused frame was kept")
		}
	}
}

// ---------------------------------------------------------------------------
// PinnedKeys beside TrustedRoots in the robot identity chain
// ---------------------------------------------------------------------------

type snChain struct {
	root, maker, robot        *signer.Signer
	recognized, hw, authority map[string]any
}

func snChainScenario(t *testing.T) snChain {
	t.Helper()
	root := didKeySigner(t, 0x61)
	maker := newRobot(t, "did:web:maker.example.com")
	robot := didKeySigner(t, 0x62)
	recognized, err := signer.BuildRecognizedIssuer(root, signer.RecognizedIssuerOptions{
		IssuerDID: maker.DID(), RecognizedActions: []string{ActionIssueRobotIdentity},
	})
	if err != nil {
		t.Fatal(err)
	}
	hwRoot, err := NewSoftwareRoot(filled(0x63), "TPM")
	if err != nil {
		t.Fatal(err)
	}
	hw, err := MintRobotIdentity(robot, hwRoot, MintOptions{Make: "Acme", Model: "AR-7", Serial: "SN-1"})
	if err != nil {
		t.Fatal(err)
	}
	robotMB, err := robot.PublicKeyMultikey()
	if err != nil {
		t.Fatal(err)
	}
	hwMB, err := hwRoot.PublicKeyMultibase()
	if err != nil {
		t.Fatal(err)
	}
	authority, err := BuildRobotIdentityCredential(maker, BuildRobotIdentityCredentialOptions{
		RobotDID: robot.DID(), HardwareKeyMultibase: robotMB,
		Attributes: map[string]any{"make": "Acme", "model": "AR-7", "serial": "SN-1"}, HardwareRootKeyMultibase: hwMB,
	})
	if err != nil {
		t.Fatal(err)
	}
	return snChain{root, maker, robot, recognized, hw, authority}
}

func (s snChain) verify(pinned, trusted map[string]ed25519.PublicKey) RobotIdentityChainResult {
	return VerifyRobotIdentityChain(s.authority, s.recognized, s.hw, VerifyRobotIdentityChainOptions{
		TrustedRoot: s.root.DID(), RobotPublicKey: s.robot.PublicKeyEd25519(), PinnedKeys: pinned, TrustedRoots: trusted,
	})
}

func TestSharedNamePinnedKeysVerifyADidWebMaker(t *testing.T) {
	s := snChainScenario(t)
	keys := map[string]ed25519.PublicKey{s.maker.DID(): s.maker.PublicKeyEd25519()}
	byNew, byOld := s.verify(keys, nil), s.verify(nil, keys)
	if !reflect.DeepEqual(byNew, byOld) {
		t.Fatalf("the two names differ: %+v %+v", byNew, byOld)
	}
	if !byNew.Ok || !byNew.HardwareRooted || byNew.IssuerDID != s.maker.DID() {
		t.Fatalf("the chain did not verify: %+v", byNew)
	}
}

func TestSharedNameWithoutTheMakersKeyTheChainIsRefused(t *testing.T) {
	s := snChainScenario(t)
	stranger := newRobot(t, "did:web:maker.example.com")
	wrong := map[string]ed25519.PublicKey{s.maker.DID(): stranger.PublicKeyEd25519()}
	for label, r := range map[string]RobotIdentityChainResult{
		"none": s.verify(nil, nil), "pinned": s.verify(wrong, nil), "trusted": s.verify(nil, wrong),
	} {
		if r.Ok {
			t.Errorf("%s: the chain verified without the maker's key", label)
		}
	}
}

func TestSharedNamePinnedKeysAndTrustedRootsTogetherAreRefused(t *testing.T) {
	s := snChainScenario(t)
	keys := map[string]ed25519.PublicKey{s.maker.DID(): s.maker.PublicKeyEd25519()}
	for _, r := range []RobotIdentityChainResult{
		s.verify(keys, keys),
		s.verify(map[string]ed25519.PublicKey{}, map[string]ed25519.PublicKey{}),
		// Refused before anything is read.
		VerifyRobotIdentityChain(nil, nil, nil, VerifyRobotIdentityChainOptions{
			PinnedKeys: keys, TrustedRoots: keys,
		}),
	} {
		if r.Ok || r.Reason != ReasonPinnedKeysTwice {
			t.Fatalf("want the both-names refusal, got %+v", r)
		}
	}
}

// ---------------------------------------------------------------------------
// CheckSignedPhysicalAction: the scope comes only from a signed credential
// ---------------------------------------------------------------------------

type snScope struct {
	maker *signer.Signer
	cred  map[string]any
	keys  Keys
}

func snScopeSetup(t *testing.T) snScope {
	t.Helper()
	maker := newRobot(t, "did:web:maker.example.com")
	return snScope{maker, snBuildScope(t, maker, 50), KeyFor(maker.DID(), maker.PublicKeyEd25519())}
}

func snBuildScope(t *testing.T, s *signer.Signer, force float64) map[string]any {
	t.Helper()
	cred, err := BuildPhysicalScopeCredential(s, BuildPhysicalScopeOptions{
		SubjectDID: snRobot, MaxForceN: fptr(force), MaxSpeedMps: fptr(2.0), MaxSpeedNearHumansMps: fptr(0.5),
		AllowedZones: []string{"cell-1", "cell-2"}, ShiftWindows: []ShiftWindow{{Start: "06:00", End: "18:00"}},
		ValidFrom: snT0, ValidSeconds: 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	return jsonRoundTrip(t, cred)
}

// snSameResult compares two answers; no reasons and an empty list are the same.
func snSameResult(a, b CheckResult) bool {
	if a.OK != b.OK || len(a.Reasons) != len(b.Reasons) {
		return false
	}
	for i := range a.Reasons {
		if a.Reasons[i] != b.Reasons[i] {
			return false
		}
	}
	return true
}

func snRefused(t *testing.T, label string, got CheckResult) {
	t.Helper()
	if !snSameResult(got, CheckResult{Reasons: []string{ReasonScopeNotVerified}}) {
		t.Errorf("%s: want the scope refusal, got %+v", label, got)
	}
}

func TestSharedNameSignedScopeAllowsAnActionInside(t *testing.T) {
	s := snScopeSetup(t)
	act := PhysicalAction{ForceN: fptr(10), SpeedMps: fptr(1.0), NoHumansNear: true, Zone: "cell-1", TimeHm: "07:30"}
	if got := CheckSignedPhysicalAction(s.cred, act, s.keys, "", snNow); !got.OK || len(got.Reasons) != 0 {
		t.Fatalf("want ok, got %+v", got)
	}
}

func TestSharedNameSignedScopeGivesThePlainChecksReasons(t *testing.T) {
	s := snScopeSetup(t)
	act := PhysicalAction{ForceN: fptr(60), SpeedMps: fptr(1.0), NearHumans: true, Zone: "cell-9", TimeHm: "23:00"}
	scope := s.cred["credentialSubject"].(map[string]any)["physicalScope"].(map[string]any)
	got := CheckSignedPhysicalAction(s.cred, act, s.keys, "", snNow)
	if got.OK || !snSameResult(got, CheckPhysicalAction(scope, act)) || len(got.Reasons) < 3 {
		t.Fatalf("got %+v", got)
	}
}

func TestSharedNameSignedScopeRefusesAChangedOrForgedScope(t *testing.T) {
	s := snScopeSetup(t)
	act := PhysicalAction{ForceN: fptr(60)}
	changed := jsonRoundTrip(t, s.cred)
	changed["credentialSubject"].(map[string]any)["physicalScope"].(map[string]any)["maxForceN"] = 5000.0
	snRefused(t, "changed", CheckSignedPhysicalAction(changed, act, s.keys, "", snNow))

	forger := newRobot(t, "did:web:maker.example.com")
	forged := snBuildScope(t, forger, 5000)
	if forged["issuer"] != s.cred["issuer"] {
		t.Fatal("the forger names the same maker")
	}
	snRefused(t, "forged", CheckSignedPhysicalAction(forged, act, s.keys, "", snNow))
}

func TestSharedNameSignedScopeNeedsAUsableKey(t *testing.T) {
	s := snScopeSetup(t)
	act := PhysicalAction{ForceN: fptr(1), SpeedMps: fptr(0.1), Zone: "cell-1", TimeHm: "07:30"}
	other := newRobot(t, "did:web:someone-else.example.com")
	for label, keys := range map[string]Keys{
		"none":             {},
		"empty map":        KeyMap(map[string]ed25519.PublicKey{}),
		"other did":        KeyFor(other.DID(), other.PublicKeyEd25519()),
		"resolver unknown": {Resolver: func(string) ed25519.PublicKey { return nil }},
		"pinned only":      PinnedDID(s.maker.DID()),
		"bare key":         BareKey(s.maker.PublicKeyEd25519()),
		"not a did":        KeyMap(map[string]ed25519.PublicKey{"maker": s.maker.PublicKeyEd25519()}),
	} {
		snRefused(t, label, CheckSignedPhysicalAction(s.cred, act, keys, "", snNow))
	}
	// A resolver that knows the maker works.
	res := Keys{Resolver: func(did string) ed25519.PublicKey {
		if did == s.maker.DID() {
			return s.maker.PublicKeyEd25519()
		}
		return nil
	}}
	if got := CheckSignedPhysicalAction(s.cred, act, res, "", snNow); !got.OK {
		t.Fatalf("a resolver with the maker's key was refused: %+v", got)
	}
}

func TestSharedNameSignedScopeDidKeyMakerUnderItsOwnBareKey(t *testing.T) {
	maker := didKeySigner(t, 0x64)
	cred := snBuildScope(t, maker, 50)
	act := PhysicalAction{ForceN: fptr(1), SpeedMps: fptr(0.1), Zone: "cell-1", TimeHm: "07:30"}
	if got := CheckSignedPhysicalAction(cred, act, BareKey(maker.PublicKeyEd25519()), "", snNow); !got.OK {
		t.Fatalf("the did:key maker was refused: %+v", got)
	}
	other := didKeySigner(t, 0x65)
	snRefused(t, "other bare key", CheckSignedPhysicalAction(cred, act, BareKey(other.PublicKeyEd25519()), "", snNow))
}

func TestSharedNameSignedScopeWindowAndRobot(t *testing.T) {
	s := snScopeSetup(t)
	act := PhysicalAction{ForceN: fptr(1), SpeedMps: fptr(0.1), Zone: "cell-1", TimeHm: "07:30"}
	snRefused(t, "early", CheckSignedPhysicalAction(s.cred, act, s.keys, "", snT0.Add(-5*time.Minute)))
	snRefused(t, "late", CheckSignedPhysicalAction(s.cred, act, s.keys, "", snT0.Add(2*time.Hour)))
	if got := CheckSignedPhysicalAction(s.cred, act, s.keys, snRobot, snNow); !got.OK {
		t.Fatalf("the named robot was refused: %+v", got)
	}
	snRefused(t, "wrong robot", CheckSignedPhysicalAction(s.cred, act, s.keys, "did:web:other.example.com", snNow))
}

func TestSharedNameSignedScopeRefusesAnUnknownMemberEvenWhenSigned(t *testing.T) {
	s := snScopeSetup(t)
	extra := jsonRoundTrip(t, s.cred)
	delete(extra, "proof")
	extra["credentialSubject"].(map[string]any)["physicalScope"].(map[string]any)["maxForceKn"] = 1.0
	if _, err := s.maker.AttachProof(extra); err != nil {
		t.Fatal(err)
	}
	if got := CheckSignedPhysicalAction(extra, PhysicalAction{ForceN: fptr(60)}, s.keys, "", snNow); got.OK {
		t.Fatal("a scope with an unknown member was used")
	}
}

func TestSharedNameSignedScopeRefusesBrokenCredentials(t *testing.T) {
	s := snScopeSetup(t)
	act := PhysicalAction{ForceN: fptr(1)}
	for label, mangle := range map[string]func(map[string]any){
		"no proof":      func(c map[string]any) { delete(c, "proof") },
		"wrong purpose": func(c map[string]any) { c["proof"].(map[string]any)["proofPurpose"] = "authentication" },
		"wrong type":    func(c map[string]any) { c["type"] = []any{"VerifiableCredential"} },
		"no scope":      func(c map[string]any) { delete(c["credentialSubject"].(map[string]any), "physicalScope") },
		"no subject":    func(c map[string]any) { delete(c, "credentialSubject") },
	} {
		bad := jsonRoundTrip(t, s.cred)
		mangle(bad)
		if got := CheckSignedPhysicalAction(bad, act, s.keys, "", snNow); got.OK {
			t.Errorf("%s: a broken credential was used", label)
		}
	}
	for label, cred := range map[string]map[string]any{"nil": nil, "empty": {}} {
		snRefused(t, label, CheckSignedPhysicalAction(cred, act, s.keys, "", snNow))
	}
}

func TestSharedNameSignedScopeUnreadableActionGivesThePlainAnswer(t *testing.T) {
	s := snScopeSetup(t)
	for label, act := range map[string]PhysicalAction{
		"nan":      {ForceN: fptr(math.NaN())},
		"inf":      {SpeedMps: fptr(math.Inf(1))},
		"negative": {ForceN: fptr(-1)},
	} {
		got := CheckSignedPhysicalAction(s.cred, act, s.keys, "", snNow)
		scope := s.cred["credentialSubject"].(map[string]any)["physicalScope"].(map[string]any)
		if got.OK || !snSameResult(got, CheckPhysicalAction(scope, act)) {
			t.Errorf("%s: got %+v", label, got)
		}
	}
	// A time that is not HH:MM is read against the signed shift windows, so
	// the answer is the plain check's on the signed scope.
	scope := s.cred["credentialSubject"].(map[string]any)["physicalScope"].(map[string]any)
	for _, hm := range []string{"7:30", "07:30:00", "24:00", "ab:cd"} {
		act := PhysicalAction{TimeHm: hm}
		got := CheckSignedPhysicalAction(s.cred, act, s.keys, "", snNow)
		if got.OK || !snSameResult(got, CheckPhysicalAction(scope, act)) {
			t.Errorf("time %q: got %+v", hm, got)
		}
	}
}

func TestSharedNameSignedScopeMatchesVerifyThenCheck(t *testing.T) {
	s := snScopeSetup(t)
	other := newRobot(t, "did:web:other.example.com")
	rng := rand.New(rand.NewSource(20261224))
	pick := func(xs ...any) any { return xs[rng.Intn(len(xs))] }
	num := func(xs ...any) *float64 {
		x := pick(xs...)
		if x == nil {
			return nil
		}
		return fptr(x.(float64))
	}
	for i := 0; i < 300; i++ {
		c := jsonRoundTrip(t, s.cred)
		roll := rng.Float64()
		switch {
		case roll < 0.15:
			c["credentialSubject"].(map[string]any)["physicalScope"].(map[string]any)["maxForceN"] = pick(5.0, 500.0)
		case roll < 0.2:
			c["credentialSubject"].(map[string]any)["id"] = "did:web:other.example.com"
		}
		keys := s.keys
		if rng.Float64() >= 0.85 {
			keys = KeyFor(s.maker.DID(), other.PublicKeyEd25519())
		}
		now := snNow.Add(time.Duration(pick(-30, 0, 20, 90).(int)) * time.Minute)
		act := PhysicalAction{
			ForceN:     num(nil, 0.0, 10.0, 49.99, 50.0, 50.01, 80.0),
			SpeedMps:   num(nil, 0.3, 0.5, 1.0, 2.0, 2.5),
			NearHumans: rng.Float64() < 0.5,
			Zone:       pick("", "cell-1", "cell-2", "cell-3").(string),
			TimeHm:     pick("", "05:59", "06:00", "12:00", "18:00", "18:01", "25:00").(string),
		}
		subject := pick("", snRobot, "did:web:other.example.com").(string)
		got := CheckSignedPhysicalAction(c, act, keys, subject, now)
		var want CheckResult
		if ok, scope := VerifyPhysicalScopeCredential(c, keys, subject, now); !ok {
			want = CheckResult{Reasons: []string{ReasonScopeNotVerified}}
		} else {
			want = CheckPhysicalAction(scope, act)
		}
		if !snSameResult(got, want) {
			t.Fatalf("case %d: got %+v, want %+v (%+v %q %v)", i, got, want, act, subject, now)
		}
	}
}

// ---------------------------------------------------------------------------
// CheckRobotCredentialStatus: the list's signature is always checked
// ---------------------------------------------------------------------------

func snStatusAnswer(res bool, err error) map[string]any {
	if err != nil {
		return map[string]any{"result": nil, "error": true}
	}
	return map[string]any{"result": res, "error": false}
}

func TestSharedNameStatusVectorsWithKeys(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range snCases(t, "parity_vector.json", "status_check") {
		if c["keys"] == nil {
			continue
		}
		now := snNowOf(t, c)
		keys := KeyMap(bindingKeyMap(t, c["keys"]))
		cred, list := parityMap(c["credential"]), parityMap(c["statusList"])
		got := snStatusAnswer(CheckRobotCredentialStatus(cred, list, "", keys, now))
		snSame(t, c["name"].(string), got, snStatusAnswer(CheckCredentialStatusSigned(cred, list, "", keys, now)))
		snSame(t, c["name"].(string), got, c["expect"])
		b, _ := json.Marshal(got)
		seen[string(b)] = true
	}
	if len(seen) < 3 {
		t.Fatalf("the status cases need revoked, clear and an error, got %v", seen)
	}
}

func snSignedStatusCase(t *testing.T) map[string]any {
	t.Helper()
	for _, c := range snCases(t, "parity_vector.json", "status_check") {
		if c["keys"] == nil {
			continue
		}
		if e := c["expect"].(map[string]any); e["result"] == true && e["error"] == false {
			return c
		}
	}
	t.Fatal("no revoked case with keys")
	return nil
}

func TestSharedNameStatusEditedListIsNeverRead(t *testing.T) {
	var edited map[string]any
	for _, c := range snCases(t, "parity_vector.json", "status_check") {
		if c["keys"] == nil {
			edited = c
			break
		}
	}
	if edited == nil {
		t.Fatal("no case without keys")
	}
	cred, list := parityMap(edited["credential"]), parityMap(edited["statusList"])
	// The earlier name reads the bit when it is given no keys.
	if res, err := CheckCredentialStatus(cred, list, ""); err != nil || !res {
		t.Fatalf("the earlier name read %v %v", res, err)
	}
	for label, keys := range map[string]Keys{"none": {}, "empty map": KeyMap(map[string]ed25519.PublicKey{}), "pinned only": PinnedDID(IssuerID(list["issuer"]))} {
		_, err := CheckRobotCredentialStatus(cred, list, "", keys, snNow)
		if err == nil || err.Error() != ReasonKeysNeeded {
			t.Errorf("%s: want the keys-needed refusal, got %v", label, err)
		}
	}
	signed := snSignedStatusCase(t)
	if _, err := CheckRobotCredentialStatus(cred, list, "", KeyMap(bindingKeyMap(t, signed["keys"])), snNowOf(t, signed)); err == nil {
		t.Fatal("an edited list was read")
	}
}

func TestSharedNameStatusListThatDoesNotVerifyIsAnError(t *testing.T) {
	c := snSignedStatusCase(t)
	now := snNowOf(t, c)
	cred, list := parityMap(c["credential"]), parityMap(c["statusList"])
	for label, k := range map[string]ed25519.PublicKey{
		"no key": nil, "wrong key": make(ed25519.PublicKey, 32), "short key": ed25519.PublicKey("short"),
	} {
		k := k
		keys := Keys{Resolver: func(string) ed25519.PublicKey { return k }}
		if _, err := CheckRobotCredentialStatus(cred, list, "", keys, now); err == nil {
			t.Errorf("%s: a list that does not verify was read", label)
		}
	}
	other := newRobot(t, "did:web:other.example.com")
	if _, err := CheckRobotCredentialStatus(cred, list, "", KeyFor(other.DID(), other.PublicKeyEd25519()), now); err == nil {
		t.Fatal("a list with no key for its issuer was read")
	}
}

func TestSharedNameStatusProofDatesAreCheckedAtNow(t *testing.T) {
	c := snSignedStatusCase(t)
	cred, list := parityMap(c["credential"]), parityMap(c["statusList"])
	keys := KeyMap(bindingKeyMap(t, c["keys"]))
	at := time.Date(2026, 1, 1, 0, 2, 0, 0, time.UTC)
	if res, err := CheckRobotCredentialStatus(cred, list, "", keys, at); err != nil || !res {
		t.Fatalf("at the list's time: %v %v", res, err)
	}
	if _, err := CheckRobotCredentialStatus(cred, list, "", keys, at.Add(-24*time.Hour)); err == nil {
		t.Fatal("a list from the future was read")
	}
}

func TestSharedNameStatusResolverThatEditsTheListNeverClears(t *testing.T) {
	c := snSignedStatusCase(t)
	cred, list := parityMap(c["credential"]), jsonRoundTrip(t, parityMap(c["statusList"]))
	inner := bindingKeyMap(t, c["keys"])
	keys := Keys{Resolver: func(did string) ed25519.PublicKey {
		list["credentialSubject"].(map[string]any)["encodedList"] = "uH4sIAAAAAAAAA-3BMQEAAADCoPVPbQwfoAAAAAAAAAAAAAAAAAAAAIC3AYbSVKsAQAAA"
		return inner[did]
	}}
	if res, err := CheckRobotCredentialStatus(cred, list, "", keys, snNowOf(t, c)); err == nil && !res {
		t.Fatal("a resolver that edits the list turned a revoked credential clear")
	}
}

func TestSharedNameStatusNoEntryForThePurposeIsNotRevoked(t *testing.T) {
	for _, c := range snCases(t, "parity_vector.json", "status_check") {
		if !strings.Contains(c["name"].(string), "no entry for the purpose") {
			continue
		}
		res, err := CheckRobotCredentialStatus(parityMap(c["credential"]), parityMap(c["statusList"]), "",
			KeyMap(bindingKeyMap(t, c["keys"])), snNowOf(t, c))
		if err != nil || res {
			t.Fatalf("got %v %v", res, err)
		}
		return
	}
	t.Fatal("no case without an entry for the purpose")
}

func TestSharedNameSignedScopeRefusesAnEmptyOrLeftOutZoneOrTime(t *testing.T) {
	s := snScopeSetup(t)
	scope := s.cred["credentialSubject"].(map[string]any)["physicalScope"].(map[string]any)
	for label, act := range map[string]PhysicalAction{
		"zone and time left out": {ForceN: fptr(1), SpeedMps: fptr(0.1)},
		"empty zone":             {ForceN: fptr(1), SpeedMps: fptr(0.1), ZoneGiven: true, TimeHm: "07:30"},
		"empty time":             {ForceN: fptr(1), SpeedMps: fptr(0.1), Zone: "cell-1", TimeHmGiven: true},
	} {
		signed := CheckSignedPhysicalAction(s.cred, act, s.keys, "", snNow)
		plain := CheckPhysicalAction(scope, act)
		if signed.OK || plain.OK || !snSameResult(signed, plain) {
			t.Errorf("%s: want the same no from both, got %+v and %+v", label, signed, plain)
		}
	}
}
