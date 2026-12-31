package robotics

// Robot credentials under the real post-quantum defaults: a builder signs
// with both proofs (Ed25519 and ML-DSA), and a check needs both. Each test
// here turns the defaults on with realDefaults; the rest of the package runs
// Ed25519 alone (see TestMain).

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

const (
	bpRobot     = "did:web:robot.example.com"
	bpCapture   = "capture-1"
	bpBystander = "did:web:bystander.example.com"
)

// bpKind is one kind of robot credential: how to build it with a choice of
// proofs, and how to check it with a key source.
type bpKind struct {
	name   string
	issuer string
	build  func(s *signer.Signer, pq *bool) (map[string]any, error)
	verify func(cred map[string]any, keys Keys) bool
}

func bpKinds() []bpKind {
	captureHash := HashCapture([]byte(bpCapture))
	return []bpKind{
		{"scope", "did:web:maker.example.com",
			func(s *signer.Signer, pq *bool) (map[string]any, error) {
				return BuildPhysicalScopeCredential(s, BuildPhysicalScopeOptions{
					SubjectDID: bpRobot, MaxForceN: fptr(20), ValidSeconds: 3600, PostQuantum: pq,
				})
			},
			func(cred map[string]any, keys Keys) bool {
				ok, _ := VerifyPhysicalScopeCredential(cred, keys, bpRobot, noTime)
				return ok
			}},
		{"heartbeat", bpRobot,
			func(s *signer.Signer, pq *bool) (map[string]any, error) {
				c := NewMotionCollector(vectorScope())
				_ = c.Record(MotionRecord{ForceN: fptr(12.0), SpeedMps: fptr(0.4), NoHumansNear: true, Zone: "cell-3"})
				return BuildRobotHeartbeat(s, BuildHeartbeatOptions{
					SessionID: "sess-1", IntervalIndex: 3, MotionDigest: c.Digest(), IntervalSeconds: 30, PostQuantum: pq,
				})
			},
			func(cred map[string]any, keys Keys) bool {
				ok, _ := VerifyRobotHeartbeat(cred, keys, noTime)
				return ok
			}},
		{"access grant", "did:web:operator.example.com",
			func(s *signer.Signer, pq *bool) (map[string]any, error) {
				return BuildAccessGrant(s, BuildAccessGrantOptions{
					RobotDID: bpRobot, Resource: "door-3", Operations: []string{"open"}, ValidSeconds: 3600, PostQuantum: pq,
				})
			},
			func(cred map[string]any, keys Keys) bool {
				ok, _ := VerifyAccessGrant(cred, keys, VerifyAccessGrantOptions{})
				return ok
			}},
		{"consent token", bpBystander,
			func(s *signer.Signer, pq *bool) (map[string]any, error) {
				return BuildConsentToken(s, BuildConsentTokenOptions{
					BystanderDID: s.DID(), CaptureHash: captureHash, RobotDID: bpRobot, ValidSeconds: 3600, PostQuantum: pq,
				})
			},
			func(cred map[string]any, keys Keys) bool {
				ok, _ := VerifyConsentToken(cred, keys, captureHash, bpRobot, noTime)
				return ok
			}},
		{"wear", bpRobot,
			func(s *signer.Signer, pq *bool) (map[string]any, error) {
				return BuildWearAttestation(s, BuildWearAttestationOptions{RobotDID: s.DID(), WearLevel: 0.2, PostQuantum: pq})
			},
			func(cred map[string]any, keys Keys) bool {
				ok, _ := VerifyWearAttestation(cred, keys, noTime)
				return ok
			}},
		{"freshness token", "did:web:relay.example.com",
			func(s *signer.Signer, pq *bool) (map[string]any, error) {
				return BuildFreshnessToken(s, bpRobot, 7, "n-7", Signing{PostQuantum: pq})
			},
			func(cred map[string]any, keys Keys) bool {
				subject, err := VerifyFreshnessToken(cred, keys, bpRobot, ExpectingNonce(7, "n-7"), noTime)
				return err == nil && subject != nil
			}},
		{"lease", "did:web:owner.example.com",
			func(s *signer.Signer, pq *bool) (map[string]any, error) {
				return BuildDelegationLease(s, BuildLeaseOptions{
					RobotDID: bpRobot, LeaseID: "lease-1", Scope: vectorScope(), ValidSeconds: 3600, PostQuantum: pq,
				})
			},
			func(cred map[string]any, keys Keys) bool {
				ok, _ := VerifyDelegationLease(cred, keys, VerifyLeaseOptions{ExpectedRobot: bpRobot})
				return ok
			}},
		{"decommission", "did:web:authority.example.com",
			func(s *signer.Signer, pq *bool) (map[string]any, error) {
				return BuildDecommission(s, BuildDecommissionOptions{
					RobotDID: bpRobot, Reason: "end of service", ValidSeconds: 3600, PostQuantum: pq,
				})
			},
			func(cred map[string]any, keys Keys) bool {
				ok, _ := VerifyDecommission(cred, keys, VerifyDecommissionOptions{RobotDID: bpRobot})
				return ok
			}},
	}
}

// edOnlySigner is a signer that holds the Ed25519 key alone.
func edOnlySigner(t *testing.T, did string) *signer.Signer {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	s, err := signer.New(signer.Config{DID: did, Ed25519Seed: seed})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// both trusts s's Ed25519 and ML-DSA keys for its DID.
func both(s *signer.Signer) Keys {
	return BothKeysFor(s.DID(), s.PublicKeyEd25519(), s.PublicKeyMLDSA())
}

// deepCopy copies a decoded JSON value, so a test can change one copy.
func deepCopy(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, item := range x {
			out[k] = deepCopy(item)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = deepCopy(item)
		}
		return out
	}
	return v
}

// cut is cred with its proof set stripped to the Ed25519 member.
func cut(t *testing.T, cred map[string]any) map[string]any {
	t.Helper()
	out := deepCopy(cred).(map[string]any)
	proofs, ok := out["proof"].([]any)
	if !ok || len(proofs) != 2 {
		t.Fatalf("not a proof set: %v", cred["proof"])
	}
	out["proof"] = proofs[0]
	return out
}

// changedMLDSA is cred with one character of its ML-DSA proofValue changed.
func changedMLDSA(t *testing.T, cred map[string]any) map[string]any {
	t.Helper()
	out := deepCopy(cred).(map[string]any)
	ml := out["proof"].([]any)[1].(map[string]any)
	value := []byte(ml["proofValue"].(string))
	i := len(value) / 2
	if value[i] == 'A' {
		value[i] = 'B'
	} else {
		value[i] = 'A'
	}
	ml["proofValue"] = string(value)
	return out
}

func TestBothProofsByDefault(t *testing.T) {
	realDefaults(t)
	for _, k := range bpKinds() {
		s := newRobot(t, k.issuer)
		cred, err := k.build(s, nil)
		if err != nil {
			t.Fatalf("%s: %v", k.name, err)
		}
		proofs, ok := cred["proof"].([]any)
		if !ok || len(proofs) != 2 {
			t.Fatalf("%s: want a proof set of two, got %v", k.name, cred["proof"])
		}
		ed, ml := proofs[0].(map[string]any), proofs[1].(map[string]any)
		if ed["cryptosuite"] != ClassicalCryptosuite || ml["cryptosuite"] != PostQuantumCryptosuite {
			t.Fatalf("%s: suites %v then %v", k.name, ed["cryptosuite"], ml["cryptosuite"])
		}
		if ml["verificationMethod"] != s.DID()+"#key-2" {
			t.Fatalf("%s: ML-DSA verificationMethod %v", k.name, ml["verificationMethod"])
		}
		if !k.verify(cred, both(s)) {
			t.Errorf("%s: a credential with both proofs was refused under both keys", k.name)
		}
	}
}

func TestBothProofsRefuseASignerThatCannotSignMLDSA(t *testing.T) {
	realDefaults(t)
	for _, k := range bpKinds() {
		plain := edOnlySigner(t, k.issuer)
		if _, err := k.build(plain, nil); err == nil || !strings.Contains(err.Error(), "holds no post-quantum key") {
			t.Errorf("%s: a signer with no ML-DSA key: %v", k.name, err)
		}
		local := newRobot(t, k.issuer)
		backend, err := signer.NewBackend(local.DID(), local.PublicKeyEd25519(), func(msg []byte) []byte {
			sig, _ := local.SignBytes(msg)
			return sig
		}, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := k.build(backend, nil); err == nil || !strings.Contains(err.Error(), "held elsewhere") {
			t.Errorf("%s: a backend signer: %v", k.name, err)
		}
		// The Ed25519-only signer signs with the opt-out.
		if _, err := k.build(plain, signer.Bool(false)); err != nil {
			t.Errorf("%s: the opt-out: %v", k.name, err)
		}
	}
}

func TestBothProofsOptOutAndTheCheckRule(t *testing.T) {
	realDefaults(t)
	for _, k := range bpKinds() {
		s := newRobot(t, k.issuer)
		other := newRobot(t, k.issuer)
		alone, err := k.build(s, signer.Bool(false))
		if err != nil {
			t.Fatalf("%s: %v", k.name, err)
		}
		if p, ok := alone["proof"].(map[string]any); !ok || p["cryptosuite"] != ClassicalCryptosuite {
			t.Fatalf("%s: the opt-out signs one Ed25519 proof, got %v", k.name, alone["proof"])
		}
		edOnly := KeyFor(s.DID(), s.PublicKeyEd25519())
		relaxed := edOnly
		relaxed.RequirePostQuantum = signer.Bool(false)
		bothRelaxed := both(s)
		bothRelaxed.RequirePostQuantum = signer.Bool(false)

		// The Ed25519 proof alone: refused by default, taken with the
		// opt-out, and refused when the issuer's ML-DSA key is known.
		if k.verify(alone, edOnly) {
			t.Errorf("%s: the Ed25519 proof alone passed the default rule", k.name)
		}
		if !k.verify(alone, relaxed) {
			t.Errorf("%s: the Ed25519 proof alone was refused with the opt-out", k.name)
		}
		if k.verify(alone, bothRelaxed) {
			t.Errorf("%s: a known ML-DSA key let the Ed25519 proof alone pass", k.name)
		}

		set, err := k.build(s, nil)
		if err != nil {
			t.Fatalf("%s: %v", k.name, err)
		}
		// A proof set with no ML-DSA key known: refused by default, the
		// Ed25519 member decides with the opt-out.
		if k.verify(set, edOnly) {
			t.Errorf("%s: a proof set passed with no ML-DSA key known", k.name)
		}
		if !k.verify(set, relaxed) {
			t.Errorf("%s: a proof set was refused with the opt-out", k.name)
		}
		// A wrong ML-DSA key, a changed ML-DSA proof and a cut ML-DSA proof.
		wrong := BothKeysFor(s.DID(), s.PublicKeyEd25519(), other.PublicKeyMLDSA())
		if k.verify(set, wrong) {
			t.Errorf("%s: a proof set passed under a wrong ML-DSA key", k.name)
		}
		if k.verify(changedMLDSA(t, set), both(s)) {
			t.Errorf("%s: a changed ML-DSA proofValue passed", k.name)
		}
		if k.verify(cut(t, set), both(s)) || k.verify(cut(t, set), bothRelaxed) {
			t.Errorf("%s: a proof set cut to its Ed25519 proof passed with the ML-DSA key known", k.name)
		}
	}
}

func TestBothProofsHandshake(t *testing.T) {
	realDefaults(t)
	a := newRobot(t, didA)
	b := newRobot(t, didB)
	policyB := NewTrustPolicy([]string{"robot-a.example.com"}, false)
	hello, err := BuildHello(a, BuildHelloOptions{ProposedScope: []string{"lift", "carry"}, PeerDID: didB})
	if err != nil {
		t.Fatal(err)
	}
	if proofs, ok := hello["proof"].([]any); !ok || len(proofs) != 2 {
		t.Fatalf("the HELLO does not carry both proofs: %v", hello["proof"])
	}
	acceptOpts := BuildAcceptOptions{Hello: hello, HelloKeys: both(a), Policy: policyB, OfferedScope: []string{"carry"}}
	// A HELLO cut to its Ed25519 proof is refused when A's ML-DSA key is known.
	cutOpts := acceptOpts
	cutOpts.Hello = cut(t, hello)
	if _, err := BuildAccept(b, cutOpts); err == nil {
		t.Fatal("B accepted a HELLO cut to its Ed25519 proof")
	}
	// With no ML-DSA key known for A, the default rule refuses the HELLO.
	noKey := acceptOpts
	noKey.HelloKeys = KeyFor(didA, a.PublicKeyEd25519())
	if _, err := BuildAccept(b, noKey); err == nil {
		t.Fatal("B accepted a HELLO with no ML-DSA key known for A")
	}
	accept, err := BuildAccept(b, acceptOpts)
	if err != nil {
		t.Fatalf("accept: %v", err)
	}
	ok, session := VerifyAccept(accept, both(b), VerifyAcceptOptions{Hello: hello, ExpectedNonce: hello["nonce"].(string)})
	if !ok {
		t.Fatal("A refused B's ACCEPT with both proofs")
	}
	if ok, _ := VerifyAccept(cut(t, accept), both(b), VerifyAcceptOptions{Hello: hello}); ok {
		t.Fatal("A took an ACCEPT cut to its Ed25519 proof")
	}
	confirm, err := BuildConfirm(a, *session)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyConfirm(confirm, both(a), accept, noTime) {
		t.Fatal("B refused A's CONFIRM with both proofs")
	}
	if VerifyConfirm(cut(t, confirm), both(a), accept, noTime) {
		t.Fatal("B took a CONFIRM cut to its Ed25519 proof")
	}
	// The CONFIRM opt-out signs one proof, which the default rule refuses.
	alone, err := BuildConfirm(a, *session, Signing{PostQuantum: signer.Bool(false)})
	if err != nil {
		t.Fatal(err)
	}
	relaxed := KeyFor(didA, a.PublicKeyEd25519())
	if VerifyConfirm(alone, relaxed, accept, noTime) {
		t.Fatal("an Ed25519-alone CONFIRM passed the default rule")
	}
	relaxed.RequirePostQuantum = signer.Bool(false)
	if !VerifyConfirm(alone, relaxed, accept, noTime) {
		t.Fatal("an Ed25519-alone CONFIRM was refused with the opt-out")
	}
}

func TestBothProofsHandoverAckNamesTheWholeProofSet(t *testing.T) {
	realDefaults(t)
	robot := newRobot(t, bpRobot)
	op := newRobot(t, "did:web:op.example.com")
	scope := map[string]any{"maxForceN": 20.0, "maxSpeedNearHumansMps": 0.25}
	handover, err := BuildHumanHandover(robot, BuildHumanHandoverOptions{
		Recipient: op.DID(), ObjectID: "cup", ForceN: 5, SpeedMps: 0.2, Scope: scope, HandoverAt: bindNow,
	})
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := VerifyHumanHandover(handover, both(robot), scope, bindNow); !ok {
		t.Fatal("the handover with both proofs was refused")
	}
	if ok, _ := VerifyHumanHandover(cut(t, handover), both(robot), scope, bindNow); ok {
		t.Fatal("a handover cut to its Ed25519 proof passed")
	}
	ack, err := BuildHandoverAck(op, handover, bindNow)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := VerifyHandoverAck(ack, both(op), handover, bindNow); !ok {
		t.Fatal("the ack over the real handover was refused")
	}
	relaxed := both(op)
	relaxed.RequirePostQuantum = signer.Bool(false)
	if ok, _ := VerifyHandoverAck(ack, relaxed, cut(t, handover), bindNow); ok {
		t.Fatal("the ack passed with the handover cut to its Ed25519 proof")
	}
}

func TestBothProofsWearChainLinksByProofReference(t *testing.T) {
	realDefaults(t)
	robot := newRobot(t, bpRobot)
	t0 := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	t1 := t0.Add(10 * time.Minute)
	reading := func(level float64, prev string, at time.Time) map[string]any {
		cred, err := BuildWearAttestation(robot, BuildWearAttestationOptions{
			RobotDID: robot.DID(), WearLevel: level, PrevProof: prev, AttestedAt: at, ValidFrom: at,
		})
		if err != nil {
			t.Fatal(err)
		}
		return cred
	}
	a := reading(0.1, "", t0)
	ref := ProofReference(a)
	if !strings.HasPrefix(ref, "u") {
		t.Fatalf("the reference of a proof set starts with u: %q", ref)
	}
	b := reading(0.2, ref, t1)
	if ok, _ := VerifyWearChain([]map[string]any{a, b}, both(robot), VerifyWearChainOptions{}); !ok {
		t.Fatal("a wear chain linked by ProofReference was refused")
	}
	// A link that names the Ed25519 proofValue alone does not name the set.
	edValue := a["proof"].([]any)[0].(map[string]any)["proofValue"].(string)
	old := reading(0.2, edValue, t1)
	if ok, _ := VerifyWearChain([]map[string]any{a, old}, both(robot), VerifyWearChainOptions{}); ok {
		t.Fatal("a wear chain linked by the Ed25519 proofValue alone passed")
	}
	// A history cut short links to the part already held.
	if ok, _ := VerifyWearChain([]map[string]any{b}, both(robot), VerifyWearChainOptions{FromProof: ref}); !ok {
		t.Fatal("a history linking to FromProof was refused")
	}
}
