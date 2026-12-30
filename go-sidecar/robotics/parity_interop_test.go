// Cross-language interop for the robotics parity functions: every case of
// test-vectors/robotics/parity_vector.json (Python-signed, with the Python
// reference's verdicts) through the Go SDK.
package robotics

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

func parityMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func optI64(v any) *int64 {
	if f, ok := v.(float64); ok {
		i := int64(f)
		return &i
	}
	return nil
}

func runParityCase(t *testing.T, c map[string]any) map[string]any {
	nowStr, _ := c["now"].(string)
	if nowStr == "" {
		nowStr = "2026-01-01T00:02:00Z"
	}
	now, _ := TimeOf(nowStr)
	keys := func() Keys {
		if c["keys"] == nil {
			return Keys{}
		}
		return KeyMap(bindingKeyMap(t, c["keys"]))
	}
	switch c["kind"] {
	case "odd_credential":
		var trusted map[string]bool
		if l, ok := c["trustedOperators"].([]any); ok {
			trusted = map[string]bool{}
			for _, x := range l {
				trusted[x.(string)] = true
			}
		}
		robot, _ := c["robotDid"].(string)
		ok, d := VerifyODDCredential(parityMap(c["credential"]), keys(), robot, trusted, now)
		var dv any
		if ok {
			dv = d
		}
		return map[string]any{"ok": ok, "domain": dv}
	case "check_in_domain":
		r := CheckInDomain(parityMap(c["domain"]), parityMap(c["observed"]))
		codes := []string{}
		for _, x := range r.Reasons {
			codes = append(codes, strings.SplitN(x, ":", 2)[0])
		}
		return map[string]any{"ok": r.OK, "codes": codes}
	case "odd_conformance":
		ok, s := VerifyODDConformance(parityMap(c["credential"]), keys(), parityMap(c["domain"]), now)
		var in any
		if ok {
			in = s["inDomain"]
		}
		return map[string]any{"ok": ok, "inDomain": in}
	case "human_handover":
		ok, _ := VerifyHumanHandover(parityMap(c["credential"]), keys(), parityMap(c["scope"]), now)
		return map[string]any{"ok": ok}
	case "handover_ack":
		ok, _ := VerifyHandoverAck(parityMap(c["credential"]), keys(), parityMap(c["handover"]), now)
		return map[string]any{"ok": ok}
	case "validity_witness":
		ok, epoch, err := VerifyValidityWitness(parityMap(c["witness"]), parityMap(c["signedRoot"]), keys(),
			c["credentialId"].(string), int64(c["verifierEpoch"].(float64)), c["tier"].(string),
			optI64(c["maxEpochGap"]), optI64(c["seenEpoch"]), now)
		if err != nil {
			t.Fatal(err)
		}
		var ev any
		if ok {
			ev = epoch
		}
		return map[string]any{"ok": ok, "epoch": ev}
	case "snapshot_freshness":
		v := EvaluateSnapshotFreshness(c["tier"].(string), parityMap(c["credentialStatus"]), parityMap(c["snapshot"]),
			c["credentialIssuer"].(string), keys(), now, nil, 30)
		var st any
		if v.HasStaleness {
			st = v.StalenessSecond
		}
		return map[string]any{"allow": v.Allow, "tier": v.Tier, "stalenessSeconds": st}
	case "status_check":
		var res bool
		var err error
		if c["keys"] != nil {
			res, err = CheckRobotCredentialStatus(parityMap(c["credential"]), parityMap(c["statusList"]), "", keys(), now)
		} else {
			res, err = CheckCredentialStatus(parityMap(c["credential"]), parityMap(c["statusList"]), "")
		}
		if err != nil {
			return map[string]any{"result": nil, "error": true}
		}
		return map[string]any{"result": res, "error": false}
	case "pq_mldsa_map":
		ok := VerifyRobotCredential(parityMap(c["credential"]), KeyMap(bindingKeyMap(t, c["edKeys"])),
			VerifyRobotCredentialOptions{MldsaPublicKey: c["mldsaKeys"], Now: now})
		return map[string]any{"ok": ok}
	case "passport_issuer":
		ok, s := VerifyPassport(parityMap(c["credential"]), keys(), VerifyPassportOptions{Now: now})
		var iss any
		if ok {
			iss = s.Issuer
		}
		return map[string]any{"ok": ok, "issuer": iss}
	case "swarm_membership":
		sid, _ := c["swarmId"].(string)
		cd, _ := c["coordinatorDid"].(string)
		ok, _ := VerifySwarmMembership(parityMap(c["credential"]), keys(), sid, cd, now)
		return map[string]any{"ok": ok}
	case "collective_action":
		var ms []map[string]any
		if l, ok := c["memberships"].([]any); ok {
			ms = []map[string]any{}
			for _, x := range l {
				ms = append(ms, parityMap(x))
			}
		}
		ok, un := VerifyCollectiveAction(parityMap(c["credential"]), keys(), ms, now)
		return map[string]any{"ok": ok, "unverified": un}
	case "control_chain":
		hs := bindingList(c["handoffs"])
		origin, _ := c["originController"].(string)
		ok, cur := VerifyControlChain(hs, keys(), c["robotDid"].(string), origin, now)
		var cv any
		if ok {
			cv = cur
		}
		cont, _ := CheckControlContinuity(hs)
		return map[string]any{"ok": ok, "currentController": cv, "controllerAt": nilIfEmpty(ControllerAt(hs, "2026-01-01T00:00:10Z")), "continuous": cont}
	}
	t.Fatalf("unknown case kind %v", c["kind"])
	return nil
}

func TestParityVectorMatchesPython(t *testing.T) {
	classicalFor(t)
	data, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "robotics", "parity_vector.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	cases := doc["cases"].([]any)
	if len(cases) < 60 {
		t.Fatalf("only %d cases", len(cases))
	}
	for _, raw := range cases {
		c := raw.(map[string]any)
		got := runParityCase(t, c)
		for k, want := range c["expect"].(map[string]any) {
			g, _ := signer.Canonicalize(got[k])
			w, _ := signer.Canonicalize(want)
			if string(g) != string(w) {
				t.Errorf("%v: %s = %s, Python says %s", c["name"], k, g, w)
			}
		}
	}
}

// The Go builders produce what the Python reference produces and verify.
func TestParityBuildersRoundTrip(t *testing.T) {
	ids := []string{}
	for i := 0; i < 9; i++ {
		ids = append(ids, "urn:cred:"+string(rune('0'+i)))
	}
	auth := newRobot(t, "did:web:authority.example.com")
	root, err := BuildValidityRoot(auth, ids, 40)
	if err != nil {
		t.Fatal(err)
	}
	w, _ := BuildValidityWitness(ids, "urn:cred:3")
	data, _ := os.ReadFile(filepath.Join("..", "..", "test-vectors", "robotics", "parity_vector.json"))
	var doc map[string]any
	_ = json.Unmarshal(data, &doc)
	for _, raw := range doc["cases"].([]any) {
		c := raw.(map[string]any)
		if c["kind"] == "validity_witness" {
			py := c["signedRoot"].(map[string]any)["credentialSubject"].(map[string]any)["validSetRoot"]
			if root["credentialSubject"].(map[string]any)["validSetRoot"] != py {
				t.Fatal("Go valid-set root differs from Python's")
			}
			a, _ := signer.Canonicalize(w)
			b, _ := signer.Canonicalize(c["witness"])
			if string(a) != string(b) {
				t.Fatalf("Go witness differs from Python's: %s", a)
			}
			break
		}
	}
	keys := KeyFor(auth.DID(), auth.PublicKeyEd25519())
	if ok, e, _ := VerifyValidityWitness(w, root, keys, "urn:cred:3", 40, ConsequenceCritical, nil, nil, bindNow); !ok || e != 40 {
		t.Fatal("own witness did not verify")
	}
	robot := newRobot(t, "did:web:robot.example.com")
	op := newRobot(t, "did:web:op.example.com")
	domain := map[string]any{"maxSpeedMps": 1.0, "allowedZones": []any{"a"}}
	cred, _ := BuildODDCredential(op, robot.DID(), domain, bindNow, 0)
	if ok, _ := VerifyODDCredential(cred, KeyFor(op.DID(), op.PublicKeyEd25519()), robot.DID(), nil, bindNow); !ok {
		t.Fatal("ODD credential")
	}
	att, _ := BuildODDConformance(robot, domain, map[string]any{"maxSpeedMps": 2.0, "zones": []any{"a"}}, 1, bindNow, 0)
	rk := KeyFor(robot.DID(), robot.PublicKeyEd25519())
	if ok, s := VerifyODDConformance(att, rk, domain, bindNow); !ok || s["inDomain"] != false {
		t.Fatal("ODD conformance")
	}
	scope := map[string]any{"maxForceN": 20.0, "maxSpeedNearHumansMps": 0.25}
	ho, _ := BuildHumanHandover(robot, BuildHumanHandoverOptions{Recipient: op.DID(), ObjectID: "cup", ForceN: 5, SpeedMps: 0.2, Scope: scope, HandoverAt: bindNow})
	if ok, _ := VerifyHumanHandover(ho, rk, scope, bindNow); !ok {
		t.Fatal("handover")
	}
	ack, _ := BuildHandoverAck(op, ho, bindNow)
	if ok, _ := VerifyHandoverAck(ack, KeyFor(op.DID(), op.PublicKeyEd25519()), ho, bindNow); !ok {
		t.Fatal("ack")
	}
}
