// A robot scope the checks cannot read in full never allows a motion.
// Mirrors tests/test_robot_scope_readable.py.
//
// The four cases first (a real scope, misspelt limits, an empty scope, a
// signed credential handed in where the scope goes), then every case of
// test-vectors/robotics/scope_vector.json through the generic robotics call.
package robotics

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func scopeFixture() map[string]any {
	return map[string]any{"maxForceN": 20.0, "maxSpeedMps": 0.5, "maxSpeedNearHumansMps": 0.25}
}

var (
	fastAction   = PhysicalAction{ForceN: f64(80), SpeedMps: f64(2.0), NearHumans: true}
	gentleAction = PhysicalAction{ForceN: f64(10), SpeedMps: f64(0.2), NearHumans: true}
)

func TestRealScopeRefusesFastMotionWithTwoReasons(t *testing.T) {
	r := CheckPhysicalAction(scopeFixture(), fastAction)
	if r.OK || len(r.Reasons) != 2 {
		t.Fatalf("want two reasons, got %+v", r)
	}
	if !strings.HasPrefix(r.Reasons[0], "force_exceeded") ||
		!strings.HasPrefix(r.Reasons[1], "near_humans speed_exceeded") {
		t.Fatalf("unexpected reasons %v", r.Reasons)
	}
	if !CheckPhysicalAction(scopeFixture(), gentleAction).OK {
		t.Fatal("a gentle motion inside a real scope must be allowed")
	}
}

func TestMisspeltLimitsAreRefused(t *testing.T) {
	r := CheckPhysicalAction(map[string]any{"maxForceNN": 20, "maxSpeedMsp": 0.5}, fastAction)
	want := []string{
		`scope_malformed: unknown member "maxForceNN"`,
		`scope_malformed: unknown member "maxSpeedMsp"`,
		"scope_malformed: the scope sets no limit",
	}
	if r.OK || !reflect.DeepEqual(r.Reasons, want) {
		t.Fatalf("got %+v", r)
	}
	extra := scopeFixture()
	extra["maxSpeedNearHuman"] = 0.1
	if CheckPhysicalAction(extra, gentleAction).OK {
		t.Fatal("one unknown member beside real limits must be refused")
	}
}

func TestEmptyScopeIsRefused(t *testing.T) {
	r := CheckPhysicalAction(map[string]any{}, gentleAction)
	if r.OK || !reflect.DeepEqual(r.Reasons, []string{"scope_malformed: the scope sets no limit"}) {
		t.Fatalf("got %+v", r)
	}
	if CheckPhysicalAction(map[string]any{}, PhysicalAction{}).OK {
		t.Fatal("an empty scope must refuse an empty action too")
	}
}

func TestSignedCredentialInPlaceOfScopeIsRefused(t *testing.T) {
	cred := map[string]any{
		"@context":          []any{"https://www.w3.org/ns/credentials/v2"},
		"type":              []any{"VerifiableCredential", "PhysicalCapabilityScope"},
		"issuer":            "did:web:authority.example.com",
		"credentialSubject": map[string]any{"id": "did:web:robot.example.com", "physicalScope": scopeFixture()},
		"proof":             map[string]any{"type": "DataIntegrityProof"},
	}
	r := CheckPhysicalAction(cred, gentleAction)
	found := false
	for _, s := range r.Reasons {
		found = found || s == `scope_malformed: unknown member "credentialSubject"`
	}
	if r.OK || !found {
		t.Fatalf("got %+v", r)
	}
	if !CheckPhysicalAction(scopeFixture(), gentleAction).OK {
		t.Fatal("the credential's own physicalScope is a real scope")
	}
}

func TestOtherChecksReadTheScopeTheSameWay(t *testing.T) {
	if p := ScopeProblems(map[string]any{}); len(p) == 0 {
		t.Fatal("an empty scope has a problem")
	}
	if p := ScopeProblems(scopeFixture()); len(p) != 0 {
		t.Fatalf("a real scope has no problem, got %v", p)
	}
	withExtra := scopeFixture()
	withExtra["maxForceNX"] = 1
	if Attenuates(scopeFixture(), withExtra) || Attenuates(map[string]any{}, scopeFixture()) {
		t.Fatal("attenuation needs two readable scopes")
	}
	if HandoverInEnvelope(5.0, 0.1, map[string]any{}) ||
		HandoverInEnvelope(5.0, 0.1, map[string]any{"allowedZones": []any{"a"}}) {
		t.Fatal("a handover envelope needs a force or speed limit")
	}
	if !HandoverInEnvelope(5.0, 0.1, scopeFixture()) {
		t.Fatal("a real scope holds a gentle handover")
	}
	if CheckInDomain(map[string]any{}, map[string]any{}).OK {
		t.Fatal("a domain that limits nothing is out of domain")
	}
}

type scopeCase struct {
	Name    string          `json:"name"`
	Fn      string          `json:"fn"`
	Request map[string]any  `json:"request"`
	Expect  json.RawMessage `json:"expect"`
	Error   bool            `json:"error"`
}

func TestScopeVectorMatchesPython(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "robotics", "scope_vector.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Cases []scopeCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Cases) < 60 {
		t.Fatalf("scope vector too small: %d", len(doc.Cases))
	}
	for _, c := range doc.Cases {
		out, err := rcall(c.Fn, c.Request)
		if c.Error {
			if err == nil {
				t.Errorf("%s: expected a refusal, got %s", c.Name, out)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.Name, err)
			continue
		}
		var got, want any
		if err := json.Unmarshal(out, &got); err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if err := json.Unmarshal(c.Expect, &want); err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %v, want %v", c.Name, got, want)
		}
	}
}

// The typed PhysicalAction gives the same answer as the core JSON check for
// the vector's typedActions: a value the case leaves out stays unset, and a
// left-out nearHumans sets neither NearHumans nor NoHumansNear.
func TestScopeVectorTypedActions(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "robotics", "scope_vector.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Typed []struct {
			Name   string         `json:"name"`
			Scope  map[string]any `json:"scope"`
			Action map[string]any `json:"action"`
			Expect struct {
				OK      bool     `json:"ok"`
				Reasons []string `json:"reasons"`
			} `json:"expect"`
		} `json:"typedActions"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Typed) == 0 {
		t.Fatal("the vector has no typed actions")
	}
	for _, c := range doc.Typed {
		var a PhysicalAction
		if v, ok := c.Action["forceN"].(float64); ok {
			a.ForceN = f64(v)
		}
		if v, ok := c.Action["speedMps"].(float64); ok {
			a.SpeedMps = f64(v)
		}
		if v, ok := c.Action["nearHumans"].(bool); ok {
			a.NearHumans = v
			a.NoHumansNear = !v
		}
		if v, ok := c.Action["zone"].(string); ok {
			a.Zone = v
		}
		if v, ok := c.Action["timeHm"].(string); ok {
			a.TimeHm = v
		}
		got := CheckPhysicalAction(c.Scope, a)
		reasons := got.Reasons
		if reasons == nil {
			reasons = []string{}
		}
		want := c.Expect.Reasons
		if want == nil {
			want = []string{}
		}
		if got.OK != c.Expect.OK || !reflect.DeepEqual(reasons, want) {
			t.Errorf("%s: got %+v, want %+v", c.Name, got, c.Expect)
		}
	}
}
