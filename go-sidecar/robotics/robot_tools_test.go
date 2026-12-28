package robotics

// The Go guard for Gemini Robotics-ER 2 tools plays the shared vectors
// (test-vectors/gemini-robotics), and refuses tampered grants, wrong keys,
// replayed approvals, approvals for another call and a stop that arrives
// while a person decides.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

func robotToolsVector(t *testing.T) map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "gemini-robotics", "vector.json"))
	if err != nil {
		t.Fatalf("read vector: %v", err)
	}
	return decodeJSON(t, data).(map[string]any)
}

func decodeJSON(t *testing.T, data []byte) any {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return v
}

// sameJSON is v written as JSON and read back, so values compare the way the
// vector holds them.
func sameJSON(t *testing.T, v any) any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return decodeJSON(t, b)
}

type party struct {
	did    string
	key    ed25519.PrivateKey
	signer *signer.Signer
	public string
}

func vectorParty(t *testing.T, v map[string]any, name string) party {
	t.Helper()
	p := v["parties"].(map[string]any)[name].(map[string]any)
	seed, err := base64.StdEncoding.DecodeString(p["seed"].(string))
	if err != nil {
		t.Fatal(err)
	}
	did := p["did"].(string)
	s, err := signer.New(signer.Config{DID: did, Ed25519Seed: seed})
	if err != nil {
		t.Fatal(err)
	}
	key := ed25519.NewKeyFromSeed(seed)
	return party{did: did, key: key, signer: s,
		public: base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))}
}

// personApproval is a person's signed answer to an approval request.
func personApproval(t *testing.T, who party, actionID, robotDID, decision string) map[string]any {
	t.Helper()
	made, err := BuildActionApproval(who.signer, BuildApprovalOptions{
		ActionID: actionID, RobotDID: robotDID, Decision: decision, ValidSeconds: 300,
	})
	if err != nil {
		t.Fatal(err)
	}
	return made
}

type ranLog struct {
	mu    sync.Mutex
	names []string
}

func (r *ranLog) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.names)
}

// vectorParameterOrder reads each vector tool's parameter names in the
// order the file lists them, which a Go map does not keep.
func vectorParameterOrder() map[string][]string {
	data, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "gemini-robotics", "vector.json"))
	if err != nil {
		panic(err)
	}
	var file struct {
		Tools []struct {
			Name       string          `json:"name"`
			Parameters json.RawMessage `json:"parameters"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(data, &file); err != nil {
		panic(err)
	}
	out := map[string][]string{}
	for _, tool := range file.Tools {
		dec := json.NewDecoder(bytes.NewReader(tool.Parameters))
		if _, err := dec.Token(); err != nil { // the opening brace
			panic(err)
		}
		names := []string{}
		for dec.More() {
			name, err := dec.Token()
			if err != nil {
				panic(err)
			}
			names = append(names, name.(string))
			if _, err := dec.Token(); err != nil { // its kind, a string
				panic(err)
			}
		}
		out[tool.Name] = names
	}
	return out
}

func vectorTools(v map[string]any, ran *ranLog) []RobotTool {
	var out []RobotTool
	order := vectorParameterOrder()
	for _, s := range v["tools"].([]any) {
		spec := s.(map[string]any)
		name := spec["name"].(string)
		out = append(out, RobotTool{Spec: spec, ParameterOrder: order[name], Run: func(RobotCall) (any, error) {
			ran.mu.Lock()
			ran.names = append(ran.names, name)
			ran.mu.Unlock()
			return name + " ran", nil
		}})
	}
	return out
}

func vectorNumbers(t *testing.T, v any) []float64 {
	t.Helper()
	var out []float64
	for _, n := range v.([]any) {
		f, err := n.(json.Number).Float64()
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, f)
	}
	return out
}

func timeFree(note string) string {
	start := len("already done at ")
	return note[:start] + "<time>" + note[start+20:]
}

// playCase is every step's answer, from the Go guard.
func playCase(t *testing.T, v map[string]any, c map[string]any) []any {
	t.Helper()
	operator := vectorParty(t, v, "operator")
	robot := vectorParty(t, v, "robot")
	person := vectorParty(t, v, "person")
	stranger := vectorParty(t, v, "stranger")
	ran := &ranLog{}
	trust := map[string]any{operator.did: operator.public}
	var mode string
	var kept any
	var guard *RobotTools

	opts := RobotToolsOptions{}
	where := []float64{0.5, 0.5, 0.5}
	if w, ok := c["where"]; ok {
		where = vectorNumbers(t, w)
	}
	opts.Where = func() ([]float64, error) { return where, nil }
	near := new(bool)
	if n, ok := c["nearHumans"]; ok {
		if b, isBool := n.(bool); isBool {
			*near = b
		} else {
			near = nil
		}
	}
	opts.NearHumans = func() (*bool, error) { return near, nil }
	if names, ok := c["stops"]; ok {
		var list []any
		for _, n := range names.([]any) {
			list = append(list, v["stops"].(map[string]any)[n.(string)])
		}
		opts.Stops = func() (any, error) { return list, nil }
		opts.StopAuthorities = trust
		if f, ok := c["fleet"]; ok {
			for _, n := range f.([]any) {
				opts.Fleet = append(opts.Fleet, n.(string))
			}
		}
	}
	if name, ok := c["heartbeat"]; ok {
		beat, _ := v["heartbeats"].(map[string]any)[name.(string)].(map[string]any)
		opts.Heartbeat = func() (map[string]any, error) { return beat, nil }
	}
	if name, ok := c["statusList"]; ok {
		list := v["statusLists"].(map[string]any)[name.(string)].(map[string]any)
		opts.StatusLists = func(string) (map[string]any, error) { return list, nil }
	}
	if said, ok := c["resolve"]; ok {
		opts.Resolve = func(string, map[string]any) (map[string]any, error) {
			if said == "nan" {
				// A point whose first number is not a number: it goes out as null.
				return map[string]any{"point": []float64{math.NaN(), 0.5, 0.5}}, nil
			}
			return said.(map[string]any), nil
		}
	}
	if w, ok := c["repeatWindow"]; ok {
		seconds, _ := w.(json.Number).Float64()
		opts.RepeatWindow = time.Duration(seconds * float64(time.Second))
	}
	opts.Approvers = map[string]any{person.did: person.public}
	opts.ApprovalTimeout = 10 * time.Second
	opts.Approve = func(r RobotApprovalRequest) (any, error) {
		switch mode {
		case "none":
			return nil, nil
		case "supersede":
			// New text or speech came while the person was deciding.
			guard.Supersede()
		case "repeat":
			return kept, nil
		}
		who := person
		if mode == "stranger" {
			who = stranger
		}
		action := r.ActionID
		if mode == "otherCall" {
			action += "-other"
		}
		robotDID := r.RobotDID
		if mode == "otherRobot" {
			robotDID = "did:web:other-robot.example"
		}
		decision := "approve"
		if mode == "reject" {
			decision = "reject"
		}
		made := []any{personApproval(t, who, action, robotDID, decision)}
		kept = made
		return made, nil
	}
	grantName := "main"
	if g, ok := c["grant"].(string); ok {
		grantName = g
	}
	grant := v["grants"].(map[string]any)[grantName].(map[string]any)
	var err error
	guard, err = GuardRobotTools(vectorTools(v, ran), robot.did, robot.key, grant, trust, opts)
	if err != nil {
		t.Fatal(err)
	}

	var out []any
	for _, s := range c["steps"].([]any) {
		step := s.(map[string]any)
		mode, _ = step["approval"].(string)
		before := ran.count()
		call := step["call"].(map[string]any)
		id, _ := call["id"].(string)
		response := guard.Call(call["name"].(string), call["args"], id)
		entries := guard.Entries()
		entry := entries[len(entries)-1]
		if entry["decision"] == "already_done" {
			output := response["output"].(map[string]any)
			output["repeat"] = timeFree(output["repeat"].(string))
		}
		metadata, _ := entry["metadata"].(map[string]any)
		out = append(out, map[string]any{
			"decision":       entry["decision"],
			"reasons":        metadata["reasons"],
			"response":       response,
			"hardwareCalled": ran.count() > before,
		})
	}
	return out
}

func TestRobotToolsPlayEverySharedCase(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	v := robotToolsVector(t)
	cases := v["cases"].([]any)
	if len(cases) != 52 {
		t.Fatalf("want 52 cases, got %d", len(cases))
	}
	var differ []string
	for _, cv := range cases {
		c := cv.(map[string]any)
		got := sameJSON(t, playCase(t, v, c))
		var want []any
		for _, s := range c["steps"].([]any) {
			want = append(want, s.(map[string]any)["expect"])
		}
		if !reflect.DeepEqual(got, sameJSON(t, want)) {
			g, _ := json.Marshal(got)
			w, _ := json.Marshal(want)
			differ = append(differ, fmt.Sprintf("%s\n  want %s\n  got  %s", c["name"], w, g))
		}
	}
	if len(differ) > 0 {
		t.Fatalf("%d cases differ:\n%s", len(differ), strings.Join(differ, "\n"))
	}
}

// guardWith is a guard on the given grant, with a grip that needs a person.
func guardWith(t *testing.T, approve func(RobotApprovalRequest) (any, error), grant, trust map[string]any, stops func() (any, error), ran *ranLog) *RobotTools {
	t.Helper()
	v := robotToolsVector(t)
	person := vectorParty(t, v, "person")
	operator := vectorParty(t, v, "operator")
	robot := vectorParty(t, v, "robot")
	no := false
	opts := RobotToolsOptions{
		Where:           func() ([]float64, error) { return []float64{0.5, 0.5, 0.5}, nil },
		NearHumans:      func() (*bool, error) { return &no, nil },
		Approvers:       map[string]any{person.did: person.public},
		ApprovalTimeout: 5 * time.Second,
		Approve:         approve,
	}
	if stops != nil {
		opts.Stops = stops
		opts.StopAuthorities = map[string]any{operator.did: operator.public}
	}
	guard, err := GuardRobotTools(vectorTools(v, ran), robot.did, robot.key, grant, trust, opts)
	if err != nil {
		t.Fatal(err)
	}
	return guard
}

func operatorTrust(t *testing.T) map[string]any {
	v := robotToolsVector(t)
	operator := vectorParty(t, v, "operator")
	return map[string]any{operator.did: operator.public}
}

func approveBy(t *testing.T, who party) func(RobotApprovalRequest) (any, error) {
	return func(r RobotApprovalRequest) (any, error) {
		return []any{personApproval(t, who, r.ActionID, r.RobotDID, "approve")}, nil
	}
}

func mainGrant(t *testing.T) map[string]any {
	v := robotToolsVector(t)
	return v["grants"].(map[string]any)["main"].(map[string]any)
}

var moveArm = map[string]any{"x": 0.2, "y": 0.3, "z": 0.1, "speed_mps": 0.2}

func errorText(t *testing.T, r map[string]any) string {
	t.Helper()
	words, ok := r["error"].(string)
	if !ok {
		t.Fatalf("want a refusal, got %v", r)
	}
	return words
}

func TestRobotToolsTamperedGrantNeverMovesTheRobot(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	v := robotToolsVector(t)
	person := vectorParty(t, v, "person")
	ran := &ranLog{}
	grant := mainGrant(t)
	grant["toolGrant"].(map[string]any)["credentialSubject"].(map[string]any)["intent"].(map[string]any)["resource"] = "robot/everything"
	guard := guardWith(t, approveBy(t, person), grant, operatorTrust(t), nil, ran)
	if w := errorText(t, guard.Call("move_arm", moveArm, "")); !strings.Contains(w, "signed grant does not hold") {
		t.Fatal(w)
	}
	grant = mainGrant(t)
	grant["areaGrant"].(map[string]any)["credentialSubject"].(map[string]any)["physicalScope"].(map[string]any)["maxForceN"] = 500
	guard = guardWith(t, approveBy(t, person), grant, operatorTrust(t), nil, ran)
	if w := errorText(t, guard.Call("grip", map[string]any{"force_n": 100}, "")); !strings.Contains(w, "signed work area does not hold") {
		t.Fatal(w)
	}
	if ran.count() != 0 {
		t.Fatal("the hardware was called")
	}
}

func TestRobotToolsGrantCheckedWithTheWrongKeyIsRefused(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	v := robotToolsVector(t)
	operator := vectorParty(t, v, "operator")
	stranger := vectorParty(t, v, "stranger")
	ran := &ranLog{}
	trust := map[string]any{operator.did: stranger.public}
	guard := guardWith(t, approveBy(t, vectorParty(t, v, "person")), mainGrant(t), trust, nil, ran)
	if w := errorText(t, guard.Call("move_arm", moveArm, "")); !strings.Contains(w, "signed grant does not hold") {
		t.Fatal(w)
	}
	if ran.count() != 0 {
		t.Fatal("the hardware was called")
	}
}

func TestRobotToolsApprovalWorksOnceAndForItsOwnCallOnly(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	v := robotToolsVector(t)
	person := vectorParty(t, v, "person")
	ran := &ranLog{}
	var first any
	guard := guardWith(t, func(r RobotApprovalRequest) (any, error) {
		if first != nil {
			// The approval of the call before, sent again.
			return first, nil
		}
		first = []any{personApproval(t, person, r.ActionID, r.RobotDID, "approve")}
		return first, nil
	}, mainGrant(t), operatorTrust(t), nil, ran)
	r := guard.Call("grip", map[string]any{"force_n": 10}, "call-1")
	if r["output"] != "grip ran" {
		t.Fatalf("want grip ran, got %v", r)
	}
	// The same arguments, the same approval: refused.
	if w := errorText(t, guard.Call("grip", map[string]any{"force_n": 10}, "call-1")); !strings.Contains(w, "does not hold for this exact call") {
		t.Fatal(w)
	}
	// Another call with that approval: refused.
	if w := errorText(t, guard.Call("grip", map[string]any{"force_n": 12}, "call-2")); !strings.Contains(w, "does not hold for this exact call") {
		t.Fatal(w)
	}
	if ran.count() != 1 {
		t.Fatalf("want one run, got %d", ran.count())
	}
}

func TestRobotToolsStopArrivingWhileAPersonDecidesRefusesTheCall(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	v := robotToolsVector(t)
	person := vectorParty(t, v, "person")
	ran := &ranLog{}
	var mu sync.Mutex
	var stops []any
	stop := v["stops"].(map[string]any)["forRobot"]
	guard := guardWith(t, func(r RobotApprovalRequest) (any, error) {
		// The operator hits the emergency stop while the person approves.
		mu.Lock()
		stops = append(stops, stop)
		mu.Unlock()
		return []any{personApproval(t, person, r.ActionID, r.RobotDID, "approve")}, nil
	}, mainGrant(t), operatorTrust(t), func() (any, error) {
		mu.Lock()
		defer mu.Unlock()
		return append([]any{}, stops...), nil
	}, ran)
	if w := errorText(t, guard.Call("grip", map[string]any{"force_n": 10}, "")); !strings.Contains(w, "emergency stop") {
		t.Fatal(w)
	}
	if ran.count() != 0 {
		t.Fatal("the hardware was called")
	}
}

func TestRobotToolsStopsThatCannotBeReadCountAsAStop(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	v := robotToolsVector(t)
	ran := &ranLog{}
	for _, stops := range []func() (any, error){
		func() (any, error) { return []any{map[string]any{"not": "a stop"}}, nil },
		func() (any, error) { return nil, fmt.Errorf("the stop feed is down") },
		func() (any, error) { panic("the stop feed crashed") },
	} {
		guard := guardWith(t, approveBy(t, vectorParty(t, v, "person")), mainGrant(t), operatorTrust(t), stops, ran)
		if w := errorText(t, guard.Call("move_arm", moveArm, "")); !strings.Contains(w, "emergency stop") {
			t.Fatal(w)
		}
	}
	if ran.count() != 0 {
		t.Fatal("the hardware was called")
	}
}

func TestRobotToolsHandOffOrderIsCheckedByTheRobotController(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	v := robotToolsVector(t)
	robot := vectorParty(t, v, "robot")
	person := vectorParty(t, v, "person")
	ran := &ranLog{}
	tools := vectorTools(v, ran)
	if tools[5].Spec["name"] != "run_instruction" {
		t.Fatal("tool 5 is not run_instruction")
	}
	var order map[string]any
	tools[5].Run = func(call RobotCall) (any, error) {
		order = call.Order
		return "handed over", nil
	}
	guard, err := GuardRobotTools(tools, robot.did, robot.key, mainGrant(t), operatorTrust(t), RobotToolsOptions{
		Where:     func() ([]float64, error) { return []float64{0.5, 0.5, 0.5}, nil },
		Approvers: map[string]any{person.did: person.public},
		Approve:   func(RobotApprovalRequest) (any, error) { return nil, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	r := guard.Call("run_instruction", map[string]any{"instruction": "pick up the cup"}, "")
	if r["output"] != "handed over" {
		t.Fatalf("want handed over, got %v", r)
	}
	f := func(x float64) *float64 { return &x }
	no := false
	inside := MotorCommand{Point: []float64{0.5, 0.5, 0.5}, ForceN: f(5), SpeedMps: f(0.2), NearHumans: &no}
	ok, err := CheckMotorCommand(order, robot.did, operatorTrust(t), inside, nil)
	if err != nil || !ok.Ok || ok.Instruction != "pick up the cup" {
		t.Fatalf("want ok, got %+v %v", ok, err)
	}
	// A did:key robot with another key given: refused.
	otherKey := inside
	otherKey.RobotKey = vectorParty(t, v, "stranger").key.Public().(ed25519.PublicKey)
	if got, _ := CheckMotorCommand(order, robot.did, operatorTrust(t), otherKey, nil); !reflect.DeepEqual(got.Reasons, []string{"order_not_verified"}) {
		t.Fatalf("did:key robot, other key: %+v", got)
	}
	outside := inside
	outside.Point = []float64{2, 0.5, 0.5}
	if got, _ := CheckMotorCommand(order, robot.did, operatorTrust(t), outside, nil); !reflect.DeepEqual(got.Reasons, []string{"outside_area"}) {
		t.Fatalf("outside: %+v", got)
	}
	notANumber := inside
	notANumber.Point = []float64{math.NaN(), 0.5, 0.5}
	if got, _ := CheckMotorCommand(order, robot.did, operatorTrust(t), notANumber, nil); got.Ok {
		t.Fatalf("a point that is not a number ran: %+v", got)
	}
	fast := inside
	fast.SpeedMps = f(3)
	if got, _ := CheckMotorCommand(order, robot.did, operatorTrust(t), fast, nil); len(got.Reasons) == 0 || got.Reasons[0] != "over_limits" {
		t.Fatalf("fast: %+v", got)
	}
	tampered := sameJSON(t, order).(map[string]any)
	tampered["credentialSubject"].(map[string]any)["intent"].(map[string]any)["instruction"] = "throw the cup"
	if got, _ := CheckMotorCommand(tampered, robot.did, operatorTrust(t), inside, nil); !reflect.DeepEqual(got.Reasons, []string{"order_not_verified"}) {
		t.Fatalf("tampered: %+v", got)
	}
	stopped := inside
	stopped.Stops = []any{v["stops"].(map[string]any)["forRobot"]}
	stopped.StopAuthorities = operatorTrust(t)
	if got, _ := CheckMotorCommand(order, robot.did, operatorTrust(t), stopped, nil); !reflect.DeepEqual(got.Reasons, []string{"stopped"}) {
		t.Fatalf("stopped: %+v", got)
	}
}

func TestRobotToolsPeerMessageIsReadOnceAndOnlyUnchanged(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	v := robotToolsVector(t)
	robot := vectorParty(t, v, "robot")
	other := vectorParty(t, v, "person")
	stranger := vectorParty(t, v, "stranger")
	ran := &ranLog{}
	guard, err := GuardRobotTools(vectorTools(v, ran), robot.did, robot.key, mainGrant(t), operatorTrust(t), RobotToolsOptions{
		Where:     func() ([]float64, error) { return []float64{0.5, 0.5, 0.5}, nil },
		Approvers: map[string]any{other.did: other.public},
		Approve:   func(RobotApprovalRequest) (any, error) { return nil, nil },
		Peers:     map[string]any{other.did: other.public},
	})
	if err != nil {
		t.Fatal(err)
	}
	message, err := RobotPeerMessage(other.did, other.key, robot.did, "the shelf is clear")
	if err != nil {
		t.Fatal(err)
	}
	if text, ok, err := guard.ReadPeerMessage(message); err != nil || !ok || text != "the shelf is clear" {
		t.Fatalf("first read: %q %v %v", text, ok, err)
	}
	// The same message again: dropped.
	if _, ok, _ := guard.ReadPeerMessage(message); ok {
		t.Fatal("a message was read twice")
	}
	changed, _ := RobotPeerMessage(other.did, other.key, robot.did, "go")
	changed["text"] = "drive into the wall"
	if _, ok, _ := guard.ReadPeerMessage(changed); ok {
		t.Fatal("a changed message was read")
	}
	// From a robot this one does not know: dropped.
	unknown, _ := RobotPeerMessage(stranger.did, stranger.key, robot.did, "hello")
	if _, ok, _ := guard.ReadPeerMessage(unknown); ok {
		t.Fatal("a stranger's message was read")
	}
	var decisions []string
	for _, e := range guard.Entries() {
		decisions = append(decisions, e["decision"].(string))
	}
	if !reflect.DeepEqual(decisions, []string{"accepted", "refused", "refused", "refused"}) {
		t.Fatalf("decisions: %v", decisions)
	}
	record, err := guard.SignedRecord()
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(record["count"]) != "4" {
		t.Fatalf("count: %v", record["count"])
	}
}

func TestRobotToolsFreshHeartbeatRunsAndForgedOneDoesNot(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	v := robotToolsVector(t)
	robot := vectorParty(t, v, "robot")
	stranger := vectorParty(t, v, "stranger")
	person := vectorParty(t, v, "person")
	stale := v["heartbeats"].(map[string]any)["stale"].(map[string]any)["credentialSubject"].(map[string]any)
	digest := sameJSON(t, stale["motionDigest"]).(map[string]any)
	beat := func(who party) map[string]any {
		// A heartbeat in the robot's name, signed with who's key.
		s, err := signer.New(signer.Config{DID: robot.did, Ed25519Seed: who.key.Seed()})
		if err != nil {
			t.Fatal(err)
		}
		made, err := BuildRobotHeartbeat(s, BuildHeartbeatOptions{SessionID: "urn:uuid:session-2", IntervalSeconds: 10, MotionDigest: digest})
		if err != nil {
			t.Fatal(err)
		}
		return made
	}
	for _, c := range []struct {
		heartbeat map[string]any
		runs      bool
	}{{beat(robot), true}, {beat(stranger), false}} {
		ran := &ranLog{}
		no := false
		heartbeat := c.heartbeat
		guard, err := GuardRobotTools(vectorTools(v, ran), robot.did, robot.key, mainGrant(t), operatorTrust(t), RobotToolsOptions{
			Where:      func() ([]float64, error) { return []float64{0.5, 0.5, 0.5}, nil },
			NearHumans: func() (*bool, error) { return &no, nil },
			Approvers:  map[string]any{person.did: person.public},
			Approve:    func(RobotApprovalRequest) (any, error) { return nil, nil },
			Heartbeat:  func() (map[string]any, error) { return heartbeat, nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		r := guard.Call("move_arm", moveArm, "")
		if _, ran := r["output"]; ran != c.runs {
			t.Fatalf("runs %v: %v", c.runs, r)
		}
		if (ran.count() == 1) != c.runs {
			t.Fatalf("hardware count %d", ran.count())
		}
	}
}

func TestRobotToolsCancellationReplacesAWaitingCall(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	v := robotToolsVector(t)
	person := vectorParty(t, v, "person")
	ran := &ranLog{}
	var guard *RobotTools
	guard = guardWith(t, func(r RobotApprovalRequest) (any, error) {
		// The Live session cancels this call while the person decides.
		guard.Respond(map[string]any{"ids": []any{r.CallID}})
		return []any{personApproval(t, person, r.ActionID, r.RobotDID, "approve")}, nil
	}, mainGrant(t), operatorTrust(t), nil, ran)
	answers := guard.Respond(map[string]any{"functionCalls": []any{
		map[string]any{"id": "fc-1", "name": "grip", "args": map[string]any{"force_n": 10}},
	}})
	if len(answers) != 1 || answers[0]["id"] != "fc-1" {
		t.Fatalf("answers: %v", answers)
	}
	response := answers[0]["response"].(map[string]any)
	if w := errorText(t, response); !strings.Contains(w, "Vouch Protocol refused grip") {
		t.Fatal(w)
	}
	if ran.count() != 0 {
		t.Fatal("the hardware was called")
	}
}

// webParty is a fresh did:web identity.
func webParty(t *testing.T, domain string) party {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	did := "did:web:" + domain
	s, err := signer.New(signer.Config{DID: did, Ed25519Seed: key.Seed()})
	if err != nil {
		t.Fatal(err)
	}
	return party{did: did, key: key, signer: s, public: base64.RawURLEncoding.EncodeToString(pub)}
}

func webGrant(t *testing.T, issuer, robot party) map[string]any {
	t.Helper()
	grant, err := IssueRobotGrant(issuer.did, issuer.key, RobotGrantOptions{
		Robot:  robot.did,
		Tools:  []string{"move_arm", "grip", "run_instruction"},
		Area:   map[string]any{"type": "box", "minM": []any{0, 0, 0}, "maxM": []any{1, 1, 1}},
		Limits: map[string]any{"maxForceN": 20, "maxSpeedMps": 0.5},
		Valid:  time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	return grant
}

func webGuard(t *testing.T, robot party, grant, trust map[string]any, tools []RobotTool) *RobotTools {
	t.Helper()
	v := robotToolsVector(t)
	person := vectorParty(t, v, "person")
	no := false
	guard, err := GuardRobotTools(tools, robot.did, robot.key, grant, trust, RobotToolsOptions{
		Where:      func() ([]float64, error) { return []float64{0.5, 0.5, 0.5}, nil },
		NearHumans: func() (*bool, error) { return &no, nil },
		Approvers:  map[string]any{person.did: person.public},
		Approve:    func(RobotApprovalRequest) (any, error) { return nil, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	return guard
}

func TestRobotToolsDidWebRobotMovesUnderADidWebOperatorGrant(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	v := robotToolsVector(t)
	operator := webParty(t, "operator.example")
	robot := webParty(t, "robot.example")
	ran := &ranLog{}
	trust := map[string]any{operator.did: operator.public}
	guard := webGuard(t, robot, webGrant(t, operator, robot), trust, vectorTools(v, ran))
	if r := guard.Call("move_arm", moveArm, ""); r["output"] != "move_arm ran" {
		t.Fatalf("want move_arm ran, got %v", r)
	}
	if ran.count() != 1 {
		t.Fatal("the hardware was not called once")
	}
}

func TestRobotToolsDidWebGrantFromAnOperatorTheRobotDoesNotTrustIsRefused(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	v := robotToolsVector(t)
	operator := webParty(t, "operator.example")
	stranger := webParty(t, "stranger.example")
	robot := webParty(t, "robot.example")
	ran := &ranLog{}
	trust := map[string]any{operator.did: operator.public}
	guard := webGuard(t, robot, webGrant(t, stranger, robot), trust, vectorTools(v, ran))
	if w := errorText(t, guard.Call("move_arm", moveArm, "")); !strings.Contains(w, "signed grant does not hold") {
		t.Fatal(w)
	}
	if ran.count() != 0 {
		t.Fatal("the hardware was called")
	}
}

func TestRobotToolsDidWebRobotHandsOffAndItsControllerChecksWithItsKey(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	v := robotToolsVector(t)
	operator := webParty(t, "operator.example")
	robot := webParty(t, "robot.example")
	ran := &ranLog{}
	trust := map[string]any{operator.did: operator.public}
	tools := vectorTools(v, ran)
	var order map[string]any
	tools[5].Run = func(call RobotCall) (any, error) {
		order = call.Order
		return "handed over", nil
	}
	guard := webGuard(t, robot, webGrant(t, operator, robot), trust, tools)
	if r := guard.Call("run_instruction", map[string]any{"instruction": "pick up the cup"}, ""); r["output"] != "handed over" {
		t.Fatalf("want handed over, got %v", r)
	}
	f := func(x float64) *float64 { return &x }
	no := false
	command := MotorCommand{Point: []float64{0.5, 0.5, 0.5}, ForceN: f(5), SpeedMps: f(0.2), NearHumans: &no,
		RobotKey: robot.key.Public().(ed25519.PublicKey)}
	if got, err := CheckMotorCommand(order, robot.did, trust, command, nil); err != nil || !got.Ok {
		t.Fatalf("want ok, got %+v %v", got, err)
	}
	// Without the robot's key a did:web order cannot be checked.
	command.RobotKey = nil
	if got, _ := CheckMotorCommand(order, robot.did, trust, command, nil); !reflect.DeepEqual(got.Reasons, []string{"robot_key_needed"}) {
		t.Fatalf("no key: %+v", got)
	}
	// Another key (a stranger's, the operator's): refused.
	for _, key := range []ed25519.PrivateKey{webParty(t, "robot.example").key, operator.key} {
		command.RobotKey = key.Public().(ed25519.PublicKey)
		if got, _ := CheckMotorCommand(order, robot.did, trust, command, nil); !reflect.DeepEqual(got.Reasons, []string{"order_not_verified"}) {
			t.Fatalf("other key: %+v", got)
		}
	}
	// The robot's key never lets the robot start a grant.
	command.RobotKey = robot.key.Public().(ed25519.PublicKey)
	self := map[string]any{robot.did: robot.public}
	if got, _ := CheckMotorCommand(order, robot.did, self, command, nil); !reflect.DeepEqual(got.Reasons, []string{"order_not_verified"}) {
		t.Fatalf("self trust: %+v", got)
	}
}

func plainGuard(t *testing.T, ran *ranLog, edit func(*RobotToolsOptions), tools []RobotTool) *RobotTools {
	t.Helper()
	v := robotToolsVector(t)
	person := vectorParty(t, v, "person")
	robot := vectorParty(t, v, "robot")
	no := false
	opts := RobotToolsOptions{
		Where:           func() ([]float64, error) { return []float64{0.5, 0.5, 0.5}, nil },
		NearHumans:      func() (*bool, error) { return &no, nil },
		Approvers:       map[string]any{person.did: person.public},
		ApprovalTimeout: 5 * time.Second,
		Approve:         approveBy(t, person),
	}
	if edit != nil {
		edit(&opts)
	}
	if tools == nil {
		tools = vectorTools(v, ran)
	}
	guard, err := GuardRobotTools(tools, robot.did, robot.key, mainGrant(t), operatorTrust(t), opts)
	if err != nil {
		t.Fatal(err)
	}
	return guard
}

func TestRobotToolsRecordSinkThatFailsRefusesTheCall(t *testing.T) {
	var lines []string
	ran := &ranLog{}
	guard := plainGuard(t, ran, func(o *RobotToolsOptions) {
		o.OnRecord = func(line string) error { lines = append(lines, line); return nil }
	}, nil)
	if r := guard.Call("move_arm", moveArm, ""); r["output"] != "move_arm ran" {
		t.Fatalf("got %v", r)
	}
	if len(lines) != 1 || guard.TrailText() != lines[0]+"\n" {
		t.Fatalf("the sink got %q, the trail is %q", lines, guard.TrailText())
	}

	ran = &ranLog{}
	guard = plainGuard(t, ran, func(o *RobotToolsOptions) {
		o.OnRecord = func(string) error { return fmt.Errorf("the disk is full") }
	}, nil)
	r := guard.Call("move_arm", moveArm, "")
	if !strings.Contains(errorText(t, r), "its record could not be written") {
		t.Fatalf("got %v", r)
	}
	if ran.count() != 0 || len(guard.Entries()) != 0 {
		t.Fatalf("ran %d, %d entries", ran.count(), len(guard.Entries()))
	}
	// A sink that panics counts as one that failed.
	guard = plainGuard(t, ran, func(o *RobotToolsOptions) {
		o.OnRecord = func(string) error { panic("boom") }
	}, nil)
	guard.Call("move_arm", moveArm, "")
	if ran.count() != 0 {
		t.Fatal("the robot moved with no record")
	}
}

func TestRobotToolsApprovalAfterItsWaitIsRefused(t *testing.T) {
	v := robotToolsVector(t)
	person := vectorParty(t, v, "person")
	start := time.Now()
	var mu sync.Mutex
	now := start
	ran := &ranLog{}
	guard := plainGuard(t, ran, func(o *RobotToolsOptions) {
		o.Clock = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
		o.Approve = func(r RobotApprovalRequest) (any, error) {
			made := []any{personApproval(t, person, r.ActionID, r.RobotDID, "approve")}
			// The robot's clock says the wait is over when the answer comes.
			mu.Lock()
			now = start.Add(20 * time.Second)
			mu.Unlock()
			return made, nil
		}
	}, nil)
	r := guard.Call("grip", map[string]any{"force_n": 10}, "")
	if !strings.Contains(errorText(t, r), "no person approved it in time") {
		t.Fatalf("got %v", r)
	}
	if ran.count() != 0 {
		t.Fatal("the robot moved")
	}
}

func TestRobotToolsReCheckIsBoundToTheCall(t *testing.T) {
	ran := &ranLog{}
	guard := plainGuard(t, ran, nil, nil)
	first, err := guard.check("move_arm", moveArm, "call-1", nil)
	if err != nil || first["ok"] != true {
		t.Fatalf("first check: %v %v", first, err)
	}
	moved := map[string]any{"x": 0.9, "y": 0.3, "z": 0.1, "speed_mps": 0.2}
	for _, c := range []struct {
		args any
		cid  string
	}{{moved, "call-1"}, {moveArm, "call-2"}} {
		again, err := guard.check("move_arm", c.args, c.cid, first)
		if err != nil {
			t.Fatal(err)
		}
		reasons := again["decision"].(map[string]any)["reasons"]
		if again["ok"] != false || !reflect.DeepEqual(reasons, []any{"grant_not_verified"}) {
			t.Fatalf("%v %s: got %v", c.args, c.cid, again)
		}
	}
	again, err := guard.check("move_arm", moveArm, "call-1", first)
	if err != nil || again["ok"] != true {
		t.Fatalf("the same call: %v %v", again, err)
	}
}

func TestRobotToolsArgumentsChangedWhileAPersonDecidesDoNotMoveTheRobot(t *testing.T) {
	v := robotToolsVector(t)
	person := vectorParty(t, v, "person")
	args := map[string]any{"force_n": 10}
	var got any
	tools := vectorTools(v, &ranLog{})
	for i := range tools {
		if tools[i].Spec["name"] == "grip" {
			tools[i].Run = func(call RobotCall) (any, error) { got = call.Arguments["force_n"]; return "gripped", nil }
		}
	}
	guard := plainGuard(t, &ranLog{}, func(o *RobotToolsOptions) {
		o.Approve = func(r RobotApprovalRequest) (any, error) {
			args["force_n"] = 500
			return []any{personApproval(t, person, r.ActionID, r.RobotDID, "approve")}, nil
		}
	}, tools)
	if r := guard.Call("grip", args, ""); r["output"] != "gripped" {
		t.Fatalf("got %v", r)
	}
	if fmt.Sprint(got) != "10" {
		t.Fatalf("the tool got force_n %v", got)
	}
}

func TestRobotToolsDeclarationsAreTheOnesPythonGives(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "gemini-robotics", "declarations.json"))
	if err != nil {
		t.Fatal(err)
	}
	want := decodeJSON(t, data).([]any)
	got := plainGuard(t, &ranLog{}, nil, nil).Declarations()
	if len(got) != len(want) {
		t.Fatalf("%d declarations, want %d", len(got), len(want))
	}
	// The required names keep the tool's ParameterOrder.
	for i := range want {
		w := sameJSON(t, want[i])
		g := sameJSON(t, got[i])
		if !reflect.DeepEqual(g, w) {
			t.Fatalf("declaration %d:\n got %v\nwant %v", i, g, w)
		}
	}
}

func TestRobotToolsParameterOrderNamesEachParameterOnce(t *testing.T) {
	v := robotToolsVector(t)
	ran := &ranLog{}
	moveArm := func(order []string) []RobotTool {
		tools := vectorTools(v, ran)[:1]
		tools[0].ParameterOrder = order
		return tools
	}
	// Without an order, the required names are in name order.
	got := plainGuard(t, ran, nil, moveArm(nil)).Declarations()
	required := got[0]["parameters"].(map[string]any)["required"]
	if fmt.Sprint(required) != "[speed_mps x y z]" {
		t.Fatalf("required %v", required)
	}
	person := vectorParty(t, v, "person")
	robot := vectorParty(t, v, "robot")
	opts := RobotToolsOptions{
		Where:     func() ([]float64, error) { return []float64{0.5, 0.5, 0.5}, nil },
		Approvers: map[string]any{person.did: person.public},
		Approve:   approveBy(t, person),
	}
	for _, order := range [][]string{{"x", "y", "z"}, {"x", "y", "z", "x"}, {"x", "y", "z", "speed"}} {
		_, err := GuardRobotTools(moveArm(order), robot.did, robot.key, mainGrant(t), operatorTrust(t), opts)
		if err == nil || !strings.Contains(err.Error(), "ParameterOrder must name each parameter once") {
			t.Fatalf("order %v: %v", order, err)
		}
	}
}

func TestRobotToolsCloseWipesTheSeed(t *testing.T) {
	ran := &ranLog{}
	guard := plainGuard(t, ran, nil, nil)
	if err := guard.Close(); err != nil {
		t.Fatal(err)
	}
	for _, b := range guard.seed {
		if b != 0 {
			t.Fatal("the seed is still there")
		}
	}
	if _, ok := guard.Call("move_arm", moveArm, "")["error"]; !ok || ran.count() != 0 {
		t.Fatal("a closed guard moved the robot")
	}
	if _, err := guard.SignedRecord(); err == nil {
		t.Fatal("a closed guard signed its record")
	}
}

func TestRobotToolsArgumentsOfAnyTypeAreCopied(t *testing.T) {
	ran := &ranLog{}
	guard := plainGuard(t, ran, nil, nil)
	type point struct {
		X     float64 `json:"x"`
		Y     float64 `json:"y"`
		Z     float64 `json:"z"`
		Speed float64 `json:"speed_mps"`
	}
	if r := guard.Call("move_arm", point{0.2, 0.3, 0.1, 0.2}, ""); r["output"] != "move_arm ran" {
		t.Fatalf("got %v", r)
	}
	if r := guard.Call("move_arm", map[string]float64{"x": 0.2, "y": 0.3, "z": 0.1, "speed_mps": 0.2}, ""); r["output"] != "move_arm ran" {
		t.Fatalf("got %v", r)
	}
}
