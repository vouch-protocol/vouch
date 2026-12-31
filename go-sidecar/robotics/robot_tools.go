package robotics

// The guard for a robot's tools (Gemini Robotics-ER 2 function calls).
//
// Gemini Robotics-ER 2 plans a task and asks for robot tools with function
// calls. RobotTools sits between that call and the hardware. It checks each
// call in the Vouch Protocol core (no emergency stop, a fresh heartbeat, a
// grant that covers the tool and still holds, the point inside the signed
// work area, force and speed inside the signed limits, the call rate, a
// person's signed approval when the tool needs one) and runs the tool only
// when every check passes. A refused call never reaches the hardware: the
// model gets the refusal in plain words, so it can plan another step. Every
// decision goes into a hash-chained audit trail.
//
// Vouch Protocol is the permission and record layer. It is not collision
// avoidance and not a safety-rated controller: keep the robot's own
// emergency stop, limits and safety controller in place.
//
// Every grant, signed call, approval and hand-over carries two proofs,
// Ed25519 and ML-DSA, and both must hold, so each trusted key (operators,
// approvers, stop authorities, peers) is a pin with both public keys:
// {"ed25519": key, "mldsa": ML-DSA Multikey}. PostQuantum: signer.Bool(false)
// is the opt-out, and it is logged: a signer pinned by its Ed25519 key alone
// is then accepted. An emergency stop counts with its Ed25519 proof alone.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"reflect"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/cloudflare/circl/sign"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/pqdefault"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// RobotCall is what a tool function gets: the arguments it runs with (read
// and checked, defaults filled in), the function call id and, for a
// hand-off tool, the signed order to hand the robot's own controller with
// the instruction (see CheckMotorCommand).
type RobotCall struct {
	Arguments map[string]any
	CallID    string
	Order     map[string]any
}

// RobotTool is one robot tool: how its arguments map to the physical checks,
// and the function that drives the hardware.
//
// Spec is {"name", "parameters": {name: "number" | "integer" | "boolean" |
// "string" | anything else for plain JSON}, "defaults"?: {name: value},
// "robotTool"?: {"position"?: [x, y, z names], "force"?, "speed"?, "zone"?,
// "needsApproval"?, "imagePoints"?, "instruction"?}}. A force or speed is an
// argument name, a fixed number, or a list of argument names whose vector
// size is checked. Left out, x, y, z, force_n, speed_mps and zone are read by
// name.
//
// A Go map has no order, so ParameterOrder may list the parameters' names in
// the order the tool takes them: the declaration's required arguments then
// keep that order, as they do in the other languages. Left out, they are in
// name order.
type RobotTool struct {
	Spec           map[string]any
	Run            func(call RobotCall) (any, error)
	ParameterOrder []string
}

// orderedParameters is the parameters of spec (a copy of the tool's spec) as
// a JSON object in the order the tool gives, or nil when it gives none.
func orderedParameters(spec map[string]any, order []string) (json.RawMessage, error) {
	if order == nil {
		return nil, nil
	}
	name, _ := spec["name"].(string)
	params, _ := spec["parameters"].(map[string]any)
	if len(order) != len(params) {
		return nil, fmt.Errorf("vouch: %s: ParameterOrder must name each parameter once", name)
	}
	var b bytes.Buffer
	b.WriteByte('{')
	for i, p := range order {
		kind, ok := params[p]
		if !ok || slices.Contains(order[:i], p) {
			return nil, fmt.Errorf("vouch: %s: ParameterOrder must name each parameter once", name)
		}
		if i > 0 {
			b.WriteByte(',')
		}
		k, err := json.Marshal(p)
		if err != nil {
			return nil, err
		}
		v, err := json.Marshal(kind)
		if err != nil {
			return nil, err
		}
		b.Write(k)
		b.WriteByte(':')
		b.Write(v)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

// RobotApprovalRequest is one call waiting for a person's approval. The
// person signs a physical-action approval for ActionID and RobotDID
// (BuildActionApproval), and the Approve function returns it.
type RobotApprovalRequest struct {
	Tool      string
	Arguments map[string]any
	ActionID  string
	RobotDID  string
	CallID    string
	Expires   string
	// World is the place in meters the image points were turned into.
	World map[string]any
}

// RobotToolsOptions is what a guard can also be given. Every function the
// guard calls may fail: a failure counts against the call.
type RobotToolsOptions struct {
	// Where gives the robot's position [x, y, z] in meters, for a tool
	// with no point.
	Where func() ([]float64, error)
	// NearHumans says whether a person is near. nil counts as near.
	NearHumans func() (*bool, error)
	// Zone gives the zone the robot is in.
	Zone func() (*string, error)
	// Resolve turns a tool's image points into meters: {"point": [x, y, z],
	// "forceN"?, "speedMps"?}.
	Resolve func(tool string, args map[string]any) (map[string]any, error)
	// Approve asks a person and returns the signed approvals (one or a
	// list), or nil.
	Approve func(request RobotApprovalRequest) (any, error)
	// MLDSAKey is the robot's ML-DSA-44 private key: the robot signs its
	// calls and hand-overs with it too. Its public half is worked out from it.
	MLDSAKey sign.PrivateKey
	// PostQuantum says whether the guard uses both proofs, Ed25519 and
	// ML-DSA. nil, the default, means yes, so MLDSAKey is needed and every
	// signer needs its ML-DSA proof. signer.Bool(false) is the opt-out, and it
	// is logged: the robot signs with its Ed25519 key alone, and a signer
	// pinned by its Ed25519 key alone is accepted. A pinned ML-DSA key still
	// needs its proof.
	PostQuantum *bool
	// Approvers maps the DIDs of the people who may approve to their pins.
	Approvers map[string]any
	// Threshold is how many of them must approve (default 1).
	Threshold int
	// ApprovalTimeout is how long to wait for a person (default 60s, at
	// most 300s: how long the robot's signed call holds).
	ApprovalTimeout time.Duration
	// Stops gives the emergency stops seen so far (a list).
	Stops func() (any, error)
	// StopAuthorities maps the DIDs that may stop this robot to their pins. A
	// stop counts with its Ed25519 proof alone.
	StopAuthorities map[string]any
	// Fleet names the fleets this robot answers to.
	Fleet []string
	// StatusLists fetches a signed status list by its URL.
	StatusLists func(url string) (map[string]any, error)
	// Heartbeat gives the robot's latest signed heartbeat.
	Heartbeat func() (map[string]any, error)
	// Peers maps the DIDs of robots that may message this one to their pins.
	Peers map[string]any
	// PeerReplayStore keeps the messages already read (in memory by default).
	PeerReplayStore signer.ReplayStore
	// RepeatWindow is how long the same call, sent again, is not run again.
	RepeatWindow time.Duration
	// Clock is the time now (default time.Now).
	Clock func() time.Time
	// OnRecord gets each line of the audit trail (without the newline) as it
	// is written, before the tool runs, to keep the trail in a file or send
	// it away. When it returns an error (or panics), the line is not kept:
	// an allowed call is refused and the robot does not move, and a peer
	// message is refused. It is called while the guard holds its lock, so it
	// must not call back into the guard.
	OnRecord func(line string) error
}

type lastRun struct {
	key, callID string
	done, ok    bool
	result      any
	finishedMs  int64
}

func (l *lastRun) json() any {
	if l == nil {
		return nil
	}
	return map[string]any{"key": l.key, "callId": l.callID, "done": l.done, "ok": l.ok, "finishedMs": l.finishedMs}
}

// RobotTools are the guarded tools. Build them with GuardRobotTools.
type RobotTools struct {
	robotDID string
	seed     []byte
	// The robot's ML-DSA key pair, nil with the opt-out.
	mldsaSecret []byte
	mldsaPublic []byte
	postQuantum bool
	grant       map[string]any
	trust       map[string]any
	tools       map[string]RobotTool
	specs       map[string]any
	declared    []any
	resource    any
	statusURLs  []string
	opts        RobotToolsOptions
	peerStore   signer.ReplayStore

	mu          sync.Mutex
	ran         *sync.Cond
	closed      bool
	generation  uint64
	cancelled   []string
	usedActions map[string]bool
	usedMs      any
	last        *lastRun
	trailState  any
	trailText   bytes.Buffer
	entries     []map[string]any
}

// rules runs one robot-tools rule of the core that signs nothing and decodes
// the answer, every number kept as written.
func rules(req map[string]any) (map[string]any, error) {
	return answerOf(core.RobotToolsRules(req))
}

// signedRules runs a rule that signs: the member who gets the DID, the seed
// and, when given, the ML-DSA key pair, which the core package splices in and
// wipes after the call.
func signedRules(req map[string]any, who, did string, seed, mldsaSecret, mldsaPublic []byte) (map[string]any, error) {
	return answerOf(core.RobotToolsRulesSigned(req, who, did, seed, mldsaSecret, mldsaPublic))
}

// robotKeyPair is the two halves of a signer's ML-DSA private key as bytes:
// nil and nil when there is none to send (no key, or the opt-out), which the
// core refuses unless postQuantum is false. The caller clears the secret.
func robotKeyPair(key sign.PrivateKey, postQuantum bool) (secret, public []byte, err error) {
	if v := reflect.ValueOf(key); !postQuantum || key == nil || (v.Kind() == reflect.Pointer && v.IsNil()) {
		return nil, nil, nil
	}
	bad := errors.New("vouch: MLDSAKey must be an ML-DSA private key")
	half, ok := key.Public().(sign.PublicKey)
	if !ok {
		return nil, nil, bad
	}
	if public, err = half.MarshalBinary(); err != nil {
		return nil, nil, bad
	}
	if secret, err = key.MarshalBinary(); err != nil {
		return nil, nil, bad
	}
	return secret, public, nil
}

// logWarning logs the sentence the core gives with the opt-out.
func logWarning(answer map[string]any) {
	if words, ok := answer["warning"].(string); ok {
		log.Printf("Vouch Protocol: %s", words)
	}
}

func answerOf(out []byte, err error) (map[string]any, error) {
	if err != nil {
		var ce *core.Error
		if errors.As(err, &ce) {
			return nil, errors.New("vouch: " + ce.Msg)
		}
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(out))
	dec.UseNumber()
	var answer map[string]any
	if err := dec.Decode(&answer); err != nil {
		return nil, err
	}
	return answer, nil
}

// GuardRobotTools guards tools for the robot whose DID is robotDID and whose
// Ed25519 key is robotKey (it signs each call under the grant, with
// opts.MLDSAKey too), with the robot's grant (a RobotToolGrant) and trust, the
// DIDs and pins of the operators whose grants the robot accepts. A pin names
// both public keys, {"ed25519": key, "mldsa": ML-DSA Multikey}, as a policy's
// trust.keys has it. An error says what to fix.
func GuardRobotTools(tools []RobotTool, robotDID string, robotKey ed25519.PrivateKey, grant, trust map[string]any, opts RobotToolsOptions) (*RobotTools, error) {
	if len(robotKey) != ed25519.PrivateKeySize {
		return nil, errors.New("vouch: robotKey must be the robot's Ed25519 private key")
	}
	// Copies: what the caller changes later cannot change what the guard checks.
	grant, trust = copyMap(grant), copyMap(trust)
	if opts.Approvers != nil {
		opts.Approvers = copyMap(opts.Approvers)
	}
	if opts.StopAuthorities != nil {
		opts.StopAuthorities = copyMap(opts.StopAuthorities)
	}
	if opts.Peers != nil {
		opts.Peers = copyMap(opts.Peers)
	}
	opts.Fleet = append([]string(nil), opts.Fleet...)
	specs := make([]any, 0, len(tools))
	for _, t := range tools {
		if t.Run == nil {
			return nil, errors.New("vouch: each tool needs a Run function")
		}
		spec := copyMap(t.Spec)
		ordered, err := orderedParameters(spec, t.ParameterOrder)
		if err != nil {
			return nil, err
		}
		if ordered != nil {
			spec["parameters"] = ordered
		}
		specs = append(specs, spec)
	}
	postQuantum := pqdefault.Resolve(opts.PostQuantum)
	mldsaSecret, mldsaPublic, err := robotKeyPair(opts.MLDSAKey, postQuantum)
	if err != nil {
		return nil, err
	}
	// Wiped on a failure; the guard keeps it otherwise.
	kept := false
	defer func() {
		if !kept {
			clear(mldsaSecret)
		}
	}()
	robot := map[string]any{"did": robotDID}
	if mldsaPublic != nil {
		robot["mldsaPublicKey"] = base64.StdEncoding.EncodeToString(mldsaPublic)
	}
	req := map[string]any{
		"fn":          "start",
		"robot":       robot,
		"postQuantum": postQuantum,
		"grant":       grant,
		"trust":       trust,
		"tools":       specs,
		"where":       opts.Where != nil,
		"approve":     opts.Approve != nil,
		"stops":       opts.Stops != nil,
	}
	if opts.Approvers != nil {
		req["approvers"] = opts.Approvers
	}
	if opts.Threshold != 0 {
		req["threshold"] = opts.Threshold
	}
	if opts.ApprovalTimeout != 0 {
		req["approvalTimeoutSeconds"] = opts.ApprovalTimeout.Seconds()
	}
	if opts.StopAuthorities != nil {
		req["stopAuthorities"] = opts.StopAuthorities
	}
	if opts.Fleet != nil {
		req["fleet"] = opts.Fleet
	}
	if opts.RepeatWindow != 0 {
		req["repeatWindowSeconds"] = opts.RepeatWindow.Seconds()
	}
	started, err := rules(req)
	if err != nil {
		return nil, err
	}
	logWarning(started)
	declared, _ := started["declarations"].([]any)
	// Seed() returns a fresh copy: keep one copy and wipe the other.
	s := robotKey.Seed()
	seed := append([]byte(nil), s...)
	clear(s)
	rt := &RobotTools{
		robotDID:    robotDID,
		seed:        seed,
		mldsaSecret: mldsaSecret,
		mldsaPublic: mldsaPublic,
		postQuantum: postQuantum,
		grant:       grant,
		trust:       trust,
		tools:       map[string]RobotTool{},
		specs:       map[string]any{},
		resource:    started["resource"],
		declared:    declared,
		opts:        opts,
		peerStore:   opts.PeerReplayStore,
		usedActions: map[string]bool{},
		usedMs:      []any{},
	}
	rt.ran = sync.NewCond(&rt.mu)
	if rt.peerStore == nil {
		rt.peerStore = signer.NewMemoryReplayStore(0)
	}
	normalized, _ := started["tools"].([]any)
	for i, s := range normalized {
		spec, _ := s.(map[string]any)
		name, _ := spec["name"].(string)
		rt.specs[name] = spec
		rt.tools[name] = tools[i]
	}
	urls, _ := started["statusUrls"].([]any)
	for _, u := range urls {
		if s, ok := u.(string); ok {
			rt.statusURLs = append(rt.statusURLs, s)
		}
	}
	kept = true
	return rt, nil
}

// RobotDID is the robot's DID.
func (rt *RobotTools) RobotDID() string { return rt.robotDID }

// Declarations are the Gemini function declarations for the tools, to give
// the model ({"functionDeclarations": ...} in a tool): the same JSON the
// Python and TypeScript guards give. Each declaration lists its required
// arguments in the tool's ParameterOrder, or in name order when the tool
// gives none.
func (rt *RobotTools) Declarations() []map[string]any {
	out := make([]map[string]any, 0, len(rt.declared))
	for _, d := range rt.declared {
		if m, ok := d.(map[string]any); ok {
			out = append(out, copyMap(m))
		}
	}
	return out
}

// Close wipes the guard's copy of the robot's seed and ML-DSA key. A call still waiting is
// refused, and calls, peer messages and the signed record then fail. The
// trail can still be read.
func (rt *RobotTools) Close() error {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	rt.closed = true
	rt.generation++
	clear(rt.seed)
	clear(rt.mldsaSecret)
	rt.ran.Broadcast()
	return nil
}

var errClosed = errors.New("vouch: this guard is closed")

// signing runs a rule that signs as the robot: check and readPeer with its
// seed and ML-DSA key, signedRecord with its seed alone (withMLDSA false).
func (rt *RobotTools) signing(req map[string]any, withMLDSA bool) (map[string]any, error) {
	rt.mu.Lock()
	if rt.closed {
		rt.mu.Unlock()
		return nil, errClosed
	}
	seed := append([]byte(nil), rt.seed...)
	var secret, public []byte
	if withMLDSA {
		secret = append(secret, rt.mldsaSecret...)
		public = rt.mldsaPublic
	}
	rt.mu.Unlock()
	defer clear(seed)
	defer clear(secret)
	return signedRules(req, "robot", rt.robotDID, seed, secret, public)
}

func (rt *RobotTools) nowMs() int64 {
	now := time.Now()
	if rt.opts.Clock != nil {
		now = rt.opts.Clock()
	}
	return now.UnixMilli()
}

// utcOffsetMinutes is the offset from UTC of the time's own zone, for the
// grant's local time windows.
func utcOffsetMinutes(at time.Time) int {
	_, offset := at.Zone()
	return offset / 60
}

// base is a request for a rule that signs nothing, with the robot's DID.
func (rt *RobotTools) base(fn string) map[string]any {
	req := rt.request(fn)
	req["robot"] = map[string]any{"did": rt.robotDID}
	return req
}

// request is a request with no robot, for signing to add it with the seed.
func (rt *RobotTools) request(fn string) map[string]any {
	now := time.Now()
	if rt.opts.Clock != nil {
		now = rt.opts.Clock()
	}
	return map[string]any{
		"fn":               fn,
		"grant":            rt.grant,
		"trust":            rt.trust,
		"postQuantum":      rt.postQuantum,
		"nowMs":            now.UnixMilli(),
		"utcOffsetMinutes": utcOffsetMinutes(now),
	}
}

// Supersede marks calls that have not reached the robot yet as replaced.
// Call it whenever the app sends new text or speech to a Live session, and
// after a reconnect: a call still waiting (for a person, for example) is
// then refused, and an approval that comes later does not move the robot.
// With callIDs, only those calls are replaced.
func (rt *RobotTools) Supersede(callIDs ...string) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if len(callIDs) == 0 {
		rt.generation++
	} else {
		rt.cancelled = append(rt.cancelled, callIDs...)
		if over := len(rt.cancelled) - 1024; over > 0 {
			rt.cancelled = rt.cancelled[over:]
		}
	}
	rt.ran.Broadcast()
}

func (rt *RobotTools) replacedLocked(generation uint64, cid string) bool {
	if rt.generation != generation {
		return true
	}
	for _, c := range rt.cancelled {
		if c == cid {
			return true
		}
	}
	return false
}

// safe runs a function of the developer's, turning a panic into an error.
func safe[T any](f func() (T, error)) (out T, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	return f()
}

// finiteList is a position as JSON: a number that is not finite is null.
func finiteList(p []float64) []any {
	out := make([]any, len(p))
	for i, v := range p {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			out[i] = nil
		} else {
			out[i] = v
		}
	}
	return out
}

// plainJSON is v as JSON can carry it: a float that is not finite is null,
// and a whole number past 64 bits is read as a float (the core takes no
// whole number it cannot hold exactly).
func plainJSON(v any) any {
	switch x := v.(type) {
	case json.Number:
		if _, err := x.Int64(); err == nil {
			return x
		}
		if _, err := strconv.ParseUint(string(x), 10, 64); err == nil {
			return x
		}
		if f, err := x.Float64(); err == nil || math.IsInf(f, 0) {
			return plainJSON(f)
		}
		return nil
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return nil
		}
		return x
	case float32:
		return plainJSON(float64(x))
	case []float64:
		return finiteList(x)
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = plainJSON(e)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = plainJSON(e)
		}
		return out
	case nil, string, bool:
		return v
	}
	// Any other type (a struct, a map of floats, a number type) goes through
	// JSON, so the guard keeps a copy of its own. One that is not JSON is null.
	b, err := core.Marshal(v)
	if err != nil {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var out any
	if dec.Decode(&out) != nil {
		return nil
	}
	return plainJSON(out)
}

// check runs the standing checks on a call (again, after a wait, with what
// the first check found).
func (rt *RobotTools) check(name string, args any, cid string, earlier map[string]any) (map[string]any, error) {
	req := rt.request("check")
	req["name"] = name
	if spec, ok := rt.specs[name]; ok {
		req["tool"] = spec
	} else {
		req["tool"] = nil
	}
	req["arguments"] = args
	if cid != "" {
		req["callId"] = cid
	}
	o := rt.opts
	if o.Stops != nil {
		got, err := safe(o.Stops)
		if err != nil {
			got = false
		}
		req["stops"] = plainJSON(got)
		req["stopAuthorities"] = o.StopAuthorities
		req["fleet"] = o.Fleet
	}
	if o.Heartbeat != nil {
		beat, err := safe(o.Heartbeat)
		if err != nil || beat == nil {
			req["heartbeat"] = nil
		} else {
			req["heartbeat"] = beat
		}
	}
	if o.StatusLists != nil {
		lists := map[string]any{}
		for _, url := range rt.statusURLs {
			got, err := safe(func() (map[string]any, error) { return o.StatusLists(url) })
			if err != nil || got == nil {
				lists[url] = nil
			} else {
				lists[url] = got
			}
		}
		req["statusLists"] = lists
	}
	if o.Where != nil {
		p, err := safe(o.Where)
		if err != nil {
			req["where"] = nil
		} else {
			req["where"] = finiteList(p)
		}
	}
	if o.NearHumans != nil {
		near, err := safe(o.NearHumans)
		if err != nil || near == nil {
			req["nearHumans"] = nil
		} else {
			req["nearHumans"] = *near
		}
	}
	if o.Zone != nil {
		zone, err := safe(o.Zone)
		if err != nil || zone == nil {
			req["zone"] = nil
		} else {
			req["zone"] = *zone
		}
	}
	req["resolver"] = o.Resolve != nil
	if earlier != nil {
		req["signed"] = earlier["signed"]
		if earlier["world"] != nil {
			req["world"] = earlier["world"]
		}
	}
	answer, err := rt.signing(req, true)
	if err != nil {
		return nil, err
	}
	if answer["next"] == "resolve" {
		args, _ := answer["arguments"].(map[string]any)
		world, err := safe(func() (map[string]any, error) { return o.Resolve(name, copyMap(args)) })
		if err != nil || world == nil {
			req["world"] = nil
		} else {
			req["world"] = plainJSON(world)
		}
		req["signed"] = answer["signed"]
		req["callId"] = answer["callId"]
		return rt.signing(req, true)
	}
	return answer, nil
}

// copyMap is a deep copy of a JSON object, so what a function of the
// developer's changes cannot change what the robot gets.
func copyMap(m map[string]any) map[string]any {
	b, err := json.Marshal(m)
	if err != nil {
		return map[string]any{}
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var out map[string]any
	if dec.Decode(&out) != nil {
		return map[string]any{}
	}
	return out
}

func (rt *RobotTools) recordLocked(decision any, checked map[string]any, peer map[string]any) error {
	req := map[string]any{
		"fn":    "record",
		"robot": map[string]any{"did": rt.robotDID},
		"nowMs": rt.nowMs(),
		"state": rt.trailState,
	}
	if peer != nil {
		req["peer"] = peer
	} else {
		req["resource"] = rt.resource
		req["decision"] = decision
	}
	if checked != nil {
		if checked["world"] != nil {
			req["world"] = checked["world"]
		}
		if order, ok := checked["order"].(map[string]any); ok && order["id"] != nil {
			req["orderId"] = order["id"]
		}
	}
	answer, err := rules(req)
	if err != nil {
		return err
	}
	line, _ := answer["line"].(string)
	if rt.opts.OnRecord != nil {
		// A line the sink does not take is not kept.
		if _, err := safe(func() (struct{}, error) { return struct{}{}, rt.opts.OnRecord(line) }); err != nil {
			return fmt.Errorf("vouch: the record was not taken: %w", err)
		}
	}
	rt.trailText.WriteString(line)
	rt.trailText.WriteByte('\n')
	rt.trailState = answer["state"]
	if entry, ok := answer["entry"].(map[string]any); ok {
		rt.entries = append(rt.entries, entry)
	}
	return nil
}

func (rt *RobotTools) record(decision any, checked map[string]any) error {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.recordLocked(decision, checked, nil)
}

// refuse records a refusal (it stands even when it is not written) and
// gives the model its words.
func (rt *RobotTools) refuse(decision any) map[string]any {
	_ = rt.record(decision, nil)
	d, _ := decision.(map[string]any)
	return map[string]any{"error": d["words"]}
}

func (rt *RobotTools) refusal(tool, code, cid string, args any) map[string]any {
	answer, err := rules(map[string]any{"fn": "refusal", "tool": tool, "code": code, "callId": cid, "arguments": args})
	if err != nil {
		return map[string]any{"tool": tool, "decision": "refused", "reasons": []any{code}, "words": "", "callId": cid}
	}
	d, _ := answer["decision"].(map[string]any)
	return d
}

// Call checks one function call and runs it when it is allowed. The answer
// is the function response: {"output": result} when the tool ran (or had
// already run), {"error": words} when it was refused or failed. callID may
// be "" (the guard makes one).
func (rt *RobotTools) Call(name string, arguments any, callID string) map[string]any {
	rt.mu.Lock()
	generation := rt.generation
	rt.mu.Unlock()
	return rt.callAt(name, arguments, callID, generation)
}

// Respond answers one Live API tool call message: {"functionCalls": [{"id",
// "name", "args"}]} gives one {"id", "name", "response"} for each call, in
// order. A cancellation ({"ids": [...]}) replaces those calls and gives none.
func (rt *RobotTools) Respond(toolCall map[string]any) []map[string]any {
	if ids, ok := toolCall["ids"].([]any); ok {
		var names []string
		for _, id := range ids {
			if s, ok := id.(string); ok {
				names = append(names, s)
			}
		}
		if len(names) > 0 {
			rt.Supersede(names...)
		}
		return nil
	}
	calls, ok := toolCall["functionCalls"].([]any)
	if !ok {
		calls = []any{toolCall}
	}
	rt.mu.Lock()
	generation := rt.generation
	rt.mu.Unlock()
	out := make([]map[string]any, 0, len(calls))
	for _, c := range calls {
		fc, _ := c.(map[string]any)
		name, _ := fc["name"].(string)
		id, _ := fc["id"].(string)
		response := rt.callAt(name, fc["args"], id, generation)
		out = append(out, map[string]any{"id": fc["id"], "name": fc["name"], "response": response})
	}
	return out
}

func (rt *RobotTools) sameAsLastLocked(key string) bool {
	req := rt.base("sameAsLast")
	req["key"] = key
	req["lastRun"] = rt.last.json()
	req["repeatWindowSeconds"] = rt.opts.RepeatWindow.Seconds()
	answer, err := rules(req)
	return err == nil && answer["same"] == true
}

func (rt *RobotTools) waitDoneLocked() {
	for rt.last != nil && !rt.last.done {
		rt.ran.Wait()
	}
}

func (rt *RobotTools) callAt(name string, raw any, callID string, generation uint64) map[string]any {
	raw = plainJSON(raw)
	checked, err := rt.check(name, raw, callID, nil)
	if err != nil {
		shown := name
		if shown == "" {
			shown = "a tool"
		}
		return rt.refuse(rt.refusal(shown, "grant_not_verified", callID, raw))
	}
	if checked["ok"] != true {
		return rt.refuse(checked["decision"])
	}
	tool, known := rt.tools[name]
	if !known {
		return map[string]any{"error": "unknown tool"}
	}
	spec, _ := rt.specs[name].(map[string]any)
	cid, _ := checked["callId"].(string)
	args := checked["arguments"]
	key, _ := checked["repeatKey"].(string)

	// The same call, still running or done a moment ago?
	waited := false
	rt.mu.Lock()
	if rt.sameAsLastLocked(key) {
		waited = !rt.last.done
		rt.waitDoneLocked()
		if rt.last != nil && rt.last.ok && rt.last.key == key {
			defer rt.mu.Unlock()
			return rt.repeatLocked(name, cid, args, rt.last)
		}
	}
	rt.mu.Unlock()

	var approvers []any
	robotTool, _ := spec["robotTool"].(map[string]any)
	if robotTool["needsApproval"] == true {
		who, refused := rt.askApproval(name, checked, cid, generation)
		if refused != nil {
			return rt.refuse(refused)
		}
		approvers = who
	}
	if waited || robotTool["needsApproval"] == true {
		// Time passed: check again, at this moment, before the robot moves,
		// on the arguments the first check read.
		again, err := rt.check(name, args, cid, checked)
		if err != nil {
			return rt.refuse(rt.refusal(name, "grant_not_verified", cid, args))
		}
		if again["ok"] != true {
			return rt.refuse(again["decision"])
		}
	}

	// The last check, made at once with marking the call as running.
	rt.mu.Lock()
	req := rt.base("gate")
	req["tool"] = name
	req["callId"] = cid
	req["arguments"] = args
	req["replaced"] = rt.replacedLocked(generation, cid)
	req["key"] = key
	req["lastRun"] = rt.last.json()
	req["repeatWindowSeconds"] = rt.opts.RepeatWindow.Seconds()
	req["usedMs"] = rt.usedMs
	gate, err := rules(req)
	if err != nil {
		d := rt.refusal(name, "rate_limited", cid, args)
		_ = rt.recordLocked(d, nil, nil)
		rt.mu.Unlock()
		return map[string]any{"error": d["words"]}
	}
	switch gate["next"] {
	case "run":
		rt.usedMs = gate["usedMs"]
		rt.last = &lastRun{key: key, callID: cid}
	case "repeat":
		rt.waitDoneLocked()
		defer rt.mu.Unlock()
		return rt.repeatLocked(name, cid, args, rt.last)
	default:
		d, ok := gate["decision"].(map[string]any)
		if !ok {
			d = rt.refusal(name, "rate_limited", cid, args)
		}
		_ = rt.recordLocked(d, nil, nil)
		rt.mu.Unlock()
		return map[string]any{"error": d["words"]}
	}
	rt.mu.Unlock()

	allowed, err := rules(map[string]any{"fn": "allowed", "tool": name, "callId": cid, "arguments": args, "approvers": approvers})
	if err == nil {
		err = rt.record(allowed["decision"], checked)
	}
	if err != nil {
		// A decision that is not recorded does not run.
		rt.finish(key, false, nil)
		return map[string]any{"error": rt.refusal(name, "not_recorded", cid, args)["words"]}
	}
	call := RobotCall{CallID: cid}
	call.Arguments, _ = args.(map[string]any)
	if order, ok := checked["order"].(map[string]any); ok {
		call.Order = order
	}
	result, err := safe(func() (any, error) { return tool.Run(call) })
	if err != nil {
		words := fmt.Sprintf("%s failed: %v", name, err)
		_ = rt.record(map[string]any{"tool": name, "decision": "failed", "callId": cid, "words": words}, nil)
		rt.finish(key, false, nil)
		return map[string]any{"error": words}
	}
	rt.finish(key, true, result)
	return map[string]any{"output": result}
}

func (rt *RobotTools) finish(key string, ok bool, result any) {
	now := rt.nowMs()
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.last != nil && rt.last.key == key && !rt.last.done {
		rt.last.done, rt.last.ok, rt.last.result, rt.last.finishedMs = true, ok, result, now
	}
	rt.ran.Broadcast()
}

func (rt *RobotTools) repeatLocked(name, cid string, args any, last *lastRun) map[string]any {
	if last == nil {
		return map[string]any{"error": "no earlier run"}
	}
	answer, err := rules(map[string]any{
		"fn": "repeat", "tool": name, "callId": cid, "arguments": args,
		"lastRun": map[string]any{"callId": last.callID, "ok": last.ok, "finishedMs": last.finishedMs},
	})
	if err != nil {
		return map[string]any{"error": "the repeat could not be answered"}
	}
	d, _ := answer["decision"].(map[string]any)
	_ = rt.recordLocked(d, nil, nil)
	if d["decision"] != "already_done" {
		return map[string]any{"error": d["words"]}
	}
	return map[string]any{"output": map[string]any{"repeat": answer["note"], "firstResult": last.result}}
}

func (rt *RobotTools) askApproval(name string, checked map[string]any, cid string, generation uint64) ([]any, map[string]any) {
	args := checked["arguments"]
	timeout := rt.opts.ApprovalTimeout
	if timeout == 0 {
		timeout = 60 * time.Second
	}
	req := rt.base("approvalRequest")
	req["tool"] = name
	req["arguments"] = args
	req["world"] = checked["world"]
	req["callId"] = cid
	req["timeoutSeconds"] = timeout.Seconds()
	made, err := rules(req)
	if err != nil || rt.opts.Approve == nil {
		return nil, rt.refusal(name, "no_approval", cid, args)
	}
	request := RobotApprovalRequest{Tool: name, RobotDID: rt.robotDID, CallID: cid}
	request.ActionID, _ = made["actionId"].(string)
	request.Expires, _ = made["expires"].(string)
	argMap, _ := made["arguments"].(map[string]any)
	request.Arguments = copyMap(argMap)
	if w, ok := made["world"].(map[string]any); ok {
		request.World = copyMap(w)
	}
	got := make(chan any, 1)
	go func() {
		answer, err := safe(func() (any, error) { return rt.opts.Approve(request) })
		if err != nil {
			answer = nil
		}
		got <- answer
	}()
	deadline := time.Now().Add(timeout)
	var answer any
	answered := false
	for !answered {
		rt.mu.Lock()
		replaced := rt.replacedLocked(generation, cid)
		rt.mu.Unlock()
		left := time.Until(deadline)
		if replaced || left <= 0 {
			break
		}
		step := 20 * time.Millisecond
		if left < step {
			step = left
		}
		select {
		case answer = <-got:
			answered = true
		case <-time.After(step):
		}
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.replacedLocked(generation, cid) {
		return nil, rt.refusal(name, "superseded", cid, args)
	}
	if !answered || time.Now().After(deadline) {
		answer = nil
	}
	check := rt.base("approval")
	check["actionId"] = request.ActionID
	check["tool"] = name
	check["callId"] = cid
	check["arguments"] = args
	check["answer"] = answer
	check["used"] = rt.usedActions[request.ActionID]
	check["approvers"] = rt.opts.Approvers
	threshold := rt.opts.Threshold
	if threshold == 0 {
		threshold = 1
	}
	check["threshold"] = threshold
	check["expires"] = request.Expires
	verdict, err := rules(check)
	if err != nil {
		return nil, rt.refusal(name, "approval_not_valid", cid, args)
	}
	if verdict["ok"] != true {
		if d, ok := verdict["decision"].(map[string]any); ok {
			return nil, d
		}
		return nil, rt.refusal(name, "approval_not_valid", cid, args)
	}
	rt.usedActions[request.ActionID] = true
	who, _ := verdict["approvers"].([]any)
	return who, nil
}

// ReadPeerMessage is the text of a signed message from another robot, or ""
// and false. It is accepted only from a robot in Peers, addressed to this
// robot, signed in the last two minutes, not seen before and its text
// unchanged. Every message, accepted or not, goes into the audit trail.
func (rt *RobotTools) ReadPeerMessage(message map[string]any) (string, bool, error) {
	req := rt.request("readPeer")
	req["peers"] = rt.opts.Peers
	req["message"] = plainJSON(message)
	answer, err := rt.signing(req, true)
	if err != nil {
		return "", false, err
	}
	accepted := answer["ok"] == true
	if accepted {
		key, _ := answer["replayKey"].(string)
		until, _ := answer["until"].(json.Number)
		seconds, _ := until.Float64()
		fresh, err := rt.peerStore.CheckAndMark(key, time.UnixMilli(int64(seconds*1000)))
		accepted = err == nil && fresh
	}
	decision := "refused"
	if accepted {
		decision = "accepted"
	}
	rt.mu.Lock()
	if rt.recordLocked(nil, nil, map[string]any{"sender": answer["sender"], "decision": decision, "textSha256": answer["textSha256"]}) != nil {
		// A message whose record is not taken is refused.
		accepted = false
	}
	rt.mu.Unlock()
	if !accepted {
		return "", false, nil
	}
	text, _ := answer["text"].(string)
	return text, true, nil
}

// Entries is every entry of the audit trail so far.
func (rt *RobotTools) Entries() []map[string]any {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return append([]map[string]any(nil), rt.entries...)
}

// TrailText is the audit trail's text, one JSON line for each entry.
func (rt *RobotTools) TrailText() string {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.trailText.String()
}

// SignedRecord is the whole audit trail, signed by the robot (a
// VouchAuditTrailExport).
func (rt *RobotTools) SignedRecord() (map[string]any, error) {
	req := rt.request("signedRecord")
	req["text"] = rt.TrailText()
	answer, err := rt.signing(req, false)
	if err != nil {
		return nil, err
	}
	export, _ := answer["export"].(map[string]any)
	return export, nil
}

// RobotPeerMessage is a signed message from the robot senderDID (its key
// senderKey and its ML-DSA-44 key senderMLDSAKey: the message carries both
// proofs) to the robot whose DID is to, read with ReadPeerMessage.
func RobotPeerMessage(senderDID string, senderKey ed25519.PrivateKey, senderMLDSAKey sign.PrivateKey, to, text string) (map[string]any, error) {
	if len(senderKey) != ed25519.PrivateKeySize {
		return nil, errors.New("vouch: senderKey must be an Ed25519 private key")
	}
	seed := senderKey.Seed()
	defer clear(seed)
	secret, public, err := robotKeyPair(senderMLDSAKey, true)
	if err != nil {
		return nil, err
	}
	defer clear(secret)
	return signedRules(map[string]any{
		"fn":    "peerMessage",
		"to":    to,
		"text":  text,
		"nowMs": time.Now().UnixMilli(),
	}, "sender", senderDID, seed, secret, public)
}

// RobotGrantOptions is what IssueRobotGrant is given beside the operator.
type RobotGrantOptions struct {
	// Robot is the robot's DID (any DID, did:web included).
	Robot string
	// Tools are the tools the robot may call.
	Tools []string
	// Area is the work area: a box, sphere or altitude band in meters, for
	// example {"type": "box", "minM": [0, 0, 0], "maxM": [1, 1, 1]}.
	Area map[string]any
	// Valid is how long both grants hold (whole seconds).
	Valid time.Duration
	// Limits are the physical limits (maxForceN, maxSpeedMps,
	// maxSpeedNearHumansMps, allowedZones, shiftWindows); nil leaves them out.
	Limits map[string]any
	// Rate is the call rate, for example {"limit": 30, "window": "PT1M"}.
	Rate map[string]any
	// NeedsApproval are the tools that need a person's approval, for example
	// ["grip"]. Every guard under the grant asks a person before they run,
	// and a step handed to the robot's controller may then do only what the
	// other tools may do.
	NeedsApproval []string
	// Resource is the resource ("" is robot/<robot DID>).
	Resource string
	// GrantID is the work area's grant id ("" is a fresh urn:uuid).
	GrantID string
	// MLDSAKey is the operator's ML-DSA-44 private key, for the second proof
	// on both grants.
	MLDSAKey sign.PrivateKey
	// PostQuantum says whether both grants carry both proofs. nil, the
	// default, means yes, so MLDSAKey is needed. signer.Bool(false) signs with
	// the Ed25519 key alone, which a robot accepts only when its guard runs
	// with PostQuantum false too.
	PostQuantum *bool
}

// IssueRobotGrant is a robot's grant for its tools (a RobotToolGrant), signed
// by the operator whose DID is operatorDID and whose Ed25519 key is
// operatorKey: a tool grant naming the tools the robot may call and a work
// area grant with its area and physical limits. Give it to GuardRobotTools;
// the robot trusts the operator's pin, both public keys.
func IssueRobotGrant(operatorDID string, operatorKey ed25519.PrivateKey, opts RobotGrantOptions) (map[string]any, error) {
	if len(operatorKey) != ed25519.PrivateKeySize {
		return nil, errors.New("vouch: operatorKey must be the operator's Ed25519 private key")
	}
	seed := operatorKey.Seed()
	defer clear(seed)
	tools := make([]any, len(opts.Tools))
	for i, t := range opts.Tools {
		tools[i] = t
	}
	postQuantum := pqdefault.Resolve(opts.PostQuantum)
	secret, public, err := robotKeyPair(opts.MLDSAKey, postQuantum)
	if err != nil {
		return nil, err
	}
	defer clear(secret)
	req := map[string]any{
		"fn":           "issueGrant",
		"postQuantum":  postQuantum,
		"robot":        opts.Robot,
		"tools":        tools,
		"area":         opts.Area,
		"validSeconds": int64(opts.Valid / time.Second),
		"nowMs":        time.Now().UnixMilli(),
	}
	if opts.Limits != nil {
		req["limits"] = opts.Limits
	}
	if opts.Rate != nil {
		req["rate"] = opts.Rate
	}
	if len(opts.NeedsApproval) > 0 {
		req["needsApproval"] = opts.NeedsApproval
	}
	if opts.Resource != "" {
		req["resource"] = opts.Resource
	}
	if opts.GrantID != "" {
		req["grantId"] = opts.GrantID
	}
	return signedRules(req, "operator", operatorDID, seed, secret, public)
}

// MotorCommand is what CheckMotorCommand is given beside the order.
type MotorCommand struct {
	// Point is where the command moves to, [x, y, z] in meters.
	Point      []float64
	ForceN     *float64
	SpeedMps   *float64
	NearHumans *bool // nil counts as a person near
	Zone       *string
	// Stops are the emergency stops seen so far, with StopAuthorities (who
	// may stop the robot) and Fleet. A nil Stops checks none.
	Stops           any
	StopAuthorities map[string]any
	Fleet           []string
	// RobotKey is the robot's pin, {"ed25519": key, "mldsa": ML-DSA
	// Multikey}. It is needed for a robot whose DID is not a did:key (a
	// did:web robot, for example), and, unless PostQuantum is false, for a
	// did:key robot too (its ML-DSA key is not in its DID). Take it from the
	// controller's own configuration, never from the order or a message: it is
	// what ties the order to the robot. It only checks the robot's own
	// signature: it never lets the robot start a grant.
	RobotKey map[string]any
	// PostQuantum says whether the order and its grants need both proofs.
	// nil, the default, means yes. signer.Bool(false) is the opt-out, and it
	// is logged.
	PostQuantum *bool
	// Now is the time to check at (zero: now).
	Now time.Time
}

// MotorCheck is what CheckMotorCommand found: send the command only when Ok.
type MotorCheck struct {
	Ok          bool
	Reasons     []string
	Instruction string
}

// CheckMotorCommand checks one motor command on the robot's side against a
// signed order from a hand-off tool (RobotCall.Order): no trusted stop, the
// order signed by robotDID under a grant from someone in trust (pins with
// both keys) and holding
// now, no revocation (statusLists fetches a list by URL; nil fetches none),
// the point inside the signed work area and the force, speed, people-near
// flag and zone inside the signed limits. When the order carries
// handOffLimits (another tool needs a person's approval), the command must
// fit them too, and those reasons start with "hand_off_limits: ". A hand-off
// order with no such limits, under a grant that names tools needing approval,
// is refused as order_not_verified, unless its own tool is on that list.
func CheckMotorCommand(order map[string]any, robotDID string, trust map[string]any, command MotorCommand, statusLists func(url string) (map[string]any, error)) (MotorCheck, error) {
	at := command.Now
	if at.IsZero() {
		at = time.Now()
	}
	req := map[string]any{
		"fn":               "motorCheck",
		"order":            order,
		"robot":            robotDID,
		"trust":            trust,
		"postQuantum":      pqdefault.Resolve(command.PostQuantum),
		"point":            finiteList(command.Point),
		"nowMs":            at.UnixMilli(),
		"utcOffsetMinutes": utcOffsetMinutes(at),
		"statusFetch":      statusLists != nil,
	}
	if command.RobotKey != nil {
		req["robotKey"] = command.RobotKey
	}
	if command.ForceN != nil {
		req["forceN"] = plainJSON(*command.ForceN)
	}
	if command.SpeedMps != nil {
		req["speedMps"] = plainJSON(*command.SpeedMps)
	}
	if command.NearHumans != nil {
		req["nearHumans"] = *command.NearHumans
	}
	if command.Zone != nil {
		req["zone"] = *command.Zone
	}
	if command.Stops != nil {
		req["stops"] = plainJSON(command.Stops)
		req["stopAuthorities"] = command.StopAuthorities
		req["fleet"] = command.Fleet
	}
	lists := map[string]any{}
	for round := 0; round < 8; round++ {
		req["statusLists"] = lists
		answer, err := rules(req)
		if err != nil {
			return MotorCheck{}, err
		}
		if answer["next"] == "fetch" {
			urls, _ := answer["urls"].([]any)
			for _, u := range urls {
				url, _ := u.(string)
				got, err := safe(func() (map[string]any, error) { return statusLists(url) })
				if err != nil || got == nil {
					lists[url] = nil
				} else {
					lists[url] = got
				}
			}
			continue
		}
		logWarning(answer)
		check := MotorCheck{Ok: answer["ok"] == true}
		check.Instruction, _ = answer["instruction"].(string)
		reasons, _ := answer["reasons"].([]any)
		for _, r := range reasons {
			if s, ok := r.(string); ok {
				check.Reasons = append(check.Reasons, s)
			}
		}
		return check, nil
	}
	return MotorCheck{Reasons: []string{"status_unknown"}}, nil
}
