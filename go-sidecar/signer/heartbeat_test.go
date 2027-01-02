package signer

// Heartbeats in Go: the shared vectors (test-vectors/heartbeat-vitals and
// test-vectors/heartbeat-agent) played step by step through the core, with
// the same answers as the Python reference, then what an attacker would send
// through the SDK: a changed heartbeat, the same heartbeat twice, another
// agent's name, a heartbeat to itself, heartbeats out of order.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
)

func heartbeatVector(t *testing.T, dir, name string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", dir, name))
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]any
	if err := core.IntoNumbers(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// plain is a value with every number as float64, for comparing.
func plain(v any) any {
	b, _ := json.Marshal(v)
	var out any
	_ = json.Unmarshal(b, &out)
	return out
}

func rulesFor(t *testing.T, request map[string]any) (map[string]any, error) {
	t.Helper()
	return heartbeatRules(request)
}

func shaOf(v any) any {
	if s, ok := v.(string); ok {
		sum := sha256.Sum256([]byte(s))
		return hex.EncodeToString(sum[:])
	}
	return v
}

func reasonKind(r any) any {
	s, _ := r.(string)
	for _, p := range []string{"schema_invalid:", "canary_chain_error:", "behavioral_digest_invalid:"} {
		if strings.HasPrefix(s, p) {
			return p
		}
	}
	return s
}

func kinds(list any) []any {
	out := []any{}
	for _, r := range list.([]any) {
		out = append(out, reasonKind(r))
	}
	return out
}

func sessionView(state any) any {
	m, ok := state.(map[string]any)
	if !ok {
		return nil
	}
	out := map[string]any{}
	for k, v := range m {
		switch k {
		case "last_heartbeat":
			out["last_heartbeat_sha256"] = shaOf(v)
		case "evidence":
			list := []any{}
			for _, e := range v.([]any) {
				list = append(list, shaOf(e))
			}
			out["evidence_sha256"] = list
		default:
			out[k] = v
		}
	}
	return out
}

func lineageView(view map[string]any) any {
	out := map[string]any{"head": nil, "frozenKeys": view["frozenKeys"]}
	if h, ok := view["head"].(map[string]any); ok {
		out["head"] = map[string]any{"session": h["session"], "key": h["key"], "opening_sha256": shaOf(h["opening"])}
	}
	if a, ok := view["authority"].([]any); ok && len(a) > 0 {
		out["authority"] = a
	}
	return out
}

func passView(pass any, quorum bool) any {
	m, ok := pass.(map[string]any)
	if !ok {
		return nil
	}
	out := map[string]any{}
	for k, v := range m {
		if k == "id" && !quorum {
			continue
		}
		out[k] = v
	}
	return out
}

func playVitals(t *testing.T, c map[string]any) {
	name := c["name"].(string)
	quorum := false
	settings := map[string]any{}
	for k, v := range c["settings"].(map[string]any) {
		settings[k] = v
	}
	if q, ok := settings["quorumMembers"].([]any); ok && len(q) > 0 {
		quorum = true
	}
	settings["agentKeys"] = c["agentKeys"]
	settings["revoked"] = c["revoked"]
	steps := c["steps"].([]any)
	start := map[string]any{"fn": "vitalsStart", "settings": settings, "now": steps[0].(map[string]any)["now"], "asText": true}
	if j, ok := c["journal"]; ok {
		start["journal"] = j
	}
	out, err := rulesFor(t, start)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	state := out["vitals"].(string)
	step := func(now any, event map[string]any) map[string]any {
		out, err := rulesFor(t, map[string]any{"fn": "vitalsStep", "vitals": state, "now": now, "event": event})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		state = out["vitals"].(string)
		return out["answer"].(map[string]any)
	}
	for n, raw := range steps {
		s := raw.(map[string]any)
		event := s["event"].(map[string]any)
		got := map[string]any{}
		want := map[string]any{}
		for _, k := range []string{"expect", "session", "lineage"} {
			if v, ok := s[k]; ok {
				want[k] = v
			}
		}
		// What the reference's own vitals service keeps for job passes; the
		// core's gives live passes alone.
		if kept, ok := want["session"].(map[string]any); ok {
			trimmed := map[string]any{}
			for k, v := range kept {
				switch k {
				case "session_key", "session_mldsa_key", "job_restart_commitment", "job_clean":
				default:
					trimmed[k] = v
				}
			}
			want["session"] = trimmed
		}
		switch event["type"] {
		case "heartbeat":
			a := step(s["now"], event)
			got["expect"] = map[string]any{
				"ok": a["ok"], "reasons": kinds(a["reasons"]), "warnings": a["warnings"],
				"evidence": a["evidenceText"], "equivocation": a["equivocation"],
				"lineageHead": a["lineageHead"], "livePass": passView(a["livePass"], quorum),
			}
			e := s["expect"].(map[string]any)
			want["expect"] = map[string]any{
				"ok": e["ok"], "reasons": kinds(e["reasons"]), "warnings": e["warnings"],
				"evidence": e["evidence"], "equivocation": e["equivocation"],
				"lineageHead": e["lineageHead"], "livePass": passView(e["livePass"], quorum),
			}
			var body map[string]any
			if json.Unmarshal([]byte(event["request"].(string)), &body) == nil {
				did, ok1 := body["subject_did"].(string)
				sid, ok2 := body["session_id"].(string)
				if ok1 && ok2 {
					got["session"] = sessionView(step(s["now"], map[string]any{"type": "session", "did": did, "sessionId": sid})["session"])
					got["lineage"] = lineageView(step(s["now"], map[string]any{"type": "lineage", "did": did}))
				}
			}
		default:
			got["expect"] = step(s["now"], event)
			if event["type"] == "reset" {
				if sid, ok := event["sessionId"]; ok {
					got["session"] = sessionView(step(s["now"], map[string]any{"type": "session", "did": event["did"], "sessionId": sid})["session"])
				}
				got["lineage"] = lineageView(step(s["now"], map[string]any{"type": "lineage", "did": event["did"]}))
			}
		}
		if !reflect.DeepEqual(plain(got), plain(want)) {
			g, _ := json.Marshal(plain(got))
			w, _ := json.Marshal(plain(want))
			t.Fatalf("%s, step %d\n got: %s\nwant: %s", name, n, g, w)
		}
	}
}

func TestHeartbeatVitalsVectors(t *testing.T) {
	for _, file := range []string{"vector.json", "both-signatures.json", "random.json"} {
		v := heartbeatVector(t, "heartbeat-vitals", file)
		cases := v["cases"].([]any)
		if len(cases) == 0 {
			t.Fatalf("%s has no cases", file)
		}
		for _, c := range cases {
			c := c.(map[string]any)
			t.Run(file+"/"+c["name"].(string), func(t *testing.T) { playVitals(t, c) })
		}
	}
}

func playAgent(t *testing.T, v, c map[string]any) {
	name := c["name"].(string)
	spec := c["agent"].(map[string]any)
	k := v["keys"].(map[string]any)[spec["key"].(string)].(map[string]any)
	seed, _ := hex.DecodeString(k["seed"].(string))
	key := ed25519.NewKeyFromSeed(seed)
	start := map[string]any{
		"fn": "agentStart", "did": spec["did"], "publicKey": k["publicKey"], "postQuantum": false,
		"sessionId": spec["sessionId"], "audience": spec["audience"],
		"earlierReveals": spec["earlierReveals"], "predecessor": spec["predecessor"],
		"authorityState": spec["authorityState"], "asText": true,
	}
	switch c["lineageStore"] {
	case "create":
		start["lineage"] = map[string]any{"file": nil, "create": true}
	case "missing":
		start["lineage"] = map[string]any{"file": nil, "create": false}
	case "file":
		start["lineage"] = map[string]any{"file": c["lineageFileAtStart"], "create": false}
	}
	out, err := rulesFor(t, start)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	agent := out["agent"].(string)
	secrets := c["secrets"].([]any)
	used := 0
	kept := any(nil)
	stepOf := func(event map[string]any) (map[string]any, error) {
		return rulesFor(t, map[string]any{"fn": "agentStep", "agent": agent, "event": event})
	}
	signed := func(event map[string]any, good bool) (any, error) {
		out, err := stepOf(event)
		if err != nil {
			return nil, err
		}
		sign, ok := out["sign"].(map[string]any)
		if !ok {
			agent = out["agent"].(string)
			return nil, nil
		}
		input, _ := base64.StdEncoding.DecodeString(sign["signingInput"].(string))
		signature := make([]byte, 64)
		if good {
			signature = ed25519.Sign(key, input)
		}
		done, err := rulesFor(t, map[string]any{"fn": "agentStep", "agent": out["agent"],
			"event": map[string]any{"type": "signed", "signature": base64.StdEncoding.EncodeToString(signature)}})
		if err != nil {
			return nil, err
		}
		agent = done["agent"].(string)
		return done["request"], nil
	}
	build := func(now any, good bool) (any, error) {
		fresh := secrets[used].(string)
		used++
		commitment, err := core.CanaryCommitment(fresh)
		if err != nil {
			t.Fatal(err)
		}
		r, err := signed(map[string]any{"type": "build", "now": now, "commitment": commitment, "reveal": kept}, good)
		if err == nil && good {
			kept = fresh
		}
		return r, err
	}
	for n, raw := range c["steps"].([]any) {
		s := raw.(map[string]any)
		do := s["do"].(string)
		if do == "record" {
			out, err := stepOf(map[string]any{"type": "record", "actions": s["actions"], "calls": s["calls"], "now": s["now"]})
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			agent = out["agent"].(string)
			continue
		}
		var result map[string]any
		var err error
		switch do {
		case "build":
			var r any
			r, err = build(s["now"], true)
			result = map[string]any{"request": r}
		case "buildFails":
			_, failed := build(s["now"], false)
			result = map[string]any{"error": failed != nil}
		case "resend", "openingResend":
			var r any
			r, err = signed(map[string]any{"type": do, "now": s["now"]}, true)
			result = map[string]any{"request": r}
		case "newSession":
			event := map[string]any{"type": "newSession", "sessionId": s["sessionId"]}
			if f, ok := s["follow"]; ok {
				event["follow"] = f
			}
			var out map[string]any
			if out, err = stepOf(event); err == nil {
				agent = out["agent"].(string)
				kept = nil
				result = map[string]any{"sessionId": out["sessionId"]}
			}
		case "follow", "confirm":
			var out map[string]any
			if out, err = stepOf(map[string]any{"type": do, "sessionId": s["sessionId"]}); err == nil {
				agent = out["agent"].(string)
				result = map[string]any{"error": false}
			}
		case "dropAudience", "adoptAudience":
			var out map[string]any
			if out, err = stepOf(map[string]any{"type": do, "audience": s["audience"]}); err == nil {
				agent = out["agent"].(string)
				result = map[string]any{"changed": out["changed"]}
			}
		case "authorityState":
			var out map[string]any
			if out, err = stepOf(map[string]any{"type": do, "state": s["state"]}); err == nil {
				agent = out["agent"].(string)
				result = map[string]any{"error": false}
			}
		default:
			t.Fatalf("%s: unknown step %s", name, do)
		}
		if err != nil {
			result = map[string]any{"error": true, "message": err.Error()}
		}
		var view map[string]any
		_ = core.IntoNumbers([]byte(agent), &view)
		got := map[string]any{"expect": result, "intervalIndex": view["intervalIndex"]}
		if _, ok := c["lineageStore"].(string); ok {
			var file any
			if l, ok := view["lineage"].(map[string]any); ok {
				file = l["text"]
			}
			got["lineageFile"] = file
		}
		want := map[string]any{}
		for _, k := range []string{"expect", "lineageFile", "intervalIndex"} {
			if v, ok := s[k]; ok {
				want[k] = v
			}
		}
		if !reflect.DeepEqual(plain(got), plain(want)) {
			g, _ := json.Marshal(plain(got))
			w, _ := json.Marshal(plain(want))
			t.Fatalf("%s, step %d (%s)\n got: %s\nwant: %s", name, n, do, g, w)
		}
	}
	if used != len(secrets) {
		t.Fatalf("%s: used %d of %d secrets", name, used, len(secrets))
	}
}

func TestHeartbeatAgentVectors(t *testing.T) {
	v := heartbeatVector(t, "heartbeat-agent", "vector.json")
	for _, c := range v["cases"].([]any) {
		c := c.(map[string]any)
		t.Run(c["name"].(string), func(t *testing.T) { playAgent(t, v, c) })
	}
}

func newHeartbeatAgent(t *testing.T) *AgentIdentity {
	t.Helper()
	a, err := NewAgentIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.StopHeartbeats)
	return a
}

func newTestVitals(t *testing.T, opts ...VitalsOption) *Vitals {
	t.Helper()
	v, err := NewVitals(newHeartbeatAgent(t), opts...)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func heartbeatRefusal(t *testing.T, err error) *HeartbeatRefused {
	t.Helper()
	var r *HeartbeatRefused
	if !errors.As(err, &r) {
		t.Fatalf("expected a refusal, got %v", err)
	}
	return r
}

func edited(t *testing.T, hb map[string]any, change func(map[string]any)) map[string]any {
	t.Helper()
	b, _ := json.Marshal(hb)
	var c map[string]any
	_ = core.IntoNumbers(b, &c)
	change(c)
	return c
}

func TestHeartbeatGivesALivePass(t *testing.T) {
	a := newHeartbeatAgent(t)
	v := newTestVitals(t)
	hb, err := a.Heartbeat(v.DID())
	if err != nil {
		t.Fatal(err)
	}
	pass, err := v.Check(hb)
	if err != nil {
		t.Fatal(err)
	}
	if pass["credentialSubject"].(map[string]any)["id"] != a.DID() || pass["proof"] == nil {
		t.Fatalf("live pass: %v", pass)
	}
	hb, _ = a.Heartbeat(v.DID())
	if _, err := v.Check(hb); err != nil {
		t.Fatal(err)
	}
}

func TestHeartbeatChangedIsRefused(t *testing.T) {
	a := newHeartbeatAgent(t)
	v := newTestVitals(t)
	hb, _ := a.Heartbeat(v.DID())
	changed := edited(t, hb, func(c map[string]any) {
		c["behavioralDigest"].(map[string]any)["apiCalls"] = 99
	})
	_, err := v.Check(changed)
	if r := heartbeatRefusal(t, err); !reflect.DeepEqual(r.Reasons, []string{"signature_invalid"}) {
		t.Fatalf("reasons %v", r.Reasons)
	}
	unsigned := edited(t, hb, func(c map[string]any) { delete(c, "proof") })
	_, err = v.Check(unsigned)
	if r := heartbeatRefusal(t, err); !reflect.DeepEqual(r.Reasons, []string{"signature_missing"}) {
		t.Fatalf("reasons %v", r.Reasons)
	}
}

func TestHeartbeatReplayIsRefused(t *testing.T) {
	a := newHeartbeatAgent(t)
	v := newTestVitals(t)
	hb, _ := a.Heartbeat(v.DID())
	if _, err := v.Check(hb); err != nil {
		t.Fatal(err)
	}
	_, err := v.Check(hb)
	r := heartbeatRefusal(t, err)
	if !strings.HasPrefix(r.Reasons[0], "stale_interval_index") || !strings.Contains(r.Message, "already has a later heartbeat") {
		t.Fatalf("refusal %v: %s", r.Reasons, r.Message)
	}
}

func TestHeartbeatUnderAnotherNameIsRefused(t *testing.T) {
	a, b := newHeartbeatAgent(t), newHeartbeatAgent(t)
	v := newTestVitals(t)
	hb, _ := a.Heartbeat(v.DID())
	_, err := v.Check(edited(t, hb, func(c map[string]any) { c["subject_did"] = b.DID() }))
	if r := heartbeatRefusal(t, err); !strings.HasPrefix(r.Reasons[0], "signature_") {
		t.Fatalf("reasons %v", r.Reasons)
	}
}

func TestHeartbeatForAnotherServiceIsRefused(t *testing.T) {
	a := newHeartbeatAgent(t)
	one, two := newTestVitals(t), newTestVitals(t)
	hb, _ := a.Heartbeat(one.DID())
	_, err := two.Check(hb)
	if r := heartbeatRefusal(t, err); !reflect.DeepEqual(r.Reasons, []string{"audience_mismatch"}) {
		t.Fatalf("reasons %v", r.Reasons)
	}
	if _, err := a.Heartbeat(two.DID()); err == nil || !strings.Contains(err.Error(), "already sends its heartbeats to") {
		t.Fatalf("err %v", err)
	}
}

func TestHeartbeatNeverToItself(t *testing.T) {
	a := newHeartbeatAgent(t)
	if _, err := a.Heartbeat(a.DID()); err == nil || !strings.Contains(err.Error(), "cannot be its own vitals service") {
		t.Fatalf("err %v", err)
	}
	// A heartbeat made by hand under the service's own DID and key.
	v, err := NewVitals(a)
	if err != nil {
		t.Fatal(err)
	}
	start, err := heartbeatRules(map[string]any{"fn": "agentStart", "asText": true, "postQuantum": false, "did": a.DID(),
		"publicKey": ed25519Multikey(a.PublicKey()), "sessionId": "urn:uuid:00000000-0000-4000-8000-000000000001",
		"audience": v.DID()})
	if err != nil {
		t.Fatal(err)
	}
	var chain CanaryChain
	step, _ := chain.Next()
	built, err := heartbeatRules(map[string]any{"fn": "agentStep", "agent": start["agent"],
		"event": map[string]any{"type": "build", "now": heartbeatNow(), "commitment": step.Commitment, "reveal": nil}})
	if err != nil {
		t.Fatal(err)
	}
	input, _ := base64.StdEncoding.DecodeString(built["sign"].(map[string]any)["signingInput"].(string))
	signature, _ := a.signer.signBytes(input)
	done, err := heartbeatRules(map[string]any{"fn": "agentStep", "agent": built["agent"],
		"event": map[string]any{"type": "signed", "signature": base64.StdEncoding.EncodeToString(signature)}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = v.Check(done["request"])
	if r := heartbeatRefusal(t, err); !reflect.DeepEqual(r.Reasons, []string{"subject_is_vitals"}) {
		t.Fatalf("reasons %v", r.Reasons)
	}
}

func TestHeartbeatsOutOfOrderAreRefused(t *testing.T) {
	a := newHeartbeatAgent(t)
	v := newTestVitals(t)
	s, err := NewHeartbeatSession(a, v.DID())
	if err != nil {
		t.Fatal(err)
	}
	first, _ := s.Build()
	second, _ := s.Build()
	third, _ := s.Build()
	if _, err := v.Check(first); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Check(third); err != nil {
		t.Fatal(err)
	}
	_, err = v.Check(second)
	if r := heartbeatRefusal(t, err); !strings.HasPrefix(r.Reasons[0], "stale_interval_index") {
		t.Fatalf("reasons %v", r.Reasons)
	}
}

func TestHeartbeatSessionLapses(t *testing.T) {
	a := newHeartbeatAgent(t)
	v := newTestVitals(t, WithVitalsSetting("maxMissed", 0))
	s, _ := NewHeartbeatSession(a, v.DID())
	first, _ := s.Build()
	_, _ = s.Build()
	third, _ := s.Build()
	if _, err := v.Check(first); err != nil {
		t.Fatal(err)
	}
	_, err := v.Check(third)
	if r := heartbeatRefusal(t, err); !reflect.DeepEqual(r.Reasons, []string{"missed_heartbeats:1>0"}) {
		t.Fatalf("reasons %v", r.Reasons)
	}
	next, _ := s.Build()
	_, err = v.Check(next)
	if r := heartbeatRefusal(t, err); !reflect.DeepEqual(r.Reasons, []string{"session_lapsed"}) {
		t.Fatalf("reasons %v", r.Reasons)
	}
}

func TestHeartbeatSignerThatFailsMovesNothing(t *testing.T) {
	real := newHeartbeatAgent(t)
	key := real.signer.ed25519Private
	var mu sync.Mutex
	fail := false
	a, err := AgentIdentityFromBackend(real.DID(), real.PublicKey(), func(m []byte) []byte {
		mu.Lock()
		defer mu.Unlock()
		if fail {
			return nil
		}
		return ed25519.Sign(key, m)
	})
	if err != nil {
		t.Fatal(err)
	}
	v := newTestVitals(t)
	s, _ := NewHeartbeatSession(a, v.DID())
	hb, _ := s.Build()
	if _, err := v.Check(hb); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	fail = true
	mu.Unlock()
	if _, err := s.Build(); err == nil {
		t.Fatal("a failing signer must fail the build")
	}
	if s.IntervalIndex() != 1 {
		t.Fatalf("interval %d", s.IntervalIndex())
	}
	mu.Lock()
	fail = false
	mu.Unlock()
	hb, _ = s.Build()
	if _, err := v.Check(hb); err != nil {
		t.Fatal(err)
	}
}

func TestHeartbeatTimer(t *testing.T) {
	a := newHeartbeatAgent(t)
	v := newTestVitals(t)
	if err := a.StartHeartbeats(v, time.Minute, nil); err != nil {
		t.Fatal(err)
	}
	if a.LivePass() == nil {
		t.Fatal("no live pass")
	}
	if _, err := a.Heartbeat(v.DID()); err == nil {
		t.Fatal("a one-off heartbeat while the timer runs must be refused")
	}
	a.StopHeartbeats()
	if a.LivePass() != nil {
		t.Fatal("the live pass outlived the heartbeats")
	}
}

type failingTarget struct{}

func (failingTarget) DID() string { return "did:web:vitals.example.com" }
func (failingTarget) Answer(any) (map[string]any, error) {
	return nil, errors.New("no network here")
}

// unreadableTarget answers with something no SDK can read, and keeps the
// interval of each heartbeat it was sent.
type unreadableTarget struct {
	mu   sync.Mutex
	seen []any
}

func (*unreadableTarget) DID() string { return "did:web:vitals.example.com" }
func (u *unreadableTarget) Answer(heartbeat any) (map[string]any, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.seen = append(u.seen, heartbeat.(map[string]any)["interval_index"])
	return map[string]any{"ok": false, "score": math.NaN()}, nil
}

func TestHeartbeatWithAnUnreadableAnswerIsSentAgain(t *testing.T) {
	a := newHeartbeatAgent(t)
	target := &unreadableTarget{}
	if err := a.StartHeartbeats(target, 30*time.Millisecond, nil); err != nil {
		t.Fatal(err)
	}
	time.Sleep(140 * time.Millisecond)
	a.StopHeartbeats()
	target.mu.Lock()
	defer target.mu.Unlock()
	if len(target.seen) < 3 {
		t.Fatalf("only %d heartbeats", len(target.seen))
	}
	for _, s := range target.seen {
		if !reflect.DeepEqual(s, target.seen[0]) {
			t.Fatalf("the timer moved on: %v", target.seen)
		}
	}
}

func TestHeartbeatTimerTellsProblems(t *testing.T) {
	a := newHeartbeatAgent(t)
	var said []string
	if err := a.StartHeartbeats(failingTarget{}, time.Minute, func(p string) { said = append(said, p) }); err != nil {
		t.Fatal(err)
	}
	a.StopHeartbeats()
	if len(said) != 1 || !strings.Contains(said[0], "not delivered") {
		t.Fatalf("said %v", said)
	}
}

func TestCanaryStepMustFollowTheChain(t *testing.T) {
	a := newHeartbeatAgent(t)
	s, _ := NewHeartbeatSession(a, "did:web:vitals.example.com")
	if _, err := s.Build(); err != nil {
		t.Fatal(err)
	}
	s.chain = CanaryChain{}
	if _, err := s.Build(); err == nil || !strings.Contains(err.Error(), "must show the canary secret") {
		t.Fatalf("err %v", err)
	}
	if s.IntervalIndex() != 1 {
		t.Fatalf("interval %d", s.IntervalIndex())
	}
}

// fixedTarget is a vitals service that always gives the same answer, and
// keeps the session id and interval of each heartbeat it was sent.
type fixedTarget struct {
	answer map[string]any
	mu     sync.Mutex
	seen   [][2]any
}

func (*fixedTarget) DID() string { return "did:web:vitals.example.com" }
func (f *fixedTarget) Answer(heartbeat any) (map[string]any, error) {
	h := heartbeat.(map[string]any)
	f.mu.Lock()
	f.seen = append(f.seen, [2]any{h["session_id"], h["interval_index"]})
	f.mu.Unlock()
	return f.answer, nil
}

func beatsAgainst(t *testing.T, reason string) [][2]any {
	t.Helper()
	a := newHeartbeatAgent(t)
	target := &fixedTarget{answer: map[string]any{"ok": false, "reasons": []any{reason}}}
	if err := a.StartHeartbeats(target, 30*time.Millisecond, nil); err != nil {
		t.Fatal(err)
	}
	time.Sleep(140 * time.Millisecond)
	a.StopHeartbeats()
	target.mu.Lock()
	defer target.mu.Unlock()
	if len(target.seen) < 3 {
		t.Fatalf("only %d heartbeats", len(target.seen))
	}
	return append([][2]any(nil), target.seen...)
}

func TestBrokenChainStartsNoNewSession(t *testing.T) {
	seen := beatsAgainst(t, "canary_chain_broken")
	for _, s := range seen {
		if !reflect.DeepEqual(s, seen[0]) {
			t.Fatalf("the timer moved on: %v", seen)
		}
	}
}

func TestLapsedSessionIsFollowedByANewOne(t *testing.T) {
	seen := beatsAgainst(t, "session_lapsed")
	if seen[0][0] == seen[1][0] {
		t.Fatalf("no new session: %v", seen)
	}
}

func TestRefusedHeartbeatIsSentAgain(t *testing.T) {
	seen := beatsAgainst(t, "request_too_old")
	for _, s := range seen {
		if !reflect.DeepEqual(s, seen[0]) {
			t.Fatalf("the timer moved on: %v", seen)
		}
	}
}

func TestOkAnswerWithNoLivePassIsSentAgain(t *testing.T) {
	a := newHeartbeatAgent(t)
	target := &fixedTarget{answer: map[string]any{"ok": true, "words": "fine"}}
	if err := a.StartHeartbeats(target, 30*time.Millisecond, nil); err != nil {
		t.Fatal(err)
	}
	time.Sleep(140 * time.Millisecond)
	a.StopHeartbeats()
	target.mu.Lock()
	defer target.mu.Unlock()
	if len(target.seen) < 3 {
		t.Fatalf("only %d heartbeats", len(target.seen))
	}
	for _, s := range target.seen {
		if !reflect.DeepEqual(s, target.seen[0]) {
			t.Fatalf("the timer moved on: %v", target.seen)
		}
	}
}

// snakeTarget is a vitals service that names the live pass `live_pass`, a
// name no SDK takes: the one name is `livePass`.
type snakeTarget struct{ v *Vitals }

func (s snakeTarget) DID() string { return s.v.DID() }
func (s snakeTarget) Answer(heartbeat any) (map[string]any, error) {
	answer, err := s.v.Answer(heartbeat)
	if err != nil {
		return nil, err
	}
	answer["live_pass"] = answer["livePass"]
	delete(answer, "livePass")
	return answer, nil
}

func TestTimerTakesALivePassOnlyAsLivePass(t *testing.T) {
	a := newHeartbeatAgent(t)
	if err := a.StartHeartbeats(snakeTarget{newTestVitals(t)}, time.Minute, nil); err != nil {
		t.Fatal(err)
	}
	defer a.StopHeartbeats()
	if a.LivePass() != nil {
		t.Fatal("a live pass named live_pass was taken")
	}
}
