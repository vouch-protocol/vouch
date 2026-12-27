package signer

// Heartbeats (Specification §11): an agent proves every interval that it is
// still running and still itself, and a vitals service answers with a
// short-lived live pass the agent sends with each call.
//
//   - The agent: agent.Heartbeat(to) makes one signed heartbeat;
//     agent.StartHeartbeats(vitals, every, onProblem) sends one every
//     interval and keeps agent.LivePass() fresh; agent.StopHeartbeats() ends it.
//   - The vitals service: NewVitals(identity), then v.Check(heartbeat) gives
//     the signed live pass, or a *HeartbeatRefused that says why.
//   - CanaryChain: the chain of secrets that links one heartbeat to the next.
//
// Every rule runs in the Rust core, the same code as the Python reference and
// every other Vouch Protocol SDK. This file keeps the host's jobs: the clock,
// randomness, signing with the agent's key, and the timer.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
)

// heartbeatRules runs one heartbeat rule and decodes its answer, numbers kept
// as written.
func heartbeatRules(request map[string]any) (map[string]any, error) {
	answer, err := core.HeartbeatRules(request)
	if err != nil {
		return nil, coreError(err)
	}
	var out map[string]any
	if err := core.IntoNumbers(answer, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func heartbeatNow() string {
	return time.Now().UTC().Format(time.RFC3339Nano)
}

func ed25519Multikey(key ed25519.PublicKey) string {
	return "z" + b58Encode(append([]byte{0xed, 0x01}, key...))
}

// signBytes is the Ed25519 signature of input, the bytes a heartbeat rule
// hands back to sign.
func (s *Signer) signBytes(input []byte) ([]byte, error) {
	var signature []byte
	if s.signFunc != nil {
		signature = s.signFunc(input)
	} else if s.ed25519Private != nil {
		signature = ed25519.Sign(s.ed25519Private, input)
	}
	if len(signature) != ed25519.SignatureSize {
		return nil, errors.New("the signer did not sign")
	}
	return signature, nil
}

// HeartbeatRefused is a vitals service's refusal. Error() says why in plain
// words; Reasons holds the codes, Answer the service's whole answer.
type HeartbeatRefused struct {
	Reasons []string
	Message string
	Answer  map[string]any
}

func (e *HeartbeatRefused) Error() string { return e.Message }

func refusedFrom(answer map[string]any) *HeartbeatRefused {
	e := &HeartbeatRefused{Answer: answer, Message: "The vitals service refused this heartbeat."}
	if words, ok := answer["words"].(string); ok {
		e.Message = words
	}
	if list, ok := answer["reasons"].([]any); ok {
		for _, r := range list {
			if text, ok := r.(string); ok {
				e.Reasons = append(e.Reasons, text)
			}
		}
	}
	return e
}

// CanaryStep is one step of the canary chain: the commitment to send, and
// the secret shown (empty on the first heartbeat of a session).
type CanaryStep struct {
	Commitment string
	Reveal     string
}

// CanaryChain is the agent's side of the canary chain: each heartbeat
// promises a fresh secret (its commitment) and shows the secret promised the
// heartbeat before. A second copy of the agent's key breaks the chain at once.
type CanaryChain struct {
	pending string
}

// Peek is the next step without moving the chain, and the fresh secret to
// Keep once the heartbeat was sent.
func (c *CanaryChain) Peek() (CanaryStep, string, error) {
	fresh, err := core.CanarySecret()
	if err != nil {
		return CanaryStep{}, "", coreError(err)
	}
	commitment, err := core.CanaryCommitment(fresh)
	if err != nil {
		return CanaryStep{}, "", coreError(err)
	}
	return CanaryStep{Commitment: commitment, Reveal: c.pending}, fresh, nil
}

// Keep holds fresh as the secret the next heartbeat shows.
func (c *CanaryChain) Keep(fresh string) { c.pending = fresh }

// Next moves the chain one heartbeat on.
func (c *CanaryChain) Next() (CanaryStep, error) {
	step, fresh, err := c.Peek()
	if err != nil {
		return CanaryStep{}, err
	}
	c.Keep(fresh)
	return step, nil
}

// HasPendingReveal is true when the next heartbeat shows a secret.
func (c *CanaryChain) HasPendingReveal() bool { return c.pending != "" }

// HeartbeatSession is one agent's heartbeat session: it makes each
// heartbeat, signs it with the agent's key and keeps the canary chain going.
// A signer that fails moves nothing: the next Build makes the same heartbeat.
type HeartbeatSession struct {
	mu     sync.Mutex
	state  string
	chain  CanaryChain
	signer *Signer
}

// NewHeartbeatSession starts a session of agent for the vitals services to
// (one DID, or several for a quorum).
func NewHeartbeatSession(agent *AgentIdentity, to ...string) (*HeartbeatSession, error) {
	return newHeartbeatSession(agent, to, "")
}

func newHeartbeatSession(agent *AgentIdentity, to []string, follow string) (*HeartbeatSession, error) {
	id, err := newUUIDURN()
	if err != nil {
		return nil, err
	}
	start := map[string]any{
		"fn":        "agentStart",
		"did":       agent.DID(),
		"publicKey": ed25519Multikey(agent.PublicKey()),
		"sessionId": id,
		"to":        to,
		"asText":    true,
	}
	if follow != "" {
		start["predecessor"] = map[string]any{"session": follow}
	}
	out, err := heartbeatRules(start)
	if err != nil {
		return nil, err
	}
	return &HeartbeatSession{state: out["agent"].(string), signer: agent.signer}, nil
}

func (h *HeartbeatSession) step(event map[string]any) (map[string]any, error) {
	return heartbeatRules(map[string]any{"fn": "agentStep", "agent": h.state, "event": event})
}

func (h *HeartbeatSession) keep(event map[string]any) (map[string]any, error) {
	out, err := h.step(event)
	if err != nil {
		return nil, err
	}
	h.state = out["agent"].(string)
	return out, nil
}

func (h *HeartbeatSession) view() map[string]any {
	var v map[string]any
	_ = core.IntoNumbers([]byte(h.state), &v)
	return v
}

// SessionID is this session's id.
func (h *HeartbeatSession) SessionID() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	id, _ := h.view()["sessionId"].(string)
	return id
}

// IntervalIndex is the number of the next heartbeat in this session, from 0.
func (h *HeartbeatSession) IntervalIndex() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n, _ := h.view()["intervalIndex"].(json.Number).Int64()
	return int(n)
}

// RecordAction records one action the agent took. The next heartbeat reports it.
func (h *HeartbeatSession) RecordAction(action string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	_, err := h.keep(map[string]any{"type": "record", "actions": []string{action}})
	return err
}

// RecordAPICall records one call the agent made, for the activity summary.
// resource may be empty, and drift negative for none.
func (h *HeartbeatSession) RecordAPICall(endpoint string, tokens uint64, resource string, drift float64) error {
	call := map[string]any{"endpoint": endpoint, "tokens": tokens}
	if resource != "" {
		call["resource"] = resource
	}
	if drift >= 0 {
		call["drift"] = drift
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	_, err := h.keep(map[string]any{"type": "record", "calls": []any{call}})
	return err
}

func (h *HeartbeatSession) finish(out map[string]any) (map[string]any, error) {
	sign, ok := out["sign"].(map[string]any)
	if !ok {
		return nil, errors.New("no heartbeat waits for a signature")
	}
	input, err := base64.StdEncoding.DecodeString(sign["signingInput"].(string))
	if err != nil {
		return nil, err
	}
	signature, err := h.signer.signBytes(input)
	if err != nil {
		return nil, err
	}
	done, err := heartbeatRules(map[string]any{
		"fn":    "agentStep",
		"agent": out["agent"],
		"event": map[string]any{"type": "signed", "signature": base64.StdEncoding.EncodeToString(signature)},
	})
	if err != nil {
		return nil, err
	}
	h.state = done["agent"].(string)
	return done["request"].(map[string]any), nil
}

// Build makes the next heartbeat, signed. Send it to the vitals service.
func (h *HeartbeatSession) Build() (map[string]any, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	step, fresh, err := h.chain.Peek()
	if err != nil {
		return nil, err
	}
	event := map[string]any{"type": "build", "now": heartbeatNow(), "commitment": step.Commitment, "reveal": nil}
	if step.Reveal != "" {
		event["reveal"] = step.Reveal
	}
	out, err := h.step(event)
	if err != nil {
		return nil, err
	}
	heartbeat, err := h.finish(out)
	if err != nil {
		return nil, err
	}
	h.chain.Keep(fresh)
	return heartbeat, nil
}

// Retry is the last heartbeat again, dated at least a second later. Send it
// after a failed send or a lost answer.
func (h *HeartbeatSession) Retry() (map[string]any, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	out, err := h.step(map[string]any{"type": "resend", "now": heartbeatNow()})
	if err != nil {
		return nil, err
	}
	return h.finish(out)
}

// StartNewSession starts a new session that follows this one (or follow,
// when it is not empty). It returns the new session id.
func (h *HeartbeatSession) StartNewSession(follow string) (string, error) {
	id, err := newUUIDURN()
	if err != nil {
		return "", err
	}
	event := map[string]any{"type": "newSession", "sessionId": id}
	if follow != "" {
		event["follow"] = follow
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, err := h.keep(event); err != nil {
		return "", err
	}
	h.chain = CanaryChain{}
	return id, nil
}

// Confirm says a vitals service accepted a heartbeat of sessionID.
func (h *HeartbeatSession) Confirm(sessionID string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	_, err := h.keep(map[string]any{"type": "confirm", "sessionId": sessionID})
	return err
}

// readAnswer is what the heartbeat timer does about the service's answer to
// the heartbeat sent last, decided by the core: confirm it, start a new
// session, or report a problem and send the same heartbeat again.
func (h *HeartbeatSession) readAnswer(answer map[string]any) (outcome string, resend bool, problem string, err error) {
	id, err := newUUIDURN()
	if err != nil {
		return "", false, "", err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	out, err := h.keep(map[string]any{"type": "answer", "answer": answer, "newSessionId": id})
	if err != nil {
		return "", false, "", err
	}
	outcome, _ = out["outcome"].(string)
	resend, _ = out["resend"].(bool)
	problem, _ = out["problem"].(string)
	if outcome == "newSession" {
		h.chain = CanaryChain{}
	}
	return outcome, resend, problem, nil
}

func (h *HeartbeatSession) checkTo(to []string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	_, err := h.step(map[string]any{"type": "to", "to": to})
	return err
}

// VitalsOption sets one thing about a vitals service.
type VitalsOption func(map[string]any)

// WithEvery sets the heartbeat interval in seconds (60 by default).
func WithEvery(seconds float64) VitalsOption {
	return func(s map[string]any) { s["interval"] = seconds }
}

// WithVitalsSetting sets any other setting by its JSON name: maxMissed,
// livePassValidity, sessionLineage, agents and the rest.
func WithVitalsSetting(name string, value any) VitalsOption {
	return func(s map[string]any) { s[name] = value }
}

// Vitals is a vitals service: it checks heartbeats and signs live passes with
// its own identity. It never gives a live pass to a heartbeat from its own
// DID or its own key, so an agent cannot vouch for itself.
type Vitals struct {
	mu       sync.Mutex
	state    string
	identity *AgentIdentity
}

// NewVitals makes a vitals service for identity. Every heartbeat must name it.
func NewVitals(identity *AgentIdentity, opts ...VitalsOption) (*Vitals, error) {
	settings := map[string]any{"requireAudience": true}
	for _, opt := range opts {
		opt(settings)
	}
	for _, own := range []string{"did", "ownKey", "refuseOwn", "verificationMethod"} {
		if _, given := settings[own]; given {
			return nil, fmt.Errorf("a vitals service takes %s from its identity: leave it out", own)
		}
	}
	if every, ok := settings["interval"].(float64); ok && !(every > 0) {
		return nil, errors.New("every must be a number of seconds above 0")
	}
	settings["did"] = identity.DID()
	settings["ownKey"] = ed25519Multikey(identity.PublicKey())
	settings["refuseOwn"] = true
	out, err := heartbeatRules(map[string]any{"fn": "vitalsStart", "settings": settings, "now": heartbeatNow(), "asText": true})
	if err != nil {
		return nil, err
	}
	return &Vitals{state: out["vitals"].(string), identity: identity}, nil
}

// DID is the service's DID: what agents name in agent.Heartbeat(to).
func (v *Vitals) DID() string { return v.identity.DID() }

func (v *Vitals) step(event map[string]any) (map[string]any, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	out, err := heartbeatRules(map[string]any{"fn": "vitalsStep", "vitals": v.state, "now": heartbeatNow(), "event": event})
	if err != nil {
		return nil, err
	}
	v.state = out["vitals"].(string)
	answer, _ := out["answer"].(map[string]any)
	return answer, nil
}

func heartbeatText(heartbeat any) (string, error) {
	switch h := heartbeat.(type) {
	case string:
		return h, nil
	case []byte:
		return string(h), nil
	case json.RawMessage:
		return string(h), nil
	default:
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(heartbeat); err != nil {
			return "", err
		}
		return strings.TrimRight(buf.String(), "\n"), nil
	}
}

// Answer is the service's answer to one heartbeat (a map, or its JSON text):
// {"ok": true, "livePass": <signed>} or {"ok": false, "reasons", "words"}.
func (v *Vitals) Answer(heartbeat any) (map[string]any, error) {
	text, err := heartbeatText(heartbeat)
	if err != nil {
		return nil, err
	}
	answer, err := v.step(map[string]any{"type": "heartbeat", "request": text})
	if err != nil {
		return nil, err
	}
	sign, ok := answer["sign"].(map[string]any)
	delete(answer, "sign")
	if answer["ok"] != true || !ok {
		return answer, nil
	}
	input, err := base64.StdEncoding.DecodeString(sign["signingInput"].(string))
	if err != nil {
		return nil, err
	}
	signature, err := v.identity.signer.signBytes(input)
	if err != nil {
		return nil, err
	}
	signed, err := v.step(map[string]any{
		"type":      "signed",
		"livePass":  answer["livePass"],
		"proof":     sign["proof"],
		"signature": base64.StdEncoding.EncodeToString(signature),
	})
	if err != nil {
		return nil, err
	}
	answer["livePass"] = signed["livePass"]
	return answer, nil
}

// Check checks one heartbeat and gives back the signed live pass. A refusal
// is a *HeartbeatRefused that says why in plain words.
func (v *Vitals) Check(heartbeat any) (map[string]any, error) {
	answer, err := v.Answer(heartbeat)
	if err != nil {
		return nil, err
	}
	if pass, ok := answer["livePass"].(map[string]any); ok && answer["ok"] == true {
		return pass, nil
	}
	return nil, refusedFrom(answer)
}

// PushAuthorityState takes a newer authority state about an agent. It says
// whether it was kept, and why.
func (v *Vitals) PushAuthorityState(state map[string]any) (bool, string, error) {
	answer, err := v.step(map[string]any{"type": "authorityState", "state": state})
	if err != nil {
		return false, "", err
	}
	reason, _ := answer["reason"].(string)
	return answer["kept"] == true, reason, nil
}

// ResetSession is the operator's reset of one session. True when it was latched.
func (v *Vitals) ResetSession(agentDID, sessionID string) (bool, error) {
	answer, err := v.step(map[string]any{"type": "reset", "did": agentDID, "sessionId": sessionID})
	if err != nil {
		return false, err
	}
	return answer["wasLatched"] == true, nil
}

// RotateAgentKey is the operator's reset after an agent rotated its key (an
// Ed25519 multikey). True when the agent was frozen.
func (v *Vitals) RotateAgentKey(agentDID, newKey string) (bool, error) {
	answer, err := v.step(map[string]any{"type": "reset", "did": agentDID, "newKey": newKey})
	if err != nil {
		return false, err
	}
	if problem, ok := answer["error"].(string); ok {
		return false, errors.New(problem)
	}
	return answer["wasFrozen"] == true, nil
}

// ResetAuthority is the operator's reset of the authority records kept for
// an agent (of one issuer, or all when issuer is empty). It says how many went.
func (v *Vitals) ResetAuthority(agentDID, issuer string) (int, error) {
	if issuer == "" {
		issuer = "*"
	}
	answer, err := v.step(map[string]any{"type": "reset", "did": agentDID, "authorityIssuer": issuer})
	if err != nil {
		return 0, err
	}
	n, _ := answer["dropped"].(json.Number).Int64()
	return int(n), nil
}

// SessionState is what the service keeps of one session, or nil.
func (v *Vitals) SessionState(agentDID, sessionID string) (map[string]any, error) {
	answer, err := v.step(map[string]any{"type": "session", "did": agentDID, "sessionId": sessionID})
	if err != nil {
		return nil, err
	}
	state, _ := answer["session"].(map[string]any)
	return state, nil
}

// KnownSessions lists the sessions the service keeps.
func (v *Vitals) KnownSessions() ([]string, error) {
	answer, err := v.step(map[string]any{"type": "sessions"})
	if err != nil {
		return nil, err
	}
	var out []string
	for _, s := range answer["sessions"].([]any) {
		out = append(out, s.(string))
	}
	return out, nil
}

// Lineage is an agent's lineage records: its chain head, frozen keys and proofs.
func (v *Vitals) Lineage(agentDID string) (map[string]any, error) {
	return v.step(map[string]any{"type": "lineage", "did": agentDID})
}

// HeartbeatTarget is where the heartbeat timer sends: a *Vitals in this
// program, or your own type that sends the heartbeat and gives back the
// service's answer.
type HeartbeatTarget interface {
	DID() string
	Answer(heartbeat any) (map[string]any, error)
}

type beatsState struct {
	session  *HeartbeatSession
	mu       sync.Mutex
	livePass map[string]any
	stop     chan struct{}
	done     chan struct{}
	resend   bool
}

var (
	beatsMu    sync.Mutex
	beatsByDID = map[string]*beatsState{}
	endedByDID = map[string]string{}
)

func beatsFor(agent *AgentIdentity, to []string) (*beatsState, error) {
	beatsMu.Lock()
	defer beatsMu.Unlock()
	if b, ok := beatsByDID[agent.DID()]; ok {
		if err := b.session.checkTo(to); err != nil {
			return nil, err
		}
		return b, nil
	}
	session, err := newHeartbeatSession(agent, to, endedByDID[agent.DID()])
	if err != nil {
		return nil, err
	}
	b := &beatsState{session: session}
	beatsByDID[agent.DID()] = b
	return b, nil
}

func (b *beatsState) beat(target HeartbeatTarget) string {
	var heartbeat map[string]any
	var err error
	if b.resend {
		heartbeat, err = b.session.Retry()
	} else {
		heartbeat, err = b.session.Build()
	}
	if err != nil {
		return err.Error()
	}
	answer, err := target.Answer(heartbeat)
	if err != nil {
		b.resend = true
		return "the heartbeat was not delivered: " + err.Error()
	}
	// Until the answer is read as accepted, the next beat sends this one again.
	b.resend = true
	outcome, resend, problem, err := b.session.readAnswer(answer)
	if err != nil {
		return err.Error()
	}
	b.resend = resend
	if outcome != "pass" {
		return problem
	}
	for _, name := range []string{"livePass", "live_pass"} {
		if pass, ok := answer[name].(map[string]any); ok {
			b.mu.Lock()
			b.livePass = pass
			b.mu.Unlock()
			return ""
		}
	}
	return "the answer carries no live pass"
}

// Heartbeat makes one signed heartbeat for the vitals service to (its DID,
// or the DIDs of several). Send it to the service: v.Check(heartbeat) gives
// the live pass. Later calls must name the same services, until
// StopHeartbeats.
func (a *AgentIdentity) Heartbeat(to ...string) (map[string]any, error) {
	b, err := beatsFor(a, to)
	if err != nil {
		return nil, err
	}
	if b.stop != nil {
		return nil, errors.New("This agent's heartbeats run on a timer. Read agent.LivePass(), or call agent.StopHeartbeats() first.")
	}
	return b.session.Build()
}

// RetryHeartbeat is the last heartbeat again, with a fresh time. Use it
// after a failed send or a lost answer.
func (a *AgentIdentity) RetryHeartbeat() (map[string]any, error) {
	beatsMu.Lock()
	b, ok := beatsByDID[a.DID()]
	beatsMu.Unlock()
	if !ok {
		return nil, errors.New("there is no heartbeat to retry: build one first")
	}
	return b.session.Retry()
}

// StartHeartbeats sends a heartbeat to target now and then every every, on a
// goroutine of its own, until StopHeartbeats. onProblem (may be nil) hears
// each refusal or failed send in plain words.
func (a *AgentIdentity) StartHeartbeats(target HeartbeatTarget, every time.Duration, onProblem func(string)) error {
	if every <= 0 {
		return errors.New("every must be a number of seconds above 0")
	}
	b, err := beatsFor(a, []string{target.DID()})
	if err != nil {
		return err
	}
	beatsMu.Lock()
	if b.stop != nil {
		beatsMu.Unlock()
		return errors.New("This agent's heartbeats already run on a timer")
	}
	b.stop, b.done = make(chan struct{}), make(chan struct{})
	beatsMu.Unlock()
	tell := func(problem string) {
		if problem != "" && onProblem != nil {
			onProblem(problem)
		}
	}
	tell(b.beat(target))
	go func() {
		defer close(b.done)
		ticker := time.NewTicker(every)
		defer ticker.Stop()
		for {
			select {
			case <-b.stop:
				return
			case <-ticker.C:
				tell(b.beat(target))
			}
		}
	}()
	return nil
}

// StopHeartbeats stops the heartbeats and ends the session. The next
// heartbeat starts a new session that follows this one.
func (a *AgentIdentity) StopHeartbeats() {
	beatsMu.Lock()
	b, ok := beatsByDID[a.DID()]
	delete(beatsByDID, a.DID())
	beatsMu.Unlock()
	if !ok {
		return
	}
	if b.stop != nil {
		close(b.stop)
		<-b.done
	}
	beatsMu.Lock()
	endedByDID[a.DID()] = b.session.SessionID()
	beatsMu.Unlock()
}

// LivePass is the latest live pass the heartbeat timer got, while it is
// valid, or nil.
func (a *AgentIdentity) LivePass() map[string]any {
	beatsMu.Lock()
	b, ok := beatsByDID[a.DID()]
	beatsMu.Unlock()
	if !ok {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.livePass == nil {
		return nil
	}
	until, err := time.Parse(time.RFC3339, fmt.Sprint(b.livePass["validUntil"]))
	if err != nil || !until.After(time.Now()) {
		return nil
	}
	return b.livePass
}
