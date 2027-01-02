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
// randomness, signing with the agent's keys, and the timer.
//
// A heartbeat and a live pass each carry two signatures, Ed25519 and ML-DSA
// (new in 5.1.0). The vitals service checks the second one with the agent's
// ML-DSA key, which you give it beforehand (WithAgentKeys, or
// v.TrustAgent). PostQuantum: signer.Bool(false) signs with the Ed25519 key
// alone, for a service on an older version.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/cloudflare/circl/sign"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/pqdefault"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/shown"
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

// signBytesMLDSA is the ML-DSA signature of input: the second signature of a
// live message, over the bytes a core rule hands back to sign.
func (s *Signer) signBytesMLDSA(input []byte) ([]byte, error) {
	if isNilValue(s.mldsaPrivate) {
		return nil, s.noMLDSA()
	}
	return s.mldsaPrivate.Scheme().Sign(s.mldsaPrivate, input, nil), nil
}

// liveKey refuses a signer that cannot make both signatures of a live
// message, saying how to add the key or to sign with one. It never lets one
// through with one signature.
func (s *Signer) liveKey() error {
	if s.signFunc != nil && isNilValue(s.mldsaPrivate) {
		return fmt.Errorf("the key of %s is held elsewhere, so it signs with the Ed25519 key alone: "+
			"sign with PostQuantum: signer.Bool(false)", shown.DID(s.did))
	}
	if isNilValue(s.mldsaPrivate) {
		return fmt.Errorf("%s holds no ML-DSA key, and a heartbeat has two signatures. Add one with "+
			"`vouch init --did %s --add-post-quantum-key`, which keeps your key, and load it again, "+
			"or sign with PostQuantum: signer.Bool(false), for a vitals service on an older version",
			shown.DID(s.did), shown.DID(s.did))
	}
	return nil
}

// signatures is the base64 of the signatures a core rule asks for in sign:
// "signature", and "mldsaSignature" when it asks for two.
func (s *Signer) signatures(sign map[string]any) (map[string]any, error) {
	input, err := base64.StdEncoding.DecodeString(fmt.Sprint(sign["signingInput"]))
	if err != nil {
		return nil, err
	}
	signature, err := s.signBytes(input)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"signature": base64.StdEncoding.EncodeToString(signature)}
	if second, ok := sign["mldsaSigningInput"].(string); ok {
		input, err := base64.StdEncoding.DecodeString(second)
		if err != nil {
			return nil, err
		}
		signature, err := s.signBytesMLDSA(input)
		if err != nil {
			return nil, err
		}
		out["mldsaSignature"] = base64.StdEncoding.EncodeToString(signature)
	}
	return out, nil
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
// heartbeat, signs it with the agent's keys and keeps the canary chain going.
// A signer that fails moves nothing: the next Build makes the same heartbeat.
type HeartbeatSession struct {
	mu     sync.Mutex
	state  string
	chain  CanaryChain
	signer *Signer
	// save and saved: HeartbeatOptions.Save, and what it last kept.
	save  func(HeartbeatSaved) error
	saved HeartbeatSaved
	// With HeartbeatOptions.SessionKey: the job key of the session keyed
	// last, and the restart secret a stopped run kept.
	sessionKeys bool
	job         *jobKey
	restart     *HeartbeatRestart
	// postQuantum: each heartbeat has both signatures, and each session
	// key comes with an ML-DSA key of its own.
	postQuantum bool
}

// jobKey is one session's session seed and ML-DSA key pair (kept in memory
// only, never saved) and restart secret. The session's first heartbeat
// names the keys and the commitment to the secret; the first heartbeat of
// the session after it shows the secret.
type jobKey struct {
	sessionID string
	seed      []byte
	restart   string
	// mldsa is the session's own ML-DSA key, nil for a session signed with
	// the Ed25519 key alone.
	mldsa sign.PrivateKey
}

// publicKey is the session key, an Ed25519 Multikey.
func (k *jobKey) publicKey() string {
	return ed25519Multikey(ed25519.NewKeyFromSeed(k.seed).Public().(ed25519.PublicKey))
}

// HeartbeatOptions are the choices of NewSignerHeartbeatSessionWith.
type HeartbeatOptions struct {
	// SessionKey makes a session key for each session, in memory only, and
	// names it in the session's signed first heartbeat, with a commitment
	// to a restart secret that no heartbeat shows. The first heartbeat of
	// the session that follows shows that secret, so the vitals service
	// knows the same holder goes on, and gives that session job passes at
	// once.
	SessionKey bool
	// Lineage is the text of the agent's lineage file, as Save last kept
	// it, or "" for a new one. Nil keeps no lineage: the first session
	// names no session before it.
	Lineage *string
	// Restart is the session and restart secret Save last kept, from a run
	// of this agent that stopped. The first heartbeat shows the secret only
	// when its session follows that session.
	Restart *HeartbeatRestart
	// Save keeps what a restarted agent needs, before any heartbeat that
	// changes it is sent. A heartbeat is not sent when Save fails; the next
	// Send tries again.
	Save func(HeartbeatSaved) error
	// PostQuantum nil, the default, means true: each heartbeat has both
	// signatures, Ed25519 and ML-DSA, and a signer with no ML-DSA key is
	// refused. Bool(false) signs with the Ed25519 key alone, for a vitals
	// service on an older version (new in 5.1.0).
	PostQuantum *bool
}

// HeartbeatSigning is how an agent's heartbeats are signed (new in 5.1.0).
type HeartbeatSigning struct {
	// PostQuantum nil, the default, means true: both signatures. Bool(false)
	// signs with the Ed25519 key alone, for a vitals service on an older
	// version.
	PostQuantum *bool
}

// HeartbeatRestart is the session and restart secret of an agent's last run.
type HeartbeatRestart struct {
	Session string `json:"session"`
	Secret  string `json:"secret"`
}

// HeartbeatSaved is what HeartbeatOptions.Save keeps: the lineage file's text
// and the current session's restart secret (empty without SessionKey). Keep
// both as private as the agent's key.
type HeartbeatSaved struct {
	Lineage string
	Restart HeartbeatRestart
}

// NewHeartbeatSession starts a session of agent for the vitals services to
// (one DID, or several for a quorum).
func NewHeartbeatSession(agent *AgentIdentity, to ...string) (*HeartbeatSession, error) {
	return newHeartbeatSession(agent, to, "")
}

// NewSignerHeartbeatSession starts a heartbeat session signed with s, for a
// program that holds a Signer and no AgentIdentity (the signing sidecar,
// whose key may live in a cloud key service). Both of s's keys sign; a key
// held elsewhere signs with NewSignerHeartbeatSessionWith and PostQuantum:
// signer.Bool(false).
func NewSignerHeartbeatSession(s *Signer, to ...string) (*HeartbeatSession, error) {
	if s == nil {
		return nil, errors.New("a heartbeat session needs a signer")
	}
	return newSignerSession(s, to, "")
}

// NewSignerHeartbeatSessionWith is NewSignerHeartbeatSession with a session
// key for each session and a lineage kept across restarts (see
// HeartbeatOptions).
func NewSignerHeartbeatSessionWith(s *Signer, opts HeartbeatOptions, to ...string) (*HeartbeatSession, error) {
	if s == nil {
		return nil, errors.New("a heartbeat session needs a signer")
	}
	return newSessionWith(s, to, "", opts)
}

func newHeartbeatSession(agent *AgentIdentity, to []string, follow string) (*HeartbeatSession, error) {
	return newSignerSession(agent.signer, to, follow)
}

func newSignerSession(s *Signer, to []string, follow string) (*HeartbeatSession, error) {
	return newSessionWith(s, to, follow, HeartbeatOptions{})
}

func newSessionWith(s *Signer, to []string, follow string, opts HeartbeatOptions) (*HeartbeatSession, error) {
	id, err := newUUIDURN()
	if err != nil {
		return nil, err
	}
	start := map[string]any{
		"fn":        "agentStart",
		"did":       s.DID(),
		"publicKey": ed25519Multikey(s.PublicKeyEd25519()),
		"sessionId": id,
		"to":        to,
		"asText":    true,
	}
	postQuantum := pqdefault.Resolve(opts.PostQuantum)
	if postQuantum {
		if err := s.liveKey(); err != nil {
			return nil, err
		}
		key, err := s.PublicKeyMLDSAMultikey()
		if err != nil {
			return nil, err
		}
		start["mldsaPublicKey"] = key
	} else {
		start["postQuantum"] = false
	}
	if follow != "" {
		start["predecessor"] = map[string]any{"session": follow}
	}
	if opts.Lineage != nil {
		var file any
		if *opts.Lineage != "" {
			file = *opts.Lineage
		}
		start["lineage"] = map[string]any{"file": file, "create": false}
	}
	if opts.Restart != nil && !IsCanaryValue(opts.Restart.Secret) {
		return nil, errors.New("the restart secret kept from the last run is not a canary value")
	}
	out, err := heartbeatRules(start)
	if err != nil {
		return nil, err
	}
	h := &HeartbeatSession{state: out["agent"].(string), signer: s, save: opts.Save, sessionKeys: opts.SessionKey, postQuantum: postQuantum}
	if opts.SessionKey {
		h.restart = opts.Restart
	}
	if opts.Lineage != nil {
		h.saved.Lineage = *opts.Lineage
	}
	if opts.Restart != nil {
		h.saved.Restart = *opts.Restart
	}
	return h, nil
}

// SessionKey is the current session's session key (an Ed25519 Multikey), or
// "" for a session made without HeartbeatOptions.SessionKey. Beside it, a
// session signed with both keys names an ML-DSA key of its own
// (SessionMLDSAKey).
func (h *HeartbeatSession) SessionKey() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	id, _ := h.view()["sessionId"].(string)
	if h.job == nil || h.job.sessionID != id {
		return ""
	}
	return h.job.publicKey()
}

// keyFrom gives each session from now on a key of its own (see
// HeartbeatOptions.SessionKey).
func (h *HeartbeatSession) keyFrom(restart *HeartbeatRestart) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sessionKeys, h.restart = true, restart
}

// SessionMLDSAKey is the current session's own ML-DSA key (a "u" Multikey),
// which its first heartbeat names as sessionMldsaKey, or "" for a session
// with no session key or one signed with the Ed25519 key alone (new in
// 5.1.0).
func (h *HeartbeatSession) SessionMLDSAKey() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	id, _ := h.view()["sessionId"].(string)
	if h.job == nil || h.job.sessionID != id || h.job.mldsa == nil {
		return ""
	}
	key, _ := sessionMLDSAKeyOf(h.job.mldsa)
	return key
}

// sessionMLDSAKeyOf is the "u" Multikey of a session's ML-DSA key.
func sessionMLDSAKeyOf(key sign.PrivateKey) (string, error) {
	return EncodeMLDSAPublic(mldsaPublicBytes(mldsaPublicOf(key)))
}

// keyed is the session state with the current session's job key given to
// the core, and that key: a new one for a session not keyed yet, before its
// first heartbeat. Its first heartbeat shows the restart secret of the
// session it follows, when this program holds it (call with the lock held).
func (h *HeartbeatSession) keyed() (string, *jobKey, error) {
	if !h.sessionKeys {
		return h.state, nil, nil
	}
	v := h.view()
	id, _ := v["sessionId"].(string)
	if h.job != nil && h.job.sessionID == id {
		return h.state, h.job, nil
	}
	if n, _ := v["intervalIndex"].(json.Number).Int64(); n != 0 {
		return h.state, h.job, nil
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return "", nil, err
	}
	restart, err := core.CanarySecret()
	if err != nil {
		return "", nil, coreError(err)
	}
	commitment, err := core.CanaryCommitment(restart)
	if err != nil {
		return "", nil, coreError(err)
	}
	job := &jobKey{sessionID: id, seed: seed, restart: restart}
	event := map[string]any{
		"type":              "jobKey",
		"sessionKey":        job.publicKey(),
		"restartCommitment": commitment,
	}
	// The session's ML-DSA key is made fresh with its session key, and held
	// in memory only.
	var second sign.PrivateKey
	if h.postQuantum {
		if _, second, err = GenerateMLDSAKey(""); err != nil {
			return "", nil, err
		}
		if event["sessionMldsaKey"], err = sessionMLDSAKeyOf(second); err != nil {
			return "", nil, err
		}
	}
	before, _ := v["predecessor"].(map[string]any)
	follows, _ := before["session"].(string)
	switch {
	case follows == "":
	case h.job != nil && h.job.sessionID == follows:
		event["predecessorReveal"] = h.job.restart
	case h.restart != nil && h.restart.Session == follows:
		event["predecessorReveal"] = h.restart.Secret
	}
	out, err := h.step(event)
	if err != nil {
		return "", nil, err
	}
	job.mldsa = second
	return out["agent"].(string), job, nil
}

// keepSaved hands what a restart needs to Save when it changed (call with
// the lock held, before the heartbeat in out is sent and before out's
// session is kept).
func (h *HeartbeatSession) keepSaved(out map[string]any, job *jobKey) error {
	if h.save == nil {
		return nil
	}
	now := h.saved
	if text, ok := out["lineageFile"].(string); ok {
		now.Lineage = text
	}
	if job != nil {
		now.Restart = HeartbeatRestart{Session: job.sessionID, Secret: job.restart}
	}
	if now == h.saved {
		return nil
	}
	if err := h.save(now); err != nil {
		return fmt.Errorf("the heartbeat was not sent: what a restart needs could not be saved: %w", err)
	}
	h.saved = now
	return nil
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
// resource may be empty. The next heartbeat's lastCallAt is now.
func (h *HeartbeatSession) RecordAPICall(endpoint string, tokens uint64, resource string) error {
	call := map[string]any{"endpoint": endpoint, "tokens": tokens}
	if resource != "" {
		call["resource"] = resource
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	_, err := h.keep(map[string]any{"type": "record", "calls": []any{call}, "now": heartbeatNow()})
	return err
}

// recordChunk is the most calls one record step carries, so a large count
// never makes one large request to the core.
const recordChunk = 1000

// RecordCalls records count calls the agent made, the last of them at at,
// for the activity summary: the next heartbeat's apiCalls grows by count
// and its lastCallAt is at. No tokens and no resource are recorded. It
// records all of them or, on an error, none.
func (h *HeartbeatSession) RecordCalls(endpoint string, count int, at time.Time) error {
	if count <= 0 {
		return nil
	}
	now := at.UTC().Format(time.RFC3339Nano)
	call := map[string]any{"endpoint": endpoint}
	h.mu.Lock()
	defer h.mu.Unlock()
	state := h.state
	for count > 0 {
		n := min(count, recordChunk)
		calls := make([]any, n)
		for i := range calls {
			calls[i] = call
		}
		out, err := heartbeatRules(map[string]any{"fn": "agentStep", "agent": state,
			"event": map[string]any{"type": "record", "calls": calls, "now": now}})
		if err != nil {
			return err
		}
		state = out["agent"].(string)
		count -= n
	}
	h.state = state
	return nil
}

// HeartbeatSent is what Send did with one heartbeat.
type HeartbeatSent struct {
	// LivePass is the live pass, when the vitals service accepted it.
	LivePass map[string]any
	// Resend says the next Send should send the same heartbeat again.
	Resend bool
	// Problem, when not empty, says what went wrong, in plain words.
	Problem string
	// Outcome is the core's reading of the answer: pass, newSession,
	// frozen, keyCopy, chainBroken or refused; empty when no answer came.
	// On newSession the heartbeat sent is dropped: what it carried was
	// never counted, and the next heartbeat opens a new session.
	Outcome string
	// Heartbeat is the heartbeat sent, nil when none could be made.
	Heartbeat map[string]any
}

// Send makes the next heartbeat (or, with again, the last one once more),
// sends it to target and reads the answer, as the heartbeat timer does.
func (h *HeartbeatSession) Send(target HeartbeatTarget, again bool) HeartbeatSent {
	var heartbeat map[string]any
	var err error
	if again {
		heartbeat, err = h.Retry()
	} else {
		heartbeat, err = h.Build()
	}
	if err != nil {
		return HeartbeatSent{Resend: again, Problem: err.Error()}
	}
	sent := HeartbeatSent{Heartbeat: heartbeat, Resend: true}
	answer, err := target.Answer(heartbeat)
	if err != nil {
		sent.Problem = "the heartbeat was not delivered: " + err.Error()
		return sent
	}
	outcome, resend, problem, err := h.readAnswer(answer)
	if err != nil {
		// Until the answer is read as accepted, the next beat sends this one again.
		sent.Problem = err.Error()
		return sent
	}
	sent.Outcome, sent.Resend, sent.Problem = outcome, resend, problem
	if outcome != "pass" {
		return sent
	}
	if pass, ok := answer["livePass"].(map[string]any); ok {
		sent.LivePass, sent.Resend, sent.Problem = pass, false, ""
		return sent
	}
	sent.Resend, sent.Problem = false, "the answer carries no live pass"
	return sent
}

func (h *HeartbeatSession) finish(out map[string]any, job *jobKey) (map[string]any, error) {
	sign, ok := out["sign"].(map[string]any)
	if !ok {
		return nil, errors.New("no heartbeat waits for a signature")
	}
	event, err := h.signer.signatures(sign)
	if err != nil {
		return nil, err
	}
	event["type"] = "signed"
	done, err := heartbeatRules(map[string]any{
		"fn":    "agentStep",
		"agent": out["agent"],
		"event": event,
	})
	if err != nil {
		return nil, err
	}
	// Kept only once Save has it: a heartbeat that is not sent moves nothing.
	if err := h.keepSaved(done, job); err != nil {
		return nil, err
	}
	h.state = done["agent"].(string)
	if job != nil {
		h.job = job
	}
	return done["request"].(map[string]any), nil
}

// Build makes the next heartbeat, signed. Send it to the vitals service.
func (h *HeartbeatSession) Build() (map[string]any, error) {
	return h.build(false)
}

// build makes the next heartbeat: with end, the session's last one.
func (h *HeartbeatSession) build(end bool) (map[string]any, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	step, fresh, err := h.chain.Peek()
	if err != nil {
		return nil, err
	}
	state, job, err := h.keyed()
	if err != nil {
		return nil, err
	}
	event := map[string]any{"type": "build", "now": heartbeatNow(), "commitment": step.Commitment, "reveal": nil}
	if step.Reveal != "" {
		event["reveal"] = step.Reveal
	}
	if end {
		event["end"] = true
	}
	out, err := heartbeatRules(map[string]any{"fn": "agentStep", "agent": state, "event": event})
	if err != nil {
		return nil, err
	}
	heartbeat, err := h.finish(out, job)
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
	return h.finish(out, h.job)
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
// livePassValidity, sessionLineage, agents and the rest. "postQuantum": false
// signs live passes with the Ed25519 key alone, for guards on an older
// version; "requirePostQuantum": false takes heartbeats with one signature,
// from agents on an older version.
func WithVitalsSetting(name string, value any) VitalsOption {
	return func(s map[string]any) { s[name] = value }
}

// agentLinesSetting holds the lines WithAgentKeys gave, until NewVitals reads
// them. It is never sent to the core.
const agentLinesSetting = "\x00agentLines"

// WithAgentKeys names the agents whose heartbeats this service takes keys
// for, by their lines: what agent.AgentLine() gives and `vouch whoami
// --keys` prints (the DID, "=" and its ML-DSA key). The ML-DSA key checks the
// second signature of each heartbeat. v.TrustAgent adds one later (new in
// 5.1.0).
func WithAgentKeys(lines ...string) VitalsOption {
	return func(s map[string]any) {
		given, _ := s[agentLinesSetting].([]string)
		s[agentLinesSetting] = append(given, lines...)
	}
}

// AgentPin is the keys that check an agent's heartbeats, as Multikeys (new
// in 5.1.0).
type AgentPin struct {
	// MLDSA is the agent's ML-DSA key ("u..."), which `vouch whoami
	// --mldsa-key` prints.
	MLDSA string `json:"mldsa,omitempty"`
	// Ed25519 is only for a DID that is not a did:key.
	Ed25519 string `json:"ed25519,omitempty"`
}

// pinOfLine is an agent's DID and keys, from its line.
func pinOfLine(line string) (string, AgentPin, error) {
	did, keys, err := ReadAgentLine(line)
	if err != nil {
		return "", AgentPin{}, err
	}
	if keys == nil || keys.MLDSA == "" {
		return "", AgentPin{}, fmt.Errorf("%s names no ML-DSA key: give the agent's line (vouch whoami --keys), "+
			"or its keys", shown.DID(did))
	}
	return did, AgentPin{MLDSA: keys.MLDSA}, nil
}

// Vitals is a vitals service: it checks heartbeats and signs live passes with
// its own identity. It never gives a live pass to a heartbeat from its own
// DID or its own key, so an agent cannot vouch for itself.
type Vitals struct {
	mu       sync.Mutex
	state    string
	identity *AgentIdentity
}

// vitalsKey refuses a vitals service's identity that cannot make both
// signatures of a live pass.
func (s *Signer) vitalsKey() error {
	if isNilValue(s.mldsaPrivate) {
		return fmt.Errorf("a live pass has two signatures, and %s holds no ML-DSA key. Add one with "+
			"`vouch init --did %s --add-post-quantum-key`, which keeps your key, and load it again, "+
			"or give WithVitalsSetting(\"postQuantum\", false) to sign with the Ed25519 key alone",
			shown.DID(s.did), shown.DID(s.did))
	}
	return nil
}

// NewVitals makes a vitals service for identity. Every heartbeat must name it.
// It signs each live pass with both of identity's keys, and asks for both
// signatures on each heartbeat: give it each agent's ML-DSA key with
// WithAgentKeys or v.TrustAgent.
func NewVitals(identity *AgentIdentity, opts ...VitalsOption) (*Vitals, error) {
	settings := map[string]any{"requireAudience": true}
	for _, opt := range opts {
		opt(settings)
	}
	for _, own := range []string{"did", "ownKey", "ownMldsaKey", "refuseOwn", "verificationMethod"} {
		if _, given := settings[own]; given {
			return nil, fmt.Errorf("a vitals service takes %s from its identity: leave it out", own)
		}
	}
	if every, ok := settings["interval"].(float64); ok && !(every > 0) {
		return nil, errors.New("every must be a number of seconds above 0")
	}
	lines, _ := settings[agentLinesSetting].([]string)
	delete(settings, agentLinesSetting)
	if len(lines) > 0 {
		pins := map[string]any{}
		if given, ok := settings["agentKeys"].(map[string]any); ok {
			for did, pin := range given {
				pins[did] = pin
			}
		}
		for _, line := range lines {
			did, pin, err := pinOfLine(line)
			if err != nil {
				return nil, err
			}
			pins[did] = pin
		}
		settings["agentKeys"] = pins
	}
	// Both signatures by default, on what this service signs and on what it
	// takes.
	signs := pqdefault.On()
	if given, set := settings["postQuantum"]; set {
		var ok bool
		if signs, ok = given.(bool); !ok {
			return nil, errors.New("the postQuantum setting is true or false")
		}
	}
	if _, set := settings["requirePostQuantum"]; !set {
		settings["requirePostQuantum"] = pqdefault.On()
	}
	settings["postQuantum"] = signs
	if signs {
		if err := identity.signer.vitalsKey(); err != nil {
			return nil, err
		}
		key, err := identity.signer.PublicKeyMLDSAMultikey()
		if err != nil {
			return nil, err
		}
		settings["ownMldsaKey"] = key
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
	event, err := v.identity.signer.signatures(sign)
	if err != nil {
		return nil, err
	}
	event["type"] = "signed"
	event["livePass"] = answer["livePass"]
	event["proof"] = sign["proof"]
	signed, err := v.step(event)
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

// TrustAgent knows one more agent: its line (agent.AgentLine(), what `vouch
// whoami --keys` prints), or its DID with its keys. Take them from the agent's
// owner, never from a heartbeat (new in 5.1.0).
//
//	line, _ := agent.AgentLine()
//	err := vitals.TrustAgent(line)
func (v *Vitals) TrustAgent(agent string, keys ...AgentPin) error {
	did, pin := agent, AgentPin{}
	switch len(keys) {
	case 0:
		var err error
		if did, pin, err = pinOfLine(agent); err != nil {
			return err
		}
	case 1:
		pin = keys[0]
	default:
		return errors.New("TrustAgent takes one set of keys")
	}
	_, err := v.step(map[string]any{"type": "trustAgent", "did": did, "keys": pin})
	return err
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
	session *HeartbeatSession
	// postQuantum is how the session was opened.
	postQuantum bool
	mu          sync.Mutex
	livePass    map[string]any
	stop        chan struct{}
	done        chan struct{}
	resend      bool

	jobMu sync.Mutex
	job   *jobBeats
}

var (
	beatsMu    sync.Mutex
	beatsByDID = map[string]*beatsState{}
	endedByDID = map[string]string{}
	// endedKeys is the restart secret of each ended session that had a key.
	endedKeys = map[string]*HeartbeatRestart{}
)

func beatsFor(agent *AgentIdentity, to []string, postQuantum *bool) (*beatsState, error) {
	beatsMu.Lock()
	defer beatsMu.Unlock()
	if b, ok := beatsByDID[agent.DID()]; ok {
		if postQuantum != nil && *postQuantum != b.postQuantum {
			return nil, fmt.Errorf("This agent's heartbeat session was opened with PostQuantum %v. "+
				"Call agent.StopHeartbeats() first.", b.postQuantum)
		}
		if err := b.session.checkTo(to); err != nil {
			return nil, err
		}
		return b, nil
	}
	session, err := newSessionWith(agent.signer, to, endedByDID[agent.DID()], HeartbeatOptions{PostQuantum: postQuantum})
	if err != nil {
		return nil, err
	}
	b := &beatsState{session: session, postQuantum: session.postQuantum}
	beatsByDID[agent.DID()] = b
	return b, nil
}

func (b *beatsState) beat(target HeartbeatTarget) string {
	sent := b.session.Send(target, b.resend)
	b.resend = sent.Resend
	if sent.LivePass != nil {
		b.mu.Lock()
		b.livePass = sent.LivePass
		b.mu.Unlock()
	}
	return sent.Problem
}

// Heartbeat makes one signed heartbeat for the vitals service to (its DID,
// or the DIDs of several). Send it to the service: v.Check(heartbeat) gives
// the live pass. Later calls must name the same services, until
// StopHeartbeats. It has both signatures, unless StartHeartbeats opened the
// session with PostQuantum: signer.Bool(false).
func (a *AgentIdentity) Heartbeat(to ...string) (map[string]any, error) {
	b, err := beatsFor(a, to, nil)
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
// each refusal or failed send in plain words. signing, when given, says how
// the heartbeats are signed: HeartbeatSigning{PostQuantum: signer.Bool(false)}
// signs with the Ed25519 key alone, for a service on an older version.
func (a *AgentIdentity) StartHeartbeats(target HeartbeatTarget, every time.Duration, onProblem func(string), signing ...HeartbeatSigning) error {
	return a.startBeats(target, every, onProblem, nil, signing...)
}

func (a *AgentIdentity) startBeats(target HeartbeatTarget, every time.Duration, onProblem func(string), job *jobBeats, signing ...HeartbeatSigning) error {
	if every <= 0 {
		return errors.New("every must be a number of seconds above 0")
	}
	if len(signing) > 1 {
		return errors.New("StartHeartbeats takes one HeartbeatSigning")
	}
	b, err := beatsFor(a, []string{target.DID()}, given(signing).PostQuantum)
	if err != nil {
		return err
	}
	beatsMu.Lock()
	if b.stop != nil {
		beatsMu.Unlock()
		return errors.New("This agent's heartbeats already run on a timer")
	}
	b.stop, b.done = make(chan struct{}), make(chan struct{})
	restart := endedKeys[a.DID()]
	beatsMu.Unlock()
	if job != nil {
		b.jobMu.Lock()
		b.job = job
		b.jobMu.Unlock()
		b.session.keyFrom(restart)
	}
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
	last, key := b.session.jobSession()
	b.jobMu.Lock()
	job := b.job
	b.job = nil
	b.jobMu.Unlock()
	keyed := job != nil && key != nil && key.sessionID == last
	if keyed && b.session.IntervalIndex() > 0 && !b.resend {
		// The session's signed last heartbeat, best effort: without it the
		// session lapses as before.
		if heartbeat, err := b.session.build(true); err == nil {
			_, _ = job.vitals.Answer(heartbeat)
		}
	}
	beatsMu.Lock()
	endedByDID[a.DID()] = last
	if keyed {
		endedKeys[a.DID()] = &HeartbeatRestart{Session: last, Secret: key.restart}
	}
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
