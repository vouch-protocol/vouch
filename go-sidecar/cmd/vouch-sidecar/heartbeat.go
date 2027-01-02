package main

// The sidecar's own heartbeats (policy heartbeat.client).
//
// When the policy names a vitals service in heartbeat.client.vitals, the
// sidecar sends a signed heartbeat to it every heartbeat.client.interval,
// on a goroutine of its own. A heartbeat carries facts only: how many
// requests the sidecar signed since the last one (apiCalls) and when it
// signed the last (lastCallAt). It carries no score and no judgment. It
// shows the sidecar is running and still holds its key. It does not show
// that the agent behind it behaves: the sidecar signs what it is asked to
// sign, within the policy.
//
// Signing never waits for a heartbeat: a signature only adds one to a
// counter and keeps its time. When the vitals service cannot be reached or
// refuses, the sidecar tries again, waiting 1 s, then 2 s, 4 s and so on up
// to one interval, and goes on signing meanwhile. Guards that need a live
// pass refuse the sidecar's calls once its last pass ends.
//
// Each heartbeat carries two signatures, Ed25519 and ML-DSA, unless
// signing.hybrid is false, and a live pass must carry both too, checked with
// the vitals service's ML-DSA key from trust.keys, unless
// credential.requirePostQuantum is false.
//
// Each session makes a session key in memory and names it in its signed
// first heartbeat, with a commitment to a restart secret. The sidecar keeps
// its lineage and that secret on disk (heartbeat_store.go), so after a
// restart its new session follows the last one and shows the secret: the
// vitals service gives it job passes at once. A copy of the sidecar's key
// running elsewhere has neither, and when the vitals service sees two
// sessions of one key at once it stops job passes for that key.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/pqdefault"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

const (
	// heartbeatSendTimeout bounds one request to the vitals service.
	heartbeatSendTimeout = 10 * time.Second
	// maxVitalsAnswerBytes is the largest answer read from the vitals service.
	maxVitalsAnswerBytes = 1 << 20
	// firstRetryWait is the first wait after a failed heartbeat; each
	// failure in a row doubles it, up to one interval.
	firstRetryWait = time.Second
)

// httpVitals sends heartbeats to a vitals service over HTTP: POST
// <base>/heartbeat. The service's DID is the one the policy pins; nothing
// the service says about itself is used.
type httpVitals struct {
	base    string
	did     string
	client  *http.Client
	trusted []string
	// keys are the pinned keys (Multikey) of the trusted services, and
	// mldsaKeys their pinned ML-DSA keys, which check the second signature
	// of a live pass.
	keys      map[string]string
	mldsaKeys map[string]string
	// requirePostQuantum asks for both signatures on a live pass
	// (credential.requirePostQuantum).
	requirePostQuantum bool
	// ctx ends the request in flight when the sidecar stops.
	ctx context.Context
	// unsure is true when the last Answer failed after the heartbeat may
	// have reached the vitals service: it may have been counted there.
	unsure bool
}

// newHTTPVitals checks the address from heartbeat.client.vitals. trusted
// is the policy's heartbeat.vitals list, and keys its trust.keys. The
// vitals service's identity is pinned there, never taken from the service
// itself: heartbeat.vitals must list exactly one DID, the service's. With
// none, or several, the sidecar does not start.
func newHTTPVitals(address string, trusted []string, keys map[string]signer.GuardKey) (*httpVitals, error) {
	if len(trusted) == 0 {
		return nil, errors.New("heartbeat.client.vitals needs the vitals service's DID in heartbeat.vitals, " +
			`for example "heartbeat": {"vitals": ["did:key:z6Mk..."], "client": {"vitals": "` + address + `"}}: ` +
			"the sidecar never takes the service's identity from the service itself")
	}
	if len(trusted) > 1 {
		return nil, fmt.Errorf("heartbeat.client.vitals sends to one vitals service, and heartbeat.vitals lists %d: "+
			"the sidecar cannot tell which one is at %s, and it never asks the service who it is; "+
			"list only that service's DID in heartbeat.vitals", len(trusted), address)
	}
	u, err := url.Parse(address)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("heartbeat.client.vitals must be an http:// or https:// address, such as https://vitals.example.com")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("heartbeat.client.vitals must be a plain address, with no user name, query or #fragment")
	}
	base := strings.TrimSuffix(strings.TrimRight(u.String(), "/"), "/heartbeat")
	client := &http.Client{
		Timeout: heartbeatSendTimeout,
		// A redirect is never followed: the heartbeat goes to the address
		// the policy names, or nowhere.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	v := &httpVitals{base: base, did: trusted[0], client: client, trusted: trusted, keys: map[string]string{},
		mldsaKeys: map[string]string{}, requirePostQuantum: pqdefault.On(), ctx: context.Background()}
	for _, did := range trusted {
		if k, ok := keys[did]; ok && k.Ed25519 != "" {
			v.keys[did] = k.Ed25519
		}
		if k, ok := keys[did]; ok && k.MLDSA != "" {
			v.mldsaKeys[did] = k.MLDSA
		}
	}
	return v, nil
}

// checkPass checks a live pass the service sent back: signed by the pinned
// vitals service, inside its window, for this sidecar. A did:key service
// needs no key in the policy; any other needs its key in trust.keys.
func (v *httpVitals) checkPass(pass map[string]any, ownKey, ownDID, sessionID string) error {
	key, pinned := v.keys[v.did]
	if !pinned && !strings.HasPrefix(v.did, "did:key:") {
		return fmt.Errorf("the live pass from %s cannot be checked: put its key in trust.keys", v.did)
	}
	if v.requirePostQuantum && v.mldsaKeys[v.did] == "" {
		return fmt.Errorf("mldsa_key_missing: the live pass from %s has two signatures, and the second cannot be "+
			"checked: put its ML-DSA key (vouch whoami --mldsa-key) in trust.keys as \"mldsa\", or set "+
			"credential.requirePostQuantum to false", v.did)
	}
	verdict, err := signer.VerifyLivePass(pass, map[string]string{v.did: key}, signer.LivePassOptions{
		SubjectKey: ownKey, MLDSAKeys: v.mldsaKeys, RequirePostQuantum: signer.Bool(v.requirePostQuantum),
	})
	if err != nil {
		return err
	}
	if !verdict.OK {
		return fmt.Errorf("the live pass the vitals service sent does not check out (%s); it is not used", verdict.Reason)
	}
	// A pass the service gave another agent, or another session, is not
	// this sidecar's.
	subject, _ := pass["credentialSubject"].(map[string]any)
	if subject["id"] != ownDID || subject["sessionId"] != sessionID {
		return fmt.Errorf("the live pass the vitals service sent is for %v (session %v), not this sidecar's session; it is not used", subject["id"], subject["sessionId"])
	}
	return nil
}

func (v *httpVitals) DID() string { return v.did }

// Answer posts one heartbeat and gives back the service's answer. A refusal
// (a 4xx with the reasons) is an answer too; anything else is an error, and
// the same heartbeat is sent again later.
func (v *httpVitals) Answer(heartbeat any) (map[string]any, error) {
	v.unsure = false
	answer, sure, err := v.answer(heartbeat)
	v.unsure = err != nil && !sure
	return answer, err
}

// answer is Answer's work. sure says the vitals service did not count the
// heartbeat: it was never sent (the connection could not be made), or the
// service answered it.
func (v *httpVitals) answer(heartbeat any) (map[string]any, bool, error) {
	body, err := json.Marshal(heartbeat)
	if err != nil {
		return nil, true, err
	}
	request, err := http.NewRequestWithContext(v.ctx, http.MethodPost, v.base+"/heartbeat", bytes.NewReader(body))
	if err != nil {
		return nil, true, err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := v.client.Do(request)
	if err != nil {
		var dial *net.OpError
		return nil, errors.As(err, &dial) && dial.Op == "dial", err
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxVitalsAnswerBytes+1))
	if err != nil {
		return nil, false, err
	}
	if len(raw) > maxVitalsAnswerBytes {
		return nil, false, errors.New("the vitals service's answer is too large")
	}
	var answer map[string]any
	if json.Unmarshal(raw, &answer) != nil || answer["ok"] == nil {
		// Not the vitals service's answer (a proxy's page, say): it may
		// have counted the heartbeat.
		return nil, false, fmt.Errorf("the vitals service answered %d", response.StatusCode)
	}
	if response.StatusCode >= 500 {
		// The service's own refusal (revocation_unavailable): not counted.
		return nil, answer["ok"] == false, fmt.Errorf("the vitals service answered %d", response.StatusCode)
	}
	return answer, true, nil
}

// sidecarBeats is the sidecar's heartbeat sender. Its methods are safe on
// a nil *sidecarBeats, which sends nothing (no heartbeat.client).
type sidecarBeats struct {
	signer *signer.Signer
	// ownKey is the sidecar's own key (Multikey), so a pass it would give
	// itself is refused.
	ownKey string
	target *httpVitals
	// store keeps the lineage and the restart secret across restarts; nil
	// for a key that lives only as long as the process.
	store *beatStore
	every time.Duration
	// firstWait is the first wait after a failure (firstRetryWait; shorter
	// in tests).
	firstWait time.Duration
	// postQuantum signs each heartbeat with both keys (signing.hybrid).
	postQuantum bool
	log         *slog.Logger

	// Signatures not yet reported in a heartbeat, and the time of the last
	// signature (Unix nanoseconds). Signing touches only these.
	unreported atomic.Int64
	lastSigned atomic.Int64

	mu     sync.Mutex
	facts  beatFacts
	stop   chan struct{}
	done   chan struct{}
	cancel context.CancelFunc
	closed bool
}

// beatFacts is what /health shows about the heartbeats.
type beatFacts struct {
	did         string
	sessionID   string
	livePass    map[string]any
	lastBeat    time.Time
	lastPass    time.Time
	passUntil   time.Time
	failed      int64
	sent        int64
	lastProblem string
}

func newSidecarBeats(s *signer.Signer, target *httpVitals, store *beatStore, every time.Duration, log *slog.Logger) *sidecarBeats {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	ownKey, _ := s.PublicKeyMultikey()
	return &sidecarBeats{signer: s, ownKey: ownKey, target: target, store: store, every: every, firstWait: firstRetryWait, log: log,
		postQuantum: pqdefault.On()}
}

// signed counts one signature made at at. It never blocks.
func (b *sidecarBeats) signed(at time.Time) {
	if b == nil {
		return
	}
	// The time first, so a heartbeat that counts this signature never
	// shows an older time; the latest time is kept.
	t := at.UnixNano()
	for {
		last := b.lastSigned.Load()
		if t <= last || b.lastSigned.CompareAndSwap(last, t) {
			break
		}
	}
	b.unreported.Add(1)
}

// start sends the first heartbeat at once and then one every interval,
// until close.
func (b *sidecarBeats) start() {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.stop != nil || b.closed {
		return
	}
	b.stop, b.done = make(chan struct{}), make(chan struct{})
	b.target.ctx, b.cancel = context.WithCancel(context.Background())
	go b.run()
}

// close stops the heartbeats and waits for the one in flight.
func (b *sidecarBeats) close() {
	if b == nil {
		return
	}
	b.mu.Lock()
	stop, done, cancel := b.stop, b.done, b.cancel
	already := b.closed
	b.closed = true
	b.mu.Unlock()
	if already {
		return
	}
	if stop != nil {
		close(stop)
		cancel()
		<-done
	}
	b.store.close()
}

// wait waits d, or until close; false when closed.
func (b *sidecarBeats) wait(d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-b.stop:
		return false
	case <-timer.C:
		return true
	}
}

// backoff is the wait after failures failed beats in a row: firstWait,
// doubled for each further failure, at most one interval, with some jitter
// so many sidecars do not all retry at the same moment.
func (b *sidecarBeats) backoff(failures int) time.Duration {
	d := b.firstWait
	for i := 1; i < failures && d < b.every; i++ {
		d *= 2
	}
	d = min(d, b.every)
	return d/2 + rand.N(d/2+1)
}

func (b *sidecarBeats) problem(text string) {
	b.mu.Lock()
	b.facts.failed++
	b.facts.lastProblem = text
	b.mu.Unlock()
	b.log.Warn("heartbeat: " + text)
}

func (b *sidecarBeats) run() {
	defer close(b.done)
	failures := 0
	retry := func() bool {
		failures++
		return b.wait(b.backoff(failures))
	}
	did := b.target.DID()
	for {
		session := b.open(retry)
		if session == nil {
			return
		}
		b.mu.Lock()
		b.facts.did, b.facts.sessionID = did, session.SessionID()
		b.mu.Unlock()
		b.log.Info("sending heartbeats", "vitals", did, "every", b.every.String())
		if !b.beat(session, retry, &failures) {
			return
		}
	}
}

// open opens a session for the pinned vitals service, with a session key,
// going on from what the last run kept, trying again with a growing wait.
// nil: the sidecar is stopping.
func (b *sidecarBeats) open(retry func() bool) *signer.HeartbeatSession {
	for {
		session, err := signer.NewSignerHeartbeatSessionWith(b.signer, b.options(), b.target.DID())
		if err == nil {
			return session
		}
		b.problem("could not open a heartbeat session: " + err.Error())
		if !retry() {
			return nil
		}
	}
}

// options are the session's: a session key, and the lineage the last run kept.
func (b *sidecarBeats) options() signer.HeartbeatOptions {
	opts := signer.HeartbeatOptions{SessionKey: true, PostQuantum: signer.Bool(b.postQuantum)}
	if b.store != nil {
		lineage := b.store.lineage
		opts.Lineage, opts.Restart, opts.Save = &lineage, b.store.restart, b.store.save
	}
	return opts
}

// check opens a session once, at start, so what the last run kept that the
// core cannot read stops the sidecar with the reason, before it signs.
func (b *sidecarBeats) check() error {
	if b == nil {
		return nil
	}
	if _, err := signer.NewSignerHeartbeatSessionWith(b.signer, b.options(), b.target.DID()); err != nil {
		return fmt.Errorf("the heartbeat session cannot start: %w", err)
	}
	return nil
}

// beat sends the session's heartbeats until the sidecar stops (false).
func (b *sidecarBeats) beat(session *signer.HeartbeatSession, retry func() bool, failures *int) bool {
	again := false
	// doubt is true when the heartbeat waiting to be resent may have been
	// counted already (an answer lost on the way back).
	doubt := false
	for {
		if !again {
			doubt = false
		}
		// Signatures made since the last heartbeat go into this one. One
		// made while it is sent goes into the next.
		if n := b.unreported.Swap(0); n > 0 {
			if err := session.RecordCalls("sign", int(n), time.Unix(0, b.lastSigned.Load())); err != nil {
				b.unreported.Add(n)
				b.problem("the signed requests could not be recorded: " + err.Error())
			}
		}
		sent := session.Send(b.target, again)
		again = sent.Resend
		if sent.Heartbeat != nil && sent.Outcome == "" && b.target.unsure {
			doubt = true
		}
		if sent.Outcome == "newSession" && sent.Heartbeat != nil {
			// The session lapsed or was superseded, and the vitals service
			// dropped the heartbeat: what it counted goes into the next one,
			// so no signature goes unreported. When an earlier send of it
			// may have been counted, it is not given back: a count may then
			// come out short, and it never comes out more than was signed.
			if doubt {
				b.problem("a heartbeat whose answer was lost was dropped with its session; the signatures it counted may not be reported")
			} else {
				b.giveBack(sent.Heartbeat)
			}
		}
		// A pass that does not check out is not kept or shown. The
		// heartbeat itself went through, so the next one comes on time.
		badPass := ""
		if sent.LivePass != nil {
			if err := b.target.checkPass(sent.LivePass, b.ownKey, b.signer.DID(), session.SessionID()); err != nil {
				sent.LivePass, badPass = nil, err.Error()
			}
		}
		now := time.Now()
		b.mu.Lock()
		// Only a heartbeat the vitals service took counts as a beat: a send
		// that failed, or that it turned down, is a failed try.
		if sent.Outcome == "pass" {
			b.facts.lastBeat = now
			b.facts.sent++
		}
		b.facts.sessionID = session.SessionID()
		if sent.LivePass != nil {
			b.facts.lastPass = now
			b.facts.livePass = sent.LivePass
			b.facts.passUntil = time.Time{}
			if until, err := time.Parse(time.RFC3339, fmt.Sprint(sent.LivePass["validUntil"])); err == nil {
				b.facts.passUntil = until
			}
		}
		b.mu.Unlock()
		if badPass != "" {
			b.problem(badPass)
		}
		if sent.Problem != "" {
			b.problem(sent.Problem)
			if !retry() {
				return false
			}
			continue
		}
		*failures = 0
		if !b.wait(b.every) {
			return false
		}
	}
}

// giveBack puts the count of a heartbeat the vitals service dropped back
// with the signatures still to report.
func (b *sidecarBeats) giveBack(heartbeat map[string]any) {
	digest, _ := heartbeat["behavioralDigest"].(map[string]any)
	var n int64
	switch v := digest["apiCalls"].(type) {
	case json.Number:
		n, _ = v.Int64()
	case float64:
		n = int64(v)
	}
	if n > 0 {
		b.unreported.Add(n)
	}
}

// health is the heartbeat part of /health, in facts: nil when the sidecar
// sends no heartbeats.
func (b *sidecarBeats) health() map[string]any {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	f := b.facts
	b.mu.Unlock()
	at := func(t time.Time) any {
		if t.IsZero() {
			return nil
		}
		return t.UTC().Format(time.RFC3339)
	}
	var problem any
	if f.lastProblem != "" {
		problem = f.lastProblem
	}
	var did, session any
	if f.did != "" {
		did = f.did
	}
	if f.sessionID != "" {
		session = f.sessionID
	}
	// The live pass is shown while it is valid, for the agent to send with
	// its calls; it is useless without the sidecar's key.
	var pass any
	if f.livePass != nil && time.Now().Before(f.passUntil) {
		pass = f.livePass
	}
	return map[string]any{
		"vitals":          did,
		"sessionId":       session,
		"livePass":        pass,
		"intervalSeconds": int64(b.every / time.Second),
		"lastBeatAt":      at(f.lastBeat),
		"lastPassAt":      at(f.lastPass),
		"passValidUntil":  at(f.passUntil),
		"sent":            f.sent,
		"failed":          f.failed,
		"lastProblem":     problem,
		"waitingToReport": b.unreported.Load(),
	}
}

// signedNow is called once for every signature the sidecar hands out.
func (h *handler) signedNow() {
	now := time.Now()
	h.lastSigned.Store(now.UnixNano())
	h.cfg.heartbeats.signed(now)
}
