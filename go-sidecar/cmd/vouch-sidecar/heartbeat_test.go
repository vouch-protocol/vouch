package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
	"github.com/vouch-protocol/vouch/go-sidecar/policy"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// The sidecar's own heartbeats: facts only (how many requests it signed and
// when the last was), sent on a schedule, retried with a growing wait while
// the vitals service is away, and never in the way of a signature.

// beatEvery is the heartbeat interval in these tests, for the sidecar and
// the vitals service alike.
const beatEvery = 250 * time.Millisecond

// fakeVitals is a vitals service over HTTP, run on the core's own vitals
// rules (signer.Vitals). It keeps every heartbeat it was sent, and can be
// taken down and brought back.
type fakeVitals struct {
	t      *testing.T
	vitals *signer.Vitals
	// mldsa is the service's ML-DSA key, "" when it signs with one key.
	mldsa  string
	server *httptest.Server
	down   atomic.Bool
	// loseNext counts the vitals answers to lose: a heartbeat the service
	// accepts (and counts) that carries signed calls gets its connection
	// cut in place of the answer, and the service goes down at that moment.
	// Any other heartbeat is answered as usual, so a lost answer always
	// stands for a heartbeat that was counted with calls in it.
	loseNext atomic.Int32
	// hold, when set, keeps each heartbeat waiting until it is closed;
	// held counts the heartbeats that came in meanwhile. While one waits,
	// the sidecar is busy sending it and takes no new signatures into a
	// heartbeat.
	hold atomic.Pointer[chan struct{}]
	held atomic.Int32
	// tamper changes each live pass after it is signed.
	tamper atomic.Bool
	// otherPass, when set, is sent back in place of each live pass: a
	// good pass the same service gave another agent.
	otherPass atomic.Pointer[map[string]any]

	mu       sync.Mutex
	received []map[string]any // every heartbeat, as sent
	passed   []map[string]any // the heartbeats that got a live pass
	passes   []map[string]any
	lost     []map[string]any // the counted heartbeats whose answer was lost
}

func newFakeVitals(t *testing.T, opts ...signer.VitalsOption) *fakeVitals {
	t.Helper()
	id, err := signer.NewAgentIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	// A slow machine (or the race detector) can space the beats out past a
	// few intervals: the session is not let lapse for that.
	opts = append([]signer.VitalsOption{signer.WithEvery(beatEvery.Seconds()), signer.WithVitalsSetting("maxMissed", 1000)}, opts...)
	v, err := signer.NewVitals(id, opts...)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeVitals{t: t, vitals: v}
	f.mldsa, _ = id.Signer().PublicKeyMLDSAMultikey()
	f.server = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeVitals) serve(w http.ResponseWriter, r *http.Request) {
	if f.down.Load() {
		// The reference vitals service's own refusal when it cannot check.
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"ok": false, "reasons": ["revocation_unavailable"]}`))
		return
	}
	switch r.URL.Path {
	case "/heartbeat":
		if hold := f.hold.Load(); hold != nil {
			f.held.Add(1)
			select {
			case <-*hold:
			case <-r.Context().Done():
				return
			}
		}
		raw, _ := io.ReadAll(r.Body)
		var heartbeat map[string]any
		if err := core.IntoNumbers(raw, &heartbeat); err != nil {
			http.Error(w, "not JSON", http.StatusBadRequest)
			return
		}
		answer, err := f.vitals.Answer(heartbeat)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		var calls int64
		if digest, ok := heartbeat["behavioralDigest"].(map[string]any); ok {
			if n, ok := digest["apiCalls"].(json.Number); ok {
				calls, _ = n.Int64()
			}
		}
		lose := answer["ok"] == true && calls > 0 && f.loseNext.Load() > 0
		f.mu.Lock()
		f.received = append(f.received, heartbeat)
		if answer["ok"] == true {
			f.passed = append(f.passed, heartbeat)
			f.passes = append(f.passes, answer["livePass"].(map[string]any))
		}
		if lose {
			f.lost = append(f.lost, heartbeat)
		}
		f.mu.Unlock()
		if lose {
			// Down before the connection is cut, so no resend gets in first.
			f.down.Store(true)
			f.loseNext.Add(-1)
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_ = conn.Close()
			}
			return
		}
		if other := f.otherPass.Load(); other != nil && answer["ok"] == true {
			answer["livePass"] = *other
		}
		if pass, ok := answer["livePass"].(map[string]any); ok && f.tamper.Load() {
			pass["validUntil"] = "2099-01-01T00:00:00Z"
		}
		if answer["ok"] != true {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnprocessableEntity)
			_ = json.NewEncoder(w).Encode(answer)
			return
		}
		writeJSON(w, answer)
	default:
		http.NotFound(w, r)
	}
}

// lostAnswers is the counted heartbeats whose answer was lost.
func (f *fakeVitals) lostAnswers() []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]map[string]any(nil), f.lost...)
}

func (f *fakeVitals) snapshot() (received, passed []map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]map[string]any(nil), f.received...), append([]map[string]any(nil), f.passed...)
}

// countedCalls adds up apiCalls over the heartbeats that got a live pass,
// each interval once (a heartbeat sent again repeats its interval), and
// gives the latest lastCallAt.
func countedCalls(t *testing.T, passed []map[string]any) (calls int64, lastCallAt string) {
	t.Helper()
	seen := map[string]bool{}
	for _, hb := range passed {
		key := hb["session_id"].(string) + "#" + string(hb["interval_index"].(json.Number))
		if seen[key] {
			continue
		}
		seen[key] = true
		digest := hb["behavioralDigest"].(map[string]any)
		n, err := digest["apiCalls"].(json.Number).Int64()
		if err != nil {
			t.Fatal(err)
		}
		calls += n
		if at, ok := digest["lastCallAt"].(string); ok && at > lastCallAt {
			lastCallAt = at
		}
	}
	return calls, lastCallAt
}

// newDIDKeySigner is a signer whose DID is its own did:key, so a vitals
// service checks its heartbeats with nothing to look up.
func newDIDKeySigner(t *testing.T) *signer.Signer {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	did, err := signer.DIDKeyFromEd25519(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	s, err := signer.New(signer.Config{DID: did, Ed25519Seed: seed})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// beatingSidecar is a sidecar handler that sends its heartbeats to f.
func beatingSidecar(t *testing.T, f *fakeVitals) (*signer.Signer, http.Handler, *sidecarBeats) {
	t.Helper()
	s := newDIDKeySigner(t)
	target, err := newHTTPVitals(f.server.URL, []string{f.vitals.DID()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	beats := newSidecarBeats(s, target, nil, beatEvery, nil)
	beats.firstWait = 20 * time.Millisecond
	h := newHandler(s, serverConfig{did: s.DID(), loopbackOnly: true, heartbeats: beats})
	beats.start()
	t.Cleanup(beats.close)
	return s, h, beats
}

// waitFor polls cond until it holds or the time runs out.
func waitFor(t *testing.T, within time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(within)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestSidecarHeartbeatsCountExactlyWhatItSigned(t *testing.T) {
	f := newFakeVitals(t)
	_, h, beats := beatingSidecar(t, f)

	signedAt := time.Now()
	const signed = 7
	for i := 0; i < signed; i++ {
		if rec := do(t, h, http.MethodPost, "/sign", goodIntent); rec.Code != http.StatusOK {
			t.Fatalf("sign %d: %d %s", i, rec.Code, rec.Body.String())
		}
	}
	// A refused request is not a signature, and is not counted.
	if rec := do(t, h, http.MethodPost, "/sign", `{}`); rec.Code == http.StatusOK {
		t.Fatal("an empty request was signed")
	}
	waitFor(t, 10*time.Second, "the signatures to be reported", func() bool {
		_, passed := f.snapshot()
		n, _ := countedCalls(t, passed)
		return n >= signed && beats.unreported.Load() == 0
	})
	// Two more beats: nothing more is reported than was signed.
	_, before := f.snapshot()
	waitFor(t, 10*time.Second, "two more heartbeats", func() bool {
		_, passed := f.snapshot()
		return len(passed) >= len(before)+2
	})
	_, passed := f.snapshot()
	calls, lastCallAt := countedCalls(t, passed)
	if calls != signed {
		t.Fatalf("the heartbeats report %d signed requests, the sidecar signed %d", calls, signed)
	}
	at, err := time.Parse(time.RFC3339Nano, lastCallAt)
	if err != nil || at.Before(signedAt.Add(-time.Second)) || at.After(time.Now()) {
		t.Fatalf("lastCallAt %q (%v) is not the time of the last signature", lastCallAt, err)
	}

	// Facts only: no score, no judgment, nothing but the digest's own members.
	allowed := map[string]bool{"apiCalls": true, "tokensConsumed": true, "resourcesAccessed": true, "lastCallAt": true}
	for _, hb := range passed {
		digest := hb["behavioralDigest"].(map[string]any)
		for name := range digest {
			if !allowed[name] {
				t.Fatalf("a heartbeat carries %q: %v", name, digest)
			}
		}
		if n := digest["tokensConsumed"].(json.Number); n != "0" {
			t.Fatalf("tokensConsumed %v", n)
		}
		if list := digest["resourcesAccessed"].([]any); len(list) != 0 {
			t.Fatalf("resourcesAccessed %v", list)
		}
		raw, _ := json.Marshal(hb)
		for _, word := range []string{"score", "Score", "drift", "trust", "judg"} {
			if strings.Contains(string(raw), word) {
				t.Fatalf("a heartbeat carries %q: %s", word, raw)
			}
		}
	}

	// /health shows the heartbeats in facts, and the live pass while it is
	// valid, for the agent to send with its calls.
	if pass, ok := decode(t, do(t, h, http.MethodGet, "/health", ""))["heartbeat"].(map[string]any)["livePass"].(map[string]any); !ok || pass["validUntil"] == nil {
		t.Fatalf("no live pass in /health")
	}
	health := decode(t, do(t, h, http.MethodGet, "/health", ""))["heartbeat"].(map[string]any)
	if health["vitals"] != f.vitals.DID() || health["lastPassAt"] == nil || health["lastBeatAt"] == nil ||
		health["passValidUntil"] == nil || health["waitingToReport"] != float64(0) ||
		health["sessionId"] != passed[len(passed)-1]["session_id"] {
		t.Fatalf("health %v", health)
	}
}

func TestSidecarHeartbeatsCountSignaturesMadeAllAtOnce(t *testing.T) {
	f := newFakeVitals(t)
	_, h, _ := beatingSidecar(t, f)
	const helpers, each = 20, 10
	var wg sync.WaitGroup
	for i := 0; i < helpers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < each; j++ {
				if rec := do(t, h, http.MethodPost, "/sign", goodIntent); rec.Code != http.StatusOK {
					t.Errorf("sign: %d", rec.Code)
				}
			}
		}()
	}
	wg.Wait()
	waitFor(t, 15*time.Second, "every signature to be reported", func() bool {
		_, passed := f.snapshot()
		n, _ := countedCalls(t, passed)
		return n >= helpers*each
	})
	_, passed := f.snapshot()
	if n, _ := countedCalls(t, passed); n != helpers*each {
		t.Fatalf("reported %d, signed %d", n, helpers*each)
	}
}

func TestABusyIntervalIsReportedInFull(t *testing.T) {
	f := newFakeVitals(t)
	_, _, beats := beatingSidecar(t, f)
	const many = 2500 // more than one record step takes
	for i := 0; i < many; i++ {
		beats.signed(time.Now())
	}
	waitFor(t, 15*time.Second, "every signature to be reported", func() bool {
		_, passed := f.snapshot()
		n, _ := countedCalls(t, passed)
		return n >= many
	})
	_, passed := f.snapshot()
	if n, _ := countedCalls(t, passed); n != many {
		t.Fatalf("reported %d, signed %d", n, many)
	}
}

func TestASidecarHeartbeatForgedOrSentAgainIsRefused(t *testing.T) {
	f := newFakeVitals(t)
	_, h, _ := beatingSidecar(t, f)
	do(t, h, http.MethodPost, "/sign", goodIntent)
	waitFor(t, 10*time.Second, "two heartbeats with a pass", func() bool {
		_, passed := f.snapshot()
		return len(passed) >= 2
	})
	_, passed := f.snapshot()
	first := passed[0]

	post := func(hb map[string]any) map[string]any {
		raw, _ := json.Marshal(hb)
		res, err := http.Post(f.server.URL+"/heartbeat", "application/json", strings.NewReader(string(raw)))
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var answer map[string]any
		_ = json.NewDecoder(res.Body).Decode(&answer)
		if res.StatusCode == http.StatusOK || answer["ok"] == true {
			t.Fatalf("vitals gave a live pass to %v", hb)
		}
		return answer
	}
	reasons := func(answer map[string]any) string {
		raw, _ := json.Marshal(answer["reasons"])
		return string(raw)
	}

	// Sent again, as captured: an interval the session already passed.
	if r := reasons(post(first)); !strings.Contains(r, "stale_interval_index") {
		t.Fatalf("a replayed heartbeat: %s", r)
	}
	// A higher count written in: the signature no longer holds.
	forged := copyHeartbeat(t, passed[len(passed)-1])
	forged["interval_index"] = json.Number("1000")
	forged["behavioralDigest"].(map[string]any)["apiCalls"] = 99
	if r := reasons(post(forged)); !strings.Contains(r, "signature_invalid") {
		t.Fatalf("a changed heartbeat: %s", r)
	}
	// Changed to name the sidecar after it was signed by another key.
	other := newDIDKeySigner(t)
	session, err := signer.NewSignerHeartbeatSession(other, f.vitals.DID())
	if err != nil {
		t.Fatal(err)
	}
	theirs, err := session.Build()
	if err != nil {
		t.Fatal(err)
	}
	theirs = copyHeartbeat(t, theirs)
	theirs["subject_did"] = first["subject_did"]
	if r := reasons(post(theirs)); !strings.Contains(r, "signature_") {
		t.Fatalf("another key's heartbeat: %s", r)
	}
	// Signed from the start, under the sidecar's DID, by a key that is not
	// the sidecar's: a copy of the sidecar that holds no key.
	seed := make([]byte, ed25519.SeedSize)
	_, _ = rand.Read(seed)
	otherKey := ed25519.NewKeyFromSeed(seed)
	impostor, err := signer.NewBackend(first["subject_did"].(string), otherKey.Public().(ed25519.PublicKey),
		func(input []byte) []byte { return ed25519.Sign(otherKey, input) }, 0)
	if err != nil {
		t.Fatal(err)
	}
	// For a did:key the core refuses to make one at all; the vitals service
	// checks the key in the DID either way.
	if _, err := signer.NewSignerHeartbeatSession(impostor, f.vitals.DID()); err == nil || !strings.Contains(err.Error(), "not the one its DID carries") {
		t.Fatalf("a session under the sidecar's DID with another key: %v", err)
	}
}

func copyHeartbeat(t *testing.T, hb map[string]any) map[string]any {
	t.Helper()
	raw, _ := json.Marshal(hb)
	var out map[string]any
	if err := core.IntoNumbers(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSidecarKeepsSigningWhileVitalsIsDownAndBeatsAgainAfter(t *testing.T) {
	f := newFakeVitals(t)
	f.down.Store(true)
	_, h, beats := beatingSidecar(t, f)

	// Down from the start: signing goes on, fast, and the tries are shown.
	for i := 0; i < 3; i++ {
		start := time.Now()
		if rec := do(t, h, http.MethodPost, "/sign", goodIntent); rec.Code != http.StatusOK {
			t.Fatalf("sign while vitals is down: %d", rec.Code)
		}
		if took := time.Since(start); took > time.Second {
			t.Fatalf("a signature waited %v for the heartbeats", took)
		}
	}
	waitFor(t, 10*time.Second, "a few failed tries", func() bool {
		return beats.health()["failed"].(int64) >= 3
	})
	// A send that failed is no beat.
	if health := beats.health(); health["lastPassAt"] != nil || health["lastProblem"] == nil ||
		health["lastBeatAt"] != nil || health["sent"].(int64) != 0 {
		t.Fatalf("health while down: %v", health)
	}

	// Back: the next try gets a pass, and every signature is reported once.
	f.down.Store(false)
	waitFor(t, 10*time.Second, "a live pass after vitals came back", func() bool {
		return beats.health()["lastPassAt"] != nil
	})
	if health := beats.health(); health["lastBeatAt"] == nil || health["sent"].(int64) < 1 {
		t.Fatalf("health after vitals came back: %v", health)
	}
	do(t, h, http.MethodPost, "/sign", goodIntent)
	// Down again in the middle of a session, then back: the beats taken
	// stay as they were while each send fails.
	f.down.Store(true)
	time.Sleep(beatEvery)
	took := beats.health()["sent"].(int64)
	time.Sleep(3 * beatEvery)
	if got := beats.health()["sent"].(int64); got != took {
		t.Fatalf("beats taken while vitals was down: %d, then %d", took, got)
	}
	do(t, h, http.MethodPost, "/sign", goodIntent)
	f.down.Store(false)
	waitFor(t, 10*time.Second, "all five signatures reported", func() bool {
		_, passed := f.snapshot()
		n, _ := countedCalls(t, passed)
		return n >= 5
	})
	time.Sleep(3 * beatEvery)
	_, passed := f.snapshot()
	if n, _ := countedCalls(t, passed); n != 5 {
		t.Fatalf("reported %d, signed 5", n)
	}
}

func TestSignaturesInAHeartbeatOfALapsedSessionAreReportedInTheNext(t *testing.T) {
	// One missed interval lapses the session.
	f := newFakeVitals(t, signer.WithVitalsSetting("maxMissed", 1))
	_, h, beats := beatingSidecar(t, f)
	waitFor(t, 10*time.Second, "a live pass", func() bool { return beats.health()["lastPassAt"] != nil })
	first := beats.health()["sessionId"]
	const signed = 4
	for i := 0; i < signed; i++ {
		do(t, h, http.MethodPost, "/sign", goodIntent)
	}
	// Down long enough that the heartbeat holding the four is refused as
	// lapsed when vitals is back.
	f.down.Store(true)
	time.Sleep(8 * beatEvery)
	f.down.Store(false)
	waitFor(t, 15*time.Second, "a new session with the four reported", func() bool {
		_, passed := f.snapshot()
		n, _ := countedCalls(t, passed)
		return n >= signed && beats.health()["sessionId"] != first
	})
	time.Sleep(3 * beatEvery)
	_, passed := f.snapshot()
	if n, _ := countedCalls(t, passed); n != signed {
		t.Fatalf("reported %d, signed %d", n, signed)
	}
}

func TestAHeartbeatCountedWithItsAnswerLostIsNeverCountedTwice(t *testing.T) {
	// Eight missed intervals (2 s) lapse the session: room for an ordinary
	// beat on a busy machine, and for the vitals service's clock, which
	// keeps when it last saw the session in whole seconds and so can see up
	// to a second more than has passed. The outage below is longer.
	f := newFakeVitals(t, signer.WithVitalsSetting("maxMissed", 8))
	_, h, beats := beatingSidecar(t, f)
	waitFor(t, 10*time.Second, "a live pass", func() bool { return beats.health()["lastPassAt"] != nil })
	// The three are signed while a heartbeat waits at the service, so the
	// next heartbeat holds all three.
	release := make(chan struct{})
	f.hold.Store(&release)
	waitFor(t, 10*time.Second, "a heartbeat on its way", func() bool { return f.held.Load() > 0 })
	const signed = 3
	for i := 0; i < signed; i++ {
		do(t, h, http.MethodPost, "/sign", goodIntent)
	}
	// The heartbeat holding the three is counted and its answer lost, and
	// the service goes down then, long enough that its resend is refused
	// as lapsed.
	f.loseNext.Store(1)
	f.hold.Store(nil)
	close(release)
	waitFor(t, 10*time.Second, "a counted heartbeat's answer to be lost", func() bool { return len(f.lostAnswers()) == 1 })
	lost := f.lostAnswers()[0]
	if n, _ := countedCalls(t, []map[string]any{lost}); n != signed {
		t.Fatalf("the heartbeat whose answer was lost carried %d calls, not %d", n, signed)
	}
	lostSession := lost["session_id"]
	time.Sleep(14 * beatEvery)
	f.down.Store(false)
	waitFor(t, 15*time.Second, "a new session after the lost answer's", func() bool {
		_, passed := f.snapshot()
		return beats.health()["sessionId"] != lostSession && len(passed) > 0 &&
			passed[len(passed)-1]["session_id"] != lostSession
	})
	time.Sleep(3 * beatEvery)
	_, passed := f.snapshot()
	if n, _ := countedCalls(t, passed); n != signed {
		t.Fatalf("vitals counted %d, the sidecar signed %d", n, signed)
	}
}

func TestSigningStaysFastWhileAHeartbeatHangs(t *testing.T) {
	f := newFakeVitals(t)
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/heartbeat" {
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}
		f.serve(w, r)
	}))
	t.Cleanup(slow.Close)
	t.Cleanup(func() { close(release) })
	s := newDIDKeySigner(t)
	target, _ := newHTTPVitals(slow.URL, []string{f.vitals.DID()}, nil)
	beats := newSidecarBeats(s, target, nil, beatEvery, nil)
	h := newHandler(s, serverConfig{did: s.DID(), loopbackOnly: true, heartbeats: beats})
	beats.start()
	t.Cleanup(beats.close)
	time.Sleep(2 * beatEvery) // a heartbeat is now stuck in flight
	for i := 0; i < 20; i++ {
		start := time.Now()
		if rec := do(t, h, http.MethodPost, "/sign", goodIntent); rec.Code != http.StatusOK {
			t.Fatalf("sign: %d", rec.Code)
		}
		if took := time.Since(start); took > time.Second {
			t.Fatalf("a signature waited %v while a heartbeat hung", took)
		}
	}
	if n := beats.health()["waitingToReport"].(int64); n != 20 {
		t.Fatalf("waiting to report %d, want 20", n)
	}
}

func TestASidecarWhoseKeyIsElsewhereSignsItsHeartbeats(t *testing.T) {
	// A cloud key: the sidecar holds only a callback that signs.
	seed := make([]byte, ed25519.SeedSize)
	_, _ = rand.Read(seed)
	key := ed25519.NewKeyFromSeed(seed)
	did, _ := signer.DIDKeyFromEd25519(key.Public().(ed25519.PublicKey))
	s, err := signer.NewBackend(did, key.Public().(ed25519.PublicKey), func(input []byte) []byte { return ed25519.Sign(key, input) }, 0)
	if err != nil {
		t.Fatal(err)
	}
	f := newFakeVitals(t)
	target, _ := newHTTPVitals(f.server.URL, []string{f.vitals.DID()}, nil)
	beats := newSidecarBeats(s, target, nil, beatEvery, nil)
	beats.start()
	t.Cleanup(beats.close)
	waitFor(t, 10*time.Second, "a live pass", func() bool { return beats.health()["lastPassAt"] != nil })
}

func TestTheVitalsIdentityMustBePinned(t *testing.T) {
	_, err := newHTTPVitals("https://vitals.example.com", nil, nil)
	if err == nil || !strings.Contains(err.Error(), "heartbeat.vitals") || !strings.Contains(err.Error(), "never takes the service's identity from the service") {
		t.Fatalf("err %v", err)
	}
	// Several pinned DIDs: the sidecar cannot tell which is at the address.
	_, err = newHTTPVitals("https://vitals.example.com", []string{"did:key:z6MkpinnedOne", "did:key:z6MkpinnedTwo"}, nil)
	if err == nil || !strings.Contains(err.Error(), "lists 2") || !strings.Contains(err.Error(), "never asks the service who it is") {
		t.Fatalf("err %v", err)
	}
	target, err := newHTTPVitals("https://vitals.example.com", []string{"did:key:z6MkpinnedOne"}, nil)
	if err != nil || target.DID() != "did:key:z6MkpinnedOne" {
		t.Fatalf("did %q err %v", target.DID(), err)
	}
}

func TestTheSidecarNeverAsksTheServiceWhoItIs(t *testing.T) {
	f := newFakeVitals(t)
	var asked atomic.Bool
	spy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/heartbeat" {
			asked.Store(true)
			writeJSON(w, map[string]any{"ok": true, "vitals": "did:key:z6MkSomeoneElse"})
			return
		}
		f.serve(w, r)
	}))
	t.Cleanup(spy.Close)
	s := newDIDKeySigner(t)
	target, _ := newHTTPVitals(spy.URL, []string{f.vitals.DID()}, nil)
	beats := newSidecarBeats(s, target, nil, beatEvery, nil)
	beats.start()
	t.Cleanup(beats.close)
	waitFor(t, 10*time.Second, "a live pass", func() bool { return beats.health()["lastPassAt"] != nil })
	if asked.Load() {
		t.Fatal("the sidecar asked the service who it is")
	}
	if beats.health()["vitals"] != f.vitals.DID() {
		t.Fatalf("vitals %v", beats.health()["vitals"])
	}
}

func TestALivePassThatDoesNotCheckOutIsNeitherKeptNorShown(t *testing.T) {
	f := newFakeVitals(t)
	f.tamper.Store(true)
	_, _, beats := beatingSidecar(t, f)
	waitFor(t, 10*time.Second, "a few heartbeats", func() bool {
		_, passed := f.snapshot()
		return len(passed) >= 2
	})
	health := beats.health()
	if health["lastPassAt"] != nil || health["livePass"] != nil {
		t.Fatalf("a changed pass was kept: %v", health)
	}
	if p, _ := health["lastProblem"].(string); !strings.Contains(p, "does not check out") {
		t.Fatalf("lastProblem %q", p)
	}
	// Taken again once the passes are the service's own.
	f.tamper.Store(false)
	waitFor(t, 10*time.Second, "a good pass", func() bool { return beats.health()["lastPassAt"] != nil })
}

func TestAPassTheServiceGaveAnotherAgentIsNotTaken(t *testing.T) {
	f := newFakeVitals(t)
	// A good pass of this vitals service, for another agent.
	other := newDIDKeySigner(t)
	session, err := signer.NewSignerHeartbeatSession(other, f.vitals.DID())
	if err != nil {
		t.Fatal(err)
	}
	hb, err := session.Build()
	if err != nil {
		t.Fatal(err)
	}
	answer, err := f.vitals.Answer(hb)
	if err != nil || answer["ok"] != true {
		t.Fatalf("%v %v", answer, err)
	}
	theirs := answer["livePass"].(map[string]any)
	f.otherPass.Store(&theirs)
	_, _, beats := beatingSidecar(t, f)
	waitFor(t, 10*time.Second, "a few heartbeats", func() bool {
		_, passed := f.snapshot()
		return len(passed) >= 2
	})
	health := beats.health()
	if health["lastPassAt"] != nil || health["livePass"] != nil {
		t.Fatalf("another agent's pass was kept: %v", health)
	}
	if p, _ := health["lastProblem"].(string); !strings.Contains(p, "not this sidecar's session") {
		t.Fatalf("lastProblem %q", p)
	}
}

func TestAPassFromAServiceWhoseKeyIsNotPinnedCannotBeChecked(t *testing.T) {
	v, _ := newHTTPVitals("https://vitals.example.com", []string{"did:web:vitals.example.com"}, nil)
	v.did = "did:web:vitals.example.com"
	if err := v.checkPass(map[string]any{"validUntil": "2099-01-01T00:00:00Z"}, "", "did:key:z6Mkx", "urn:uuid:1"); err == nil || !strings.Contains(err.Error(), "trust.keys") {
		t.Fatalf("err %v", err)
	}
}

func TestTheWaitBetweenFailedTriesGrowsToOneInterval(t *testing.T) {
	b := &sidecarBeats{every: 8 * time.Second, firstWait: time.Second}
	for failures, most := range map[int]time.Duration{1: time.Second, 2: 2 * time.Second, 3: 4 * time.Second, 4: 8 * time.Second, 9: 8 * time.Second} {
		for i := 0; i < 50; i++ {
			got := b.backoff(failures)
			if got < most/2 || got > most {
				t.Fatalf("after %d failures the wait is %v, want %v to %v", failures, got, most/2, most)
			}
		}
	}
}

func TestASidecarThatStopsSendingLosesItsLivePass(t *testing.T) {
	f := newFakeVitals(t, signer.WithVitalsSetting("livePassValidity", 1))
	_, _, beats := beatingSidecar(t, f)
	waitFor(t, 10*time.Second, "a live pass", func() bool { return beats.health()["lastPassAt"] != nil })
	beats.close()
	stopped := time.Now()

	f.mu.Lock()
	last := f.passes[len(f.passes)-1]
	f.mu.Unlock()
	until, err := time.Parse(time.RFC3339, last["validUntil"].(string))
	if err != nil {
		t.Fatal(err)
	}
	// The last pass ends within its window (1 s, rounded to whole seconds).
	if until.After(stopped.Add(2 * time.Second)) {
		t.Fatalf("the last pass lasts until %v, more than the window after the sidecar stopped at %v", until, stopped)
	}
	// A guard's live pass check takes the last pass inside its window and
	// refuses it after.
	noSkew := int64(0)
	vitals := map[string]string{f.vitals.DID(): ""}
	if v, err := signer.VerifyLivePass(last, vitals, signer.LivePassOptions{Now: until.Add(-500 * time.Millisecond), ClockSkewSeconds: &noSkew}); err != nil || !v.OK {
		t.Fatalf("inside the window: %+v %v", v, err)
	}
	if v, err := signer.VerifyLivePass(last, vitals, signer.LivePassOptions{Now: until.Add(time.Second), ClockSkewSeconds: &noSkew}); err != nil || v.OK || v.Reason != "live_pass_expired" {
		t.Fatalf("after the window: %+v %v", v, err)
	}
	// No pass is given after it stopped.
	received, _ := f.snapshot()
	time.Sleep(3 * beatEvery)
	if after, _ := f.snapshot(); len(after) != len(received) {
		t.Fatalf("heartbeats went on after the sidecar stopped: %d then %d", len(received), len(after))
	}
}

func TestNoHeartbeatClientSendsNothing(t *testing.T) {
	s := newDIDKeySigner(t)
	h := newHandler(s, serverConfig{did: s.DID(), loopbackOnly: true})
	if rec := do(t, h, http.MethodPost, "/sign", goodIntent); rec.Code != http.StatusOK {
		t.Fatal(rec.Body.String())
	}
	health := decode(t, do(t, h, http.MethodGet, "/health", ""))
	if v, has := health["heartbeat"]; !has || v != nil {
		t.Fatalf("health heartbeat = %v", v)
	}
}

func TestHeartbeatClientAddressesAreChecked(t *testing.T) {
	for _, bad := range []string{"ftp://vitals.example.com", "https://", "https://user:pw@vitals.example.com", "https://vitals.example.com/?x=1", "https://vitals.example.com/#a"} {
		if _, err := newHTTPVitals(bad, []string{"did:web:vitals.example.com"}, nil); err == nil {
			t.Fatalf("%q was taken", bad)
		}
	}
	v, err := newHTTPVitals("https://vitals.example.com/heartbeat", []string{"did:web:vitals.example.com"}, nil)
	if err != nil || v.base != "https://vitals.example.com" {
		t.Fatalf("base %q, %v", v.base, err)
	}
}

func TestAServiceThatIsNotThePinnedOneGivesNoPass(t *testing.T) {
	// The address leads to another vitals service than the one pinned: it
	// refuses heartbeats made out to the pinned one, and no pass is taken.
	f := newFakeVitals(t)
	pinned, err := signer.NewAgentIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	s := newDIDKeySigner(t)
	target, _ := newHTTPVitals(f.server.URL, []string{pinned.DID()}, nil)
	beats := newSidecarBeats(s, target, nil, beatEvery, nil)
	beats.firstWait = 20 * time.Millisecond
	beats.start()
	t.Cleanup(beats.close)
	waitFor(t, 10*time.Second, "refused heartbeats", func() bool { return beats.health()["failed"].(int64) >= 2 })
	if _, passed := f.snapshot(); len(passed) != 0 || beats.health()["lastPassAt"] != nil {
		t.Fatal("a heartbeat for another service got a pass")
	}
	received, _ := f.snapshot()
	for _, hb := range received {
		if hb["audience"] != pinned.DID() {
			t.Fatalf("audience %v", hb["audience"])
		}
	}
}

func TestARedirectIsNeverFollowed(t *testing.T) {
	f := newFakeVitals(t)
	moved := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, f.server.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(moved.Close)
	target, _ := newHTTPVitals(moved.URL, []string{f.vitals.DID()}, nil)
	if _, err := target.Answer(map[string]any{"x": 1}); err == nil {
		t.Fatal("the redirect was followed")
	}
	if received, _ := f.snapshot(); len(received) != 0 {
		t.Fatal("a heartbeat reached the service through the redirect")
	}
}

func TestThePolicyKeepsTheHeartbeatClient(t *testing.T) {
	p, err := policy.Parse([]byte(`{"version": 1, "signing": {"allowAnyAction": true},
		"heartbeat": {"client": {"vitals": "https://vitals.example.com", "interval": "30s"}}}`), "test", func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	if p.ClientVitals != "https://vitals.example.com" || p.ClientInterval != 30 {
		t.Fatalf("client %q every %d", p.ClientVitals, p.ClientInterval)
	}
	p, err = policy.Parse([]byte(`{"version": 1, "signing": {"allowAnyAction": true}}`), "test", func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	if p.ClientVitals != "" {
		t.Fatalf("client %q", p.ClientVitals)
	}
}
