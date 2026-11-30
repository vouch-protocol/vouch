package signer

import (
	"bytes"
	"errors"
	"strconv"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// The hard caps on the limits
// ---------------------------------------------------------------------------

func TestDIDWebVHLimitCaps(t *testing.T) {
	k1 := newWebvhTestKey(t, 1)
	l := newWebvhLog(t, map[string]any{"updateKeys": []any{k1.mk}}, webvhDocument(webvhTestDIDTemplate, k1.mk, ""), "2025-01-01T00:00:00Z", k1)
	log := l.bytes()
	over := map[string]DIDWebVHLimits{
		"MaxEntries may be at most 1000":     {MaxEntries: DIDWebVHMaxEntries + 1},
		"MaxProofs may be at most 4":         {MaxProofs: DIDWebVHMaxProofs + 1},
		"MaxUpdateKeys may be at most 32":    {MaxUpdateKeys: DIDWebVHMaxUpdateKeys + 1},
		"MaxNextKeyHashes may be at most 32": {MaxNextKeyHashes: DIDWebVHMaxNextKeyHashes + 1},
	}
	for text, limits := range over {
		_, err := VerifyDIDWebVHLog(l.did, log, webvhNow(t), DIDWebVHOptions{Limits: limits})
		var refused *DIDWebVHError
		if err == nil || errors.As(err, &refused) || err.Error() != text {
			t.Errorf("%+v: got %v, want the plain error %q", limits, err, text)
		}
		// ResolveDIDWebVH refuses the same limits before anything is fetched.
		fetched := false
		_, err = ResolveDIDWebVH(l.did, func(string) ([]byte, error) { fetched = true; return log, nil }, nil, webvhNow(t),
			DIDWebVHOptions{Limits: limits})
		if err == nil || err.Error() != text || fetched {
			t.Errorf("resolve %+v: got %v (fetched %v), want %q", limits, err, fetched, text)
		}
	}
	// Each cap itself is allowed, and is the default.
	at := DIDWebVHLimits{
		MaxEntries: DIDWebVHMaxEntries, MaxProofs: DIDWebVHMaxProofs,
		MaxUpdateKeys: DIDWebVHMaxUpdateKeys, MaxNextKeyHashes: DIDWebVHMaxNextKeyHashes,
	}
	if _, err := VerifyDIDWebVHLog(l.did, log, webvhNow(t), DIDWebVHOptions{Limits: at}); err != nil {
		t.Fatal(err)
	}
	if d := DefaultDIDWebVHLimits(); d.MaxEntries != 1000 || d.MaxProofs != 4 || d.MaxUpdateKeys != 32 || d.MaxNextKeyHashes != 32 {
		t.Fatalf("defaults %+v", d)
	}
}

// ---------------------------------------------------------------------------
// The entry body is hashed once and shared by every proof
// ---------------------------------------------------------------------------

func TestDIDWebVHSigningInputIsHashData(t *testing.T) {
	k1, k2 := newWebvhTestKey(t, 1), newWebvhTestKey(t, 2)
	l := newWebvhLog(t, map[string]any{"updateKeys": []any{k1.mk, k2.mk}}, webvhDocument(webvhTestDIDTemplate, k1.mk, ""), "2025-01-01T00:00:00Z", k1, k2)
	if _, err := VerifyDIDWebVHLog(l.did, l.bytes(), webvhNow(t), DIDWebVHOptions{}); err != nil {
		t.Fatal(err)
	}
	entries, err := readWebvhLog(l.bytes(), DefaultDIDWebVHLimits())
	if err != nil {
		t.Fatal(err)
	}
	entry := entries[0]
	document := unsecuredDocument(entry.raw)
	var documentHash []byte
	for i, proof := range entry.proofs {
		unsigned := map[string]any{}
		for k, v := range proof {
			if k != "proofValue" {
				unsigned[k] = v
			}
		}
		want, err := HashData(entry.raw, unsigned)
		if err != nil {
			t.Fatal(err)
		}
		got, err := webvhSigningInput(document, &documentHash, unsigned)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("proof %d: signing input %x, HashData %x (%v)", i+1, got, want, err)
		}
	}
	// A second signature over the same entry by a key that is not authorized
	// still fails on its own: the shared hash changes nothing else.
	k3 := newWebvhTestKey(t, 3)
	bad := newWebvhLog(t, map[string]any{"updateKeys": []any{k1.mk}}, webvhDocument(webvhTestDIDTemplate, k1.mk, ""), "2025-01-01T00:00:00Z", k1, k3)
	_, err = VerifyDIDWebVHLog(bad.did, bad.bytes(), webvhNow(t), DIDWebVHOptions{})
	wantWebvhError(t, err, DIDWebVHInvalidDID, "a log entry proof is not made by an authorized update key", 1)
}

// ---------------------------------------------------------------------------
// One deadline for fetching and verifying, checked before each entry
// ---------------------------------------------------------------------------

// longWebvhLog builds a log of n entries, one second apart.
func longWebvhLog(t *testing.T, n int) *webvhLog {
	t.Helper()
	k1 := newWebvhTestKey(t, 1)
	start, _ := ParseProtocolTime("2025-01-01T00:00:00Z")
	l := newWebvhLog(t, map[string]any{"updateKeys": []any{k1.mk}}, webvhDocument(webvhTestDIDTemplate, k1.mk, ""), "2025-01-01T00:00:00Z", k1)
	for i := 1; i < n; i++ {
		at := start.Add(time.Duration(i) * time.Second).UTC().Format("2006-01-02T15:04:05Z")
		l.add(map[string]any{}, webvhDocument("{DID}", k1.mk, ""), at, k1)
	}
	return l
}

func TestDIDWebVHDeadline(t *testing.T) {
	l := longWebvhLog(t, 200)
	log := l.bytes()
	now := webvhNow(t)

	// Offline verification has no deadline.
	started := time.Now()
	if _, err := VerifyDIDWebVHLog(l.did, log, now, DIDWebVHOptions{Timeout: time.Nanosecond}); err != nil {
		t.Fatal(err)
	}
	took := time.Since(started)

	// A deadline already past refuses before the first entry is verified.
	_, err := verifyWebvhLog(l.did, log, now, DIDWebVHOptions{}, time.Now().Add(-time.Second))
	wantWebvhError(t, err, DIDWebVHTimeout, "resolving the DID took too long", 0)

	// A deadline that passes part way through the entries stops there.
	_, err = verifyWebvhLog(l.did, log, now, DIDWebVHOptions{}, time.Now().Add(took/4))
	wantWebvhError(t, err, DIDWebVHTimeout, "resolving the DID took too long", 0)

	// A fetcher that answers after the deadline is refused, and nothing is
	// recorded.
	record, _ := NewMemoryVersionRecord(0)
	slow := func(string) ([]byte, error) { time.Sleep(30 * time.Millisecond); return log, nil }
	_, err = ResolveDIDWebVH(l.did, slow, record, now, DIDWebVHOptions{Timeout: 10 * time.Millisecond})
	wantWebvhError(t, err, DIDWebVHTimeout, "fetching the DID log took too long", 0)
	if _, ok := record.Get(l.did); ok {
		t.Fatal("a refused resolution was recorded")
	}

	// Within the deadline the log resolves and is recorded.
	result, err := ResolveDIDWebVH(l.did, func(string) ([]byte, error) { return log, nil }, record, now, DIDWebVHOptions{})
	if err != nil || result.VersionNumber != 200 {
		t.Fatalf("%v %v", result, err)
	}
	if v, _ := record.Get(l.did); v != l.prevID {
		t.Fatalf("record %q", v)
	}

	// A negative timeout is a caller mistake.
	_, err = ResolveDIDWebVH(l.did, func(string) ([]byte, error) { return log, nil }, nil, now, DIDWebVHOptions{Timeout: -time.Second})
	var refused *DIDWebVHError
	if err == nil || errors.As(err, &refused) {
		t.Fatalf("negative timeout: %v", err)
	}
	// A typed nil record is no record.
	var none *MemoryVersionRecord
	if _, err := ResolveDIDWebVH(l.did, func(string) ([]byte, error) { return log, nil }, none, now, DIDWebVHOptions{}); err != nil {
		t.Fatal(err)
	}
}

// ---------------------------------------------------------------------------
// The record: least recently used first, pinned DIDs kept for good
// ---------------------------------------------------------------------------

func TestMemoryVersionRecordLRUAndPins(t *testing.T) {
	r, _ := NewMemoryVersionRecord(2)
	_ = r.Put("a", "1-a")
	_ = r.Put("b", "1-b")
	r.Get("a")            // a is now the most recently used
	_ = r.Put("c", "1-c") // so b goes
	if _, ok := r.Get("b"); ok {
		t.Fatal("b, the least recently used, was kept")
	}
	if _, ok := r.Get("a"); !ok {
		t.Fatal("a was forgotten")
	}
	// A lower version is ignored but still counts as a use.
	_ = r.Put("c", "2-c")
	_ = r.Put("a", "1-a")
	_ = r.Put("c", "1-x")
	_ = r.Put("d", "1-d") // a was used before c, so a goes
	if _, ok := r.Get("a"); ok {
		t.Fatal("a was kept")
	}
	if v, _ := r.Get("c"); v != "2-c" {
		t.Fatalf("c = %q", v)
	}

	// A pinned DID is never forgotten, keeps what was recorded, and does not
	// count toward the size.
	p, _ := NewMemoryVersionRecord(1)
	_ = p.Put("root", "3-r")
	p.Pin("root")
	p.Pin("root") // twice changes nothing
	p.Pin("other-root")
	for i := 0; i < 10; i++ {
		_ = p.Put("did-"+strconv.Itoa(i), "1-x")
	}
	if v, ok := p.Get("root"); !ok || v != "3-r" {
		t.Fatalf("root = %q %v", v, ok)
	}
	if _, ok := p.Get("other-root"); ok {
		t.Fatal("a pinned DID with nothing recorded reported a version")
	}
	_ = p.Put("other-root", "2-o")
	_ = p.Put("other-root", "1-o") // lower: ignored
	_ = p.Put("root", "4-r")
	if v, _ := p.Get("other-root"); v != "2-o" {
		t.Fatalf("other-root = %q", v)
	}
	if v, _ := p.Get("root"); v != "4-r" {
		t.Fatalf("root = %q", v)
	}
	if len(p.seen) != 1 {
		t.Fatalf("%d unpinned DIDs held, want 1", len(p.seen))
	}

	// The defaults: 65536 DIDs, one process-wide record, a usable zero value.
	d, _ := NewMemoryVersionRecord(0)
	if d.max != 65536 || DefaultDIDWebVHVersionRecord() != DefaultDIDWebVHVersionRecord() || DefaultDIDWebVHVersionRecord().max != 65536 {
		t.Fatal("defaults")
	}
	var zero MemoryVersionRecord
	if err := zero.Put("a", "1-a"); err != nil {
		t.Fatal(err)
	}
	if v, _ := zero.Get("a"); v != "1-a" {
		t.Fatalf("zero value: %q", v)
	}
}

// ---------------------------------------------------------------------------
// VerifyWith: the default record, pinned roots, the state cache, the window
// ---------------------------------------------------------------------------

// rolledBackIssuer returns an issuer whose log has two entries, a credential
// it signed, and the first entry alone (the log rolled back).
func rolledBackIssuer(t *testing.T) (*webvhIssuer, map[string]any, []byte) {
	t.Helper()
	w := newWebvhIssuer(t, false)
	cred, err := w.signer.Sign(SignOptions{Intent: webvhIntent()})
	if err != nil {
		t.Fatal(err)
	}
	url := mustLogURL(t, w.log.did)
	one := w.logs[url]
	doc := w.log.entries[0]["state"].(map[string]any)
	w.log.add(map[string]any{}, doc, "2025-01-02T00:00:00Z", newWebvhTestKey(t, 1))
	w.logs[url] = w.log.bytes()
	return w, cred, one
}

func TestVerifyWithDIDWebVHDefaultRecord(t *testing.T) {
	w, cred, one := rolledBackIssuer(t)
	url := mustLogURL(t, w.log.did)
	if ok, _, err := VerifyWith(cred, WithDIDLogFetcher(w.fetch), WithoutReplayStore()); !ok || err != nil {
		t.Fatalf("two entries: ok=%v err=%v", ok, err)
	}
	if v, _ := DefaultDIDWebVHVersionRecord().Get(w.log.did); v != w.log.prevID {
		t.Fatalf("default record holds %q, want %q", v, w.log.prevID)
	}
	// Served rolled back: refused with no record option at all, and with a
	// nil record (the default too).
	w.logs[url] = one
	if ok, _, _ := VerifyWith(cred, WithDIDLogFetcher(w.fetch), WithoutReplayStore()); ok {
		t.Fatal("a rolled-back log verified against the default record")
	}
	if ok, _, _ := VerifyWith(cred, WithDIDLogFetcher(w.fetch), WithDIDWebVHVersionRecord(nil), WithoutReplayStore()); ok {
		t.Fatal("a nil record did not mean the default record")
	}
	var typedNil *MemoryVersionRecord
	if ok, _, _ := VerifyWith(cred, WithDIDLogFetcher(w.fetch), WithDIDWebVHVersionRecord(typedNil), WithoutReplayStore()); ok {
		t.Fatal("a typed nil record did not mean the default record")
	}
	// Only WithoutDIDWebVHVersionRecord turns the record off.
	if ok, _, err := VerifyWith(cred, WithDIDLogFetcher(w.fetch), WithoutDIDWebVHVersionRecord(), WithoutReplayStore()); !ok || err != nil {
		t.Fatalf("without a record: ok=%v err=%v", ok, err)
	}
	// A record of the caller's own replaces the default one.
	own, _ := NewMemoryVersionRecord(0)
	if ok, _, err := VerifyWith(cred, WithDIDLogFetcher(w.fetch), WithDIDWebVHVersionRecord(own), WithoutReplayStore()); !ok || err != nil {
		t.Fatalf("own record: ok=%v err=%v", ok, err)
	}
}

func TestVerifyWithDIDWebVHPinsRoots(t *testing.T) {
	root := newWebvhIssuer(t, false)
	agent := newTestSigner(t, "did:web:agent.example.com")
	intent := webvhIntent()
	intent["delegatee"] = agent.DID()
	grant, err := root.signer.Sign(SignOptions{Intent: intent})
	if err != nil {
		t.Fatal(err)
	}
	cred, err := agent.Sign(SignOptions{Intent: webvhIntent(), ParentCredential: grant})
	if err != nil {
		t.Fatal(err)
	}
	record, _ := NewMemoryVersionRecord(1)
	ok, _, err := VerifyWith(cred, WithPublicKey(agent.PublicKeyEd25519()), WithTrustedRoots(root.log.did, "did:web:other.example.com"),
		WithDIDLogFetcher(root.fetch), WithDIDWebVHVersionRecord(record), WithoutReplayStore())
	if !ok || err != nil {
		t.Fatalf("chain: ok=%v err=%v", ok, err)
	}
	for i := 0; i < 5; i++ {
		_ = record.Put("did:webvh:other-"+strconv.Itoa(i), "1-x")
	}
	if v, _ := record.Get(root.log.did); v != root.log.prevID {
		t.Fatalf("the did:webvh root was not kept: %q", v)
	}
	if len(record.pinned) != 1 {
		t.Fatalf("pinned %v, want the did:webvh root only", record.pinned)
	}

	// An issuer that is not a trusted root is not pinned.
	w := newWebvhIssuer(t, false)
	issued, _ := w.signer.Sign(SignOptions{Intent: webvhIntent()})
	small, _ := NewMemoryVersionRecord(1)
	if ok, _, err := VerifyWith(issued, WithDIDLogFetcher(w.fetch), WithDIDWebVHVersionRecord(small), WithoutReplayStore()); !ok || err != nil {
		t.Fatalf("issuer: ok=%v err=%v", ok, err)
	}
	_ = small.Put("did:webvh:someone-else", "1-x")
	if _, ok := small.Get(w.log.did); ok {
		t.Fatal("an issuer that is not a root was pinned")
	}
}

func TestVerifyWithDIDWebVHStateCache(t *testing.T) {
	clock := time.Now()
	cache, err := NewDIDWebVHStateCache(0)
	if err != nil {
		t.Fatal(err)
	}
	cache.clock = func() time.Time { return clock }

	w := newWebvhIssuer(t, false) // ttl 3600: kept for 300 seconds
	cred, _ := w.signer.Sign(SignOptions{Intent: webvhIntent()})
	record, _ := NewMemoryVersionRecord(0)
	verify := func(rec *MemoryVersionRecord, opts ...VerifyOption) bool {
		t.Helper()
		all := append([]VerifyOption{WithDIDLogFetcher(w.fetch), WithDIDWebVHVersionRecord(rec), WithoutReplayStore()}, opts...)
		ok, _, err := VerifyWith(cred, all...)
		if err != nil {
			t.Fatalf("VerifyWith: %v", err)
		}
		return ok
	}

	// Without a cache every verification fetches and checks the log.
	for i := 1; i <= 2; i++ {
		if !verify(record) || *w.calls != i {
			t.Fatalf("no cache: calls %d, want %d", *w.calls, i)
		}
	}
	*w.calls = 0

	// With one, the verified state is reused until it is 300 seconds old.
	withCache := WithDIDWebVHStateCache(cache)
	for _, step := range []struct {
		advance time.Duration
		calls   int
	}{{0, 1}, {0, 1}, {299 * time.Second, 1}, {time.Second, 2}, {0, 2}} {
		clock = clock.Add(step.advance)
		if !verify(record, withCache) || *w.calls != step.calls {
			t.Fatalf("after %v: calls %d, want %d", step.advance, *w.calls, step.calls)
		}
	}

	// A record with nothing for the DID takes the kept state's version.
	fresh, _ := NewMemoryVersionRecord(0)
	if !verify(fresh, withCache) || *w.calls != 2 {
		t.Fatalf("fresh record: calls %d", *w.calls)
	}
	if v, _ := fresh.Get(w.log.did); v != w.log.prevID {
		t.Fatalf("fresh record holds %q", v)
	}

	// Once the record has seen a newer version, the kept state is not used.
	url := mustLogURL(t, w.log.did)
	doc := w.log.entries[0]["state"].(map[string]any)
	w.log.add(map[string]any{}, doc, "2025-01-02T00:00:00Z", newWebvhTestKey(t, 1))
	w.logs[url] = w.log.bytes()
	_ = record.Put(w.log.did, w.log.prevID)
	if !verify(record, withCache) || *w.calls != 3 {
		t.Fatalf("record ahead of the cache: calls %d, want 3", *w.calls)
	}
	if !verify(record, withCache) || *w.calls != 3 {
		t.Fatalf("new state not kept: calls %d", *w.calls)
	}

	// A log that is refused is never kept: served rolled back, the next
	// verification after the kept state expires fails and keeps nothing.
	two := w.logs[url]
	w.logs[url] = two[:bytes.IndexByte(two, '\n')+1]
	clock = clock.Add(300 * time.Second)
	if verify(record, withCache) || *w.calls != 4 {
		t.Fatalf("rolled back: calls %d, want 4", *w.calls)
	}
	if verify(record, withCache) || *w.calls != 5 {
		t.Fatalf("a refused log was kept: calls %d, want 5", *w.calls)
	}
	w.logs[url] = two

	// Clear forgets every kept state.
	if !verify(record, withCache) || *w.calls != 6 {
		t.Fatalf("after the rollback: calls %d", *w.calls)
	}
	cache.Clear()
	if !verify(record, withCache) || *w.calls != 7 {
		t.Fatalf("after Clear: calls %d", *w.calls)
	}
	if !verify(record, withCache) || *w.calls != 7 {
		t.Fatalf("kept after Clear: calls %d", *w.calls)
	}
}

func TestDIDWebVHStateCacheTTL(t *testing.T) {
	clock := time.Now()
	cache, _ := NewDIDWebVHStateCache(0)
	cache.clock = func() time.Time { return clock }
	for _, c := range []struct {
		ttl    float64
		kept   time.Duration // 0: never kept
		reason string
	}{{0, 0, "ttl 0"}, {60, 60 * time.Second, "ttl 60"}, {300, 300 * time.Second, "ttl 300"}, {86400, 300 * time.Second, "ttl a day"}} {
		w := newWebvhIssuerWith(t, map[string]any{"ttl": c.ttl}, false)
		cred, _ := w.signer.Sign(SignOptions{Intent: webvhIntent()})
		opts := []VerifyOption{WithDIDLogFetcher(w.fetch), WithoutDIDWebVHVersionRecord(), WithDIDWebVHStateCache(cache), WithoutReplayStore()}
		if ok, _, err := VerifyWith(cred, opts...); !ok || err != nil {
			t.Fatalf("%s: ok=%v err=%v", c.reason, ok, err)
		}
		start := clock
		if c.kept > 0 {
			clock = start.Add(c.kept - time.Second)
			if ok, _, _ := VerifyWith(cred, opts...); !ok || *w.calls != 1 {
				t.Fatalf("%s: refetched within the ttl (%d calls)", c.reason, *w.calls)
			}
			clock = start.Add(c.kept)
		}
		if ok, _, _ := VerifyWith(cred, opts...); !ok || *w.calls != 2 {
			t.Fatalf("%s: kept too long (%d calls)", c.reason, *w.calls)
		}
	}

	// Bounded: the DID used least recently goes first.
	small, _ := NewDIDWebVHStateCache(1)
	state := &DIDWebVHResolution{Metadata: DIDWebVHMetadata{TTL: "3600"}}
	small.put("a", state)
	small.put("b", state)
	if small.get("a") != nil || small.get("b") != state {
		t.Fatal("cache bound")
	}
	if _, err := NewDIDWebVHStateCache(-1); err == nil {
		t.Fatal("negative size accepted")
	}
	var zero DIDWebVHStateCache
	zero.put("a", state)
	if zero.get("a") != state {
		t.Fatal("zero-value cache")
	}
	var none *DIDWebVHStateCache
	none.put("a", state)
	if none.get("a") != nil {
		t.Fatal("nil cache kept a state")
	}
}

// The record and the cache are shared by concurrent verifications (run with
// -race).
func TestDIDWebVHRecordAndCacheConcurrent(t *testing.T) {
	w := newWebvhIssuer(t, false)
	cred, _ := w.signer.Sign(SignOptions{Intent: webvhIntent()})
	log := w.logs[mustLogURL(t, w.log.did)]
	fetch := func(string) ([]byte, error) { return log, nil }
	record, _ := NewMemoryVersionRecord(4)
	cache, _ := NewDIDWebVHStateCache(2)
	done := make(chan bool)
	for g := 0; g < 8; g++ {
		go func(g int) {
			ok := true
			for i := 0; i < 20; i++ {
				did := "did:webvh:x-" + strconv.Itoa((g+i)%6)
				_ = record.Put(did, strconv.Itoa(i+1)+"-x")
				record.Get(did)
				if i%5 == 0 {
					record.Pin(did)
				}
				cache.put(did, &DIDWebVHResolution{Metadata: DIDWebVHMetadata{TTL: "60"}})
				cache.get(did)
				verified, _, err := VerifyWith(cred, WithDIDLogFetcher(fetch), WithDIDWebVHVersionRecord(record),
					WithDIDWebVHStateCache(cache), WithoutReplayStore())
				ok = ok && verified && err == nil
			}
			done <- ok
		}(g)
	}
	for g := 0; g < 8; g++ {
		if !<-done {
			t.Fatal("a concurrent verification failed")
		}
	}
}

// The credential's validity window is checked before the issuer's log is
// fetched.
func TestVerifyWithDIDWebVHWindowBeforeFetch(t *testing.T) {
	w := newWebvhIssuer(t, false)
	cred, _ := w.signer.Sign(SignOptions{Intent: webvhIntent()})
	for _, now := range []string{"2099-01-01T00:00:00Z", "2000-01-01T00:00:00Z"} {
		ok, _, err := VerifyWith(cred, WithDIDLogFetcher(w.fetch), WithNow(now), WithoutReplayStore())
		if ok || err != nil || *w.calls != 0 {
			t.Fatalf("now %s: ok=%v err=%v calls=%d", now, ok, err, *w.calls)
		}
	}
	if ok, _, err := VerifyWith(cred, WithDIDLogFetcher(w.fetch), WithoutReplayStore()); !ok || err != nil || *w.calls != 1 {
		t.Fatalf("in the window: ok=%v err=%v calls=%d", ok, err, *w.calls)
	}
}
