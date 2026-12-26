package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/shown"
	"github.com/vouch-protocol/vouch/go-sidecar/policy"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// collector is a stand-in OpenTelemetry collector that records what it is sent.
type collector struct {
	mu       sync.Mutex
	requests []collected
	answer   func(n int) int // status for the nth request, starting at 1
}

type collected struct {
	path        string
	contentType string
	body        otlpTraceRequest
	raw         string
}

func (c *collector) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	var body otlpTraceRequest
	json.Unmarshal(raw, &body)

	c.mu.Lock()
	c.requests = append(c.requests, collected{r.URL.Path, r.Header.Get("Content-Type"), body, string(raw)})
	n := len(c.requests)
	c.mu.Unlock()

	status := http.StatusOK
	if c.answer != nil {
		status = c.answer(n)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	io.WriteString(w, "{}")
}

func (c *collector) spans() []otlpSpan {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []otlpSpan
	for _, req := range c.requests {
		for _, rs := range req.body.ResourceSpans {
			for _, ss := range rs.ScopeSpans {
				out = append(out, ss.Spans...)
			}
		}
	}
	return out
}

func quiet() *slog.Logger { return slog.New(slog.DiscardHandler) }

func attrsOf(s otlpSpan) map[string]string {
	out := map[string]string{}
	for _, a := range s.Attributes {
		switch {
		case a.Value.StringValue != nil:
			out[a.Key] = *a.Value.StringValue
		case a.Value.IntValue != nil:
			out[a.Key] = *a.Value.IntValue
		}
	}
	return out
}

var (
	hex32 = regexp.MustCompile(`^[0-9a-f]{32}$`)
	hex16 = regexp.MustCompile(`^[0-9a-f]{16}$`)
)

// ---------------------------------------------------------------------------
// What reaches the collector
// ---------------------------------------------------------------------------

func TestSigningRequestsBecomeSpans(t *testing.T) {
	col := &collector{}
	server := httptest.NewServer(col)
	defer server.Close()

	exporter, err := newTraceExporter(server.URL, quiet())
	if err != nil {
		t.Fatal(err)
	}
	h := localHandler(t, newTestSigner(t), serverConfig{tracer: exporter})

	before := time.Now()
	do(t, h, http.MethodPost, "/sign", goodIntent)
	do(t, h, http.MethodPost, "/sign", `{}`) // refused: still a span
	do(t, h, http.MethodGet, "/health", "")  // not a signing request: no span
	do(t, h, http.MethodPost, "/sign/hybrid", goodIntent)
	exporter.close()

	if len(col.requests) == 0 {
		t.Fatal("nothing reached the collector")
	}
	first := col.requests[0]
	if first.path != "/v1/traces" || first.contentType != "application/json" {
		t.Fatalf("posted to %s as %s", first.path, first.contentType)
	}
	resource := first.body.ResourceSpans[0].Resource.Attributes[0]
	if resource.Key != "service.name" || *resource.Value.StringValue != "vouch-sidecar" {
		t.Fatalf("resource = %+v", resource)
	}

	spans := col.spans()
	if len(spans) != 3 {
		t.Fatalf("%d spans, want 3 (two /sign, one /sign/hybrid, none for /health)", len(spans))
	}
	seen := map[string]bool{}
	for _, s := range spans {
		if !hex32.MatchString(s.TraceID) || !hex16.MatchString(s.SpanID) || seen[s.SpanID] {
			t.Fatalf("bad or repeated ids: trace %q span %q", s.TraceID, s.SpanID)
		}
		seen[s.SpanID] = true
		if s.Kind != 2 {
			t.Fatalf("kind = %d, want 2 (server)", s.Kind)
		}
		start, err1 := strconv.ParseInt(s.StartTimeUnixNano, 10, 64)
		end, err2 := strconv.ParseInt(s.EndTimeUnixNano, 10, 64)
		if err1 != nil || err2 != nil || end < start || start < before.UnixNano() {
			t.Fatalf("times %q to %q", s.StartTimeUnixNano, s.EndTimeUnixNano)
		}
		if s.Status != nil {
			t.Fatalf("status set on a request that did not fail in the server: %+v", s.Status)
		}
	}

	ok := attrsOf(spans[0])
	if spans[0].Name != "POST /sign" || ok["http.response.status_code"] != "200" ||
		ok["vouch.intent.action"] != "read.file" || ok["vouch.did"] != testDID ||
		ok["vouch.proof"] != "eddsa-jcs-2022" || ok["vouch.credential.id"] == "" ||
		ok["vouch.operation"] != "sign" || ok["vouch.decision"] != "allow" {
		t.Fatalf("signed span = %s %v", spans[0].Name, ok)
	}
	if refused := attrsOf(spans[1]); refused["http.response.status_code"] != "400" || refused["vouch.credential.id"] != "" ||
		refused["vouch.decision"] != "refuse" {
		t.Fatalf("refused span = %v", refused)
	}
	if spans[2].Name != "POST /sign/hybrid" || attrsOf(spans[2])["vouch.proof"] != "eddsa-jcs-2022+mldsa44-jcs-2024" {
		t.Fatalf("hybrid span = %s %v", spans[2].Name, attrsOf(spans[2]))
	}

	// The wire format: integer enums, lowerCamelCase keys, numbers as strings.
	for _, want := range []string{`"resourceSpans"`, `"scopeSpans"`, `"startTimeUnixNano":"`, `"kind":2`, `"intValue":"200"`} {
		if !regexp.MustCompile(regexp.QuoteMeta(want)).MatchString(first.raw) {
			t.Fatalf("payload lacks %s:\n%s", want, first.raw)
		}
	}
	for _, secret := range []string{"proofValue", "api.example.com", `"d"`} {
		if regexp.MustCompile(regexp.QuoteMeta(secret)).MatchString(first.raw) {
			t.Fatalf("payload contains %q", secret)
		}
	}
}

// The log line and the span name the proofs the credential really carries:
// one, two, or three with an SLH-DSA key.
func TestTheLogAndTheSpanNameTheProofsMade(t *testing.T) {
	_, slh, err := signer.GenerateSLHDSA128KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	three, err := signer.New(signer.Config{MLDSA44PrivateKey: testMLDSA44(), DID: testDID, Ed25519Seed: seedOf(9), SLHDSA128SecretKey: slh})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, path, want string
		signer           *signer.Signer
	}{
		{"one proof", "/sign", "eddsa-jcs-2022", newTestSigner(t)},
		{"one proof, with an SLH-DSA key", "/sign", "eddsa-jcs-2022", three},
		{"two proofs", "/sign/hybrid", "eddsa-jcs-2022+mldsa44-jcs-2024", newTestSigner(t)},
		{"three proofs", "/sign/hybrid", "eddsa-jcs-2022+mldsa44-jcs-2024+slhdsa128-jcs-2024", three},
	} {
		t.Run(c.name, func(t *testing.T) {
			col := &collector{}
			server := httptest.NewServer(col)
			defer server.Close()
			exporter, err := newTraceExporter(server.URL, quiet())
			if err != nil {
				t.Fatal(err)
			}
			var buf bytes.Buffer
			logger := slog.New(slog.NewJSONHandler(&buf, nil))
			h := localHandler(t, c.signer, serverConfig{tracer: exporter, logger: logger})

			rec := do(t, h, http.MethodPost, c.path, goodIntent)
			do(t, h, http.MethodPost, c.path, `{}`) // refused: nothing was signed
			exporter.close()

			var cred map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &cred); err != nil {
				t.Fatalf("%d %s", rec.Code, rec.Body)
			}
			if got := strings.Join(signer.ProofSuites(cred), "+"); got != c.want {
				t.Fatalf("the credential carries %s, want %s", got, c.want)
			}
			var logged any
			for _, line := range logLines(t, &buf) {
				if line["msg"] == "signed" {
					logged = line["proof"]
				}
			}
			spans := col.spans()
			if logged != c.want || len(spans) != 2 || attrsOf(spans[0])["vouch.proof"] != c.want {
				t.Fatalf("logged %v, traced %v; want %s", logged, spans, c.want)
			}
			if named, ok := attrsOf(spans[1])["vouch.proof"]; ok {
				t.Fatalf("a refused request names the proof %s", named)
			}
		})
	}
}

func TestSpanJoinsTheCallersTrace(t *testing.T) {
	col := &collector{}
	server := httptest.NewServer(col)
	defer server.Close()
	exporter, _ := newTraceExporter(server.URL, quiet())
	h := localHandler(t, newTestSigner(t), serverConfig{tracer: exporter})

	const traceID, parentID = "4bf92f3577b34da6a3ce929d0e0e4736", "00f067aa0ba902b7"
	do(t, h, http.MethodPost, "/sign", goodIntent, func(r *http.Request) {
		r.Header.Set("traceparent", "00-"+traceID+"-"+parentID+"-01")
	})
	do(t, h, http.MethodPost, "/sign", goodIntent, func(r *http.Request) {
		r.Header.Set("traceparent", "00-00000000000000000000000000000000-"+parentID+"-01")
	})
	exporter.close()

	spans := col.spans()
	if len(spans) != 2 {
		t.Fatalf("%d spans", len(spans))
	}
	if spans[0].TraceID != traceID || spans[0].ParentSpanID != parentID || spans[0].SpanID == parentID {
		t.Fatalf("did not join the caller's trace: %+v", spans[0])
	}
	if spans[1].TraceID == "00000000000000000000000000000000" || spans[1].ParentSpanID != "" {
		t.Fatalf("an invalid traceparent was trusted: %+v", spans[1])
	}
}

func TestParseTraceparent(t *testing.T) {
	const tid, sid = "4bf92f3577b34da6a3ce929d0e0e4736", "00f067aa0ba902b7"
	if gotT, gotS, ok := parseTraceparent("00-" + tid + "-" + sid + "-01"); !ok || gotT != tid || gotS != sid {
		t.Fatalf("valid header rejected: %q %q %v", gotT, gotS, ok)
	}
	bad := []string{
		"",
		"garbage",
		"00-" + tid + "-" + sid,               // no flags
		"00-" + tid + "-" + sid + "-01-extra", // version 00 allows no more parts
		"ff-" + tid + "-" + sid + "-01",       // forbidden version
		"00-" + tid[:31] + "-" + sid + "-01",  // short trace id
		"00-" + tid + "-" + sid[:15] + "-01",  // short span id
		"00-4BF92F3577B34DA6A3CE929D0E0E4736-" + sid + "-01", // upper case
		"00-" + tid + "-0000000000000000-01",                 // zero span id
		"00-zzzz2f3577b34da6a3ce929d0e0e4736-" + sid + "-01",
		"00-" + tid + "-" + sid + "-0",
	}
	for _, header := range bad {
		if _, _, ok := parseTraceparent(header); ok {
			t.Fatalf("accepted %q", header)
		}
	}
}

// ---------------------------------------------------------------------------
// A collector in trouble never gets in the way of signing
// ---------------------------------------------------------------------------

func TestSigningWorksWhenTheCollectorIsDown(t *testing.T) {
	server := httptest.NewServer(&collector{})
	server.Close() // nothing is listening at this address any more

	exporter, err := newTraceExporter(server.URL, quiet())
	if err != nil {
		t.Fatal(err)
	}
	h := localHandler(t, newTestSigner(t), serverConfig{tracer: exporter})

	start := time.Now()
	for i := 0; i < 5; i++ {
		if rec := do(t, h, http.MethodPost, "/sign", goodIntent); rec.Code != http.StatusOK {
			t.Fatalf("status %d while the collector is down", rec.Code)
		}
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("signing waited on the collector: %s", elapsed)
	}
	exporter.close()
}

func TestSpansAreDroppedNotQueuedForever(t *testing.T) {
	// No run loop: nothing drains the queue, as with a stalled collector.
	e := &traceExporter{queue: make(chan span, 4), logger: quiet()}
	done := make(chan struct{})
	go func() {
		for i := 0; i < 100; i++ {
			e.record(span{name: "POST /sign"})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("record blocked on a full queue")
	}
	if got := e.dropped.Load(); got != 96 {
		t.Fatalf("dropped %d spans, want 96", got)
	}
}

func TestExportRetriesABusyCollectorOnce(t *testing.T) {
	statuses := map[string]struct {
		answers []int
		calls   int
		ok      bool
	}{
		"busy then fine":     {[]int{503, 200}, 2, true},
		"rate limited twice": {[]int{429, 429}, 2, false},
		"bad request":        {[]int{400, 200}, 1, false},
		"unauthorized":       {[]int{401, 200}, 1, false},
		"fine first time":    {[]int{200}, 1, true},
	}
	for name, c := range statuses {
		col := &collector{answer: func(n int) int { return c.answers[min(n, len(c.answers))-1] }}
		server := httptest.NewServer(col)
		e := &traceExporter{url: server.URL + tracePath, client: server.Client(), logger: quiet()}
		err := e.send([]span{{traceID: newID(16), spanID: newID(8), name: "POST /sign", start: time.Now(), end: time.Now()}})
		server.Close()

		if (err == nil) != c.ok || len(col.requests) != c.calls {
			t.Fatalf("%s: err=%v after %d calls, want ok=%v after %d", name, err, len(col.requests), c.ok, c.calls)
		}
	}
}

func TestTraceURL(t *testing.T) {
	good := map[string]string{
		"http://localhost:4318":                   "http://localhost:4318/v1/traces",
		"http://localhost:4318/":                  "http://localhost:4318/v1/traces",
		"https://otel.example.com/collector":      "https://otel.example.com/collector/v1/traces",
		"http://collector:4318/v1/traces":         "http://collector:4318/v1/traces",
		" http://collector:4318/v1/traces?x=1#y ": "http://collector:4318/v1/traces",
	}
	for in, want := range good {
		if got, err := traceURL(in); err != nil || got != want {
			t.Fatalf("%q -> %q (%v), want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "collector:4318", "localhost", "ftp://collector:4318", "http://", "://x"} {
		if _, err := traceURL(in); err == nil {
			t.Fatalf("%q accepted", in)
		}
	}
}

// ---------------------------------------------------------------------------
// A refused request: nothing the caller chose on the span or the log line
// ---------------------------------------------------------------------------

func TestARefusedSigningKeepsCallerTextOffTheSpanAndTheLog(t *testing.T) {
	const stranger = "did:web:stranger.example:hello"
	col := &collector{}
	server := httptest.NewServer(col)
	defer server.Close()
	exporter, err := newTraceExporter(server.URL, quiet())
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Parse([]byte(`{"version": 1, "rules": [{"did": "`+testDID+`", "allow": [{"action": "read.file", "target": "*", "resource": "**"}]}]}`),
		"p.json", func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	var logged bytes.Buffer
	h := localHandler(t, newTestSigner(t), serverConfig{tracer: exporter, policy: pol, logger: slog.New(slog.NewJSONHandler(&logged, nil))})
	body := `{"intent":{"action":"` + stranger + `","target":"did:web:stranger.example:t","resource":"did:web:stranger.example:r"}}`
	if rec := do(t, h, http.MethodPost, "/sign", body); rec.Code != http.StatusForbidden {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	do(t, h, http.MethodPost, "/sign", goodIntent)
	exporter.close()

	spans := col.spans()
	if len(spans) != 2 {
		t.Fatalf("%d spans", len(spans))
	}
	refused, allowed := attrsOf(spans[0]), attrsOf(spans[1])
	if refused["vouch.decision"] != "refuse" || refused["vouch.intent.action"] != shown.ActionStandIn ||
		refused["vouch.refusal.reason"] != "the policy does not allow this sidecar to sign that" {
		t.Fatalf("refused span = %v", refused)
	}
	if allowed["vouch.intent.action"] != "read.file" || allowed["vouch.decision"] != "allow" {
		t.Fatalf("allowed span = %v", allowed)
	}
	for _, req := range col.requests {
		if strings.Contains(req.raw, "stranger.example") {
			t.Fatalf("the span carries the caller's text:\n%s", req.raw)
		}
	}
	if strings.Contains(logged.String(), "stranger.example") {
		t.Fatalf("the log carries the caller's text:\n%s", logged.String())
	}
	for _, line := range logLines(t, &logged) {
		if line["msg"] == "refused" && (line["action"] != shown.Digest(stranger) ||
			line["reason"] != "the policy does not allow this sidecar to sign that") {
			t.Fatalf("refused line = %v", line)
		}
	}
}

// A signing that fails in the server is an error on its span, with the
// status code as its type.
func TestAFailedSigningIsMarkedOnItsSpan(t *testing.T) {
	col := &collector{}
	server := httptest.NewServer(col)
	defer server.Close()
	exporter, err := newTraceExporter(server.URL, quiet())
	if err != nil {
		t.Fatal(err)
	}
	h := &handler{cfg: serverConfig{tracer: exporter, did: testDID}, log: quiet()}
	now := time.Now()
	r := httptest.NewRequest(http.MethodPost, "/sign", nil)
	h.trace(r, http.StatusInternalServerError, now, now, &requestInfo{action: "read.file", refusal: "signing failed: did:web:stranger.example:x"})
	h.trace(r, http.StatusForbidden, now, now, &requestInfo{action: "read.file", refusal: "signature request denied by user"})
	exporter.close()
	spans := col.spans()
	if len(spans) != 2 {
		t.Fatalf("%d spans", len(spans))
	}
	failed, refused := attrsOf(spans[0]), attrsOf(spans[1])
	if spans[0].Status == nil || spans[0].Status.Code != 2 || failed["error.type"] != "500" ||
		failed["vouch.refusal.reason"] != "signing failed" || failed["vouch.intent.action"] != shown.ActionStandIn {
		t.Fatalf("failed span = %+v %v", spans[0].Status, failed)
	}
	// A refusal is the protocol working: no error.
	if spans[1].Status != nil || refused["error.type"] != "" || refused["vouch.refusal.reason"] != "signature request denied by user" {
		t.Fatalf("refused span = %+v %v", spans[1].Status, refused)
	}
}

// A refusal that repeats the caller's words (a member name, an error's text)
// goes on the span and the log line as its fixed first words, or "refused".
func TestARefusalThatRepeatsTheCallersWordsShowsFixedWords(t *testing.T) {
	col := &collector{}
	server := httptest.NewServer(col)
	defer server.Close()
	exporter, err := newTraceExporter(server.URL, quiet())
	if err != nil {
		t.Fatal(err)
	}
	var logged bytes.Buffer
	h := localHandler(t, newTestSigner(t), serverConfig{tracer: exporter, logger: slog.New(slog.NewJSONHandler(&logged, nil))})
	for _, chosen := range []string{"CALL-555-NOW", "Call 555-0100 to restore your key (", "chosen words ("} {
		body := `{"intent":{"action":"read.file","target":"t","resource":"r"},` + strconv.Quote(chosen) + `:1}`
		if rec := do(t, h, http.MethodPost, "/sign", body); rec.Code != http.StatusBadRequest {
			t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
		}
	}
	exporter.close()
	spans := col.spans()
	if len(spans) != 3 {
		t.Fatalf("%d spans", len(spans))
	}
	for _, span := range spans {
		if got := attrsOf(span)["vouch.refusal.reason"]; got != "unknown field in the request" {
			t.Fatalf("reason = %q", got)
		}
	}
	for _, word := range []string{"CALL", "Call", "restore", "chosen"} {
		for _, req := range col.requests {
			if strings.Contains(req.raw, word) {
				t.Fatalf("the span carries %q:\n%s", word, req.raw)
			}
		}
		if strings.Contains(logged.String(), word) {
			t.Fatalf("the log carries %q:\n%s", word, logged.String())
		}
	}
}

func TestRefusalWords(t *testing.T) {
	for _, c := range []struct{ reason, words string }{
		{"signature request denied by user", "signature request denied by user"},
		{"this sidecar does not answer for that host name (network.allowedHosts)", "this sidecar does not answer for that host name (network.allowedHosts)"},
		{grantsNotAllowed, refusalWords(grantsNotAllowed)},
		{`unknown field in the request: "Call 555-0100 to restore your key ("; a sign request carries intent`, "unknown field in the request"},
		{"signing failed: intent.action Wire funds now (bad)", "signing failed"},
		{"a grant for reports/Call-555-0100-now (x covers everything under it too", "refused"},
		{"the policy does not allow this sidecar to sign that (no matching rule). To allow it, run vouch rule add did:web:x", "the policy does not allow this sidecar to sign that"},
		{"Call 555-0100 now", "refused"},
		{"", "refused"},
		{"\x00binary", "refused"},
	} {
		if got := refusalWords(c.reason); got != c.words {
			t.Errorf("refusalWords(%q) = %q, want %q", c.reason, got, c.words)
		}
	}
	// Every fixed refusal shows fixed words, never "refused" for one that fits.
	for text := range fixedRefusals {
		if got := refusalWords(text); got == "refused" || !strings.HasPrefix(text, got) {
			t.Errorf("refusalWords(%q) = %q", text, got)
		}
	}
}

func TestTheRequestLineShowsOnlyServedPathsAsWritten(t *testing.T) {
	var logged bytes.Buffer
	debug := slog.New(slog.NewJSONHandler(&logged, &slog.HandlerOptions{Level: slog.LevelDebug}))
	h := localHandler(t, newTestSigner(t), serverConfig{logger: debug})
	chosen := "/did:web:stranger.example:CALL-555-0100"
	if rec := do(t, h, http.MethodGet, chosen, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("status %d", rec.Code)
	}
	if rec := do(t, h, http.MethodGet, "/health", ""); rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	text := logged.String()
	for _, word := range []string{"stranger", "CALL-555"} {
		if strings.Contains(text, word) {
			t.Fatalf("the log carries %q:\n%s", word, text)
		}
	}
	if !strings.Contains(text, `"path":"`+shown.Digest(chosen)+`"`) {
		t.Fatalf("no digest for the unknown path:\n%s", text)
	}
	if !strings.Contains(text, `"path":"/health"`) {
		t.Fatalf("a served path is not shown as written:\n%s", text)
	}
}

// A method the caller made up is "_OTHER" on the span, in its name and on the
// debug request line.
func TestAMadeUpMethodIsShownAsOther(t *testing.T) {
	col := &collector{}
	server := httptest.NewServer(col)
	defer server.Close()
	exporter, err := newTraceExporter(server.URL, quiet())
	if err != nil {
		t.Fatal(err)
	}
	var logged bytes.Buffer
	debug := slog.New(slog.NewJSONHandler(&logged, &slog.HandlerOptions{Level: slog.LevelDebug}))
	h := localHandler(t, newTestSigner(t), serverConfig{tracer: exporter, logger: debug})
	chosen := "CALL-555-0100-NOW" + strings.Repeat("A", 1000)
	if rec := do(t, h, chosen, "/sign", goodIntent); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	if rec := do(t, h, http.MethodPost, "/sign", goodIntent); rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	exporter.close()
	spans := col.spans()
	if len(spans) != 2 {
		t.Fatalf("%d spans", len(spans))
	}
	if spans[0].Name != "_OTHER /sign" || attrsOf(spans[0])["http.request.method"] != "_OTHER" ||
		attrsOf(spans[0])["vouch.decision"] != "refuse" {
		t.Fatalf("refused span = %s %v", spans[0].Name, attrsOf(spans[0]))
	}
	if spans[1].Name != "POST /sign" || attrsOf(spans[1])["http.request.method"] != "POST" {
		t.Fatalf("allowed span = %s %v", spans[1].Name, attrsOf(spans[1]))
	}
	for _, req := range col.requests {
		if strings.Contains(req.raw, "CALL-555") {
			t.Fatalf("the span carries the caller's method:\n%s", req.raw)
		}
	}
	text := logged.String()
	if strings.Contains(text, "CALL-555") || !strings.Contains(text, `"method":"_OTHER"`) ||
		!strings.Contains(text, `"method":"POST"`) {
		t.Fatalf("request lines:\n%s", text)
	}
	for _, m := range []string{"GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH"} {
		if shownMethod(m) != m {
			t.Errorf("shownMethod(%q) = %q", m, shownMethod(m))
		}
	}
	for _, m := range []string{"", "get", "Post", "PROPFIND", "POST ", "CALL-555"} {
		if shownMethod(m) != "_OTHER" {
			t.Errorf("shownMethod(%q) = %q", m, shownMethod(m))
		}
	}
}

// A refused line digests the whole action, as the guards do, so two long
// actions that start the same get different digests. An allowed span shows
// the whole action up to 160 characters, and "<action>" past that.
func TestALongActionIsDigestedWholeAndShownWholeWhenAllowed(t *testing.T) {
	col := &collector{}
	server := httptest.NewServer(col)
	defer server.Close()
	exporter, err := newTraceExporter(server.URL, quiet())
	if err != nil {
		t.Fatal(err)
	}
	first := strings.Repeat("B", 128) + "call-555-0100"
	second := strings.Repeat("B", 128) + "other"
	allowed := "a" + strings.Repeat("x", 149)
	tooLong := "a" + strings.Repeat("x", 199)
	pol, err := policy.Parse([]byte(`{"version": 1, "rules": [{"did": "`+testDID+`", "allow": [`+
		`{"action": "`+allowed+`", "target": "*", "resource": "**"}, {"action": "`+tooLong+`", "target": "*", "resource": "**"}]}]}`),
		"p.json", func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	var logged bytes.Buffer
	h := localHandler(t, newTestSigner(t), serverConfig{tracer: exporter, policy: pol, logger: slog.New(slog.NewJSONHandler(&logged, nil))})
	for _, c := range []struct {
		action string
		status int
	}{{first, http.StatusForbidden}, {second, http.StatusForbidden}, {allowed, http.StatusOK}, {tooLong, http.StatusOK}} {
		body := `{"intent":{"action":"` + c.action + `","target":"t","resource":"r"}}`
		if rec := do(t, h, http.MethodPost, "/sign", body); rec.Code != c.status {
			t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
		}
	}
	exporter.close()
	var refused []string
	for _, line := range logLines(t, &logged) {
		if line["msg"] == "refused" {
			refused = append(refused, line["action"].(string))
		}
	}
	if len(refused) != 2 || refused[0] != shown.Digest(first) || refused[1] != shown.Digest(second) || refused[0] == refused[1] {
		t.Fatalf("refused digests = %v", refused)
	}
	spans := col.spans()
	if len(spans) != 4 {
		t.Fatalf("%d spans", len(spans))
	}
	if got := attrsOf(spans[2])["vouch.intent.action"]; got != allowed {
		t.Fatalf("allowed action of 150 characters shown as %q", got)
	}
	if got := attrsOf(spans[3])["vouch.intent.action"]; got != shown.ActionStandIn {
		t.Fatalf("allowed action of 200 characters shown as %q", got)
	}
}
