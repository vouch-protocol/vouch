package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/help"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/pyjson"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/shown"
	"github.com/vouch-protocol/vouch/go-sidecar/policy"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// numberLimitText refuses numbers no sidecar can carry exactly. The Python
// and TypeScript sidecars send the same text.
const numberLimitText = "numbers in an intent must be between -9007199254740991 and 9007199254740991"

// maxRequestDepth is how deeply a request may nest objects and lists. The
// Python and TypeScript sidecars use the same limit, found the same way: one
// scan of the raw body before it is parsed.
const maxRequestDepth = maxJSONDepth

const tooDeepText = "the request is nested too deeply (more than 64 levels)"

const (
	shortBodyText  = "invalid request: the body is shorter than its Content-Length header"
	notJSONText    = "invalid request: the body is not JSON"
	notObjectText  = "invalid request: the body must be a JSON object"
	repeatText     = "invalid request: the body repeats a member name"
	notUnicodeText = "cannot sign this intent: it contains text that is not valid Unicode"
)

// cloudDidNotSign answers a signing request the cloud key service did not
// sign. The Python sidecar sends the same text.
const cloudDidNotSign = "signing failed: the cloud key service did not sign"

// maxBodyBytes bounds a /sign request body.
const maxBodyBytes = 1 << 20

// maxLoggedText bounds caller-supplied text copied into logs and spans.
const maxLoggedText = 128

// Where the ML-DSA key comes from. Reported on /health.
const (
	pqSaved  = "saved"
	pqPerRun = "per-run"
	pqNone   = "none"
)

// noSavedPQKey explains how to give a saved identity its post-quantum key. The
// flags it names do not exist in releases that would replace the identity, so
// an older `vouch` stops with an error instead of making a new identity.
const noSavedPQKey = "this identity has no saved post-quantum key. Upgrade the Python package " +
	"(pip install -U vouch-protocol), then run `vouch init --did <your DID> --add-post-quantum-key`: " +
	"it keeps your key and adds the post-quantum one"

// noPQWithCloudKey answers a post-quantum request when the signing key is in a
// cloud key service, which holds no post-quantum key.
const noPQWithCloudKey = "this sidecar signs with a cloud key, which has no post-quantum key. " +
	"Use /sign, or start the sidecar on a saved identity with signing.hybrid for post-quantum proofs"

// upgradeAdvice is noSavedPQKey with the identity's own DID filled in.
func upgradeAdvice(did string) string {
	if did == "" {
		return noSavedPQKey
	}
	return "this identity has no saved post-quantum key. Upgrade the Python package " +
		"(pip install -U vouch-protocol), then run `vouch init --did " + did + " --add-post-quantum-key`: " +
		"it keeps your key and adds the post-quantum one"
}

// noPQKeyFor says what to do about a missing post-quantum key, by where the
// signing key came from.
func noPQKeyFor(source, did string, fileNamesIdentity bool) string {
	switch source {
	case keyFromEnv:
		if !fileNamesIdentity {
			return "signing.hybrid needs a post-quantum key, and the key in " + keyEnv + " carries none. " +
				"Use the identity `vouch init` saved instead, or name its key file in " + keyEnv
		}
	case keyFromFile:
		if !fileNamesIdentity {
			return "signing.hybrid needs a post-quantum key, and this key file carries none. " +
				"Pass an identity file from ~/.vouch/keys made by `vouch init` instead"
		}
	}
	return upgradeAdvice(shownDID(did))
}

// ---------------------------------------------------------------------------
// Listening address
// ---------------------------------------------------------------------------

// isLoopbackHost reports whether host only accepts connections from this
// machine.
func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

// checkExposure refuses a listening address that other machines can reach
// unless callers have to present a token.
func checkExposure(host, token string) error {
	if isLoopbackHost(host) || token != "" {
		return nil
	}
	return fmt.Errorf(
		"refusing to listen on %q without %s: other machines could ask this sidecar to sign. "+
			"Set %s, or keep the default --host %s",
		host, tokenEnv, tokenEnv, defaultHost,
	)
}

// ---------------------------------------------------------------------------
// HTTP handler
// ---------------------------------------------------------------------------

type serverConfig struct {
	did       string
	sensitive bool

	// hybrid makes /sign return the post-quantum proof set: an eddsa-jcs-2022
	// proof and the ML-DSA proof on the same credential. On by default
	// (signing.hybrid, -hybrid).
	hybrid bool

	// postQuantum says where the ML-DSA key comes from: pqSaved with the
	// identity, pqPerRun (made for this process, as an ephemeral key does), or pqNone.
	postQuantum string

	// token, when set, must be presented as a bearer token on the signing
	// endpoints.
	token string

	// listen is the host:port this sidecar listens on, for the examples its
	// refusals show. Empty (tests only) means the default address.
	listen string

	// keySource is one of keyFromFile, keyFromEnv, keyFromKeystore,
	// keyEphemeral.
	keySource string

	// policy is the loaded policy file: its rules must allow this sidecar's
	// DID the action, target and resource (policyfile.go). The sidecar does
	// not start without one; nil here (tests only) signs any action.
	policy *policy.Policy

	// grant is what VOUCH_GRANT holds, when grantSet: the file with the grant
	// every credential is signed under (operatorgrant.go).
	grant    string
	grantSet bool

	// defaultValidSeconds is the validity a caller gets when it names none.
	// maxValidSeconds is the longest validity a caller may ask for.
	defaultValidSeconds int
	maxValidSeconds     int

	// loopbackOnly is true when the server listens on a loopback address.
	// Requests must then name a loopback host (or one of allowedHosts), which
	// stops a web page from reaching the sidecar through a hostname it points
	// at this machine.
	loopbackOnly bool

	// allowedHosts are the Host header names the sidecar answers to
	// (network.allowedHosts), lower case. When there are any, a request that
	// names another host is refused, on any listening address.
	allowedHosts map[string]bool

	// logger receives one JSON line per event. nil discards them.
	logger *slog.Logger

	// tracer, when set, receives one span per signing request.
	tracer *traceExporter

	// allowedOrigins are the browser origins that may call the sidecar
	// (network.allowedOrigins). A request with any other Origin header is
	// refused.
	allowedOrigins map[string]bool

	// consent, when set and not off, asks the person at the machine before
	// each signature (signing.consent).
	consent *consentPolicy

	// heartbeats, when set, sends the sidecar's own heartbeats
	// (heartbeat.client, heartbeat.go); each signature is counted there.
	heartbeats *sidecarBeats
}

// decodeSignBody reads a signing request by the Python sidecar's rules and in
// its order: nesting depth first (a scan of the raw body), then the parse,
// where the first problem met in document order decides (text that is not
// UTF-8 JSON, a number beyond plus or minus 2^53-1, a member name repeated in
// one object), then text that is not valid Unicode, then a body that is not
// an object. It returns the members by their exact names, or the text to
// refuse with.
func decodeSignBody(body []byte) (map[string]json.RawMessage, string) {
	switch pyjson.Check(body, pyjson.Options{MaxDepth: maxRequestDepth, SafeNumbers: true}) {
	case pyjson.None:
	case pyjson.TooDeep:
		return nil, tooDeepText
	case pyjson.NumberOutOfRange:
		return nil, numberLimitText
	case pyjson.Repeat:
		return nil, repeatText
	case pyjson.NotUnicode:
		return nil, notUnicodeText
	case pyjson.NotObject:
		return nil, notObjectText
	default:
		return nil, notJSONText
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(body, &top); err != nil || top == nil {
		return nil, notJSONText
	}
	return top, ""
}

// member returns a member that is present and not null, as Python's
// request.get(name) is not None.
func member(top map[string]json.RawMessage, name string) (json.RawMessage, bool) {
	raw, ok := top[name]
	if !ok || strings.TrimSpace(string(raw)) == "null" {
		return nil, false
	}
	return raw, true
}

// asciiLower lowers the ASCII letters of s and leaves every other character.
func asciiLower(s string) string {
	out := []byte(s)
	for i, c := range out {
		if c >= 'A' && c <= 'Z' {
			out[i] = c + 'a' - 'A'
		}
	}
	return string(out)
}

// wholeInt reads a JSON integer (not 60.0, "60" or true). Requests hold
// numbers within plus or minus 2^53-1, so it fits.
func wholeInt(raw json.RawMessage) (int, bool) {
	text := strings.TrimSpace(string(raw))
	digits := strings.TrimPrefix(text, "-")
	if digits == "" || strings.Trim(digits, "0123456789") != "" {
		return 0, false
	}
	value, err := strconv.Atoi(text)
	return value, err == nil
}

type handler struct {
	signer *signer.Signer
	cfg    serverConfig
	log    *slog.Logger
	// grantKeys is the policy's trust.keys, to check parent grants with.
	grantKeys map[string]signer.GuardKey

	// lastSigned is the time of the last successful signature, in Unix
	// nanoseconds. Zero until the first one.
	lastSigned atomic.Int64
}

// requestInfo collects what the handlers learn about one request, for the log
// line and the trace span written when it ends.
type requestInfo struct {
	action       string
	credentialID string
	validUntil   string
	proof        string
	refusal      string
}

type infoKey struct{}

func infoFrom(r *http.Request) *requestInfo {
	if info, ok := r.Context().Value(infoKey{}).(*requestInfo); ok {
		return info
	}
	return &requestInfo{}
}

// The policy file's signing defaults, used when a handler is built without a
// validity window (tests).
const (
	defaultValidity    = 5 * time.Minute
	defaultMaxValidity = time.Hour
)

func newHandler(s *signer.Signer, cfg serverConfig) http.Handler {
	if cfg.maxValidSeconds <= 0 {
		cfg.maxValidSeconds = int(defaultMaxValidity / time.Second)
	}
	if cfg.defaultValidSeconds <= 0 {
		cfg.defaultValidSeconds = int(defaultValidity / time.Second)
	}
	if cfg.defaultValidSeconds > cfg.maxValidSeconds {
		cfg.defaultValidSeconds = cfg.maxValidSeconds
	}
	if cfg.postQuantum == "" {
		cfg.postQuantum = pqPerRun
	}
	logger := cfg.logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	h := &handler{signer: s, cfg: cfg, log: logger, grantKeys: cfg.policy.PinnedKeys()}

	// Paths are matched exactly as sent, up to any query: no redirects, no
	// percent-decoding, no tidying of "//" or "/./".
	routes := h.routeTable()
	route := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if serve, ok := routes[requestPath(r)]; ok {
			serve(w, r)
			return
		}
		h.refuse(w, r, http.StatusNotFound, "not found")
	})
	return h.observe(h.checkTransport(h.guardHost(h.guardOrigin(route))))
}

// routeTable maps each path the sidecar serves to its handler. The OpenAPI
// document (go-sidecar/openapi.json, written by
// scripts/reference/gen_sidecar.py from this table) lists the same paths, and
// TestOpenAPIMatchesRouteTable fails when the two disagree.
func (h *handler) routeTable() map[string]http.HandlerFunc {
	return map[string]http.HandlerFunc{
		"/sign":                 func(w http.ResponseWriter, r *http.Request) { h.sign(w, r, h.cfg.hybrid) },
		"/sign/hybrid":          func(w http.ResponseWriter, r *http.Request) { h.sign(w, r, true) },
		"/sign/content":         h.signContent,
		"/health":               h.health,
		"/did":                  h.did,
		"/pubkey":               h.pubkey,
		"/.well-known/did.json": h.didDocument,
	}
}

// servedPaths are the paths in routeTable, the only ones a log line shows as
// written.
var servedPaths = func() map[string]bool {
	paths := map[string]bool{}
	for path := range (&handler{}).routeTable() {
		paths[path] = true
	}
	return paths
}()

// loggedPath is a request's path as the log shows it: as written when it is
// one of the paths the sidecar serves, else a short digest, because the caller
// chose it.
func loggedPath(path string) string {
	if servedPaths[path] {
		return path
	}
	return shown.Digest(path)
}

// requestPath is the request target as sent, cut at "?".
func requestPath(r *http.Request) string {
	target := r.RequestURI
	if target == "" {
		target = r.URL.RequestURI()
	}
	path, _, _ := strings.Cut(target, "?")
	return path
}

// checkTransport refuses requests the Python and TypeScript sidecars refuse
// before reading them, in the same order: no Host header, a repeated header
// that readers might each take a different copy of, a body sent without a
// Content-Length, a target that is not a path, and a body larger than the
// limit (refused at once, before any of it is read). Go's server answers some
// of these itself (HTTP/1.1 without Host, two Host headers, two different
// Content-Length values, a malformed Content-Length) with 400.
func (h *handler) checkTransport(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		early := func(status int, reason string) {
			// The body was not read, so the connection is closed after.
			w.Header().Set("Connection", "close")
			h.refuse(w, r, status, reason)
		}
		// Go's server answers HTTP/1.1 without a Host header itself, so an
		// empty Host here is an HTTP/1.0 request without one, or an HTTP/1.1
		// header with nothing in it, which the Host check below refuses.
		if r.Host == "" && !r.ProtoAtLeast(1, 1) {
			early(http.StatusBadRequest, "invalid request: the request has no Host header")
			return
		}
		for _, name := range []string{"Host", "Content-Type", "Content-Length", "Authorization"} {
			if len(r.Header.Values(name)) > 1 {
				early(http.StatusBadRequest, "invalid request: the request repeats the "+name+" header")
				return
			}
		}
		if len(r.TransferEncoding) > 0 || len(r.Header.Values("Transfer-Encoding")) > 0 {
			early(http.StatusBadRequest, "invalid request: send the body with a Content-Length header")
			return
		}
		if r.RequestURI != "" && !strings.HasPrefix(r.RequestURI, "/") {
			// An absolute-form target (http://host/sign) names its own host;
			// only paths are served here.
			early(http.StatusBadRequest, "the request target must be a path")
			return
		}
		// More than 16 digits is too large whatever the value, leading
		// zeros included, as in the Python and TypeScript sidecars.
		if r.ContentLength > maxBodyBytes || len(strings.Trim(r.Header.Get("Content-Length"), " \t")) > 16 {
			early(http.StatusRequestEntityTooLarge, "the request is too large")
			return
		}
		// The whole body is read first, for every request, as the Python and
		// TypeScript sidecars read it: a body shorter than its Content-Length
		// (the client stopped sending, or closed) is never signed.
		body := []byte{}
		if r.ContentLength > 0 {
			body = make([]byte, r.ContentLength)
			if _, err := io.ReadFull(r.Body, body); err != nil {
				early(http.StatusBadRequest, shortBodyText)
				return
			}
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		next.ServeHTTP(w, r)
	})
}

// refuse answers with an error and remembers why, for the log.
func (h *handler) refuse(w http.ResponseWriter, r *http.Request, status int, reason string) {
	infoFrom(r).refusal = reason
	// A fresh deadline, so the answer goes out even after the time for
	// reading the request ran out (a client that stopped sending its body).
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(timeouts.answer))
	if text := helpHeader(reason); text != "" {
		w.Header().Set(helpHeaderName, text)
	}
	if code, ok := help.CodeFor(reason, ""); ok {
		w.Header().Set(codeHeaderName, code)
	}
	http.Error(w, reason, status)
}

// contentTypeHow is what a request without the JSON Content-Type header is
// told after the reason: how to send it, with a curl line for the address
// this sidecar listens on and the signing path that was asked for. It is
// built only from this sidecar's own settings and its two fixed signing
// paths, never from text the caller sent, and a token is shown as the
// environment variable that holds it.
func (h *handler) contentTypeHow(asked string) string {
	addr := h.cfg.listen
	if addr == "" {
		addr = net.JoinHostPort(defaultHost, strconv.Itoa(defaultPort))
	}
	if host, port, err := net.SplitHostPort(addr); err == nil {
		// A sidecar listening on every address is reached on this machine
		// through the loopback one.
		switch host {
		case "", "0.0.0.0":
			addr = net.JoinHostPort("127.0.0.1", port)
		case "::":
			addr = net.JoinHostPort("::1", port)
		}
	}
	path := "/sign"
	if asked == "/sign/hybrid" {
		path = "/sign/hybrid"
	}
	auth := ""
	if h.cfg.token != "" {
		auth = "-H \"Authorization: Bearer $" + tokenEnv + "\" "
	}
	return "Send the header Content-Type: application/json with the JSON body. For example, " +
		"with your own action, target and resource in the intent:\n" +
		"  curl -H 'Content-Type: application/json' " + auth +
		"-d '{\"intent\": {\"action\": \"read\", \"target\": \"files\", \"resource\": \"reports/q3\"}}' " +
		"http://" + addr + path
}

// refuseWithHow is refuse, with lines after the reason that say how to send
// the request. The reason stays the body's first line, the log's refusal and
// what the Vouch-Help and Vouch-Code headers are found from.
func (h *handler) refuseWithHow(w http.ResponseWriter, r *http.Request, status int, reason, how string) {
	infoFrom(r).refusal = reason
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(timeouts.answer))
	if text := helpHeader(reason); text != "" {
		w.Header().Set(helpHeaderName, text)
	}
	if code, ok := help.CodeFor(reason, ""); ok {
		w.Header().Set(codeHeaderName, code)
	}
	http.Error(w, reason+"\n"+how, status)
}

// helpHeaderName is the response header that carries the help for a refusal.
const helpHeaderName = "Vouch-Help"

// codeHeaderName is the response header that carries the fixed code of a
// refusal that has one: the code of the body's own text, always a word of
// help.RefusalCodes and never built from what the caller sent.
const codeHeaderName = "Vouch-Code"

// helpHeaderMax is the longest help a header carries.
const helpHeaderMax = 300

// helpHeader is the help for a refusal, as a header value: fixed text from
// the help table, never built from what the caller sent. It is "" (no header)
// when the table has none for this text, or when the table's text is not
// plain printable ASCII of at most helpHeaderMax characters, so it cannot
// break a header line.
func helpHeader(reason string) string {
	text, ok := help.For(reason, "")
	if !ok || len(text) == 0 || len(text) > helpHeaderMax {
		return ""
	}
	for i := 0; i < len(text); i++ {
		if text[i] < 0x20 || text[i] > 0x7e {
			return ""
		}
	}
	return text
}

func (h *handler) guardHost(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if why := h.hostRefusal(r.Host); why != "" {
			h.refuse(w, r, http.StatusForbidden, why)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// hostRefusal is why the sidecar does not answer a request with this Host
// header, or "" when it does. The same rule as the vitals service's: a header (or
// its host name) in network.allowedHosts is answered; otherwise a sidecar on a
// loopback address answers only loopback names, and one elsewhere answers any
// name unless network.allowedHosts lists some.
func (h *handler) hostRefusal(header string) string {
	if !h.cfg.loopbackOnly && len(h.cfg.allowedHosts) == 0 {
		return ""
	}
	if h.cfg.allowedHosts[strings.ToLower(header)] {
		return ""
	}
	host, ok := hostName(header)
	if ok && h.cfg.allowedHosts[strings.ToLower(strings.Trim(host, "[]"))] {
		return ""
	}
	if h.cfg.loopbackOnly {
		if ok && isLoopbackHost(host) {
			return ""
		}
		return "this sidecar only answers local requests"
	}
	return "this sidecar does not answer for that host name (network.allowedHosts)"
}

// hostName is the host a Host header names, or false when the header is
// malformed. A port, when there is one, must be exactly ":" and 1 to 5 digits
// up to 65535. A zone id ([::1%25lo]) is refused: it names an interface, which
// a local request has no reason to send. The Python sidecar reads it the same
// way.
func hostName(header string) (string, bool) {
	host, rest := header, ""
	if strings.HasPrefix(host, "[") { // [::1]:8877
		inner, after, closed := strings.Cut(host[1:], "]")
		if !closed {
			return "", false
		}
		host, rest = inner, after
	} else if strings.Count(host, ":") == 1 { // name:port
		name, port, _ := strings.Cut(host, ":")
		host, rest = name, ":"+port
	}
	if rest != "" {
		port := rest[1:]
		if rest[0] != ':' || port == "" || len(port) > 5 || strings.Trim(port, "0123456789") != "" {
			return "", false
		}
		if number, _ := strconv.Atoi(port); number > 65535 {
			return "", false
		}
	}
	if strings.Contains(host, "%") {
		return "", false
	}
	return host, true
}

func (h *handler) authorized(r *http.Request) bool {
	if h.cfg.token == "" {
		return true
	}
	const prefix = "Bearer "
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(header, prefix) {
		return false
	}
	// Compare digests so the check takes the same time whatever was sent.
	got := sha256.Sum256([]byte(strings.TrimPrefix(header, prefix)))
	want := sha256.Sum256([]byte(h.cfg.token))
	return subtle.ConstantTimeCompare(got[:], want[:]) == 1
}

// sign handles /sign and /sign/hybrid. postQuantum selects the proof set for
// the credential form.
func (h *handler) sign(w http.ResponseWriter, r *http.Request, postQuantum bool) {
	if r.Method != http.MethodPost {
		h.refuse(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if !h.authorized(r) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		h.refuse(w, r, http.StatusUnauthorized, "a valid bearer token is required")
		return
	}
	// Only the media type counts, as in the Python and TypeScript sidecars;
	// parameters after it are ignored.
	// Spaces and tabs around it are trimmed, never other white space, and
	// only ASCII letters change case (no other character lowers to one of
	// "application/json" in Python, while Go lowers U+0130 to "i").
	mediaType, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";")
	if asciiLower(strings.Trim(mediaType, " \t")) != "application/json" {
		// The refusal stays: it keeps a web page's form posts out. The body
		// says how to send the header, after the reason's own first line.
		h.refuseWithHow(w, r, http.StatusUnsupportedMediaType, "Content-Type must be application/json", h.contentTypeHow(r.URL.Path))
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	body, err := io.ReadAll(r.Body)
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		h.refuse(w, r, http.StatusRequestEntityTooLarge, "the request is too large")
		return
	}
	if err != nil {
		// The client stopped sending or closed before the whole body came.
		w.Header().Set("Connection", "close")
		h.refuse(w, r, http.StatusBadRequest, shortBodyText)
		return
	}
	// The same request rules as the Python and TypeScript sidecars, so all
	// three read a body the same way and sign exactly what was sent.
	top, problem := decodeSignBody(body)
	if problem != "" {
		h.refuse(w, r, http.StatusBadRequest, problem)
		return
	}

	// The payload form is not served: the contract (and the Python and
	// TypeScript sidecars) is that this sidecar signs an intent, whether or
	// not an intent is also present. A null payload counts as absent.
	if _, hasPayload := member(top, "payload"); hasPayload {
		h.refuse(w, r, http.StatusBadRequest, payloadFormRefusal)
		return
	}
	if problem := unknownMembers(top); problem != "" {
		h.refuse(w, r, http.StatusBadRequest, problem)
		return
	}
	intent, _ := member(top, "intent")
	h.signCredential(w, r, top, intent, postQuantum)
}

// grantsNotAllowed refuses an intent that names a delegatee when the policy
// does not set signing.allowGrants.
const grantsNotAllowed = "this intent names a delegatee, so it is a grant of authority; " +
	"the policy does not let this sidecar issue grants (set signing.allowGrants to allow it)"

// signFields are the members a /sign request may carry. Anything else is
// refused, so a field the sidecar would not act on (a grant under another
// name, a hand-built chain) is never dropped without a word.
var signFields = map[string]bool{
	"intent":           true,
	"validSeconds":     true,
	"reputationScore":  true,
	"credentialStatus": true,
	"parentCredential": true,
}

// chainNotAccepted refuses hand-built delegation links: the sidecar builds
// them from the grant, after checking the intent against it.
const chainNotAccepted = "delegationChain is not accepted: send the grant or grant chain as parentCredential, " +
	"and the sidecar builds the links after checking the intent against the grant"

// unknownMembers returns the refusal for members a /sign request may not
// carry, or "".
func unknownMembers(top map[string]json.RawMessage) string {
	if _, has := top["delegationChain"]; has {
		return chainNotAccepted
	}
	var unknown []string
	for name := range top {
		if !signFields[name] {
			unknown = append(unknown, strconv.Quote(name))
		}
	}
	if len(unknown) == 0 {
		return ""
	}
	sort.Strings(unknown)
	return "unknown field in the request: " + strings.Join(unknown, ", ") +
		"; a sign request carries intent, and optionally validSeconds, reputationScore, " +
		"credentialStatus and parentCredential"
}

// parentOf reads the grant a request signs under, from parentCredential: a
// grant object, or a grant chain (a list of grant objects, root first). null
// counts as absent.
func parentOf(top map[string]json.RawMessage) (parent any, has bool, problem string) {
	raw, _ := member(top, "parentCredential")
	if raw == nil {
		return nil, false, ""
	}
	const shape = "parentCredential must be a grant (an object) or a grant chain (a list of grants, root first)"
	if json.Unmarshal(raw, &parent) != nil {
		return nil, false, shape
	}
	switch p := parent.(type) {
	case map[string]any:
		return p, true, ""
	case []any:
		if len(p) == 0 {
			return nil, false, "the grant chain in parentCredential is empty"
		}
		for _, grant := range p {
			if _, ok := grant.(map[string]any); !ok {
				return nil, false, shape
			}
		}
		return p, true, ""
	}
	return nil, false, shape
}

// payloadFormRefusal is the Python sidecar's text for a request that carries
// a payload.
const payloadFormRefusal = "this sidecar signs an intent; the payload form is not served here"

// signCredential issues a Verifiable Credential for the requested intent. The
// members are checked in the Python sidecar's order, with its texts.
func (h *handler) signCredential(w http.ResponseWriter, r *http.Request, top map[string]json.RawMessage, rawIntent json.RawMessage, postQuantum bool) {
	info := infoFrom(r)
	var intent map[string]any
	if rawIntent == nil || json.Unmarshal(rawIntent, &intent) != nil || intent == nil {
		h.refuse(w, r, http.StatusBadRequest, "the request needs an intent with action, target and resource")
		return
	}
	if h.cfg.sensitive {
		h.refuse(w, r, http.StatusBadRequest, "sensitive mode signs the payload form only")
		return
	}
	if postQuantum && h.cfg.postQuantum == pqNone {
		if h.cfg.keySource == keyFromCloud {
			h.refuse(w, r, http.StatusConflict, noPQWithCloudKey)
		} else {
			h.refuse(w, r, http.StatusConflict, upgradeAdvice(h.cfg.did))
		}
		return
	}
	for _, field := range []string{"action", "target", "resource"} {
		if v, ok := intent[field].(string); !ok || v == "" {
			h.refuse(w, r, http.StatusBadRequest, fmt.Sprintf("intent.%s is required and must be a string", field))
			return
		}
	}
	// A grant may name its agent by the line of "vouch whoami --keys". It is
	// read here, so the revoked list, the consent question and the grant all
	// have the agent's DID.
	if to, ok := intent["delegatee"].(string); ok && strings.Contains(to, "=") {
		if _, both := intent["delegateeKeys"]; both {
			h.refuse(w, r, http.StatusBadRequest, "delegatee is an agent's line, which holds its keys already: leave delegateeKeys out")
			return
		}
		if err := signer.NameDelegatee(intent, to); err != nil {
			h.refuse(w, r, http.StatusBadRequest, "delegatee: "+err.Error())
			return
		}
	}
	// The whole action: a refused line digests all of it, as the guards do.
	info.action = intent["action"].(string)
	parent, hasParent, parentProblem := parentOf(top)
	if h.cfg.grantSet {
		if hasParent || parentProblem != "" {
			h.refuse(w, r, http.StatusForbidden, grantNotTaken)
			return
		}
		var err error
		if parent, err = operatorGrant(h.cfg.grant, h.cfg.did); err != nil {
			h.refuse(w, r, http.StatusForbidden, err.Error())
			return
		}
		hasParent = true
	}
	action, target, resource := intent["action"].(string), intent["target"].(string), intent["resource"].(string)
	if why := revokedRefusal(h.cfg.policy, h.cfg.did, parent, intent["delegatee"]); why != "" {
		h.refuse(w, r, http.StatusForbidden, why)
		return
	}
	// The except lists of every DID in the grant hold for what is signed
	// under it, as they do at the guard that checks it.
	var chain []string
	if hasParent && h.cfg.policy != nil && h.cfg.policy.Rules.HasExcepts() {
		chain = grantChainDIDs(parent)
	}
	if why := policyRefusal(h.cfg.policy, h.cfg.did, action, target, resource, hasParent, chain...); why != "" {
		h.refuse(w, r, http.StatusForbidden, why)
		return
	}
	// An intent that names a delegatee is a grant: it hands this agent's
	// authority to someone else. The sidecar issues one only when the policy
	// says so (signing.allowGrants), and then the consent question says so.
	_, isGrant := intent["delegatee"]
	if isGrant && (h.cfg.policy == nil || !h.cfg.policy.Signing.AllowGrants) {
		h.refuse(w, r, http.StatusForbidden, grantsNotAllowed)
		return
	}
	if isGrant {
		if why := handOnRefusal(h.cfg.policy, h.cfg.did, action, target, resource, hasParent, chain...); why != "" {
			h.refuse(w, r, http.StatusForbidden, why)
			return
		}
	}

	// validSeconds left out means the default; when it is there it must be a
	// whole number above zero: 0, a negative number, null, a fraction, text or
	// true are refused, never read as "the default"
	// (signer.ErrInvalidValidSeconds).
	requested := 0
	if raw, ok := top["validSeconds"]; ok {
		seconds, whole := wholeInt(raw)
		if !whole || seconds <= 0 {
			h.refuse(w, r, http.StatusBadRequest, signer.ErrInvalidValidSeconds.Error())
			return
		}
		requested = seconds
	}
	validSeconds, ok := h.validity(w, r, requested)
	if !ok {
		return
	}
	// A sidecar whose policy limits how long a grant may last
	// (credential.maxGrantLifetime) makes none longer: the default is cut to
	// the limit, and a longer one asked for is refused.
	if isGrant && h.cfg.policy != nil && h.cfg.policy.MaxGrantLifetime > 0 && requested == 0 && int64(validSeconds) > h.cfg.policy.MaxGrantLifetime {
		validSeconds = int(h.cfg.policy.MaxGrantLifetime)
	}
	if isGrant && h.cfg.policy != nil && h.cfg.policy.MaxGrantLifetime > 0 && int64(validSeconds) > h.cfg.policy.MaxGrantLifetime {
		h.refuse(w, r, http.StatusBadRequest, fmt.Sprintf("a grant may last at most %d seconds on this sidecar (credential.maxGrantLifetime in its policy)", h.cfg.policy.MaxGrantLifetime))
		return
	}

	opts := signer.SignOptions{Intent: intent, ValidSeconds: validSeconds}
	if raw, ok := member(top, "reputationScore"); ok {
		score, whole := wholeInt(raw)
		if !whole {
			h.refuse(w, r, http.StatusBadRequest, "reputationScore must be a whole number")
			return
		}
		opts.ReputationScore = &score
	}
	if parentProblem != "" {
		h.refuse(w, r, http.StatusBadRequest, parentProblem)
		return
	}
	if hasParent {
		// The same check the SDK runs when it signs under a grant: the last
		// grant names this agent, the chain holds together, the intent stays
		// inside it, and every grant's signature verifies (with the keys the
		// policy pins, for an issuer that is not a did:key). A refusal carries
		// the SDK's reason.
		opts.GrantKeys = signer.GrantKeys{Keys: h.grantKeys}
		opts.OnUncheckedGrant = func(unchecked signer.UncheckedGrant) {
			h.log.Warn("a grant was signed under without checking it: the key of its issuer is not in the policy (trust.keys)",
				"issuer", shown.DID(unchecked.DID), "not_checked", unchecked.What, "grant", unchecked.GrantDigest)
		}
		if _, err := signer.DelegationLinksWith(parent, intent, h.cfg.did, opts.GrantKeys); err != nil {
			h.refuse(w, r, http.StatusForbidden, err.Error()+h.whichGrant())
			return
		}
		if why := grantRefusal(h.cfg.policy, h.cfg.did, parent, opts.GrantKeys, action, target, resource, isGrant); why != "" {
			h.refuse(w, r, http.StatusForbidden, why+h.whichGrant())
			return
		}
		switch p := parent.(type) {
		case map[string]any:
			opts.ParentCredential = p
		case []any:
			for _, grant := range p {
				opts.ParentChain = append(opts.ParentChain, grant.(map[string]any))
			}
		}
	}
	if raw, ok := member(top, "credentialStatus"); ok {
		if json.Unmarshal(raw, &opts.CredentialStatus) != nil || opts.CredentialStatus == nil {
			h.refuse(w, r, http.StatusBadRequest, "credentialStatus must be an object")
			return
		}
	}

	question, kind := intentQuestion(intent), consentForCredential
	if isGrant {
		question, kind = grantQuestion(intent, validSeconds), consentForGrant
	}
	if h.cfg.consent.on() {
		// Nobody is asked about a request the signer would refuse.
		if err := h.signer.CheckSignOptions(opts); err != nil {
			status := http.StatusBadRequest
			if hasParent {
				status = http.StatusForbidden
			}
			h.refuse(w, r, status, err.Error())
			return
		}
	}
	approved, signed := h.cfg.consent.approve(r.Context(), kind, r.Header.Get("Origin"), question)
	if !approved {
		h.refuse(w, r, http.StatusForbidden, "signature request denied by user")
		return
	}

	var cred map[string]any
	var err error
	if postQuantum {
		cred, err = h.signer.SignPostQuantum(opts)
	} else {
		// signing.hybrid false (or -hybrid=false): the Ed25519 proof alone.
		opts.PostQuantum = signer.Bool(false)
		cred, err = h.signer.Sign(opts)
	}
	if err != nil && hasParent && h.signer.HoldsPrivateKey() {
		// Signing under the grant can still refuse it (an expired grant, or
		// one with no validity window).
		h.refuse(w, r, http.StatusForbidden, err.Error()+h.whichGrant())
		return
	}
	if err != nil {
		if !h.signer.HoldsPrivateKey() {
			// The cloud service's error is in the log already; the caller
			// gets the same fixed text the Python sidecar sends.
			h.refuse(w, r, http.StatusInternalServerError, cloudDidNotSign)
			return
		}
		h.refuse(w, r, http.StatusInternalServerError, fmt.Sprintf("signing failed: %v", err))
		return
	}
	var answer any = cred
	if isGrant && h.cfg.grantSet {
		if answer, err = chainFor(parent, cred); err != nil {
			h.refuse(w, r, http.StatusForbidden, err.Error())
			return
		}
	}
	signed()
	info.credentialID, _ = cred["id"].(string)
	info.validUntil, _ = cred["validUntil"].(string)
	// The proofs the credential carries, named as the SDKs name them.
	info.proof = strings.Join(signer.ProofSuites(cred), "+")
	h.signedNow()
	writeJSON(w, answer)
}

// whichGrant says, in a refusal, that the grant is the operator's: the caller
// did not send one.
func (h *handler) whichGrant() string {
	if !h.cfg.grantSet {
		return ""
	}
	return " (the grant " + grantEnv + " names)"
}

// validity settles how long the credential lasts. The caller chooses; zero
// means "use the default". A negative value, or one past the maximum, gets a
// 400 and ok is false.
func (h *handler) validity(w http.ResponseWriter, r *http.Request, requested int) (seconds int, ok bool) {
	if requested == 0 {
		return h.cfg.defaultValidSeconds, true
	}
	if requested < 0 || requested > h.cfg.maxValidSeconds {
		h.refuse(w, r, http.StatusBadRequest, fmt.Sprintf(
			"validity must be between 1 and %d seconds; leave it out for the default of %d",
			h.cfg.maxValidSeconds, h.cfg.defaultValidSeconds,
		))
		return 0, false
	}
	return requested, true
}

func (h *handler) health(w http.ResponseWriter, r *http.Request) {
	var lastSignedAt any
	if at := h.lastSigned.Load(); at != 0 {
		lastSignedAt = time.Unix(0, at).UTC().Format(time.RFC3339)
	}
	writeJSON(w, map[string]any{
		"status":                 "operational",
		"ready":                  true,
		"mode":                   modeLabel(h.cfg.sensitive),
		"did":                    h.cfg.did,
		"key":                    h.cfg.keySource,
		"hybrid":                 h.cfg.hybrid,
		"postQuantumKey":         h.cfg.postQuantum,
		"defaultValiditySeconds": h.cfg.defaultValidSeconds,
		"maxValiditySeconds":     h.cfg.maxValidSeconds,
		"lastSignedAt":           lastSignedAt,
		"heartbeat":              h.cfg.heartbeats.health(),
	})
}

func (h *handler) did(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]any{
		"did":                h.cfg.did,
		"verificationMethod": h.signer.VerificationMethodID(),
	})
}

// pubkey returns the Ed25519 public key and, under "mldsa" and "slhdsa128",
// the public keys that check the other proofs of a post-quantum credential.
func (h *handler) pubkey(w http.ResponseWriter, r *http.Request) {
	multikey, err := h.signer.PublicKeyMultikey()
	if err != nil {
		h.refuse(w, r, http.StatusInternalServerError, "public key unavailable")
		return
	}
	out := map[string]any{
		"verificationMethod": h.signer.VerificationMethodID(),
		"publicKeyMultibase": multikey,
	}
	if h.cfg.postQuantum == pqNone {
		writeJSON(w, out)
		return
	}
	if pq, err := h.signer.PublicKeyMLDSAMultikey(); err == nil {
		out["mldsa"] = map[string]string{
			"verificationMethod": h.signer.MLDSAVerificationMethodID(),
			"publicKeyMultibase": pq,
		}
	}
	if slh, err := h.signer.PublicKeySLHDSA128Multikey(); err == nil {
		out["slhdsa128"] = map[string]string{
			"verificationMethod": h.signer.SLHDSA128VerificationMethodID(),
			"publicKeyMultibase": slh,
		}
	}
	writeJSON(w, out)
}

// didDocument serves the DID document for the signing key, with every key this
// sidecar can sign with as a Multikey. Publish the same document at the DID's
// own address so verifiers can resolve it.
func (h *handler) didDocument(w http.ResponseWriter, r *http.Request) {
	multikey, err := h.signer.PublicKeyMultikey()
	if err != nil {
		h.refuse(w, r, http.StatusInternalServerError, "public key unavailable")
		return
	}
	method := h.signer.VerificationMethodID()
	methods := []map[string]string{{
		"id":                 method,
		"type":               "Multikey",
		"controller":         h.cfg.did,
		"publicKeyMultibase": multikey,
	}}
	assertion := []string{method}
	add := func(id, publicKey string, err error) {
		if err == nil {
			methods = append(methods, map[string]string{
				"id":                 id,
				"type":               "Multikey",
				"controller":         h.cfg.did,
				"publicKeyMultibase": publicKey,
			})
			assertion = append(assertion, id)
		}
	}
	// /sign/hybrid signs with these whatever signing.hybrid says, so they are
	// listed whenever this sidecar can sign post-quantum.
	if h.cfg.postQuantum != pqNone {
		pq, err := h.signer.PublicKeyMLDSAMultikey()
		add(h.signer.MLDSAVerificationMethodID(), pq, err)
		slh, err := h.signer.PublicKeySLHDSA128Multikey()
		add(h.signer.SLHDSA128VerificationMethodID(), slh, err)
	}
	writeJSON(w, map[string]any{
		"@context": []string{
			"https://www.w3.org/ns/did/v1",
			"https://w3id.org/security/multikey/v1",
		},
		"id":                 h.cfg.did,
		"verificationMethod": methods,
		"assertionMethod":    assertion,
		"authentication":     []string{method},
	})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

// ---------------------------------------------------------------------------
// Logging and tracing
// ---------------------------------------------------------------------------

// statusRecorder remembers the status code a handler wrote.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

// Unwrap lets http.ResponseController reach the connection.
func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// observe writes the log line for each request and, for signing requests, the
// trace span. Logs carry the action and credential ID, never the key, the
// token, or the request body.
func (h *handler) observe(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		info := &requestInfo{}
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r.WithContext(context.WithValue(r.Context(), infoKey{}, info)))
		end := time.Now()

		path := requestPath(r)
		h.log.Debug("request",
			"method", shownMethod(r.Method), "path", loggedPath(path), "status", rec.status,
			"duration_ms", end.Sub(start).Milliseconds(),
		)
		if path != "/sign" && path != "/sign/hybrid" {
			return
		}
		if rec.status == http.StatusOK {
			h.log.Info("signed",
				"did", h.cfg.did, "action", clip(info.action), "credential_id", info.credentialID,
				"valid_until", info.validUntil, "proof", info.proof,
			)
		} else {
			// The caller chose the action, and a reason can repeat its words:
			// the action is a digest and the reason is in fixed words.
			h.log.Warn("refused", "status", rec.status, "reason", refusalWords(info.refusal), "action", shown.Digest(info.action))
		}
		h.trace(r, rec.status, start, end, info)
	})
}

// trace records the span for one signing request. A caller that sends a W3C
// traceparent header gets the span added to its own trace.
func (h *handler) trace(r *http.Request, status int, start, end time.Time, info *requestInfo) {
	if h.cfg.tracer == nil {
		return
	}
	traceID, parentSpanID, ok := parseTraceparent(r.Header.Get("traceparent"))
	if !ok {
		traceID, parentSpanID = newID(16), ""
	}
	spanID := newID(8)
	if traceID == "" || spanID == "" {
		return
	}
	// The vouch.* names are the ones the Python and TypeScript SDKs use
	// (docs/observability/opentelemetry.md).
	decision := "refuse"
	if status == http.StatusOK {
		decision = "allow"
	}
	attrs := []spanAttr{
		strAttr("http.request.method", shownMethod(r.Method)),
		strAttr("url.path", requestPath(r)),
		intAttr("http.response.status_code", int64(status)),
		strAttr("vouch.operation", "sign"),
		strAttr("vouch.decision", decision),
		strAttr("vouch.did", shown.SpanText(h.cfg.did, "<did>")),
	}
	if info.action != "" {
		// A refused request's action is the caller's own text.
		action := shown.ActionStandIn
		if status == http.StatusOK {
			action = shown.SpanText(info.action, shown.ActionStandIn)
		}
		attrs = append(attrs, strAttr("vouch.intent.action", action))
	}
	if status != http.StatusOK {
		attrs = append(attrs, strAttr("vouch.refusal.reason", refusalWords(info.refusal)))
	}
	if status >= http.StatusInternalServerError {
		// A signing that failed in the server: its type is the status code.
		attrs = append(attrs, strAttr("error.type", strconv.Itoa(status)))
	}
	if info.credentialID != "" {
		attrs = append(attrs, strAttr("vouch.credential.id", shown.SpanText(info.credentialID, "<credential>")))
	}
	if info.proof != "" {
		attrs = append(attrs, strAttr("vouch.proof", info.proof))
	}
	h.cfg.tracer.record(span{
		traceID:      traceID,
		spanID:       spanID,
		parentSpanID: parentSpanID,
		name:         shownMethod(r.Method) + " " + requestPath(r),
		start:        start,
		end:          end,
		attrs:        attrs,
		failed:       status >= http.StatusInternalServerError,
	})
}

// shownMethod is the HTTP method as logs and spans show it: one of the
// standard methods as written, else "_OTHER", the OpenTelemetry name for a
// method it does not know. The method is the caller's own text.
func shownMethod(method string) string {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodDelete,
		http.MethodConnect, http.MethodOptions, http.MethodTrace, http.MethodPatch:
		return method
	}
	return "_OTHER"
}

// clip bounds caller-supplied text before it is logged.
func clip(s string) string {
	if len(s) <= maxLoggedText {
		return s
	}
	return strings.ToValidUTF8(s[:maxLoggedText], "")
}
