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
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/pyjson"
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

// Where the ML-DSA-44 key comes from. Reported on /health.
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
// cloud key service, which holds no post-quantum key. The Python sidecar sends
// the same text.
const noPQWithCloudKey = "this sidecar signs with a cloud key, which has no post-quantum key. " +
	"Use /sign, or start the sidecar on a saved identity with --hybrid for post-quantum proofs"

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
		return "--hybrid needs a post-quantum key, and " + seedEnv + " carries none. " +
			"Use the identity `vouch init` saved instead, or pass its file with --key"
	case keyFromFile:
		if !fileNamesIdentity {
			return "--hybrid needs a post-quantum key, and this key file carries none. " +
				"Pass an identity file from ~/.vouch/keys made by `vouch init` instead"
		}
	}
	return upgradeAdvice(did)
}

// ---------------------------------------------------------------------------
// Listening address, allow-list, validity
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

// loadAllowlist reads the action names from an allow-list file such as the
// vouch-allowlist.json that `vouch onboard` writes, as the Python sidecar
// reads it: depth first, no NaN or Infinity, no whole number longer than 4300
// digits, then members by their exact names. Entries that are not objects and
// names that are not text are passed over. If the file names an issuer it
// must be the DID this sidecar signs as.
func loadAllowlist(path, did string) (map[string]bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read the allow-list: %w", plainError(err))
	}
	// json.load keeps the last copy of a repeated member.
	switch pyjson.Check(raw, pyjson.Options{MaxDepth: maxJSONDepth, AllowRepeats: true, ShapeBeforeUnicode: true}) {
	case pyjson.None, pyjson.NotUnicode:
	case pyjson.TooDeep:
		return nil, fmt.Errorf("%s cannot be used: %s", path, tooDeepFileText)
	case pyjson.NumberTooLong:
		return nil, fmt.Errorf("%s cannot be used: %s", path, numberTooLongText)
	case pyjson.NotObject:
		return nil, fmt.Errorf("%s is not an allow-list", path)
	default:
		return nil, fmt.Errorf("%s is not valid JSON", path)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil || doc == nil {
		return nil, fmt.Errorf("%s is not an allow-list", path)
	}
	// An issuer that is there must be text; null is not a DID either.
	if issuer, ok := doc["issuer"]; ok && !strings.HasPrefix(strings.TrimSpace(string(issuer)), `"`) {
		return nil, fmt.Errorf("%s cannot be used: its issuer is not a DID", path)
	}
	if issuer, ok := doc["issuer"]; ok && pyTruthy(issuer) {
		text, isText := stringField(doc, "issuer")
		if !isText || pyjson.HasLoneSurrogate(issuer) || text != did {
			if !isText {
				text = strings.TrimSpace(string(issuer))
			}
			return nil, fmt.Errorf("%s is for %s, but this sidecar signs as %s", path, text, did)
		}
	}
	var entries []json.RawMessage
	_ = json.Unmarshal(doc["actions"], &entries) // anything but a list names nothing
	allowed := make(map[string]bool, len(entries))
	named := 0
	for _, entry := range entries {
		var action map[string]json.RawMessage
		if json.Unmarshal(entry, &action) != nil || action == nil {
			continue
		}
		name, ok := stringField(action, "name")
		if !ok || name == "" {
			continue
		}
		named++
		// A name with a lone surrogate counts as a name, as in Python, but
		// can never match a request (those are refused for it). Go would
		// read it as U+FFFD, so it is not added.
		if !pyjson.HasLoneSurrogate(action["name"]) {
			allowed[name] = true
		}
	}
	if named == 0 {
		return nil, fmt.Errorf("%s names no actions", path)
	}
	return allowed, nil
}

// validityWindow turns the two validity settings into whole seconds. The
// default is what a caller gets when it does not ask for a duration; the
// maximum is the longest it may ask for.
func validityWindow(defaultValidity, maxValidity time.Duration) (defaultSeconds, maxSeconds int, err error) {
	if defaultValidity < time.Second {
		return 0, 0, errors.New("--default-validity must be at least one second, for example 5m")
	}
	if maxValidity < defaultValidity {
		return 0, 0, fmt.Errorf(
			"--default-validity (%s) is longer than --max-validity (%s): raise the maximum or lower the default",
			defaultValidity, maxValidity,
		)
	}
	return int(defaultValidity / time.Second), int(maxValidity / time.Second), nil
}

// ---------------------------------------------------------------------------
// HTTP handler
// ---------------------------------------------------------------------------

type serverConfig struct {
	did       string
	sensitive bool

	// hybrid makes /sign return the post-quantum proof set: an eddsa-jcs-2022
	// proof and an mldsa44-jcs-2024 proof on the same credential.
	hybrid bool

	// postQuantum says where the ML-DSA-44 key comes from: pqSaved with the
	// identity, pqPerRun (made for this process, as --dev does), or pqNone.
	postQuantum string

	// token, when set, must be presented as a bearer token on the signing
	// endpoints.
	token string

	// keySource is one of keyFromFile, keyFromEnv, keyFromKeystore,
	// keyEphemeral.
	keySource string

	// allowedActions, when non-nil, is the set of intent actions this sidecar
	// signs. nil signs any action.
	allowedActions map[string]bool

	// defaultValidSeconds is the validity a caller gets when it names none.
	// maxValidSeconds is the longest validity a caller may ask for.
	defaultValidSeconds int
	maxValidSeconds     int

	// loopbackOnly is true when the server listens on a loopback address.
	// Requests must then name a loopback host, which stops a web page from
	// reaching the sidecar through a hostname it points at this machine.
	loopbackOnly bool

	// logger receives one JSON line per event. nil discards them.
	logger *slog.Logger

	// tracer, when set, receives one span per signing request.
	tracer *traceExporter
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

// pyTruthy reports whether a JSON value is true in Python: not null, false,
// zero, "", [] or {}.
func pyTruthy(raw json.RawMessage) bool {
	text := strings.Trim(string(raw), " \t\r\n")
	if text == "" {
		return false
	}
	switch text[0] {
	case 'n', 'f':
		return false
	case 't':
		return true
	case '"':
		return text != `""`
	case '[', '{':
		return strings.Trim(text[1:len(text)-1], " \t\r\n") != ""
	}
	if strings.ContainsAny(text, ".eE") {
		value, _ := strconv.ParseFloat(text, 64)
		return value != 0 // 1e-400 reads as 0.0 in Python too
	}
	return strings.Trim(text, "-0") != ""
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
	h := &handler{signer: s, cfg: cfg, log: logger}

	// Paths are matched exactly as sent, up to any query: no redirects, no
	// percent-decoding, no tidying of "//" or "/./".
	routes := map[string]http.HandlerFunc{
		"/sign":                 func(w http.ResponseWriter, r *http.Request) { h.sign(w, r, cfg.hybrid) },
		"/sign/hybrid":          func(w http.ResponseWriter, r *http.Request) { h.sign(w, r, true) },
		"/health":               h.health,
		"/did":                  h.did,
		"/pubkey":               h.pubkey,
		"/.well-known/did.json": h.didDocument,
	}
	route := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if serve, ok := routes[requestPath(r)]; ok {
			serve(w, r)
			return
		}
		h.refuse(w, r, http.StatusNotFound, "not found")
	})
	return h.observe(h.checkTransport(h.guardHost(route)))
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
	http.Error(w, reason, status)
}

func (h *handler) guardHost(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h.cfg.loopbackOnly {
			host, ok := hostName(r.Host)
			if !ok || !isLoopbackHost(host) {
				h.refuse(w, r, http.StatusForbidden, "this sidecar only answers local requests")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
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
		h.refuse(w, r, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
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

	intent, hasIntent := member(top, "intent")
	payload, hasPayload := member(top, "payload")
	switch {
	case hasIntent && hasPayload:
		h.refuse(w, r, http.StatusBadRequest, "send either intent or payload, not both")
	case hasPayload && requestPath(r) != "/sign":
		h.refuse(w, r, http.StatusBadRequest, "this endpoint signs an intent")
	case hasPayload:
		h.signToken(w, r, top, payload)
	default:
		h.signCredential(w, r, top, intent, postQuantum)
	}
}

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
	info.action = clip(intent["action"].(string))
	if !h.actionAllowed(intent["action"]) {
		h.refuse(w, r, http.StatusForbidden, "this sidecar does not sign that action")
		return
	}

	// validSeconds, or valid_seconds when that is false in Python's sense
	// (missing, null, 0, 0.0, false, "", [] or {}); neither means the default.
	requested := 0
	for _, name := range []string{"validSeconds", "valid_seconds"} {
		raw, ok := top[name]
		if !ok || !pyTruthy(raw) {
			continue
		}
		seconds, whole := wholeInt(raw)
		if !whole {
			h.refuse(w, r, http.StatusBadRequest, "validSeconds must be a whole number of seconds")
			return
		}
		requested = seconds
		break
	}
	validSeconds, ok := h.validity(w, r, requested)
	if !ok {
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
	if raw, ok := top["delegationChain"]; ok && pyTruthy(raw) {
		var links []json.RawMessage
		if json.Unmarshal(raw, &links) != nil {
			h.refuse(w, r, http.StatusBadRequest, "delegationChain must be a list of objects")
			return
		}
		for _, rawLink := range links {
			var link map[string]any
			if json.Unmarshal(rawLink, &link) != nil || link == nil {
				h.refuse(w, r, http.StatusBadRequest, "delegationChain must be a list of objects")
				return
			}
			opts.DelegationChain = append(opts.DelegationChain, link)
		}
	}
	if raw, ok := member(top, "credentialStatus"); ok {
		if json.Unmarshal(raw, &opts.CredentialStatus) != nil || opts.CredentialStatus == nil {
			h.refuse(w, r, http.StatusBadRequest, "credentialStatus must be an object")
			return
		}
	}

	var cred map[string]any
	var err error
	if postQuantum {
		info.proof = "eddsa-jcs-2022+mldsa44-jcs-2024"
		cred, err = h.signer.SignHybrid(opts)
	} else {
		info.proof = "eddsa-jcs-2022"
		cred, err = h.signer.Sign(opts)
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
	info.credentialID, _ = cred["id"].(string)
	info.validUntil, _ = cred["validUntil"].(string)
	h.lastSigned.Store(time.Now().UnixNano())
	writeJSON(w, cred)
}

// signToken issues the composite JWS token, wrapped in the JWE vault when
// sensitive mode is on. Its members (sensitive, recipient_kem_public_key,
// expiry_seconds) belong to this form only and are read only here.
func (h *handler) signToken(w http.ResponseWriter, r *http.Request, top map[string]json.RawMessage, rawPayload json.RawMessage) {
	info := infoFrom(r)
	var payload map[string]any
	if json.Unmarshal(rawPayload, &payload) != nil || payload == nil {
		h.refuse(w, r, http.StatusBadRequest, "payload must be an object")
		return
	}
	if action, ok := payload["action"].(string); ok {
		info.action = clip(action)
	}
	if !h.actionAllowed(payload["action"]) {
		h.refuse(w, r, http.StatusForbidden, "this sidecar does not sign that action")
		return
	}
	requested := 0
	if raw, ok := member(top, "expiry_seconds"); ok {
		seconds, whole := wholeInt(raw)
		if !whole {
			h.refuse(w, r, http.StatusBadRequest, "expiry_seconds must be a whole number of seconds")
			return
		}
		requested = seconds
	}
	validSeconds, ok := h.validity(w, r, requested)
	if !ok {
		return
	}
	var sensitive bool
	if raw, ok := member(top, "sensitive"); ok && json.Unmarshal(raw, &sensitive) != nil {
		h.refuse(w, r, http.StatusBadRequest, "sensitive must be true or false")
		return
	}
	var recipient string
	if raw, ok := member(top, "recipient_kem_public_key"); ok && json.Unmarshal(raw, &recipient) != nil {
		h.refuse(w, r, http.StatusBadRequest, "recipient_kem_public_key must be a string")
		return
	}

	if !h.signer.HoldsPrivateKey() {
		h.refuse(w, r, http.StatusBadRequest,
			"the payload form needs the private key in this process; a cloud key signs intents only")
		return
	}

	// The -s flag overrides the per-request sensitive field.
	sensitive = sensitive || h.cfg.sensitive
	info.proof = "composite-jws"
	if sensitive {
		info.proof = "composite-jws+jwe"
	}
	out, err := h.signer.SignToken(signer.SignRequest{
		Payload:               payload,
		Sensitive:             sensitive,
		RecipientKEMPublicKey: recipient,
		ExpirySeconds:         validSeconds,
	})
	if err != nil {
		h.refuse(w, r, http.StatusInternalServerError, fmt.Sprintf("signing failed: %v", err))
		return
	}
	h.lastSigned.Store(time.Now().UnixNano())
	w.Header().Set("Content-Type", "application/json")
	w.Write(out)
}

// actionAllowed reports whether action may be signed. With an allow-list
// configured, the action must be a string the list names.
func (h *handler) actionAllowed(action any) bool {
	if h.cfg.allowedActions == nil {
		return true
	}
	name, ok := action.(string)
	return ok && h.cfg.allowedActions[name]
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
	})
}

func (h *handler) did(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]any{
		"did":                h.cfg.did,
		"verificationMethod": h.signer.VerificationMethodID(),
	})
}

// pubkey returns the Ed25519 public key and, under "mldsa44", the ML-DSA-44
// public key that checks the second proof of a post-quantum credential.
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
	if pq, err := h.signer.PublicKeyMLDSA44Multikey(); err == nil {
		out["mldsa44"] = map[string]string{
			"verificationMethod": h.signer.MLDSA44VerificationMethodID(),
			"publicKeyMultibase": pq,
		}
	}
	writeJSON(w, out)
}

// didDocument serves the DID document for the signing key, with the public key
// as a Multikey. In hybrid mode it also lists the ML-DSA-44 key. Publish the
// same document at the DID's own address so verifiers can resolve it.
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
	if h.cfg.hybrid {
		if pq, err := h.signer.PublicKeyMLDSA44Multikey(); err == nil {
			pqMethod := h.signer.MLDSA44VerificationMethodID()
			methods = append(methods, map[string]string{
				"id":                 pqMethod,
				"type":               "Multikey",
				"controller":         h.cfg.did,
				"publicKeyMultibase": pq,
			})
			assertion = append(assertion, pqMethod)
		}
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
			"method", r.Method, "path", clip(path), "status", rec.status,
			"duration_ms", end.Sub(start).Milliseconds(),
		)
		if path != "/sign" && path != "/sign/hybrid" {
			return
		}
		if rec.status == http.StatusOK {
			h.log.Info("signed",
				"did", h.cfg.did, "action", info.action, "credential_id", info.credentialID,
				"valid_until", info.validUntil, "proof", info.proof,
			)
		} else {
			h.log.Warn("refused", "status", rec.status, "reason", info.refusal, "action", info.action)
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
	attrs := []spanAttr{
		strAttr("http.request.method", r.Method),
		strAttr("url.path", requestPath(r)),
		intAttr("http.response.status_code", int64(status)),
		strAttr("vouch.did", h.cfg.did),
	}
	if info.action != "" {
		attrs = append(attrs, strAttr("vouch.intent.action", info.action))
	}
	if info.credentialID != "" {
		attrs = append(attrs, strAttr("vouch.credential.id", info.credentialID))
	}
	if info.proof != "" {
		attrs = append(attrs, strAttr("vouch.proof", info.proof))
	}
	h.cfg.tracer.record(span{
		traceID:      traceID,
		spanID:       spanID,
		parentSpanID: parentSpanID,
		name:         r.Method + " " + requestPath(r),
		start:        start,
		end:          end,
		attrs:        attrs,
		failed:       status >= http.StatusInternalServerError,
	})
}

// clip bounds caller-supplied text before it is logged.
func clip(s string) string {
	if len(s) <= maxLoggedText {
		return s
	}
	return strings.ToValidUTF8(s[:maxLoggedText], "")
}
