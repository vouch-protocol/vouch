// Robot-to-robot trust handshake (Phase 5.4), Go.
//
// Mirrors vouch/robotics/handshake.py and the TypeScript SDK. Two robots in
// different trust domains authenticate and establish a bounded-trust session via
// three signed messages (HELLO, ACCEPT, CONFIRM). The session scope is the
// intersection of what each side offers, never the union, and the responder
// checks the initiator's domain against its trust policy. Each message is an
// eddsa-jcs-2022 signed object, so authentication reuses the shared signer and
// verifier and is interoperable with Python and TypeScript.
package robotics

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// Handshake message types.
const (
	HELLO   = "handshake_hello"
	ACCEPT  = "handshake_accept"
	CONFIRM = "handshake_confirm"
)

// HandshakeError is returned when a handshake step fails (untrusted peer, bad
// signature, malformed message).
type HandshakeError struct{ Msg string }

func (e *HandshakeError) Error() string { return e.Msg }

func handshakeErr(format string, a ...any) error {
	return &HandshakeError{Msg: fmt.Sprintf(format, a...)}
}

// TrustPolicy decides whether a peer DID is trusted. A peer is trusted when its
// did:web or did:webvh name is in TrustedDomains, or when AcceptUnknown is
// set. The name is the domain plus any path, colon-joined
// (did:web:a.example:agents is "a.example:agents"), so a bare-domain entry
// trusts the bare domain only and a path is trusted only when it is named.
type TrustPolicy struct {
	TrustedDomains map[string]bool
	AcceptUnknown  bool
}

// NewTrustPolicy builds a TrustPolicy from a list of allowed did:web domains.
func NewTrustPolicy(domains []string, acceptUnknown bool) *TrustPolicy {
	set := make(map[string]bool, len(domains))
	for _, d := range domains {
		set[d] = true
	}
	return &TrustPolicy{TrustedDomains: set, AcceptUnknown: acceptUnknown}
}

// IsTrusted reports whether the given DID is trusted under this policy.
func (p *TrustPolicy) IsTrusted(did string) bool {
	if p.AcceptUnknown {
		return true
	}
	d, ok := didWebDomain(did)
	return ok && p.TrustedDomains[d]
}

// BoundedSession is the agreed cooperation session after a successful handshake.
type BoundedSession struct {
	SessionID  string
	Initiator  string
	Responder  string
	Scope      []string
	Nonce      string
	ValidUntil string
}

// IsCurrent reports whether now (zero = host clock) is at or before the
// session's validUntil (required).
func (b BoundedSession) IsCurrent(now time.Time) bool {
	u, ok := TimeOf(b.ValidUntil)
	if !ok {
		return false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return !now.After(u)
}

// Handshake freshness defaults.
const (
	// DefaultHandshakeSkewSeconds is the clock skew for handshake freshness.
	DefaultHandshakeSkewSeconds = 30
	// DefaultMaxHelloAgeSeconds is the oldest HELLO a responder answers, and
	// the oldest ACCEPT an initiator takes.
	DefaultMaxHelloAgeSeconds = 300
	// DefaultMaxSessionSeconds is the longest session an ACCEPT may grant
	// (validUntil - issuedAt).
	DefaultMaxSessionSeconds = 3600
)

// handshakeMessageOK reports whether obj is expectedType and its proof is
// bound to the DID in from (assertionMethod, a verification method of that
// DID, the key resolved for it).
func handshakeMessageOK(obj map[string]any, keys Keys, expectedType string) bool {
	if obj == nil || obj["type"] != expectedType {
		return false
	}
	if InputTooLarge(map[string]any(obj), MaxCredentialBytes) != "" {
		return false
	}
	sender, _ := obj["from"].(string)
	if !strings.HasPrefix(sender, "did:") {
		return false
	}
	if ProofUnboundReason(obj["proof"], sender) != "" {
		return false
	}
	// Each message is bound to the DID in "from"; whether that party is trusted
	// is the policy's decision (or the caller's own HELLO or ACCEPT pins it), so
	// "from" is the pinned issuer here.
	if keys.Pinned != "" && keys.Pinned != sender {
		return false
	}
	keys.Pinned = sender
	key, why := ResolveIssuerKey(sender, keys)
	if key == nil || why != "" {
		return false
	}
	ok, err := signer.VerifyDataIntegrityProof(obj, key)
	return err == nil && ok
}

// scopeList reads a list of strings, or false.
func scopeList(v any) ([]string, bool) {
	return strictStrSlice(v)
}

func issuedRecently(v any, now time.Time, skew, maxAge int64) bool {
	issued, ok := TimeOf(v)
	if !ok {
		return false
	}
	earliest := now.Add(-time.Duration(maxAge+skew) * time.Second)
	latest := now.Add(time.Duration(skew) * time.Second)
	return !issued.Before(earliest) && !issued.After(latest)
}

// didWebDomain returns the name a did:web or did:webvh DID is trusted under:
// the domain, then each path segment after a colon. Each prefix keeps its
// trailing colon, so a did:webvh DID never reads as did:web. A did:webvh DID
// is parsed strictly (host lower-cased, path percent-decoded); one that does
// not parse has no name. A did:web with an empty segment has no name.
func didWebDomain(did string) (string, bool) {
	if signer.IsDIDWebVH(did) {
		parsed, err := signer.ParseDIDWebVH(did)
		if err != nil {
			return "", false
		}
		return strings.Join(append([]string{parsed.Host}, parsed.Path...), ":"), true
	}
	const prefix = "did:web:"
	if !strings.HasPrefix(did, prefix) {
		return "", false
	}
	rest := did[len(prefix):]
	for _, segment := range strings.Split(rest, ":") {
		if segment == "" {
			return "", false
		}
	}
	return rest, true
}

func strsToAny(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

func uuidV4() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant 10
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// BuildHelloOptions configures BuildHello.
type BuildHelloOptions struct {
	ProposedScope []string
	Nonce         string // "" generates a fresh 16-byte hex nonce
	PeerDID       string // "" leaves "to" as null
}

// BuildHello opens the handshake (initiator A) with a proposed scope and a fresh
// nonce.
func BuildHello(s *signer.Signer, opts BuildHelloOptions) (map[string]any, error) {
	nonce := opts.Nonce
	if nonce == "" {
		b := make([]byte, 16)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		nonce = hex.EncodeToString(b)
	}
	var to any // nil marshals to JSON null, matching the TypeScript default
	if opts.PeerDID != "" {
		to = opts.PeerDID
	}
	hello := map[string]any{
		"type":          HELLO,
		"from":          s.DID(),
		"to":            to,
		"nonce":         nonce,
		"proposedScope": strsToAny(opts.ProposedScope),
		"issuedAt":      iso(time.Now().UTC()),
	}
	return s.AttachProof(hello)
}

// BuildAcceptOptions configures BuildAccept. HelloKeys is the key source for
// the HELLO's from DID (a {did: key} map, or the bare key of a did:key
// initiator). A zero Now uses the host clock (it also judges the HELLO's age).
type BuildAcceptOptions struct {
	Hello        map[string]any
	HelloKeys    Keys
	Policy       *TrustPolicy
	OfferedScope []string
	ValidSeconds int    // 0 defaults to 300
	SessionID    string // "" generates a urn:uuid
	Now          time.Time
}

// BuildAccept verifies A's HELLO, checks A's domain, intersects the scope, and
// signs an acceptance (responder B). The HELLO's proof must be bound to its
// from DID; it must be addressed to this responder (to unset or this
// responder's DID) and its issuedAt within DefaultMaxHelloAgeSeconds (plus
// DefaultHandshakeSkewSeconds) of now. The trust policy is applied to the
// verified from. The ACCEPT carries issuedAt. Returns a HandshakeError on any
// refusal.
func BuildAccept(s *signer.Signer, opts BuildAcceptOptions) (map[string]any, error) {
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	hello := opts.Hello
	if !handshakeMessageOK(hello, opts.HelloKeys, HELLO) {
		return nil, handshakeErr("HELLO is not signed by the DID it is from")
	}
	switch to := hello["to"].(type) {
	case nil:
	case string:
		if to != s.DID() {
			return nil, handshakeErr("HELLO is addressed to another node")
		}
	default:
		return nil, handshakeErr("HELLO is addressed to another node")
	}
	if !issuedRecently(hello["issuedAt"], now, DefaultHandshakeSkewSeconds, DefaultMaxHelloAgeSeconds) {
		return nil, handshakeErr("HELLO is stale, from the future, or has no valid issuedAt")
	}
	proposed, ok := scopeList(hello["proposedScope"])
	nonce, _ := hello["nonce"].(string)
	if !ok || nonce == "" {
		return nil, handshakeErr("HELLO is malformed")
	}
	initiator, _ := hello["from"].(string)
	if opts.Policy == nil || !opts.Policy.IsTrusted(initiator) {
		return nil, handshakeErr("peer %s is not in this trust domain's policy", initiator)
	}
	offered := make(map[string]bool, len(opts.OfferedScope))
	for _, x := range opts.OfferedScope {
		offered[x] = true
	}
	seen := map[string]bool{}
	bounded := []string{}
	for _, sc := range proposed {
		if offered[sc] && !seen[sc] {
			seen[sc] = true
			bounded = append(bounded, sc)
		}
	}
	sort.Strings(bounded)
	sid := opts.SessionID
	if sid == "" {
		u, err := uuidV4()
		if err != nil {
			return nil, err
		}
		sid = "urn:uuid:" + u
	}
	validSeconds := opts.ValidSeconds
	if validSeconds == 0 {
		validSeconds = 300
	}
	if validSeconds < 0 {
		return nil, handshakeErr("valid_seconds must be positive")
	}
	accept := map[string]any{
		"type":         ACCEPT,
		"from":         s.DID(),
		"to":           initiator,
		"sessionId":    sid,
		"nonce":        nonce,
		"boundedScope": strsToAny(bounded),
		"issuedAt":     iso(now),
		"validUntil":   iso(now.Add(time.Duration(validSeconds) * time.Second)),
	}
	return s.AttachProof(accept)
}

// VerifyAcceptOptions configures VerifyAccept. Hello is required: the HELLO
// this initiator sent. ExpectedNonce, when not "", must match too. Policy,
// when set, must trust the responder (and is required when the HELLO was
// addressed to nobody). A zero Now uses the host clock.
type VerifyAcceptOptions struct {
	Hello         map[string]any
	ExpectedNonce string
	Policy        *TrustPolicy
	Now           time.Time
	// MaxAcceptAgeSeconds (0 = DefaultMaxHelloAgeSeconds) bounds how old the
	// ACCEPT's issuedAt may be; MaxSessionSeconds (0 =
	// DefaultMaxSessionSeconds) bounds validUntil - issuedAt.
	MaxAcceptAgeSeconds int64
	MaxSessionSeconds   int64
}

// VerifyAccept verifies B's ACCEPT against the HELLO that A sent (initiator
// A). The ACCEPT's proof must be bound to its from DID; it must be addressed
// to A (to == the HELLO's from), come from the node the HELLO was addressed to
// (a HELLO addressed to nobody needs a Policy that trusts the responder), echo
// the HELLO's nonce, carry a bounded scope that is a subset of what A
// proposed, and not have expired. It must carry issuedAt, no older than
// MaxAcceptAgeSeconds and not in the future (both with the handshake skew), and
// its session may last at most MaxSessionSeconds from issuedAt, so a responder
// cannot hand out a session that never ends. Returns (ok, session).
func VerifyAccept(accept map[string]any, acceptKeys Keys, opts VerifyAcceptOptions) (bool, *BoundedSession) {
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	hello := opts.Hello
	if hello == nil || !handshakeMessageOK(accept, acceptKeys, ACCEPT) {
		return false, nil
	}
	responder, _ := accept["from"].(string)
	helloFrom, _ := hello["from"].(string)
	if to, ok := accept["to"].(string); !ok || to != helloFrom {
		return false, nil
	}
	switch to := hello["to"].(type) {
	case string:
		if to != responder {
			return false, nil
		}
	default:
		if opts.Policy == nil {
			return false, nil
		}
	}
	if opts.Policy != nil && !opts.Policy.IsTrusted(responder) {
		return false, nil
	}
	nonce, _ := accept["nonce"].(string)
	helloNonce, ok := hello["nonce"].(string)
	if !ok || nonce != helloNonce {
		return false, nil
	}
	if opts.ExpectedNonce != "" && opts.ExpectedNonce != nonce {
		return false, nil
	}
	bounded, ok1 := scopeList(accept["boundedScope"])
	proposed, ok2 := scopeList(hello["proposedScope"])
	if !ok1 || !ok2 {
		return false, nil
	}
	for _, x := range bounded {
		if !containsStr(proposed, x) {
			return false, nil
		}
	}
	sid := nonEmptyStr(accept, "sessionId")
	if sid == "" {
		return false, nil
	}
	validUntil, _ := accept["validUntil"].(string)
	session := &BoundedSession{
		SessionID:  sid,
		Initiator:  helloFrom,
		Responder:  responder,
		Scope:      bounded,
		Nonce:      nonce,
		ValidUntil: validUntil,
	}
	if !session.IsCurrent(now) {
		return false, nil
	}
	maxAge := opts.MaxAcceptAgeSeconds
	if maxAge == 0 {
		maxAge = DefaultMaxHelloAgeSeconds
	}
	maxSession := opts.MaxSessionSeconds
	if maxSession == 0 {
		maxSession = DefaultMaxSessionSeconds
	}
	if !issuedRecently(accept["issuedAt"], now, DefaultHandshakeSkewSeconds, maxAge) {
		return false, nil
	}
	issuedAt, ok1 := TimeOf(accept["issuedAt"])
	until, ok2 := TimeOf(accept["validUntil"])
	if !ok1 || !ok2 || !until.After(issuedAt) || until.Sub(issuedAt) > time.Duration(maxSession)*time.Second {
		return false, nil
	}
	return true, session
}

// BuildConfirm signs A's confirmation of the bounded session to B. Refuses an
// expired session (checked at the host clock).
func BuildConfirm(s *signer.Signer, session BoundedSession) (map[string]any, error) {
	if !session.IsCurrent(time.Time{}) {
		return nil, handshakeErr("the session has expired")
	}
	confirm := map[string]any{
		"type":          CONFIRM,
		"from":          s.DID(),
		"to":            session.Responder,
		"sessionId":     session.SessionID,
		"nonce":         session.Nonce,
		"acceptedScope": strsToAny(session.Scope),
	}
	return s.AttachProof(confirm)
}

// VerifyConfirm verifies A's CONFIRM closes the session B accepted (responder
// B). accept is the ACCEPT B sent. The CONFIRM's proof must be bound to its
// from DID, which must be the initiator (the ACCEPT's to); it must be addressed
// to B, name the same session and nonce, accept a scope within the bounded
// scope, and arrive while the session is still valid at now (zero = host
// clock).
func VerifyConfirm(confirm map[string]any, confirmKeys Keys, accept map[string]any, now time.Time) bool {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if accept == nil || !handshakeMessageOK(confirm, confirmKeys, CONFIRM) {
		return false
	}
	for _, pair := range [][2]string{{"from", "to"}, {"to", "from"}, {"sessionId", "sessionId"}, {"nonce", "nonce"}} {
		a, ok1 := confirm[pair[0]].(string)
		b, ok2 := accept[pair[1]].(string)
		if !ok1 || !ok2 || a != b {
			return false
		}
	}
	accepted, ok1 := scopeList(confirm["acceptedScope"])
	bounded, ok2 := scopeList(accept["boundedScope"])
	if !ok1 || !ok2 {
		return false
	}
	for _, x := range accepted {
		if !containsStr(bounded, x) {
			return false
		}
	}
	u, ok := TimeOf(accept["validUntil"])
	return ok && !now.After(u)
}
