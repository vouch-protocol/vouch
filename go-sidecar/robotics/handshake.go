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
	ok, err := rcallBool("trust_policy_is_trusted", map[string]any{"params": map[string]any{"policy": policyJSON(p), "did": did}})
	return err == nil && ok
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
	// PostQuantum says whether the credential carries the ML-DSA proof beside
	// the Ed25519 one. nil, the default, means yes, so the signer needs its
	// ML-DSA key. signer.Bool(false) signs with the Ed25519 key alone.
	PostQuantum *bool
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
	scope := strsToAny(opts.ProposedScope)
	hello, err := build(s, "build_hello", withParams(map[string]any{
		"fromDid": s.DID(), "proposedScope": scope, "nonce": nonce,
		"peerDid": optStr(opts.PeerDID), "issuedAt": iso(time.Now().UTC()),
	}), opts.PostQuantum)
	if err != nil {
		return nil, handshakeErr("%s", err.Error())
	}
	return hello, nil
}

// BuildAcceptOptions configures BuildAccept. HelloKeys is the key source for
// the HELLO's from DID (a {did: key} map, or the bare key of a did:key
// initiator); its MLDSAKeys and RequirePostQuantum are the rule for the
// HELLO's ML-DSA proof. A zero Now uses the host clock (it also judges the
// HELLO's age).
type BuildAcceptOptions struct {
	Hello        map[string]any
	HelloKeys    Keys
	Policy       *TrustPolicy
	OfferedScope []string
	ValidSeconds int    // 0 defaults to 300
	SessionID    string // "" generates a urn:uuid
	Now          time.Time
	// PostQuantum says whether the credential carries the ML-DSA proof beside
	// the Ed25519 one. nil, the default, means yes, so the signer needs its
	// ML-DSA key. signer.Bool(false) signs with the Ed25519 key alone.
	PostQuantum *bool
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
	if opts.Hello == nil {
		return nil, handshakeErr("HELLO is not signed by the DID it is from")
	}
	if opts.Policy == nil {
		return nil, handshakeErr("peer %v is not in this trust domain's policy", opts.Hello["from"])
	}
	req, ok := singleKey(map[string]any{"issuer": opts.Hello["from"]}, opts.HelloKeys, "helloPublicKey")
	if !ok {
		return nil, handshakeErr("HELLO is not signed by the DID it is from")
	}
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
	params := map[string]any{
		"fromDid": s.DID(), "offeredScope": strsToAny(opts.OfferedScope), "sessionId": sid,
		"validUntil": iso(now.Add(time.Duration(validSeconds) * time.Second)), "created": iso(now),
	}
	if did, ok := req["issuerDid"]; ok {
		params["helloFromDid"] = did
		delete(req, "issuerDid")
	}
	accept, err := build(s, "build_accept", with(req, "hello", opts.Hello, "policy", policyJSON(opts.Policy), "params", params), opts.PostQuantum)
	if err != nil {
		return nil, handshakeErr("%s", strings.TrimPrefix(err.Error(), "robotics: "))
	}
	return accept, nil
}

// policyJSON is a trust policy as the core reads it.
func policyJSON(p *TrustPolicy) map[string]any {
	domains := []any{}
	for d, ok := range p.TrustedDomains {
		if ok {
			domains = append(domains, d)
		}
	}
	return map[string]any{"trustedDomains": domains, "acceptUnknown": p.AcceptUnknown}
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
	if opts.Hello == nil || accept == nil {
		return false, nil
	}
	req, ok := singleKey(map[string]any{"issuer": accept["from"]}, acceptKeys, "acceptPublicKey")
	if !ok {
		return false, nil
	}
	params := map[string]any{"accept": accept, "hello": opts.Hello, "expectedNonce": optStr(opts.ExpectedNonce), "now": nowArg(opts.Now)}
	if did, ok := req["issuerDid"]; ok {
		params["responderDid"] = did
		delete(req, "issuerDid")
	}
	if opts.Policy != nil {
		params["policy"] = policyJSON(opts.Policy)
	}
	if opts.MaxAcceptAgeSeconds != 0 {
		params["maxAcceptAgeSeconds"] = opts.MaxAcceptAgeSeconds
	}
	if opts.MaxSessionSeconds != 0 {
		params["maxSessionSeconds"] = opts.MaxSessionSeconds
	}
	s, err := rcallObject("verify_accept_params", with(req, "params", params))
	if err != nil || s == nil {
		return false, nil
	}
	str := func(k string) string { v, _ := s[k].(string); return v }
	return true, &BoundedSession{
		SessionID: str("sessionId"), Initiator: str("initiator"), Responder: str("responder"),
		Scope: toStrSlice(s["scope"]), Nonce: str("nonce"), ValidUntil: str("validUntil"),
	}
}

// BuildConfirm signs A's confirmation of the bounded session to B. Refuses an
// expired session (checked at the host clock).
func BuildConfirm(s *signer.Signer, session BoundedSession, how ...Signing) (map[string]any, error) {
	confirm, err := build(s, "build_confirm", map[string]any{
		"fromDid": s.DID(), "created": iso(time.Now().UTC()),
		"session": map[string]any{
			"sessionId": session.SessionID, "initiator": session.Initiator, "responder": session.Responder,
			"scope": strsToAny(session.Scope), "nonce": session.Nonce, "validUntil": session.ValidUntil,
		},
		"params": map[string]any{},
	}, signing(how))
	if err != nil {
		return nil, handshakeErr("%s", strings.TrimPrefix(err.Error(), "robotics: "))
	}
	return confirm, nil
}

// VerifyConfirm verifies A's CONFIRM closes the session B accepted (responder
// B). accept is the ACCEPT B sent. The CONFIRM's proof must be bound to its
// from DID, which must be the initiator (the ACCEPT's to); it must be addressed
// to B, name the same session and nonce, accept a scope within the bounded
// scope, and arrive while the session is still valid at now (zero = host
// clock).
func VerifyConfirm(confirm map[string]any, confirmKeys Keys, accept map[string]any, now time.Time) bool {
	if accept == nil || confirm == nil {
		return false
	}
	req, ok := singleKey(map[string]any{"issuer": confirm["from"]}, confirmKeys, "confirmPublicKey")
	if !ok {
		return false
	}
	if did, ok := req["issuerDid"]; ok {
		req["initiatorDid"] = did
		delete(req, "issuerDid")
	}
	res, err := rcallBool("verify_confirm", with(req, "confirm", confirm, "accept", accept, "now", nowArg(now)))
	return err == nil && res
}
