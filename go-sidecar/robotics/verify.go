package robotics

// Shared verification for robotics credentials, the port of the Python
// reference vouch/robotics/_verify.py.
//
// Every robotics verifier goes through VerifyRoboticsCredential. It answers one
// question: did the party named as issuer really sign this credential, and is
// it usable now? In order: the input is an object no deeper than MaxNesting and
// no larger than MaxCredentialBytes; type is a string or list of strings that
// lists the expected type; credentialSubject is an object; issuer is a DID (a
// string, or an object with a string id); proof.proofPurpose is
// assertionMethod and the DID part of proof.verificationMethod is exactly the
// issuer; the key belongs to the issuer (the key inside a did:key, else a key
// trusted for that DID through Keys.Map or Keys.Resolver, never a bare key;
// with no key source at all, a did:key issuer verifies only when the caller
// pins it with Keys.Pinned or names it in a non-empty TrustedIssuers set);
// the eddsa-jcs-2022 proof verifies under it; the ML-DSA proof beside it
// verifies under the issuer's key in Keys.MLDSAKeys (by default a credential
// needs both proofs, see Keys.RequirePostQuantum); present validFrom / validUntil
// bounds are strict protocol-time strings with now inside the window; and the
// bound issuer is in the trusted set when one is given. Malformed input never
// panics: the result carries a reason.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/cloudflare/circl/sign"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/timefmt"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

const (
	// MaxNesting is the deepest nesting a robotics credential may have.
	MaxNesting = 128
	// MaxCredentialBytes is the largest robotics credential accepted,
	// estimated before canonicalization.
	MaxCredentialBytes = 1024 * 1024
	// AssertionMethod is the only proof purpose a robotics credential may carry.
	AssertionMethod = "assertionMethod"
)

// Window says which validity bounds a credential must carry. A present bound
// is always a strict protocol-time string and is always enforced.
type Window int

const (
	// WindowRequired needs both validFrom and validUntil.
	WindowRequired Window = iota
	// WindowFromRequired needs validFrom; validUntil is optional.
	WindowFromRequired
	// WindowIfPresent makes both bounds optional.
	WindowIfPresent
)

// Keys says where an issuer's Ed25519 key comes from, which ML-DSA keys are
// known, and whether a check needs the ML-DSA proof (the post-quantum rule).
//
// The zero value (and a Keys whose Map is empty) is "no key source". Then
// nothing says which party the caller trusts, so a credential signed by any
// freshly minted did:key would verify. The key inside a did:key issuer is
// therefore used only when the caller named that issuer: Pinned equals it (a
// self-attestation whose subject the caller pins), or it is in a non-empty
// VerifyOptions.TrustedIssuers set. Otherwise the credential is refused.
type Keys struct {
	// Bare is accepted only for a did:key issuer, and only when it equals the
	// key inside the DID.
	Bare ed25519.PublicKey
	// Map holds keys trusted for the DID they are keyed by.
	Map map[string]ed25519.PublicKey
	// Resolver returns the key for a DID, or nil when unknown.
	Resolver func(did string) ed25519.PublicKey
	// Pinned is the issuer the caller expects. When set, the issuer must equal
	// it, and with no other key source a did:key issuer equal to it verifies
	// under the key inside its DID.
	Pinned string
	// MLDSAKeys are the ML-DSA public keys you know, by DID. A credential
	// from one of these DIDs must carry a good ML-DSA proof under that key,
	// even with RequirePostQuantum false.
	MLDSAKeys map[string]sign.PublicKey
	// RequirePostQuantum: nil, the default, means true: a credential with the
	// Ed25519 proof alone is refused, and so is a proof set whose issuer has
	// no key in MLDSAKeys. signer.Bool(false) lets the Ed25519 proof decide
	// when the issuer's ML-DSA key is not known.
	RequirePostQuantum *bool
}

// PinnedDID pins the expected issuer with no key: only a did:key issuer equal
// to did verifies, under the key inside its DID. A check of authority over
// someone else (a scope, say) needs the key itself: use BareKey or KeyFor there.
func PinnedDID(did string) Keys { return Keys{Pinned: did} }

// NoKeySource reports whether keys names no key at all.
func NoKeySource(keys Keys) bool {
	return len(keys.Map) == 0 && keys.Resolver == nil && keys.Bare == nil
}

// KeyFor trusts pub for did only.
func KeyFor(did string, pub ed25519.PublicKey) Keys {
	return Keys{Map: map[string]ed25519.PublicKey{did: pub}}
}

// BothKeysFor trusts ed (Ed25519) and ml (ML-DSA) for did only, so a
// credential from did must carry both proofs, each good under its key.
func BothKeysFor(did string, ed ed25519.PublicKey, ml sign.PublicKey) Keys {
	return Keys{
		Map:       map[string]ed25519.PublicKey{did: ed},
		MLDSAKeys: map[string]sign.PublicKey{did: ml},
	}
}

// BareKey is a bare key: it verifies only a did:key issuer whose DID carries it.
func BareKey(pub ed25519.PublicKey) Keys { return Keys{Bare: pub} }

// KeyMap trusts each key for the DID it is keyed by.
func KeyMap(m map[string]ed25519.PublicKey) Keys { return Keys{Map: m} }

// AnyDID trusts pub for whatever DID a credential names. Use it only where a
// later check pins the DID (for example a chain whose links share one signer).
func AnyDID(pub ed25519.PublicKey) Keys {
	return Keys{Resolver: func(string) ed25519.PublicKey { return pub }}
}

// VerifiedPair is a verified (issuer, subject) pair, the input the threshold
// predicates count: they count the verified issuer, never a name in a subject.
// Only CollectVerified makes one the predicates accept; a pair built by hand
// proves nothing about who signed and is ignored.
type VerifiedPair struct {
	Issuer   string
	Subject  map[string]any
	verified bool
}

// VerifyOptions tunes VerifyRoboticsCredential.
type VerifyOptions struct {
	Window          Window
	Now             time.Time // zero = host clock
	ClockSkew       int64     // seconds, 0..120
	TrustedIssuers  map[string]bool
	MaxBytes        int // 0 = MaxCredentialBytes
	ExpectedTypeAny bool
}

// VerifyResult is the outcome of VerifyRoboticsCredential.
type VerifyResult struct {
	OK      bool
	Issuer  string
	Subject map[string]any
	Reason  string
}

func fail(reason string) VerifyResult { return VerifyResult{Reason: reason} }

// IssuerID returns the issuer DID from an issuer field: a non-empty string, or
// an object with a non-empty string id.
func IssuerID(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case map[string]any:
		if s, ok := x["id"].(string); ok {
			return s
		}
	}
	return ""
}

// MaxSafeInt is the largest integer every port reads exactly (2^53 - 1,
// JavaScript's Number.MAX_SAFE_INTEGER).
const MaxSafeInt = 9007199254740991

// StrictInt returns v as an int64 when it is a real integer within
// +-(2^53 - 1) (never a bool, never a fraction). A json.Number with a
// fraction or exponent ("9.0", "9e0") is refused. A float64 decoded by
// encoding/json cannot carry the difference between 9.0 and 9, so an
// integral float64 counts as an integer; JCS signs both the same way.
func StrictInt(v any) (int64, bool) {
	var i int64
	switch n := v.(type) {
	case float64:
		if n != n || n > MaxSafeInt || n < -MaxSafeInt || n != float64(int64(n)) {
			return 0, false
		}
		i = int64(n)
	case int:
		i = int64(n)
	case int64:
		i = n
	case json.Number:
		if strings.ContainsAny(string(n), ".eE") {
			return 0, false
		}
		x, err := n.Int64()
		if err != nil {
			return 0, false
		}
		i = x
	default:
		return 0, false
	}
	if i > MaxSafeInt || i < -MaxSafeInt {
		return 0, false
	}
	return i, true
}

// FiniteNumber returns v as a finite float64 when it is a number (never a bool).
func FiniteNumber(v any) (float64, bool) {
	var f float64
	switch n := v.(type) {
	case float64:
		f = n
	case float32:
		f = float64(n)
	case int:
		f = float64(n)
	case int64:
		f = float64(n)
	default:
		return 0, false
	}
	if f != f || f > 1.7976931348623157e308 || f < -1.7976931348623157e308 {
		return 0, false
	}
	return f, true
}

// TimeOf parses a strict protocol-time string, or reports false.
func TimeOf(v any) (time.Time, bool) {
	s, ok := v.(string)
	if !ok {
		return time.Time{}, false
	}
	t, err := timefmt.Parse(s)
	return t, err == nil
}

func approxSize(v any, limit int) int {
	total := 0
	stack := []any{v}
	for len(stack) > 0 {
		node := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		switch x := node.(type) {
		case map[string]any:
			total += 2 + len(x)
			for k, c := range x {
				total += utf8.RuneCountInString(k) + 3
				stack = append(stack, c)
			}
		case []any:
			total += 2 + len(x)
			stack = append(stack, x...)
		case string:
			total += utf8.RuneCountInString(x) + 2
		default:
			total += 24
		}
		if total > limit {
			return total
		}
	}
	return total
}

func tooDeep(v any, limit int) bool {
	type item struct {
		v     any
		depth int
	}
	stack := []item{{v, 0}}
	for len(stack) > 0 {
		it := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		var children []any
		switch x := it.v.(type) {
		case map[string]any:
			for _, c := range x {
				children = append(children, c)
			}
		case []any:
			children = x
		default:
			continue
		}
		d := it.depth + 1
		if d > limit {
			return true
		}
		for _, c := range children {
			switch c.(type) {
			case map[string]any, []any:
				stack = append(stack, item{c, d})
			}
		}
	}
	return false
}

// InputTooLarge returns a reason when v nests too deeply or is too large.
func InputTooLarge(v any, maxBytes int) string {
	if tooDeep(v, MaxNesting) {
		return "input nests more than 128 levels"
	}
	if approxSize(v, maxBytes) > maxBytes {
		return "input too large"
	}
	return ""
}

// ProofUnboundReason says why proof is not an assertion by issuer, or "".
func ProofUnboundReason(proof any, issuer string) string {
	p, ok := proof.(map[string]any)
	if !ok {
		return "proof is not an object"
	}
	if p["proofPurpose"] != AssertionMethod {
		return "proofPurpose is not assertionMethod"
	}
	if _, ok := p["verificationMethod"].(string); !ok || !signer.ProofNamesIssuer(p, issuer) {
		return "proof verificationMethod is not a key of the issuer"
	}
	return ""
}

func didKeyEd25519(did string) (ed25519.PublicKey, bool) {
	mk := strings.TrimPrefix(did, "did:key:")
	alg, raw, err := signer.MultikeyDecode(mk)
	if err != nil || alg != "Ed25519" || len(raw) != ed25519.PublicKeySize {
		return nil, false
	}
	return ed25519.PublicKey(raw), true
}

// ResolveIssuerKey finds the Ed25519 key that belongs to issuer, with no
// trusted set (see ResolveIssuerKeyTrusted).
func ResolveIssuerKey(issuer string, keys Keys) (ed25519.PublicKey, string) {
	return ResolveIssuerKeyTrusted(issuer, keys, nil)
}

// ResolveIssuerKeyTrusted finds the Ed25519 key that belongs to issuer. With
// no key source, a did:key issuer resolves to the key inside its DID only when
// keys.Pinned equals it or trusted names it.
func ResolveIssuerKeyTrusted(issuer string, keys Keys, trusted map[string]bool) (ed25519.PublicKey, string) {
	var embedded ed25519.PublicKey
	if strings.HasPrefix(issuer, "did:key:") {
		k, ok := didKeyEd25519(issuer)
		if !ok {
			return nil, "did:key issuer does not carry a usable Ed25519 key"
		}
		embedded = k
	}
	var candidate ed25519.PublicKey
	switch {
	case NoKeySource(keys):
		if embedded == nil {
			return nil, "no key supplied for issuer"
		}
		if keys.Pinned != "" && keys.Pinned == issuer {
			return embedded, ""
		}
		if trusted[issuer] {
			return embedded, ""
		}
		return nil, "no key source: pass keys, a non-empty trusted issuer set, or pin the expected issuer"
	case len(keys.Map) > 0:
		for d := range keys.Map {
			if !strings.HasPrefix(d, "did:") {
				return nil, "key map must be keyed by DID"
			}
		}
		k, ok := keys.Map[issuer]
		if !ok {
			return nil, "issuer is not in the key map"
		}
		candidate = k
	case keys.Resolver != nil:
		candidate = keys.Resolver(issuer)
		if candidate == nil {
			return nil, "resolver has no key for issuer"
		}
	case keys.Bare != nil:
		if embedded == nil {
			return nil, "a bare key is accepted only for a did:key issuer"
		}
		candidate = keys.Bare
	}
	if len(candidate) != ed25519.PublicKeySize {
		return nil, "unusable public key"
	}
	if embedded != nil && !bytes.Equal(embedded, candidate) {
		return nil, "key does not match the key inside the did:key issuer"
	}
	return candidate, ""
}

// WindowReason says why cred is outside its window at now, or "".
func WindowReason(cred map[string]any, window Window, now time.Time, skew int64) string {
	vfRaw, vfPresent := cred["validFrom"]
	vuRaw, vuPresent := cred["validUntil"]
	if window == WindowRequired && !(vfPresent && vuPresent) {
		return "validFrom and validUntil are required"
	}
	if window == WindowFromRequired && !vfPresent {
		return "validFrom is required"
	}
	var vf, vu *time.Time
	if vfPresent {
		t, ok := TimeOf(vfRaw)
		if !ok {
			return "validFrom is not a strict protocol time"
		}
		vf = &t
	}
	if vuPresent {
		t, ok := TimeOf(vuRaw)
		if !ok {
			return "validUntil is not a strict protocol time"
		}
		vu = &t
	}
	if timefmt.CheckSkew(skew) != nil {
		return "clock skew is not acceptable"
	}
	if s := timefmt.WindowState(now.UTC(), vf, vu, skew); s != timefmt.WindowOK {
		return "credential window: " + s
	}
	return ""
}

// VerifyRoboticsCredential verifies a robotics credential and binds its proof to
// its issuer. expectedType "" accepts any well-formed type list.
func VerifyRoboticsCredential(cred map[string]any, keys Keys, expectedType string, opts VerifyOptions) VerifyResult {
	if cred == nil {
		return fail("credential is not an object")
	}
	// The core's JSON reader stops at 128 levels, so too deep an input is
	// refused here, with the core's own reason.
	maxBytes := opts.MaxBytes
	if maxBytes == 0 {
		maxBytes = MaxCredentialBytes
	}
	if r := InputTooLarge(map[string]any(cred), maxBytes); r != "" {
		return fail(r)
	}
	params, why := paramKeys(cred, keys)
	if why != "" {
		return fail(why)
	}
	params["credential"] = cred
	params["window"] = windowName(opts.Window)
	params["clockSkewSeconds"] = opts.ClockSkew
	params["now"] = nowArg(opts.Now)
	if expectedType != "" {
		params["expectedType"] = expectedType
	}
	if opts.TrustedIssuers != nil {
		params["trustedIssuers"] = setList(opts.TrustedIssuers)
	}
	if opts.MaxBytes != 0 {
		params["maxBytes"] = opts.MaxBytes
	}
	res, err := rcallObject("verify_robotics_credential", withRule(keyedRequest(params), keys))
	if err != nil {
		return fail(err.Error())
	}
	if res["ok"] != true {
		reason, _ := res["reason"].(string)
		return fail(reason)
	}
	issuer, _ := res["issuer"].(string)
	subject, ok := cred["credentialSubject"].(map[string]any)
	if !ok {
		subject, _ = res["subject"].(map[string]any)
	}
	return VerifyResult{OK: true, Issuer: issuer, Subject: subject}
}

// windowName is the core's name for a window mode.
func windowName(w Window) string {
	switch w {
	case WindowFromRequired:
		return "fromRequired"
	case WindowIfPresent:
		return "ifPresent"
	}
	return "required"
}

// keyedRequest moves a bare key that paramKeys put in params out to the
// request's own publicKey member, where the core reads it. The core refuses a
// params member it does not read.
func keyedRequest(params map[string]any) map[string]any {
	req := map[string]any{"params": params}
	if k, ok := params["publicKey"]; ok {
		req["publicKey"] = k
		delete(params, "publicKey")
	}
	return req
}

// paramKeys is the key source of a params-style facade for cred: publicKeys
// (a resolver is asked for cred's issuer first), or publicKey (+ issuerDid),
// or pinnedIssuer, or nothing. A non-empty answer is a refusal reason (the
// caller's key source has nothing for this issuer).
func paramKeys(cred map[string]any, keys Keys) (map[string]any, string) {
	p := map[string]any{}
	issuer := ""
	if cred != nil {
		issuer = IssuerID(cred["issuer"])
	}
	if keys.Pinned != "" && !NoKeySource(keys) && issuer != keys.Pinned {
		return nil, "issuer is not the expected issuer"
	}
	switch {
	case len(keys.Map) > 0:
		for d := range keys.Map {
			if !strings.HasPrefix(d, "did:") {
				return nil, "key map must be keyed by DID"
			}
		}
		p["publicKeys"] = pubMap(keys.Map)
	case keys.Resolver != nil:
		k := keys.Resolver(issuer)
		if k == nil {
			return nil, "resolver has no key for issuer"
		}
		p["publicKeys"] = map[string]any{issuer: b64url(k)}
	case keys.Bare != nil:
		p["publicKey"] = b64(keys.Bare)
	case keys.Pinned != "":
		p["pinnedIssuer"] = keys.Pinned
	}
	return p, ""
}

// CollectVerified verifies many credentials and keeps the good ones as pairs.
// With roleField, a subject that names someone other than its issuer in that
// field is dropped too.
//
// A threshold counts distinct parties, so the caller must say which parties
// exist: a key map (or resolver) in keys, or a non-empty member set in
// trusted (nil = none). With neither, nothing is collected, because any number
// of freshly minted did:key identities would otherwise count. With a member
// set, every issuer must be in it.
func CollectVerified(creds []map[string]any, keys Keys, expectedType string, now time.Time, window Window, roleField string, trusted map[string]bool) []VerifiedPair {
	var out []VerifiedPair
	if NoKeySource(keys) && trusted == nil {
		return out
	}
	p := map[string]any{"credentials": anyMaps(creds), "expectedType": expectedType, "window": windowName(window), "now": nowArg(now)}
	switch {
	case len(keys.Map) > 0:
		p["publicKeys"] = pubMap(keys.Map)
	case keys.Resolver != nil:
		p["publicKeys"] = keyMap(keys, creds...)
	case keys.Bare != nil:
		p["publicKey"] = b64(keys.Bare)
	case keys.Pinned != "":
		p["pinnedIssuer"] = keys.Pinned
	}
	if roleField != "" {
		p["roleField"] = roleField
	}
	if trusted != nil {
		p["trustedIssuers"] = setList(trusted)
	}
	v, err := rcallValue("collect_verified", withRule(keyedRequest(p), keys))
	if err != nil {
		return out
	}
	list, _ := v.([]any)
	for _, raw := range list {
		m, _ := raw.(map[string]any)
		issuer, _ := m["issuer"].(string)
		subject, _ := m["subject"].(map[string]any)
		out = append(out, VerifiedPair{Issuer: issuer, Subject: subject, verified: true})
	}
	return out
}

// StringSet builds a trusted set from a list of DIDs (nil for a nil list).
func StringSet(dids []string) map[string]bool {
	if dids == nil {
		return nil
	}
	m := make(map[string]bool, len(dids))
	for _, d := range dids {
		m[d] = true
	}
	return m
}

// HostNow is the host clock in UTC, for callers that pass a verifier time.
func HostNow() time.Time { return time.Now().UTC() }
