package robotics

// The bridge to the Rust core's robotics facades (vouch_core::robotics_call,
// reached through internal/core). The rules live once, in Rust; this file
// turns Go values into a facade request and the answer back into Go values.
// Go keeps the host's jobs: finding keys from maps and resolvers, signers,
// and the Go API.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// Limits are the input limits of the log and history checks (the black-box,
// safety and perception log checks, the fork check and their segments): the
// largest input in bytes and the most items in one list. The zero value
// keeps the default of 64 MiB and 1,000,000 items. An operator raises them
// in vouch-policy.json ("robotics": {"maxInputBytes", "maxItems"}) up to 1
// GiB and 50,000,000 items; a longer log is checked in segments
// (LogSegmentVerifier, ForkSegmentChecker).
type Limits struct {
	MaxInputBytes int64
	MaxItems      int64
}

// rcall runs the robotics facade name on req and returns the raw answer.
func rcall(name string, req map[string]any) ([]byte, error) {
	return rcallLimited(name, req, nil)
}

// rcallLimited is rcall under the caller's limits (nil keeps the default).
func rcallLimited(name string, req map[string]any, limits *Limits) ([]byte, error) {
	for _, v := range req {
		if !validUTF8(v) {
			return nil, errors.New("robotics: a string is not UTF-8")
		}
	}
	var out []byte
	var err error
	if limits == nil {
		out, err = core.Robotics(name, req)
	} else {
		if limits.MaxInputBytes < 0 || limits.MaxItems < 0 {
			return nil, errors.New("robotics: limits must not be negative")
		}
		out, err = core.RoboticsLimited(name, req, uint64(limits.MaxInputBytes), uint64(limits.MaxItems))
	}
	if err != nil {
		var ce *core.Error
		if errors.As(err, &ce) {
			return nil, errors.New(strings.TrimPrefix(ce.Msg, "json error: "))
		}
		return nil, err
	}
	return out, nil
}

// rcallValue runs a facade and decodes its answer. A number written as a
// whole number (no fraction or exponent) decodes as an int, any other as a
// float64, so values the Go builders wrote as ints read back as ints.
func rcallValue(name string, req map[string]any) (any, error) {
	out, err := rcall(name, req)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(out))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return numbers(v), nil
}

// numbers turns the json.Number values of a decoded answer into int or float64.
func numbers(v any) any {
	switch x := v.(type) {
	case json.Number:
		if !strings.ContainsAny(string(x), ".eE") {
			if i, err := strconv.ParseInt(string(x), 10, 0); err == nil {
				return int(i)
			}
		}
		f, _ := x.Float64()
		return f
	case map[string]any:
		for k, item := range x {
			x[k] = numbers(item)
		}
	case []any:
		for i, item := range x {
			x[i] = numbers(item)
		}
	}
	return v
}

// rcallObject runs a facade whose answer is an object (nil for JSON null).
func rcallObject(name string, req map[string]any) (map[string]any, error) {
	return rcallObjectLimited(name, req, nil)
}

// rcallObjectLimited is rcallObject under the caller's limits.
func rcallObjectLimited(name string, req map[string]any, limits *Limits) (map[string]any, error) {
	out, err := rcallLimited(name, req, limits)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(out))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	m, _ := numbers(v).(map[string]any)
	return m, nil
}

// firstLimits is the first of a variadic limits argument, or nil.
func firstLimits(limits []Limits) *Limits {
	if len(limits) == 0 {
		return nil
	}
	return &limits[0]
}

// rcallBool runs a facade whose answer is true or false.
func rcallBool(name string, req map[string]any) (bool, error) {
	v, err := rcallValue(name, req)
	if err != nil {
		return false, err
	}
	b, _ := v.(bool)
	return b, nil
}

// rcallString runs a facade whose answer is a JSON string.
func rcallString(name string, req map[string]any) (string, error) {
	v, err := rcallValue(name, req)
	if err != nil {
		return "", err
	}
	s, ok := v.(string)
	if !ok {
		return "", errors.New("robotics: the core did not answer with text")
	}
	return s, nil
}

// subjectOf runs a verifier facade that answers with a subject or null.
func subjectOf(name string, req map[string]any) (bool, map[string]any) {
	m, err := rcallObject(name, req)
	if err != nil || m == nil {
		return false, nil
	}
	return true, m
}

// verifiedSubject runs a verifier facade on cred. When the core accepts it,
// the answer is cred's own credentialSubject (the same map the caller passed,
// as the Go API always returned).
func verifiedSubject(name string, req map[string]any, cred map[string]any) (bool, map[string]any) {
	ok, subject := subjectOf(name, req)
	if !ok {
		return false, nil
	}
	if own, isMap := cred["credentialSubject"].(map[string]any); isMap {
		return true, own
	}
	return true, subject
}

// rcallPlain runs a facade and decodes its answer the way encoding/json
// does by default (every number a float64).
func rcallPlain(name string, req map[string]any) (any, error) {
	out, err := rcall(name, req)
	if err != nil {
		return nil, err
	}
	var v any
	if err := json.Unmarshal(out, &v); err != nil {
		return nil, err
	}
	return v, nil
}

func validUTF8(value any) bool {
	switch v := value.(type) {
	case string:
		return utf8.ValidString(v)
	case map[string]any:
		for k, item := range v {
			if !utf8.ValidString(k) || !validUTF8(item) {
				return false
			}
		}
	case []any:
		for _, item := range v {
			if !validUTF8(item) {
				return false
			}
		}
	case []map[string]any:
		for _, item := range v {
			if !validUTF8(item) {
				return false
			}
		}
	}
	return true
}

// nowArg is a verifier's clock as a protocol time (the host clock when zero).
func nowArg(t time.Time) string {
	if t.IsZero() {
		t = time.Now()
	}
	return t.UTC().Format("2006-01-02T15:04:05.999999Z")
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// singleKey finds the key a single-credential facade checks cred against:
// the keyField and issuerDid members of its request. ok is false when the
// caller's key source has no key for the issuer (a map miss, a resolver
// that knows nothing), which refuses the credential.
func singleKey(cred map[string]any, keys Keys, keyField string) (req map[string]any, ok bool) {
	req = map[string]any{}
	did := keys.Pinned
	if did == "" && cred != nil {
		did = IssuerID(cred["issuer"])
	}
	switch {
	case len(keys.Map) > 0:
		for d := range keys.Map {
			if !strings.HasPrefix(d, "did:") {
				return nil, false
			}
		}
		k, found := keys.Map[did]
		if !found {
			return nil, false
		}
		req[keyField], req["issuerDid"] = b64(k), did
	case keys.Resolver != nil:
		k := keys.Resolver(did)
		if k == nil {
			return nil, false
		}
		req[keyField], req["issuerDid"] = b64(k), did
	case keys.Bare != nil:
		req[keyField] = b64(keys.Bare)
		if keys.Pinned != "" {
			req["issuerDid"] = keys.Pinned
		}
	case keys.Pinned != "":
		req["issuerDid"] = keys.Pinned
	}
	return req, true
}

// keyMap is the publicKeys member ({did: base64url key}) of a facade that
// checks several credentials, built from keys for the issuers of creds. A
// nil answer means "no key source" (the facade then trusts no did:key on its
// own say-so).
func keyMap(keys Keys, creds ...map[string]any) map[string]any {
	if NoKeySource(keys) {
		return nil
	}
	out := map[string]any{}
	switch {
	case len(keys.Map) > 0:
		for d, k := range keys.Map {
			out[d] = b64url(k)
		}
	case keys.Resolver != nil:
		for _, c := range creds {
			if c == nil {
				continue
			}
			did := IssuerID(c["issuer"])
			if did == "" {
				continue
			}
			if k := keys.Resolver(did); k != nil {
				out[did] = b64url(k)
			}
		}
	case keys.Bare != nil:
		for _, c := range creds {
			if c == nil {
				continue
			}
			if did := IssuerID(c["issuer"]); strings.HasPrefix(did, "did:key:") {
				out[did] = b64url(keys.Bare)
			}
		}
	}
	return out
}

// pubMap is the publicKeys member for a plain {did: key} map.
func pubMap(m map[string]ed25519.PublicKey) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for d, k := range m {
		out[d] = b64url(k)
	}
	return out
}

// setList turns a trusted set into a sorted-free list (nil for nil).
func setList(s map[string]bool) []any {
	if s == nil {
		return nil
	}
	out := make([]any, 0, len(s))
	for d, ok := range s {
		if ok {
			out = append(out, d)
		}
	}
	return out
}

// anyMaps turns a list of credentials into a JSON list.
func anyMaps(ms []map[string]any) []any {
	out := make([]any, len(ms))
	for i, m := range ms {
		out[i] = m
	}
	return out
}

// with merges extra members into req.
func with(req map[string]any, kv ...any) map[string]any {
	for i := 0; i+1 < len(kv); i += 2 {
		req[kv[i].(string)] = kv[i+1]
	}
	return req
}

// build runs the core's robotics builder name for s: the core prepares the
// credential with s's public key, s signs the signing input, and the core
// attaches the signature and checks it. req is the builder's request without
// its seed. The signer must hold its Ed25519 key in this process.
func build(s *signer.Signer, name string, req map[string]any) (map[string]any, error) {
	if s == nil {
		return nil, errors.New("robotics: a signer is required")
	}
	pub := s.PublicKeyEd25519()
	req["publicKey"] = b64(pub)
	prep, err := rcallObject("prepare:"+name, req)
	if err != nil {
		return nil, errors.New("robotics: " + err.Error())
	}
	input, _ := prep["signingInput"].(string)
	msg, err := base64.StdEncoding.DecodeString(input)
	if err != nil {
		return nil, errors.New("robotics: the core gave no signing input")
	}
	sig, err := s.SignBytes(msg)
	if err != nil {
		return nil, fmt.Errorf("attach proof: %w", err)
	}
	cred, err := rcallObject("finish", map[string]any{
		"credential": prep["credential"], "signature": b64(sig), "publicKey": b64(pub),
	})
	if err != nil {
		return nil, errors.New("robotics: " + err.Error())
	}
	return cred, nil
}

// withParams is a builder request whose only member is params.
func withParams(p map[string]any) map[string]any { return map[string]any{"params": p} }

// optTime is a protocol time, or nil (absent) for the zero time.
func optTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return iso(t)
}

// optPositiveInt keeps a positive number and sends anything else as JSON null
// (absent), so the core's default applies.
func optPositiveInt(n int) any {
	if n <= 0 {
		return nil
	}
	return n
}

// windowArgs fills validFrom (from, or now when zero) and validUntil
// (validSeconds after it, when positive) after checking the lifetime.
func windowArgs(p map[string]any, from time.Time, validSeconds int, fromKey string) (time.Time, error) {
	if err := signer.CheckLifetime(validSeconds); err != nil {
		return time.Time{}, err
	}
	if from.IsZero() {
		from = time.Now().UTC()
	}
	p[fromKey] = iso(from)
	if validSeconds > 0 {
		p["validUntil"] = iso(from.Add(time.Duration(validSeconds) * time.Second))
	}
	return from, nil
}

// paramsSubject runs a params-style verifier facade on cred with keys (see
// paramKeys) and extra members, and answers cred's own subject when the core
// accepts it.
func paramsSubject(name string, cred map[string]any, keys Keys, now time.Time, extra map[string]any) (bool, map[string]any) {
	if cred == nil {
		return false, nil
	}
	p, why := paramKeys(cred, keys)
	if why != "" {
		return false, nil
	}
	for k, v := range extra {
		p[k] = v
	}
	p["credential"] = cred
	p["now"] = nowArg(now)
	return verifiedSubject(name, map[string]any{"params": p, "publicKey": p["publicKey"]}, cred)
}
