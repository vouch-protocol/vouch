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

	"github.com/cloudflare/circl/sign"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/pqdefault"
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
	// The signer's walk: text must be UTF-8, and a float must not be a whole
	// number outside the 64-bit range, in any shape encoding/json writes.
	if err := core.CheckExactJSON(req); err != nil {
		if errors.Is(err, core.ErrNotUTF8) {
			return nil, errors.New("robotics: a string is not UTF-8")
		}
		return nil, err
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
			return nil, errors.New(ce.Msg)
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
// the keyField and issuerDid members of its request, with keys'
// post-quantum rule (withRule). ok is false when the caller's key source has
// no key for the issuer (a map miss, a resolver that knows nothing), which
// refuses the credential.
func singleKey(cred map[string]any, keys Keys, keyField string) (req map[string]any, ok bool) {
	req = withRule(map[string]any{}, keys)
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

// Signing is the signer's choice for a builder that takes its inputs one by
// one. Leave it out for the default.
type Signing struct {
	// PostQuantum says whether the credential carries the ML-DSA proof beside
	// the Ed25519 one. nil, the default, means yes, so the signer needs its
	// ML-DSA key. signer.Bool(false) signs with the Ed25519 key alone.
	PostQuantum *bool
}

// signing is the PostQuantum choice of a builder's optional Signing.
func signing(how []Signing) *bool {
	if len(how) == 0 {
		return nil
	}
	return how[0].PostQuantum
}

// CheckRule is the post-quantum rule of a check that takes no Keys and no
// options struct of its own. Leave it out for the default.
type CheckRule struct {
	// MLDSAKeys are the ML-DSA public keys you know, by DID. A credential from
	// one of these DIDs must carry a good ML-DSA proof under that key, even
	// with RequirePostQuantum false.
	MLDSAKeys map[string]sign.PublicKey
	// RequirePostQuantum: nil, the default, means true: a credential with the
	// Ed25519 proof alone is refused, and so is a proof set whose issuer has
	// no key in MLDSAKeys. signer.Bool(false) lets the Ed25519 proof decide
	// when the issuer's ML-DSA key is not known.
	RequirePostQuantum *bool
}

// ruleKeys is the rule of a CheckRule as Keys, for withRule.
func ruleKeys(rules []CheckRule) []Keys {
	out := make([]Keys, len(rules))
	for i, r := range rules {
		out[i] = optRule(r.MLDSAKeys, r.RequirePostQuantum)
	}
	return out
}

// optRule is the rule of an options struct (its MLDSAKeys and
// RequirePostQuantum) as Keys, for withRule.
func optRule(mldsaKeys map[string]sign.PublicKey, requirePostQuantum *bool) Keys {
	return Keys{MLDSAKeys: mldsaKeys, RequirePostQuantum: requirePostQuantum}
}

// withRule sets the post-quantum rule of a check on its request: the
// top-level members requirePostQuantum and, when any key is known,
// mldsaKeys. With several Keys the stricter choice wins: the proof is
// required when any of them requires it, and the known ML-DSA keys are
// all of theirs. A Keys that names no key and no rule (a second key source
// left empty) has no say. With none, the default holds.
func withRule(req map[string]any, keys ...Keys) map[string]any {
	said := false
	require := false
	known := map[string]sign.PublicKey{}
	for _, k := range keys {
		if len(keys) > 1 && NoKeySource(k) && k.Pinned == "" && k.RequirePostQuantum == nil && len(k.MLDSAKeys) == 0 {
			continue
		}
		said = true
		if pqdefault.Resolve(k.RequirePostQuantum) {
			require = true
		}
		for did, key := range k.MLDSAKeys {
			known[did] = key
		}
	}
	if !said {
		require = pqdefault.On()
	}
	req["requirePostQuantum"] = require
	if len(known) > 0 {
		req["mldsaKeys"] = signer.MLDSAKeysText(known)
	}
	return req
}

// build runs the core's robotics builder name for s: the core prepares the
// credential with s's public key, s signs the signing input, and the core
// attaches the signature and checks it. With the post-quantum choice on (the
// default) the core then adds s's ML-DSA proof, so the credential carries
// both. req is the builder's request without its seed. The signer must hold
// its Ed25519 key in this process, and its ML-DSA key too unless postQuantum
// is signer.Bool(false).
func build(s *signer.Signer, name string, req map[string]any, postQuantum *bool) (map[string]any, error) {
	if s == nil {
		return nil, errors.New("robotics: a signer is required")
	}
	both := pqdefault.Resolve(postQuantum)
	if both && (s.PublicKeyMLDSA() == nil || !s.HoldsPrivateKey()) {
		// A signer that cannot make the ML-DSA proof is refused before
		// anything is signed, in FinishRobotics' own words: it refuses such a
		// signer before it reads its request.
		if _, err := s.FinishRobotics(nil, true); err != nil {
			return nil, err
		}
		return nil, errors.New("robotics: this signer cannot sign with an ML-DSA key")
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
	out, err := s.FinishRobotics(map[string]any{
		"credential": prep["credential"], "signature": b64(sig), "publicKey": b64(pub),
	}, both)
	if err != nil {
		return nil, errors.New("robotics: " + err.Error())
	}
	dec := json.NewDecoder(bytes.NewReader(out))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	cred, _ := numbers(v).(map[string]any)
	return cred, nil
}

// ProofReference is how another record names record's proof: one proof
// gives its proofValue, and the Ed25519 + ML-DSA proof set gives "u" and the
// base64url (no padding) SHA-256 of the JCS form of {cryptosuite:
// proofValue} over both members. Anything else gives "" (none). A wear
// attestation's prevProof, a consent token reference and a handover
// reference use it.
func ProofReference(record map[string]any) string {
	if record == nil {
		return ""
	}
	v, err := rcallValue("proof_reference", withParams(map[string]any{"record": record}))
	if err != nil {
		return ""
	}
	ref, _ := v.(string)
	return ref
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
	return verifiedSubject(name, withRule(keyedRequest(p), keys), cred)
}
