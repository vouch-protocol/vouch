package signer

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
)

// ---------------------------------------------------------------------------
// Building signed did:webvh logs in tests
// ---------------------------------------------------------------------------

type webvhTestKey struct {
	priv ed25519.PrivateKey
	mk   string
}

func newWebvhTestKey(t *testing.T, seed byte) webvhTestKey {
	t.Helper()
	s := make([]byte, ed25519.SeedSize)
	s[31] = seed
	priv := ed25519.NewKeyFromSeed(s)
	mk, err := EncodeEd25519Public(priv.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	return webvhTestKey{priv: priv, mk: mk}
}

func (k webvhTestKey) method() string { return "did:key:" + k.mk + "#" + k.mk }

func replaceDeep(value any, old, replacement string) any {
	switch v := value.(type) {
	case string:
		return strings.ReplaceAll(v, old, replacement)
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, inner := range v {
			out[k] = replaceDeep(inner, old, replacement)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, inner := range v {
			out[i] = replaceDeep(inner, old, replacement)
		}
		return out
	}
	return value
}

// webvhLog builds a signed did:webvh log entry by entry.
type webvhLog struct {
	t       *testing.T
	scid    string
	did     string
	prevID  string
	entries []map[string]any
}

const webvhTestDIDTemplate = "did:webvh:{SCID}:example.com"

// newWebvhLog starts a log: params and state may write the SCID as {SCID}.
func newWebvhLog(t *testing.T, params, state map[string]any, at string, signers ...webvhTestKey) *webvhLog {
	t.Helper()
	params["method"] = DIDWebVHMethod
	params["scid"] = webvhSCIDPlaceholder
	entry := map[string]any{
		"versionId":   webvhSCIDPlaceholder,
		"versionTime": at,
		"parameters":  params,
		"state":       state,
	}
	scid, err := webvhJCSHash(entry)
	if err != nil {
		t.Fatal(err)
	}
	entry = replaceDeep(entry, webvhSCIDPlaceholder, scid).(map[string]any)
	l := &webvhLog{t: t, scid: scid, did: strings.ReplaceAll(webvhTestDIDTemplate, webvhSCIDPlaceholder, scid)}
	l.finish(entry, scid, signers)
	return l
}

func (l *webvhLog) finish(entry map[string]any, predecessor string, signers []webvhTestKey) {
	l.t.Helper()
	entry["versionId"] = predecessor
	hash, err := webvhJCSHash(entry)
	if err != nil {
		l.t.Fatal(err)
	}
	number := len(l.entries) + 1
	entry["versionId"] = itoa(number) + "-" + hash
	var proofs []any
	for _, k := range signers {
		proof := map[string]any{
			"type":               webvhProofType,
			"cryptosuite":        CryptosuiteEddsaJcs2022,
			"verificationMethod": k.method(),
			"created":            entry["versionTime"],
			"proofPurpose":       webvhProofPurpose,
		}
		message, err := HashData(entry, proof)
		if err != nil {
			l.t.Fatal(err)
		}
		proof["proofValue"] = "z" + b58Encode(ed25519.Sign(k.priv, message))
		proofs = append(proofs, proof)
	}
	entry["proof"] = proofs
	l.entries = append(l.entries, entry)
	l.prevID = entry["versionId"].(string)
}

// add appends an entry; state may write the DID as {DID}.
func (l *webvhLog) add(params, state map[string]any, at string, signers ...webvhTestKey) *webvhLog {
	l.t.Helper()
	entry := map[string]any{
		"versionTime": at,
		"parameters":  params,
		"state":       replaceDeep(state, "{DID}", l.did),
	}
	l.finish(entry, l.prevID, signers)
	return l
}

func (l *webvhLog) bytes() []byte {
	l.t.Helper()
	var out []byte
	for _, e := range l.entries {
		line, err := json.Marshal(e)
		if err != nil {
			l.t.Fatal(err)
		}
		out = append(append(out, line...), '\n')
	}
	return out
}

func itoa(n int) string { return big.NewInt(int64(n)).String() }

// webvhDocument is a DID document listing an Ed25519 key (#key-1) for
// authentication and assertions, and optionally an ML-DSA-44 key (#key-2).
func webvhDocument(did, edKey, mlKey string, assertion ...string) map[string]any {
	methods := []any{map[string]any{
		"id": did + "#key-1", "type": "Multikey", "controller": did, "publicKeyMultibase": edKey,
	}}
	if mlKey != "" {
		methods = append(methods, map[string]any{
			"id": did + "#key-2", "type": "Multikey", "controller": did, "publicKeyMultibase": mlKey,
		})
	}
	if assertion == nil {
		assertion = []string{"#key-1"}
		if mlKey != "" {
			assertion = append(assertion, "#key-2")
		}
	}
	refs := make([]any, len(assertion))
	for i, a := range assertion {
		refs[i] = a
	}
	return map[string]any{
		"@context":           []any{"https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"},
		"id":                 did,
		"verificationMethod": methods,
		"authentication":     []any{"#key-1"},
		"assertionMethod":    refs,
	}
}

func webvhNow(t *testing.T) time.Time {
	t.Helper()
	now, err := ParseProtocolTime("2026-11-30T00:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	return now
}

func wantWebvhError(t *testing.T, err error, code, text string, entry int) {
	t.Helper()
	var refused *DIDWebVHError
	if !errors.As(err, &refused) {
		t.Fatalf("got %v, want %s %q entry %d", err, code, text, entry)
	}
	if refused.Code != code || refused.Text != text || refused.Entry != entry {
		t.Fatalf("got %s %q entry %d, want %s %q entry %d", refused.Code, refused.Text, refused.Entry, code, text, entry)
	}
}

// ---------------------------------------------------------------------------
// Reading lines: the same answers as the Python reference
// ---------------------------------------------------------------------------

// Computed with vouch.did_webvh._read_line (the Python reference) for each
// line as entry 1 with the default limits. encoding/json alone would accept
// most of the refused ones (it keeps the last repeated name and reads a lone
// surrogate as U+FFFD), so each is looked for on the raw text.
const webvhPythonLines = `[
{"name":"repeat-top","line":"{\"a\":1,\"a\":2}","code":"invalidDid","text":"a DID log line repeats a member name"},
{"name":"repeat-nested","line":"{\"a\":{\"b\":1,\"b\":2}}","code":"invalidDid","text":"a DID log line repeats a member name"},
{"name":"repeat-in-list","line":"{\"a\":[{\"x\":1,\"x\":1}]}","code":"invalidDid","text":"a DID log line repeats a member name"},
{"name":"surrogate-name","line":"{\"\\ud800\":1}","code":"invalidDid","text":"a DID log line holds text that is not valid Unicode"},
{"name":"surrogate-low","line":"{\"a\":\"\\udc00\"}","code":"invalidDid","text":"a DID log line holds text that is not valid Unicode"},
{"name":"surrogate-high-then-letter","line":"{\"a\":\"\\ud800\\u0041\"}","code":"invalidDid","text":"a DID log line holds text that is not valid Unicode"},
{"name":"surrogate-pair","line":"{\"a\":\"\\ud83d\\ude00\"}","code":"invalidDid","text":"a DID log entry is missing a member"},
{"name":"surrogate-pair-upper","line":"{\"a\":\"\\uD800\\uDC00\"}","code":"invalidDid","text":"a DID log entry is missing a member"},
{"name":"surrogate-two-highs","line":"{\"a\":\"\\ud800\\ud800\"}","code":"invalidDid","text":"a DID log line holds text that is not valid Unicode"},
{"name":"surrogate-pair-max","line":"{\"a\":\"\\udbff\\udfff\"}","code":"invalidDid","text":"a DID log entry is missing a member"},
{"name":"repeat-surrogate-names","line":"{\"\\ud800\":1,\"\\ud800\":2}","code":"invalidDid","text":"a DID log line repeats a member name"},
{"name":"repeat-after-surrogate","line":"{\"a\":\"\\ud800\",\"a\":1}","code":"invalidDid","text":"a DID log line repeats a member name"},
{"name":"int-2^53","line":"{\"a\":9007199254740992}","code":"invalidDid","text":"a DID log line holds a number beyond 2^53 - 1, which not every reader holds exactly"},
{"name":"int-minus-2^53","line":"{\"a\":-9007199254740992}","code":"invalidDid","text":"a DID log line holds a number beyond 2^53 - 1, which not every reader holds exactly"},
{"name":"int-max-safe","line":"{\"a\":9007199254740991}","code":"invalidDid","text":"a DID log entry is missing a member"},
{"name":"float-rounds-up","line":"{\"a\":9007199254740991.5}","code":"invalidDid","text":"a DID log line holds a number beyond 2^53 - 1, which not every reader holds exactly"},
{"name":"float-1e400","line":"{\"a\":1e400}","code":"invalidDid","text":"a DID log line holds a number beyond 2^53 - 1, which not every reader holds exactly"},
{"name":"float-minus-1e400","line":"{\"a\":-1e400}","code":"invalidDid","text":"a DID log line holds a number beyond 2^53 - 1, which not every reader holds exactly"},
{"name":"float-1e-400","line":"{\"a\":1e-400}","code":"invalidDid","text":"a DID log entry is missing a member"},
{"name":"nan","line":"{\"a\":NaN}","code":"invalidDid","text":"a DID log line is not valid JSON"},
{"name":"infinity","line":"{\"a\":Infinity}","code":"invalidDid","text":"a DID log line is not valid JSON"},
{"name":"minus-infinity","line":"{\"a\":-Infinity}","code":"invalidDid","text":"a DID log line is not valid JSON"},
{"name":"leading-zero","line":"{\"a\":01}","code":"invalidDid","text":"a DID log line is not valid JSON"},
{"name":"trailing-dot","line":"{\"a\":1.}","code":"invalidDid","text":"a DID log line is not valid JSON"},
{"name":"nul-escape","line":"{\"a\":\"x\\u0000\"}","code":"invalidDid","text":"a DID log entry is missing a member"},
{"name":"raw-tab-in-string","line":"{\"a\":\"tab\t\"}","code":"invalidDid","text":"a DID log line is not valid JSON"},
{"name":"spaces","line":"{\"a\" : 1 }","code":"invalidDid","text":"a DID log entry is missing a member"},
{"name":"two-objects","line":"{\"a\":1}{\"b\":2}","code":"invalidDid","text":"a DID log line is not valid JSON"},
{"name":"error-before-repeat-closes","line":"{\"a\":1,\"a\":x}","code":"invalidDid","text":"a DID log line is not valid JSON"},
{"name":"number-before-repeat","line":"{\"a\":1,\"b\":99999999999999999999,\"a\":2}","code":"invalidDid","text":"a DID log line holds a number beyond 2^53 - 1, which not every reader holds exactly"},
{"name":"inner-repeat-before-number","line":"{\"a\":{\"b\":1,\"b\":2},\"c\":1e400}","code":"invalidDid","text":"a DID log line repeats a member name"},
{"name":"surrogate-then-number","line":"{\"a\":\"\\ud800\",\"b\":1e400}","code":"invalidDid","text":"a DID log line holds a number beyond 2^53 - 1, which not every reader holds exactly"},
{"name":"short-escape","line":"{\"a\":\"\\u12\"}","code":"invalidDid","text":"a DID log line is not valid JSON"},
{"name":"bad-escape","line":"{\"a\":\"\\x\"}","code":"invalidDid","text":"a DID log line is not valid JSON"},
{"name":"leading-space","line":" {\"a\":1}","code":"invalidDid","text":"a DID log line is not one JSON object"},
{"name":"trailing-space","line":"{\"a\":1} ","code":"invalidDid","text":"a DID log line is not one JSON object"},
{"name":"bad-literal","line":"{\"a\":true,\"b\":nul}","code":"invalidDid","text":"a DID log line is not valid JSON"},
{"name":"minus-zero","line":"{\"a\":-0}","code":"invalidDid","text":"a DID log entry is missing a member"},
{"name":"exponent","line":"{\"a\":1E+2}","code":"invalidDid","text":"a DID log entry is missing a member"},
{"name":"lone-minus","line":"{\"a\":-}","code":"invalidDid","text":"a DID log line is not valid JSON"},
{"name":"trailing-comma","line":"{\"a\":1,}","code":"invalidDid","text":"a DID log line is not valid JSON"},
{"name":"only-comma","line":"{,}","code":"invalidDid","text":"a DID log line is not valid JSON"},
{"name":"list-trailing-comma","line":"{\"a\":[1,2,]}","code":"invalidDid","text":"a DID log line is not valid JSON"},
{"name":"cr-inside","line":"{\"a\":\r1}","code":"invalidDid","text":"a DID log entry is missing a member"},
{"name":"cr-at-end","line":"{\"a\":1}\r","code":"invalidDid","text":"the DID log uses CRLF line endings"},
{"name":"bool-true-keyword-case","line":"{\"a\":True}","code":"invalidDid","text":"a DID log line is not valid JSON"},
{"name":"empty-name-repeat","line":"{\"\":1,\"\":2}","code":"invalidDid","text":"a DID log line repeats a member name"},
{"name":"names-differ-by-escape","line":"{\"a\":1,\"\\u0061\":2}","code":"invalidDid","text":"a DID log line repeats a member name"}
]`

func TestDIDWebVHLinesMatchPython(t *testing.T) {
	var cases []struct{ Name, Line, Code, Text string }
	if err := json.Unmarshal([]byte(webvhPythonLines), &cases); err != nil {
		t.Fatal(err)
	}
	// Lines too long to write out, also computed with the Python reference.
	deep := func(n int) string { return strings.Repeat("[", n) + strings.Repeat("]", n) }
	tooDeep := "a DID log line is nested too deeply"
	missing := "a DID log entry is missing a member"
	cases = append(cases,
		struct{ Name, Line, Code, Text string }{"deep-list", `{"a":[` + deep(70) + `]}`, "invalidDid", tooDeep},
		struct{ Name, Line, Code, Text string }{"brackets-in-string", `{"a":"` + strings.Repeat("[", 70) + `"}`, "invalidDid", missing},
		struct{ Name, Line, Code, Text string }{"unterminated-escaped-quote", `{"a":"\"` + strings.Repeat("[", 70) + `}`, "invalidDid", "a DID log line is not valid JSON"},
		struct{ Name, Line, Code, Text string }{"long-digits", `{"a":` + strings.Repeat("1", 5000) + `}`, "invalidDid",
			"a DID log line holds a number beyond 2^53 - 1, which not every reader holds exactly"},
		struct{ Name, Line, Code, Text string }{"depth-64-ok", `{"a":` + deep(63) + `}`, "invalidDid", missing},
		struct{ Name, Line, Code, Text string }{"depth-65", `{"a":` + deep(64) + `}`, "invalidDid", tooDeep},
		struct{ Name, Line, Code, Text string }{"closing-first", `{]]]` + strings.Repeat("[", 70) + `}`, "invalidDid", tooDeep},
		struct{ Name, Line, Code, Text string }{"escaped-backslash-end", `{"a":"\\"` + strings.Repeat("[", 70) + `}`, "invalidDid", tooDeep},
	)
	if len(cases) != 56 {
		t.Fatalf("%d cases", len(cases))
	}
	for _, c := range cases {
		_, err := readWebvhLine([]byte(c.Line), 1, DefaultDIDWebVHLimits())
		var refused *DIDWebVHError
		if !errors.As(err, &refused) || refused.Code != c.Code || refused.Text != c.Text || refused.Entry != 1 {
			t.Errorf("%s: got %v, want %s %q", c.Name, err, c.Code, c.Text)
		}
	}
}

// ---------------------------------------------------------------------------
// Logs built here
// ---------------------------------------------------------------------------

func TestDIDWebVHBuiltLogResolves(t *testing.T) {
	k1, k2 := newWebvhTestKey(t, 1), newWebvhTestKey(t, 2)
	assertion := newWebvhTestKey(t, 100)
	l := newWebvhLog(t,
		map[string]any{"updateKeys": []any{k1.mk}},
		webvhDocument(webvhTestDIDTemplate, assertion.mk, ""),
		"2025-01-01T00:00:00Z", k1)
	// Rotation: entry 2 names k2 and is signed by k1, entry 3 by k2.
	l.add(map[string]any{"updateKeys": []any{k2.mk}}, webvhDocument("{DID}", assertion.mk, ""), "2025-01-02T00:00:00Z", k1)
	l.add(map[string]any{"ttl": json.Number("60"), "watchers": []any{"https://w.example.com"}},
		webvhDocument("{DID}", assertion.mk, ""), "2025-01-03T00:00:00+00:00", k2)
	log := l.bytes()

	result, err := VerifyDIDWebVHLog(l.did, log, webvhNow(t), DIDWebVHOptions{})
	if err != nil {
		t.Fatal(err)
	}
	m := result.Metadata
	if result.VersionNumber != 3 || result.LatestVersionID != l.prevID || m.VersionID != l.prevID ||
		m.Created != "2025-01-01T00:00:00Z" || m.Updated != "2025-01-03T00:00:00+00:00" || m.TTL != "60" ||
		m.SCID != l.scid || m.Portable || m.Deactivated || len(m.Watchers) != 1 || len(m.Witness) != 0 {
		t.Fatalf("unexpected resolution %+v", result)
	}
	if docID(result.Document) != l.did {
		t.Fatalf("document id %v", result.Document["id"])
	}

	one := 1
	first, err := VerifyDIDWebVHLog(l.did, log, webvhNow(t), DIDWebVHOptions{VersionNumber: &one})
	if err != nil || first.VersionNumber != 1 || first.Metadata.Updated != m.Updated || first.Metadata.TTL != "60" {
		t.Fatalf("version 1: %+v %v", first, err)
	}

	// A log signed for another DID's domain does not resolve this DID.
	other := strings.Replace(l.did, "example.com", "example.org", 1)
	_, err = VerifyDIDWebVHLog(other, log, webvhNow(t), DIDWebVHOptions{})
	wantWebvhError(t, err, DIDWebVHInvalidDID, "no entry's state id is the DID being resolved", 0)

	// The did:web DID at the same place is never the did:webvh one.
	if _, err := ParseDIDWebVH("did:web:example.com"); err == nil {
		t.Fatal("a did:web DID parsed as did:webvh")
	}
}

// One bad entry refuses the whole log, even for a query that names an
// earlier, valid entry.
func TestDIDWebVHWholeLogFailsForEarlierQuery(t *testing.T) {
	k1, k2 := newWebvhTestKey(t, 1), newWebvhTestKey(t, 2)
	l := newWebvhLog(t, map[string]any{"updateKeys": []any{k1.mk}}, webvhDocument(webvhTestDIDTemplate, k1.mk, ""), "2025-01-01T00:00:00Z", k1)
	l.add(map[string]any{}, webvhDocument("{DID}", k1.mk, ""), "2025-01-02T00:00:00Z", k2) // k2 is not an update key
	one := 1
	_, err := VerifyDIDWebVHLog(l.did, l.bytes(), webvhNow(t), DIDWebVHOptions{VersionNumber: &one})
	wantWebvhError(t, err, DIDWebVHInvalidDID, "a log entry proof is not made by an authorized update key", 2)
}

// A repeated member name inside a proof is refused, although encoding/json
// would read the line with the last copy.
func TestDIDWebVHRepeatedProofMember(t *testing.T) {
	k1 := newWebvhTestKey(t, 1)
	l := newWebvhLog(t, map[string]any{"updateKeys": []any{k1.mk}}, webvhDocument(webvhTestDIDTemplate, k1.mk, ""), "2025-01-01T00:00:00Z", k1)
	log := l.bytes()
	if _, err := VerifyDIDWebVHLog(l.did, log, webvhNow(t), DIDWebVHOptions{}); err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Replace(log, []byte(`"proofPurpose":"assertionMethod"`),
		[]byte(`"proofPurpose":"authentication","proofPurpose":"assertionMethod"`), 1)
	_, err := VerifyDIDWebVHLog(l.did, tampered, webvhNow(t), DIDWebVHOptions{})
	wantWebvhError(t, err, DIDWebVHInvalidDID, "a DID log line repeats a member name", 1)
}

// Signature encodings are refused before verification exactly where the
// Python reference refuses them.
func TestDIDWebVHSignatureEncodings(t *testing.T) {
	k1 := newWebvhTestKey(t, 1)
	l := newWebvhLog(t, map[string]any{"updateKeys": []any{k1.mk}}, webvhDocument(webvhTestDIDTemplate, k1.mk, ""), "2025-01-01T00:00:00Z", k1)
	proof := l.entries[0]["proof"].([]any)[0].(map[string]any)
	good := proof["proofValue"].(string)
	sig, err := b58Decode(good[1:])
	if err != nil || len(sig) != 64 {
		t.Fatal("proofValue")
	}
	le := func(n *big.Int) []byte { return reverseBytes(n.FillBytes(make([]byte, 32))) }
	withR := func(r []byte) []byte { return append(append([]byte{}, r...), sig[32:]...) }

	// S + L: the same signature, written so S is not below the group order.
	s := new(big.Int).SetBytes(reverseBytes(sig[32:]))
	malleable := append(append([]byte{}, sig[:32]...), le(new(big.Int).Add(s, ed25519GroupOrder))...)
	// R = the identity, R with y = p (not canonical), R = (0, 1) with the sign
	// bit set: all refused as encodings.
	identity := le(big.NewInt(1))
	nonCanonical := le(edP)
	negativeZero := le(big.NewInt(1))
	negativeZero[31] |= 0x80
	// A canonical R that is not a curve point decodes, then fails to verify.
	var offCurve []byte
	for y := int64(2); offCurve == nil; y++ {
		enc := le(big.NewInt(y))
		if _, err := decodeEdPoint(enc); errors.Is(err, ErrEd25519NotOnCurve) {
			offCurve = enc
		}
	}

	cases := []struct {
		name string
		sig  []byte
		text string
	}{
		{"s-plus-l", malleable, "a log entry proof's proofValue is not an Ed25519 signature"},
		{"r-identity", withR(identity), "a log entry proof's proofValue is not an Ed25519 signature"},
		{"r-not-canonical", withR(nonCanonical), "a log entry proof's proofValue is not an Ed25519 signature"},
		{"r-negative-zero", withR(negativeZero), "a log entry proof's proofValue is not an Ed25519 signature"},
		{"r-off-curve", withR(offCurve), "a log entry proof does not verify"},
		{"63-bytes", sig[:63], "a log entry proof's proofValue is not an Ed25519 signature"},
	}
	for _, c := range cases {
		proof["proofValue"] = "z" + b58Encode(c.sig)
		_, err := VerifyDIDWebVHLog(l.did, l.bytes(), webvhNow(t), DIDWebVHOptions{})
		var refused *DIDWebVHError
		if !errors.As(err, &refused) || refused.Text != c.text || refused.Entry != 1 {
			t.Errorf("%s: got %v, want %q", c.name, err, c.text)
		}
	}
	proof["proofValue"] = good
	if _, err := VerifyDIDWebVHLog(l.did, l.bytes(), webvhNow(t), DIDWebVHOptions{}); err != nil {
		t.Fatal(err)
	}
}

func TestDIDWebVHFutureAndClock(t *testing.T) {
	k1 := newWebvhTestKey(t, 1)
	future := time.Now().UTC().Add(time.Hour).Format("2006-01-02T15:04:05Z")
	l := newWebvhLog(t, map[string]any{"updateKeys": []any{k1.mk}}, webvhDocument(webvhTestDIDTemplate, k1.mk, ""), future, k1)
	// The zero time means the current clock.
	_, err := VerifyDIDWebVHLog(l.did, l.bytes(), time.Time{}, DIDWebVHOptions{})
	wantWebvhError(t, err, DIDWebVHInvalidDID, "a versionTime is more than five minutes in the future", 1)
	// Four minutes ahead is within the tolerance; six is not.
	at, _ := ParseProtocolTime(future)
	if _, err := VerifyDIDWebVHLog(l.did, l.bytes(), at.Add(-4*time.Minute), DIDWebVHOptions{}); err != nil {
		t.Fatal(err)
	}
	_, err = VerifyDIDWebVHLog(l.did, l.bytes(), at.Add(-6*time.Minute), DIDWebVHOptions{})
	wantWebvhError(t, err, DIDWebVHInvalidDID, "a versionTime is more than five minutes in the future", 1)
}

func TestDIDWebVHCallerMistakes(t *testing.T) {
	k1 := newWebvhTestKey(t, 1)
	l := newWebvhLog(t, map[string]any{"updateKeys": []any{k1.mk}}, webvhDocument(webvhTestDIDTemplate, k1.mk, ""), "2025-01-01T00:00:00Z", k1)
	log := l.bytes()
	one, id, bad := 1, l.prevID, "seen"
	for name, opts := range map[string]DIDWebVHOptions{
		"two queries":    {VersionNumber: &one, VersionID: &id},
		"negative limit": {Limits: DIDWebVHLimits{MaxProofs: -1}},
		"over 5 MiB":     {Limits: DIDWebVHLimits{MaxBytes: DIDWebVHMaxLogBytes + 1}},
		"seen not an id": {SeenVersionID: &bad},
	} {
		_, err := VerifyDIDWebVHLog(l.did, log, webvhNow(t), opts)
		var refused *DIDWebVHError
		if err == nil || errors.As(err, &refused) {
			t.Errorf("%s: got %v, want a plain error", name, err)
		}
	}
	// 5 MiB itself is allowed.
	if _, err := VerifyDIDWebVHLog(l.did, log, webvhNow(t), DIDWebVHOptions{Limits: DIDWebVHLimits{MaxBytes: DIDWebVHMaxLogBytes}}); err != nil {
		t.Fatal(err)
	}
}

func TestDIDWebVHPrefixKeepsItsColon(t *testing.T) {
	if IsDIDWebVH("did:web:example.com") || IsDIDWebVH("did:webvhx:a") || !IsDIDWebVH("did:webvh:x") {
		t.Fatal("prefix check")
	}
	// A did:webvh trusted root is that exact DID, checked strictly.
	scid := strings.Repeat("Q", 46)
	root := "did:webvh:" + scid + ":example.com"
	if got, err := NormalizeTrustedRoot(root); err != nil || got != root {
		t.Fatalf("root %q: %q %v", root, got, err)
	}
	for _, bad := range []string{"did:webvh:" + scid + ":localhost.", "did:webvh:short:example.com", "did:webvh:" + scid + ":example.com#key-1"} {
		if _, err := NormalizeTrustedRoot(bad); !errors.Is(err, ErrTrustedRoot) {
			t.Errorf("root %q accepted (%v)", bad, err)
		}
	}
	// A bare domain is still did:web, never did:webvh.
	if got, _ := NormalizeTrustedRoot("example.com"); got != "did:web:example.com" {
		t.Fatalf("domain root %q", got)
	}
}

// ---------------------------------------------------------------------------
// The record of the highest version seen, and resolving through a fetcher
// ---------------------------------------------------------------------------

func TestMemoryVersionRecord(t *testing.T) {
	r, err := NewMemoryVersionRecord(2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewMemoryVersionRecord(-1); err == nil {
		t.Fatal("negative size accepted")
	}
	if err := r.Put("a", "nope"); err == nil {
		t.Fatal("a non-versionId was recorded")
	}
	_ = r.Put("a", "2-x")
	_ = r.Put("a", "1-y") // lower: ignored
	if v, _ := r.Get("a"); v != "2-x" {
		t.Fatalf("a = %q", v)
	}
	_ = r.Put("b", "1-b")
	_ = r.Put("a", "3-z") // moves a to the newest
	_ = r.Put("c", "1-c") // evicts b, the oldest
	if _, ok := r.Get("b"); ok {
		t.Fatal("b was kept")
	}
	if v, _ := r.Get("a"); v != "3-z" {
		t.Fatalf("a = %q", v)
	}
	if v, _ := r.Get("c"); v != "1-c" {
		t.Fatalf("c = %q", v)
	}
}

func TestResolveDIDWebVHThroughFetcher(t *testing.T) {
	k1 := newWebvhTestKey(t, 1)
	l := newWebvhLog(t, map[string]any{"updateKeys": []any{k1.mk}}, webvhDocument(webvhTestDIDTemplate, k1.mk, ""), "2025-01-01T00:00:00Z", k1)
	short := l.bytes()
	l.add(map[string]any{}, webvhDocument("{DID}", k1.mk, ""), "2025-01-02T00:00:00Z", k1)
	long := l.bytes()

	var asked []string
	serve := long
	fetch := func(url string) ([]byte, error) {
		asked = append(asked, url)
		return serve, nil
	}
	record, _ := NewMemoryVersionRecord(0)
	result, err := ResolveDIDWebVH(l.did, fetch, record, webvhNow(t), DIDWebVHOptions{})
	if err != nil || result.VersionNumber != 2 {
		t.Fatalf("%+v %v", result, err)
	}
	if len(asked) != 1 || asked[0] != "https://example.com/.well-known/did.jsonl" {
		t.Fatalf("fetched %v", asked)
	}
	if v, _ := record.Get(l.did); v != l.prevID {
		t.Fatalf("record %q", v)
	}
	// The same log served truncated later is refused.
	serve = short
	_, err = ResolveDIDWebVH(l.did, fetch, record, webvhNow(t), DIDWebVHOptions{})
	wantWebvhError(t, err, DIDWebVHInvalidDID, "the DID log is older than a version seen before", 0)

	// A bad DID is refused before anything is fetched.
	asked = nil
	_, err = ResolveDIDWebVH("did:webvh:"+l.scid+":app.localhost", fetch, nil, webvhNow(t), DIDWebVHOptions{})
	wantWebvhError(t, err, DIDWebVHInvalidDID, "localhost is not a did:webvh domain", 0)
	if len(asked) != 0 {
		t.Fatal("a refused DID was fetched")
	}
	// Fetch failures: a fetcher's own code passes through, anything else is
	// fetchFailed.
	_, err = ResolveDIDWebVH(l.did, func(string) ([]byte, error) {
		return nil, &DIDWebVHError{Code: DIDWebVHNotFound, Text: "the DID log was not found"}
	}, nil, webvhNow(t), DIDWebVHOptions{})
	wantWebvhError(t, err, DIDWebVHNotFound, "the DID log was not found", 0)
	_, err = ResolveDIDWebVH(l.did, func(string) ([]byte, error) { return nil, errors.New("dial tcp") }, nil, webvhNow(t), DIDWebVHOptions{})
	wantWebvhError(t, err, DIDWebVHFetchFailed, "the DID log could not be fetched", 0)
	// A body over the limit is tooLarge, however the fetcher read it.
	_, err = ResolveDIDWebVH(l.did, func(string) ([]byte, error) { return long, nil }, nil, webvhNow(t),
		DIDWebVHOptions{Limits: DIDWebVHLimits{MaxBytes: 100}})
	wantWebvhError(t, err, DIDWebVHTooLarge, "the DID log is larger than the limit", 0)
	if _, err := ResolveDIDWebVH(l.did, nil, nil, webvhNow(t), DIDWebVHOptions{}); err == nil {
		t.Fatal("no fetcher accepted")
	}
}

// ---------------------------------------------------------------------------
// The DID document key rules (vouch/did_web.py DIDDocument.assertion_key)
// ---------------------------------------------------------------------------

func TestDIDDocumentAssertionKey(t *testing.T) {
	const did = "did:webvh:QmUy89VrfryQ254CeHZzQfmcKqByPoKNGqYykP3SeXuegQ:example.com"
	ed := newWebvhTestKey(t, 7)
	mlPub, _, err := mldsa44.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mlRaw, _ := mlPub.MarshalBinary()
	ml, _ := EncodeMLDSA44Public(mlRaw)
	edRaw := ed.priv.Public().(ed25519.PublicKey)
	x := b64url(edRaw)

	vm := func(id, typ, controller string, material map[string]any) map[string]any {
		m := map[string]any{"id": id, "type": typ, "controller": controller}
		for k, v := range material {
			m[k] = v
		}
		return m
	}
	multibase := func(k string) map[string]any { return map[string]any{"publicKeyMultibase": k} }
	jwk := func(extra map[string]any) map[string]any {
		j := map[string]any{"kty": "OKP", "crv": "Ed25519", "x": x}
		for k, v := range extra {
			j[k] = v
		}
		return map[string]any{"publicKeyJwk": j}
	}
	doc := func(methods []any, assertion []any) map[string]any {
		return map[string]any{"id": did, "verificationMethod": methods, "assertionMethod": assertion}
	}

	cases := []struct {
		name string
		doc  map[string]any
		vm   string
		alg  string
		ok   bool
	}{
		{"relative ids", doc([]any{vm("#key-1", "Multikey", did, multibase(ed.mk))}, []any{"#key-1"}), did + "#key-1", "Ed25519", true},
		{"absolute ids", doc([]any{vm(did+"#key-1", "Multikey", did, multibase(ed.mk))}, []any{did + "#key-1"}), "#key-1", "Ed25519", true},
		{"embedded in assertionMethod", doc(nil, []any{vm("#key-1", "Multikey", did, multibase(ed.mk))}), did + "#key-1", "Ed25519", true},
		{"not listed for assertions", doc([]any{vm("#key-1", "Multikey", did, multibase(ed.mk))}, []any{"#key-2"}), did + "#key-1", "Ed25519", false},
		{"listed twice", doc([]any{vm("#key-1", "Multikey", did, multibase(ed.mk)), vm(did+"#key-1", "Multikey", did, multibase(ed.mk))}, []any{"#key-1"}), did + "#key-1", "Ed25519", false},
		{"another controller", doc([]any{vm("#key-1", "Multikey", "did:web:example.com", multibase(ed.mk))}, []any{"#key-1"}), did + "#key-1", "Ed25519", false},
		{"method of another DID", doc([]any{vm("#key-1", "Multikey", did, multibase(ed.mk))}, []any{"#key-1"}), "did:web:example.com#key-1", "Ed25519", false},
		{"no fragment", doc([]any{vm("#key-1", "Multikey", did, multibase(ed.mk))}, []any{"#key-1"}), did, "Ed25519", false},
		{"document of another DID", map[string]any{"id": "did:web:example.com", "verificationMethod": []any{vm("#key-1", "Multikey", did, multibase(ed.mk))}, "assertionMethod": []any{"#key-1"}}, did + "#key-1", "Ed25519", false},
		{"ML-DSA-44 Multikey", doc([]any{vm("#key-2", "Multikey", did, multibase(ml))}, []any{"#key-2"}), did + "#key-2", "ML-DSA-44", true},
		{"ML-DSA-44 asked as Ed25519", doc([]any{vm("#key-2", "Multikey", did, multibase(ml))}, []any{"#key-2"}), did + "#key-2", "Ed25519", false},
		{"Ed25519VerificationKey2020 multibase", doc([]any{vm("#key-1", "Ed25519VerificationKey2020", did, multibase(ed.mk))}, []any{"#key-1"}), did + "#key-1", "Ed25519", true},
		{"Ed25519VerificationKey2020 cannot hold ML-DSA", doc([]any{vm("#key-2", "Ed25519VerificationKey2020", did, multibase(ml))}, []any{"#key-2"}), did + "#key-2", "ML-DSA-44", false},
		{"unknown type", doc([]any{vm("#key-1", "EcdsaSecp256k1", did, multibase(ed.mk))}, []any{"#key-1"}), did + "#key-1", "Ed25519", false},
		{"two key materials", doc([]any{vm("#key-1", "Multikey", did, map[string]any{"publicKeyMultibase": ed.mk, "publicKeyJwk": map[string]any{}})}, []any{"#key-1"}), did + "#key-1", "Ed25519", false},
		{"no key material", doc([]any{vm("#key-1", "Multikey", did, nil)}, []any{"#key-1"}), did + "#key-1", "Ed25519", false},
		{"JWK", doc([]any{vm("#key-1", "JsonWebKey2020", did, jwk(nil))}, []any{"#key-1"}), did + "#key-1", "Ed25519", true},
		{"JWK for signatures", doc([]any{vm("#key-1", "JsonWebKey", did, jwk(map[string]any{"use": "sig", "key_ops": []any{"verify"}, "alg": "EdDSA"}))}, []any{"#key-1"}), did + "#key-1", "Ed25519", true},
		{"JWK private", doc([]any{vm("#key-1", "JsonWebKey2020", did, jwk(map[string]any{"d": x}))}, []any{"#key-1"}), did + "#key-1", "Ed25519", false},
		{"JWK for encryption", doc([]any{vm("#key-1", "JsonWebKey2020", did, jwk(map[string]any{"use": "enc"}))}, []any{"#key-1"}), did + "#key-1", "Ed25519", false},
		{"JWK not for verify", doc([]any{vm("#key-1", "JsonWebKey2020", did, jwk(map[string]any{"key_ops": []any{"sign"}}))}, []any{"#key-1"}), did + "#key-1", "Ed25519", false},
		{"JWK other alg", doc([]any{vm("#key-1", "JsonWebKey2020", did, jwk(map[string]any{"alg": "ES256"}))}, []any{"#key-1"}), did + "#key-1", "Ed25519", false},
		{"JWK x not canonical", doc([]any{vm("#key-1", "JsonWebKey2020", did, jwk(map[string]any{"x": x[:42] + nextB64(x[42])}))}, []any{"#key-1"}), did + "#key-1", "Ed25519", false},
		{"JWK as ML-DSA", doc([]any{vm("#key-1", "JsonWebKey2020", did, jwk(nil))}, []any{"#key-1"}), did + "#key-1", "ML-DSA-44", false},
		{"Multikey type with JWK", doc([]any{vm("#key-1", "Multikey", did, jwk(nil))}, []any{"#key-1"}), did + "#key-1", "Ed25519", false},
	}
	for _, c := range cases {
		raw, err := didDocumentAssertionKey(c.doc, did, c.vm, c.alg)
		if c.ok != (err == nil) {
			t.Errorf("%s: err %v, want ok=%v", c.name, err, c.ok)
			continue
		}
		if c.ok && c.alg == "Ed25519" && !bytes.Equal(raw, edRaw) {
			t.Errorf("%s: wrong key", c.name)
		}
	}

	publishes := []struct {
		name string
		doc  map[string]any
		want bool
	}{
		{"listed for assertions", doc([]any{vm("#key-2", "Multikey", did, multibase(ml))}, []any{"#key-2"}), true},
		{"embedded", doc(nil, []any{vm("#key-2", "Multikey", did, multibase(ml))}), true},
		{"only verificationMethod", doc([]any{vm("#key-2", "Multikey", did, multibase(ml))}, []any{"#key-1"}), false},
		{"another controller", doc([]any{vm("#key-2", "Multikey", "did:web:example.com", multibase(ml))}, []any{"#key-2"}), false},
		{"Ed25519 only", doc([]any{vm("#key-1", "Multikey", did, multibase(ed.mk))}, []any{"#key-1"}), false},
		{"document of another DID", map[string]any{"id": did + "x", "assertionMethod": []any{vm("#key-2", "Multikey", did, multibase(ml))}}, false},
	}
	for _, c := range publishes {
		if got := didDocumentPublishesMLDSA44(c.doc, did); got != c.want {
			t.Errorf("publishes %s: %v, want %v", c.name, got, c.want)
		}
	}
}

func b64url(raw []byte) string { return base64.RawURLEncoding.EncodeToString(raw) }

// nextB64 changes only the two low bits of the last base64url character of a
// 32-byte value: bits that decoding drops, so the text is no longer the
// canonical spelling of the same key.
func nextB64(c byte) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	i := strings.IndexByte(alphabet, c)
	return string(alphabet[(i&^3)|((i+1)&3)])
}

// ---------------------------------------------------------------------------
// VerifyWith with a did:webvh issuer
// ---------------------------------------------------------------------------

type webvhIssuer struct {
	signer *Signer
	log    *webvhLog
	logs   map[string][]byte // URL -> log
	calls  *int
}

// newWebvhIssuer publishes a one-entry log for a fresh signer, with its
// Ed25519 key (and, with ml, its ML-DSA-44 key) listed for assertions.
func newWebvhIssuer(t *testing.T, withML bool, assertion ...string) *webvhIssuer {
	t.Helper()
	return newWebvhIssuerWith(t, map[string]any{}, withML, assertion...)
}

// newWebvhIssuerWith is newWebvhIssuer with extra first-entry parameters.
func newWebvhIssuerWith(t *testing.T, params map[string]any, withML bool, assertion ...string) *webvhIssuer {
	t.Helper()
	update := newWebvhTestKey(t, 1)
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	edPub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	edMK, _ := EncodeEd25519Public(edPub)
	mlPub, mlPriv, err := mldsa44.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mlMK := ""
	if withML {
		raw, _ := mlPub.MarshalBinary()
		mlMK, _ = EncodeMLDSA44Public(raw)
	}
	params["updateKeys"] = []any{update.mk}
	l := newWebvhLog(t, params,
		webvhDocument(webvhTestDIDTemplate, edMK, mlMK, assertion...), "2025-01-01T00:00:00Z", update)
	s, err := New(Config{DID: l.did, Ed25519Seed: seed, MLDSA44PrivateKey: mlPriv, DefaultExpirySeconds: 300})
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	url, _ := DIDWebVHLogURL(l.did)
	return &webvhIssuer{signer: s, log: l, logs: map[string][]byte{url: l.bytes()}, calls: &calls}
}

func (w *webvhIssuer) fetch(url string) ([]byte, error) {
	*w.calls++
	if log, ok := w.logs[url]; ok {
		return log, nil
	}
	return nil, &DIDWebVHError{Code: DIDWebVHNotFound, Text: "the DID log was not found"}
}

func webvhIntent() map[string]any {
	return map[string]any{"action": "read", "target": "report:42", "resource": "https://api.example.com/reports/42"}
}

func TestVerifyWithDIDWebVHIssuer(t *testing.T) {
	w := newWebvhIssuer(t, false)
	cred, err := w.signer.Sign(SignOptions{Intent: webvhIntent()})
	if err != nil {
		t.Fatal(err)
	}

	ok, passport, err := VerifyWith(cred, WithDIDLogFetcher(w.fetch), WithoutReplayStore())
	if err != nil || !ok || passport.Issuer != w.log.did {
		t.Fatalf("did:webvh issuer: ok=%v err=%v", ok, err)
	}
	if *w.calls != 1 {
		t.Fatalf("fetched %d times", *w.calls)
	}

	// No fetcher: nothing is fetched and there is no key.
	if _, _, err := VerifyWith(cred, WithoutReplayStore()); !errors.Is(err, ErrNoVerificationKey) {
		t.Fatalf("without a fetcher: %v", err)
	}

	// A key the caller supplies for the DID is the only one used: the log is
	// not fetched, and a wrong supplied key is not replaced by the document's.
	*w.calls = 0
	other := newWebvhTestKey(t, 9)
	ok, _, _ = VerifyWith(cred, WithDIDLogFetcher(w.fetch), WithoutReplayStore(),
		WithChainKeys(map[string]ed25519.PublicKey{w.log.did: other.priv.Public().(ed25519.PublicKey)}))
	if ok || *w.calls != 0 {
		t.Fatalf("a supplied key was replaced by the document: ok=%v calls=%d", ok, *w.calls)
	}
	ok, _, _ = VerifyWith(cred, WithDIDLogFetcher(w.fetch), WithoutReplayStore(),
		WithChainKeys(map[string]ed25519.PublicKey{w.log.did: w.signer.PublicKeyEd25519()}))
	if !ok || *w.calls != 0 {
		t.Fatalf("supplied key: ok=%v calls=%d", ok, *w.calls)
	}

	// A log that does not verify gives no key.
	tampered := bytes.Replace(w.logs[mustLogURL(t, w.log.did)], []byte("2025-01-01T00:00:00Z"), []byte("2025-01-01T00:00:01Z"), 1)
	bad := func(string) ([]byte, error) { return tampered, nil }
	if ok, _, err := VerifyWith(cred, WithDIDLogFetcher(bad), WithoutReplayStore()); ok || err != nil {
		t.Fatalf("tampered log: ok=%v err=%v", ok, err)
	}
	// So does a fetch that fails.
	failing := func(string) ([]byte, error) { return nil, errors.New("offline") }
	if ok, _, err := VerifyWith(cred, WithDIDLogFetcher(failing), WithoutReplayStore()); ok || err != nil {
		t.Fatalf("failed fetch: ok=%v err=%v", ok, err)
	}

	// A did:web issuer is never resolved through the did:webvh fetcher.
	web := newTestSigner(t, "did:web:example.com")
	webCred, _ := web.Sign(SignOptions{Intent: webvhIntent()})
	*w.calls = 0
	if _, _, err := VerifyWith(webCred, WithDIDLogFetcher(w.fetch), WithoutReplayStore()); !errors.Is(err, ErrNoVerificationKey) || *w.calls != 0 {
		t.Fatalf("did:web issuer: err=%v calls=%d", err, *w.calls)
	}
}

func mustLogURL(t *testing.T, did string) string {
	t.Helper()
	url, err := DIDWebVHLogURL(did)
	if err != nil {
		t.Fatal(err)
	}
	return url
}

// The key a credential names must be listed for assertions: a key listed
// only for authentication, or an update key, signs nothing.
func TestVerifyWithDIDWebVHAssertionMethodOnly(t *testing.T) {
	w := newWebvhIssuer(t, false, "#key-9")
	cred, _ := w.signer.Sign(SignOptions{Intent: webvhIntent()})
	if ok, _, err := VerifyWith(cred, WithDIDLogFetcher(w.fetch), WithoutReplayStore()); ok || err != nil {
		t.Fatalf("authentication-only key: ok=%v err=%v", ok, err)
	}

	// The update key signs the log, never a credential, unless listed.
	update := newWebvhTestKey(t, 1)
	s, err := New(Config{DID: w.log.did, Ed25519Seed: update.priv.Seed()})
	if err != nil {
		t.Fatal(err)
	}
	byUpdateKey, _ := s.Sign(SignOptions{Intent: webvhIntent()})
	if ok, _, _ := VerifyWith(byUpdateKey, WithDIDLogFetcher(w.fetch), WithoutReplayStore()); ok {
		t.Fatal("a credential signed with the update key verified")
	}
}

// A document that publishes an ML-DSA-44 assertion key requires the
// post-quantum proof: the classical proof alone is a downgrade.
func TestVerifyWithDIDWebVHPostQuantumDowngrade(t *testing.T) {
	w := newWebvhIssuer(t, true)
	classical, _ := w.signer.Sign(SignOptions{Intent: webvhIntent()})
	if ok, _, err := VerifyWith(classical, WithDIDLogFetcher(w.fetch), WithoutReplayStore()); ok || err != nil {
		t.Fatalf("classical proof from a post-quantum issuer: ok=%v err=%v", ok, err)
	}
	hybrid, err := w.signer.SignHybrid(SignOptions{Intent: webvhIntent()})
	if err != nil {
		t.Fatal(err)
	}
	if ok, _, err := VerifyWith(hybrid, WithDIDLogFetcher(w.fetch), WithoutReplayStore()); !ok || err != nil {
		t.Fatalf("proof set checked with the document's ML-DSA-44 key: ok=%v err=%v", ok, err)
	}

	// An ML-DSA-44 key the document does not list for assertions is not used,
	// and the proof set then has no key: invalid, not a caller error.
	plain := newWebvhIssuer(t, true, "#key-1")
	hybridPlain, _ := plain.signer.SignHybrid(SignOptions{Intent: webvhIntent()})
	if ok, _, err := VerifyWith(hybridPlain, WithDIDLogFetcher(plain.fetch), WithoutReplayStore()); ok || err != nil {
		t.Fatalf("unlisted ML-DSA-44 key: ok=%v err=%v", ok, err)
	}
	// Without the ML-DSA-44 key listed, the classical credential verifies.
	classicalPlain, _ := plain.signer.Sign(SignOptions{Intent: webvhIntent()})
	if ok, _, err := VerifyWith(classicalPlain, WithDIDLogFetcher(plain.fetch), WithoutReplayStore()); !ok || err != nil {
		t.Fatalf("classical credential: ok=%v err=%v", ok, err)
	}
}

func TestVerifyWithDIDWebVHDeactivatedAndRolledBack(t *testing.T) {
	w := newWebvhIssuer(t, false)
	cred, _ := w.signer.Sign(SignOptions{Intent: webvhIntent()})
	update := newWebvhTestKey(t, 1)
	url := mustLogURL(t, w.log.did)
	one := w.logs[url]

	doc := w.log.entries[0]["state"].(map[string]any)
	w.log.add(map[string]any{}, doc, "2025-01-02T00:00:00Z", update)
	two := w.log.bytes()

	record, _ := NewMemoryVersionRecord(0)
	w.logs[url] = two
	if ok, _, err := VerifyWith(cred, WithDIDLogFetcher(w.fetch), WithDIDWebVHVersionRecord(record), WithoutReplayStore()); !ok || err != nil {
		t.Fatalf("two entries: ok=%v err=%v", ok, err)
	}
	// Served rolled back to the first entry: refused with the record.
	w.logs[url] = one
	if ok, _, _ := VerifyWith(cred, WithDIDLogFetcher(w.fetch), WithDIDWebVHVersionRecord(record), WithoutReplayStore()); ok {
		t.Fatal("a rolled-back log verified")
	}

	// Deactivated: no document, no key.
	w.log.add(map[string]any{"deactivated": true, "updateKeys": []any{}}, doc, "2025-01-03T00:00:00Z", update)
	w.logs[url] = w.log.bytes()
	if ok, _, err := VerifyWith(cred, WithDIDLogFetcher(w.fetch), WithoutReplayStore()); ok || err != nil {
		t.Fatalf("deactivated issuer: ok=%v err=%v", ok, err)
	}
}

// A delegation chain that starts at a did:webvh root: the root grant's key
// comes from the root's verified log, and the root is trusted by its exact
// DID.
func TestVerifyWithDIDWebVHChainRoot(t *testing.T) {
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
	verify := func(fetch DIDLogFetcher, roots ...string) bool {
		opts := []VerifyOption{WithPublicKey(agent.PublicKeyEd25519()), WithTrustedRoots(roots...), WithoutReplayStore()}
		if fetch != nil {
			opts = append(opts, WithDIDLogFetcher(fetch))
		}
		ok, _, err := VerifyWith(cred, opts...)
		if err != nil {
			t.Fatalf("VerifyWith: %v", err)
		}
		return ok
	}
	if !verify(root.fetch, root.log.did) {
		t.Fatal("chain from a did:webvh root did not verify")
	}
	if verify(nil, root.log.did) {
		t.Fatal("chain verified with no way to find the root's key")
	}
	// The root's domain, or the did:web DID there, does not stand for it.
	if verify(root.fetch, "example.com") || verify(root.fetch, "did:web:example.com") {
		t.Fatal("a did:webvh root was trusted by its domain")
	}

	// A root whose document publishes an ML-DSA-44 key needs post-quantum
	// grants: a classical grant from it is refused.
	pqRoot := newWebvhIssuer(t, true)
	intent["delegatee"] = agent.DID()
	pqGrant, _ := pqRoot.signer.Sign(SignOptions{Intent: intent})
	pqCred, _ := agent.Sign(SignOptions{Intent: webvhIntent(), ParentCredential: pqGrant})
	ok, _, err := VerifyWith(pqCred, WithPublicKey(agent.PublicKeyEd25519()), WithTrustedRoots(pqRoot.log.did),
		WithDIDLogFetcher(pqRoot.fetch), WithoutReplayStore())
	if ok || err != nil {
		t.Fatalf("classical grant from a post-quantum root: ok=%v err=%v", ok, err)
	}
	hybridGrant, _ := pqRoot.signer.SignHybrid(SignOptions{Intent: intent})
	hybridCred, _ := agent.Sign(SignOptions{Intent: webvhIntent(), ParentCredential: hybridGrant})
	ok, _, err = VerifyWith(hybridCred, WithPublicKey(agent.PublicKeyEd25519()), WithTrustedRoots(pqRoot.log.did),
		WithDIDLogFetcher(pqRoot.fetch), WithoutReplayStore())
	if !ok || err != nil {
		t.Fatalf("post-quantum grant: ok=%v err=%v", ok, err)
	}
}

// The log's hashes are SHA-256 multihashes: a check on one value.
func TestDIDWebVHMultihash(t *testing.T) {
	sum := sha256.Sum256([]byte("x"))
	got := webvhMultihash([]byte("x"))
	raw, _ := b58Decode(got)
	if !bytes.Equal(raw, append([]byte{0x12, 0x20}, sum[:]...)) || !isSHA256Multihash(got) || isSHA256Multihash("1"+got) {
		t.Fatal("multihash")
	}
}

// A log that ends in a deactivation is refused, but its last version is
// still recorded: the log from before the deactivation is refused after.
func TestResolveDIDWebVHRemembersADeactivation(t *testing.T) {
	k1 := newWebvhTestKey(t, 1)
	l := newWebvhLog(t, map[string]any{"updateKeys": []any{k1.mk}}, webvhDocument(webvhTestDIDTemplate, k1.mk, ""), "2025-01-01T00:00:00Z", k1)
	before := l.bytes()
	l.add(map[string]any{"deactivated": true, "updateKeys": []any{}}, webvhDocument("{DID}", k1.mk, ""), "2025-01-02T00:00:00Z", k1)
	serve := l.bytes()
	fetch := func(string) ([]byte, error) { return serve, nil }
	record, _ := NewMemoryVersionRecord(0)
	_, err := ResolveDIDWebVH(l.did, fetch, record, webvhNow(t), DIDWebVHOptions{})
	wantWebvhError(t, err, DIDWebVHDeactivated, "the DID is deactivated", 0)
	var refused *DIDWebVHError
	if !errors.As(err, &refused) || refused.LatestVersionID != l.prevID {
		t.Fatalf("latest version %+v, want %q", refused, l.prevID)
	}
	if v, _ := record.Get(l.did); v != l.prevID {
		t.Fatalf("record %q, want %q", v, l.prevID)
	}
	serve = before
	_, err = ResolveDIDWebVH(l.did, fetch, record, webvhNow(t), DIDWebVHOptions{})
	wantWebvhError(t, err, DIDWebVHInvalidDID, "the DID log is older than a version seen before", 0)
	if webvhFail(DIDWebVHNotFound, "x", 0).LatestVersionID != "" {
		t.Fatal("other refusals carry no version")
	}
}

type sharedWebvhRecord struct {
	first, later string
	reads        int
	puts         []string
}

func (r *sharedWebvhRecord) Get(string) (string, bool) {
	r.reads++
	if r.reads == 1 {
		return r.first, true
	}
	return r.later, true
}

func (r *sharedWebvhRecord) Put(_, versionID string) error {
	r.puts = append(r.puts, versionID)
	return nil
}

// Two verifiers share a record: this one read version 1, the other put
// version 3 before this one finished with a version 2 log. Version 3 stays.
func TestResolveDIDWebVHNeverMovesASharedRecordBack(t *testing.T) {
	k1 := newWebvhTestKey(t, 1)
	l := newWebvhLog(t, map[string]any{"updateKeys": []any{k1.mk}}, webvhDocument(webvhTestDIDTemplate, k1.mk, ""), "2025-01-01T00:00:00Z", k1)
	first := l.prevID
	l.add(map[string]any{}, webvhDocument("{DID}", k1.mk, ""), "2025-01-02T00:00:00Z", k1)
	two := l.bytes()
	l.add(map[string]any{}, webvhDocument("{DID}", k1.mk, ""), "2025-01-03T00:00:00Z", k1)
	shared := &sharedWebvhRecord{first: first, later: l.prevID}
	result, err := ResolveDIDWebVH(l.did, func(string) ([]byte, error) { return two, nil }, shared, webvhNow(t), DIDWebVHOptions{})
	if err != nil || result.VersionNumber != 2 {
		t.Fatalf("%+v %v", result, err)
	}
	if len(shared.puts) != 0 {
		t.Fatalf("the shared record was put %v", shared.puts)
	}
}
