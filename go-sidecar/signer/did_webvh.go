// did:webvh v1.0 resolution (DIF did:webvh v1.0, identity.foundation/didwebvh/v1.0).
//
// Mirrors vouch/did_webvh.py, the reference every port follows; the shared
// cases are in test-vectors/did-webvh/vector.json.
//
// A did:webvh DID looks like a did:web DID with one extra part, the SCID:
//
//	did:webvh:QmXhVjFG6EBTosDastaaHMRypm2qSv4SMGctADsx878Yux:example.com
//
// The DID document is not one file. It is a log (did.jsonl), one signed entry
// per version, each entry chained to the one before by a hash. The SCID is a
// hash of the first entry, so the DID itself commits to where its history
// starts. A resolver reads every entry, checks every hash and signature, and
// uses the last entry's state as the DID document.
//
// Supported: "method": "did:webvh:1.0" logs with SHA-256 multihashes and
// eddsa-jcs-2022 log proofs only; A-label (xn--) domains, a port and path
// segments; full log verification (SCID, entry hashes, versionId numbering,
// versionTime order, parameters, authorized keys, pre-rotation, state ids);
// the latest state plus metadata, or one version by versionId, versionTime or
// version number; a record of the highest version seen per DID, so a log that
// is later served truncated (rolled back) or forked is refused (VerifyWith
// keeps one by default, DefaultDIDWebVHVersionRecord).
//
// Refused: witnesses (unsupported), a state id that moves (unsupported, or
// invalidDid when the DID is not portable), other method versions
// (unsupported), U-label domains (unsupported), single-label domains, IP
// addresses and localhost (invalidDid), DID URLs (unsupported), a deactivated
// DID (deactivated), null parameters (invalidDid). Watchers are reported and
// never contacted. Nothing here touches the network: VerifyDIDWebVHLog works on
// bytes the caller holds, and ResolveDIDWebVH fetches only through the
// caller's DIDLogFetcher.
//
// When a log has several problems, the first check that fails decides the
// error, in this order:
//
//  1. The bytes: the size limit, no byte order mark, UTF-8, then the lines
//     (split on "\n"; one final newline is allowed, no blank line, at most
//     MaxEntries lines, each at most MaxLineBytes). Each line, in order, must
//     be one JSON object: no CRLF, nesting at most 64 levels, no repeated
//     member name, no number outside +/-(2^53 - 1), no lone surrogate;
//     exactly the members versionId, versionTime, parameters, state and
//     proof, of the right types; proof a non-empty list of at most MaxProofs
//     objects. All lines are read before any entry is verified.
//  2. Then each entry, in order: no entry after a deactivated one, or after
//     updateKeys was emptied when pre-rotation is off; the versionId; the
//     versionTime (UTC, later than the one before, at most five minutes ahead
//     of now); the parameters (unknown members, then null, then the three the
//     first entry must set, then method, scid, updateKeys, nextKeyHashes,
//     witness, watchers, portable, deactivated, ttl); the pre-rotation
//     commitment; the SCID (first entry); the entry hash; every proof, in
//     order; the state's id.
//  3. Then the log as a whole: some entry's state id is the DID; the version
//     seen before is still in the log; the version query; and last, that the
//     selected version is not the deactivated one.
//
// Any failure invalidates the whole log, even for a version query that names
// an earlier entry. Log proofs are checked with HashData and strict Ed25519,
// never with VerifyDataIntegrityProof, which also accepts an older signing
// input. When resolving, the deadline is checked before each entry, so a
// large log cannot run past it.
package signer

import (
	"bytes"
	"container/list"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/pyjson"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/timefmt"
)

// did:webvh constants.
const (
	// DIDWebVHPrefix starts every did:webvh DID. It keeps its trailing colon,
	// so a did:webvh DID never reads as a did:web one.
	DIDWebVHPrefix = "did:webvh:"
	// DIDWebVHMethod is the only method version accepted in a log.
	DIDWebVHMethod = "did:webvh:1.0"
	// DIDWebVHMaxLogBytes is the largest log any caller may allow (5 MiB).
	DIDWebVHMaxLogBytes = 5 * 1024 * 1024
	// DIDWebVHMaxEntries, DIDWebVHMaxProofs, DIDWebVHMaxUpdateKeys and
	// DIDWebVHMaxNextKeyHashes are the highest counts any caller may allow.
	// Every proof hashes its entry's proof options and every entry is hashed a
	// few times, so these bound the work one log can ask for.
	DIDWebVHMaxEntries       = 1000
	DIDWebVHMaxProofs        = 4
	DIDWebVHMaxUpdateKeys    = 32
	DIDWebVHMaxNextKeyHashes = 32
	// DIDWebVHMaxDepth is how deeply one log line may nest objects and lists.
	DIDWebVHMaxDepth = 64
	// DIDWebVHMaxFutureSeconds is how far ahead of the resolver's clock a
	// versionTime may be.
	DIDWebVHMaxFutureSeconds = 300
	// DIDWebVHDefaultTimeout is the most time ResolveDIDWebVH spends fetching
	// and verifying one log, unless DIDWebVHOptions.Timeout says otherwise.
	DIDWebVHDefaultTimeout = 10 * time.Second
	// DIDWebVHMaxCacheSeconds is the longest a DIDWebVHStateCache keeps a
	// verified state (less when the log's ttl says so; ttl 0 means never).
	DIDWebVHMaxCacheSeconds = 300
	// DefaultDIDWebVHRecordDIDs is how many DIDs a MemoryVersionRecord holds
	// when NewMemoryVersionRecord is given 0, DefaultDIDWebVHVersionRecord
	// included. Pinned DIDs do not count toward it.
	DefaultDIDWebVHRecordDIDs = 65536
	// DefaultDIDWebVHCacheDIDs is how many DIDs a DIDWebVHStateCache holds
	// when NewDIDWebVHStateCache is given 0.
	DefaultDIDWebVHCacheDIDs = 1024

	webvhSCIDPlaceholder = "{SCID}"
	webvhProofType       = "DataIntegrityProof"
	webvhProofPurpose    = "assertionMethod"
	webvhDefaultTTL      = 3600
	webvhMaxTTL          = 1 << 31
)

// did:webvh error codes (stable, the same in every implementation).
const (
	DIDWebVHInvalidDID  = "invalidDid"
	DIDWebVHNotFound    = "notFound"
	DIDWebVHUnsupported = "unsupported"
	DIDWebVHDeactivated = "deactivated"
	DIDWebVHTooLarge    = "tooLarge"
	DIDWebVHTimeout     = "timeout"
	DIDWebVHFetchFailed = "fetchFailed"
)

// DIDWebVHError is a refused did:webvh DID, log or resolution. Text is fixed
// for each rule (Error returns it), and Entry is the 1-based log line the
// problem is in, or 0 when it is not in one entry. A mistake by the caller (a
// bad option) is a plain error instead.
type DIDWebVHError struct {
	Code  string
	Text  string
	Entry int
	// LatestVersionID is, for deactivated, the versionId of the log's last
	// entry (the log itself verified); otherwise empty.
	LatestVersionID string
}

func (e *DIDWebVHError) Error() string { return e.Text }

func webvhFail(code, text string, entry int) *DIDWebVHError {
	return &DIDWebVHError{Code: code, Text: text, Entry: entry}
}

func webvhInvalid(text string, entry int) *DIDWebVHError {
	return webvhFail(DIDWebVHInvalidDID, text, entry)
}

// =============================================================================
// The DID: syntax and the DID-to-HTTPS transformation (spec 3.3, 3.4)
// =============================================================================

// DIDWebVH is a did:webvh DID split into its parts.
type DIDWebVH struct {
	// DID is the DID exactly as given.
	DID string
	// SCID is the 46-character SCID.
	SCID string
	// Host is the domain, percent-decoded once and lower-cased.
	Host string
	// Port is the port, or 0 when the DID names none.
	Port int
	// Path holds the path segments, each percent-decoded once.
	Path []string
}

// webvhWhitespace is Unicode White_Space, written out so every language uses
// the same set.
func webvhWhitespace(r rune) bool {
	switch {
	case r >= 0x09 && r <= 0x0D, r == 0x20, r == 0x85, r == 0xA0, r == 0x1680,
		r >= 0x2000 && r <= 0x200A, r == 0x2028, r == 0x2029, r == 0x202F,
		r == 0x205F, r == 0x3000:
		return true
	}
	return false
}

func isHexDigit(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func isASCIIAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// isWebvhSCID reports whether s is exactly 46 base58btc characters.
func isWebvhSCID(s string) bool {
	if len(s) != 46 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if b58Index[s[i]] < 0 {
			return false
		}
	}
	return true
}

// escapedChars reports whether s is one or more characters for which extra
// says yes, or %XX escapes.
func escapedChars(s string, extra func(byte) bool) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); {
		c := s[i]
		if c == '%' {
			if i+2 >= len(s) || !isHexDigit(s[i+1]) || !isHexDigit(s[i+2]) {
				return false
			}
			i += 3
			continue
		}
		if !isASCIIAlnum(c) && !extra(c) {
			return false
		}
		i++
	}
	return true
}

// decodeOnce percent-decodes s exactly once (every '%' already starts a valid
// two-digit escape).
func decodeOnce(s string) []byte {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); {
		if s[i] == '%' {
			v, _ := strconv.ParseUint(s[i+1:i+3], 16, 8)
			out = append(out, byte(v))
			i += 3
			continue
		}
		out = append(out, s[i])
		i++
	}
	return out
}

func allDecimal(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// isLDHLabel: 1 to 63 letters, digits or hyphens, not starting or ending with
// a hyphen.
func isLDHLabel(s string) bool {
	if len(s) < 1 || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isASCIIAlnum(s[i]) && s[i] != '-' {
			return false
		}
	}
	return true
}

// isHexLabel: "0x" or "0X" and hex digits (none at all included).
func isHexLabel(s string) bool {
	if len(s) < 2 || s[0] != '0' || (s[1] != 'x' && s[1] != 'X') {
		return false
	}
	for i := 2; i < len(s); i++ {
		if !isHexDigit(s[i]) {
			return false
		}
	}
	return true
}

// parseWebvhDomain returns the host and port of the domain component.
func parseWebvhDomain(component string) (string, int, error) {
	if !escapedChars(component, func(c byte) bool { return c == '.' || c == '-' }) {
		return "", 0, webvhInvalid("the domain holds a character a did:webvh domain cannot", 0)
	}
	var colons []int
	for i := 0; i < len(component); {
		if component[i] == '%' {
			if strings.EqualFold(component[i+1:i+3], "3a") {
				colons = append(colons, i)
			}
			i += 3
			continue
		}
		i++
	}
	port := 0
	if len(colons) > 1 {
		return "", 0, webvhInvalid("the domain has more than one port separator", 0)
	}
	if len(colons) == 1 {
		portText := component[colons[0]+3:]
		if !allDecimal(portText) {
			return "", 0, webvhInvalid("a percent-encoded colon may only come before the port", 0)
		}
		if len(portText) > 5 || portText[0] == '0' {
			return "", 0, webvhInvalid("the port must be 1 to 65535, with no leading zero", 0)
		}
		p, _ := strconv.Atoi(portText)
		if p > 65535 {
			return "", 0, webvhInvalid("the port must be 1 to 65535, with no leading zero", 0)
		}
		port = p
		component = component[:colons[0]]
	}
	rawLabels := strings.Split(component, ".")
	for _, label := range rawLabels {
		if label == "" {
			return "", 0, webvhInvalid("a did:webvh domain label is empty", 0)
		}
	}
	if len(rawLabels) < 2 {
		return "", 0, webvhInvalid("a did:webvh domain needs at least two labels", 0)
	}
	decoded := decodeOnce(component)
	for _, b := range decoded {
		if b >= 0x80 {
			if !utf8.Valid(decoded) {
				return "", 0, webvhInvalid("the domain does not decode to UTF-8 text", 0)
			}
			return "", 0, webvhFail(DIDWebVHUnsupported,
				"internationalized domains must be written in their A-label (xn--) form", 0)
		}
	}
	host := string(decoded)
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if label == "" {
			return "", 0, webvhInvalid("a did:webvh domain label is empty", 0)
		}
	}
	for _, label := range labels {
		if !isLDHLabel(label) {
			return "", 0, webvhInvalid("a domain label must be 1 to 63 letters, digits or hyphens, "+
				"not starting or ending with a hyphen", 0)
		}
	}
	if len(host) > 253 {
		return "", 0, webvhInvalid("the domain is longer than 253 characters", 0)
	}
	last := labels[len(labels)-1]
	if allDecimal(last) || isHexLabel(last) || inetAtonAccepts(host) {
		return "", 0, webvhInvalid("the domain is an IP address, not a domain name", 0)
	}
	if strings.ToLower(last) == "localhost" {
		return "", 0, webvhInvalid("localhost is not a did:webvh domain", 0)
	}
	return strings.ToLower(host), port, nil
}

// parseWebvhSegment returns one path segment, percent-decoded once.
func parseWebvhSegment(segment string) (string, error) {
	if segment == "" {
		return "", webvhInvalid("a did:webvh path segment is empty", 0)
	}
	if !escapedChars(segment, func(c byte) bool { return c == '.' || c == '_' || c == '-' }) {
		return "", webvhInvalid("a did:webvh path segment holds a character it cannot", 0)
	}
	raw := decodeOnce(segment)
	if !utf8.Valid(raw) {
		return "", webvhInvalid("a did:webvh path segment does not decode to UTF-8 text", 0)
	}
	decoded := string(raw)
	if decoded == "." || decoded == ".." {
		return "", webvhInvalid("a did:webvh path segment is . or ..", 0)
	}
	for _, r := range decoded {
		if r == '/' || r == '\\' || r < 0x20 || r == 0x7F {
			return "", webvhInvalid("a did:webvh path segment holds /, \\ or a control character", 0)
		}
	}
	first, _ := utf8.DecodeRuneInString(decoded)
	last, _ := utf8.DecodeLastRuneInString(decoded)
	if webvhWhitespace(first) || webvhWhitespace(last) {
		return "", webvhInvalid("a did:webvh path segment begins or ends with whitespace", 0)
	}
	return decoded, nil
}

// ParseDIDWebVH splits a did:webvh DID into its parts, strictly (spec 3.3).
//
// The DID starts with "did:webvh:" and the SCID is exactly 46 base58btc
// characters. The domain is letters, digits, hyphens, dots and %XX escapes; a
// %3A (either case) followed by digits at its end is the port, 1 to 65535 with
// no leading zero. It is decoded once and must be ASCII (a U-label is
// unsupported), two or more LDH labels of 1 to 63 characters, at most 253 in
// all, not an IP address in any form and not localhost. Every path segment is
// letters, digits, '.', '-', '_' and %XX escapes, decoded once to UTF-8 text
// that is not "." or "..", holds no '/', '\' or control character, and does
// not begin or end with whitespace. A DID URL (anything after '/', '?' or '#')
// is unsupported, after the DID before it has been checked.
//
// Every error is a *DIDWebVHError (invalidDid or unsupported).
func ParseDIDWebVH(did string) (DIDWebVH, error) {
	if !strings.HasPrefix(did, DIDWebVHPrefix) {
		return DIDWebVH{}, webvhInvalid("not a did:webvh DID", 0)
	}
	cut := len(did)
	if i := strings.IndexAny(did, "/?#"); i >= 0 {
		cut = i
	}
	bare, suffix := did[:cut], did[cut:]
	parts := strings.Split(bare[len(DIDWebVHPrefix):], ":")
	if !isWebvhSCID(parts[0]) {
		return DIDWebVH{}, webvhInvalid("the SCID is not 46 base58btc characters", 0)
	}
	if len(parts) < 2 {
		return DIDWebVH{}, webvhInvalid("a did:webvh DID needs a domain after the SCID", 0)
	}
	host, port, err := parseWebvhDomain(parts[1])
	if err != nil {
		return DIDWebVH{}, err
	}
	path := make([]string, 0, len(parts)-2)
	for _, segment := range parts[2:] {
		decoded, err := parseWebvhSegment(segment)
		if err != nil {
			return DIDWebVH{}, err
		}
		path = append(path, decoded)
	}
	if suffix != "" {
		return DIDWebVH{}, webvhFail(DIDWebVHUnsupported,
			"did:webvh DID URLs (a path, query or fragment) are not supported", 0)
	}
	return DIDWebVH{DID: bare, SCID: parts[0], Host: host, Port: port, Path: path}, nil
}

// IsDIDWebVH reports whether did starts with "did:webvh:".
func IsDIDWebVH(did string) bool { return strings.HasPrefix(did, DIDWebVHPrefix) }

// encodeWebvhSegment percent-encodes a decoded path segment for a URL (RFC
// 3986): unreserved characters stay, every other byte becomes uppercase %XX.
func encodeWebvhSegment(segment string) string {
	var b strings.Builder
	for i := 0; i < len(segment); i++ {
		c := segment[i]
		if isASCIIAlnum(c) || c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// LogURL is the HTTPS URL of the DID's log (spec 3.4).
func (d DIDWebVH) LogURL() string {
	authority := d.Host
	if d.Port != 0 {
		authority = d.Host + ":" + strconv.Itoa(d.Port)
	}
	if len(d.Path) == 0 {
		return "https://" + authority + "/.well-known/did.jsonl"
	}
	encoded := make([]string, len(d.Path))
	for i, s := range d.Path {
		encoded[i] = encodeWebvhSegment(s)
	}
	return "https://" + authority + "/" + strings.Join(encoded, "/") + "/did.jsonl"
}

// DIDWebVHLogURL returns the HTTPS URL of a did:webvh DID's log (spec 3.4):
// https://{host}[:{port}]/{path}/did.jsonl, or
// https://{host}[:{port}]/.well-known/did.jsonl with no path. Each path
// segment is decoded once and encoded again with uppercase hex.
//
//	did:webvh:{SCID}:example.com -> https://example.com/.well-known/did.jsonl
//	did:webvh:{SCID}:example.com%3A3000:dids:issuer -> https://example.com:3000/dids/issuer/did.jsonl
func DIDWebVHLogURL(did string) (string, error) {
	parsed, err := ParseDIDWebVH(did)
	if err != nil {
		return "", err
	}
	return parsed.LogURL(), nil
}

// =============================================================================
// Limits, options and results
// =============================================================================

// DIDWebVHLimits are the size and count limits for one log. A zero field takes
// its default. Each may be lowered; none may be raised past its default,
// except MaxBytes, which goes up to DIDWebVHMaxLogBytes (5 MiB).
type DIDWebVHLimits struct {
	// MaxBytes is the largest log, at most DIDWebVHMaxLogBytes (default 1 MiB).
	MaxBytes int
	// MaxEntries is the most entries (default and most 1000).
	MaxEntries int
	// MaxLineBytes is the longest line, without its newline (default 128 KiB).
	MaxLineBytes int
	// MaxProofs is the most proofs on one entry (default and most 4).
	MaxProofs int
	// MaxUpdateKeys is the most keys in one updateKeys (default and most 32).
	MaxUpdateKeys int
	// MaxNextKeyHashes is the most hashes in one nextKeyHashes (default and
	// most 32).
	MaxNextKeyHashes int
}

// DefaultDIDWebVHLimits returns the default limits.
func DefaultDIDWebVHLimits() DIDWebVHLimits {
	return DIDWebVHLimits{
		MaxBytes:         1024 * 1024,
		MaxEntries:       DIDWebVHMaxEntries,
		MaxLineBytes:     128 * 1024,
		MaxProofs:        DIDWebVHMaxProofs,
		MaxUpdateKeys:    DIDWebVHMaxUpdateKeys,
		MaxNextKeyHashes: DIDWebVHMaxNextKeyHashes,
	}
}

// resolved returns the limits with every zero field set to its default, or an
// error for a negative field, a MaxBytes above DIDWebVHMaxLogBytes, or a count
// above its hard cap ("MaxEntries may be at most 1000").
func (l DIDWebVHLimits) resolved() (DIDWebVHLimits, error) {
	d := DefaultDIDWebVHLimits()
	fields := []struct {
		name  string
		value int
		def   int
		out   *int
	}{
		{"MaxBytes", l.MaxBytes, d.MaxBytes, &d.MaxBytes},
		{"MaxEntries", l.MaxEntries, d.MaxEntries, &d.MaxEntries},
		{"MaxLineBytes", l.MaxLineBytes, d.MaxLineBytes, &d.MaxLineBytes},
		{"MaxProofs", l.MaxProofs, d.MaxProofs, &d.MaxProofs},
		{"MaxUpdateKeys", l.MaxUpdateKeys, d.MaxUpdateKeys, &d.MaxUpdateKeys},
		{"MaxNextKeyHashes", l.MaxNextKeyHashes, d.MaxNextKeyHashes, &d.MaxNextKeyHashes},
	}
	for _, f := range fields {
		if f.value < 0 {
			return DIDWebVHLimits{}, fmt.Errorf("%s must be a positive whole number", f.name)
		}
		if f.value > 0 {
			*f.out = f.value
		}
	}
	if d.MaxBytes > DIDWebVHMaxLogBytes {
		return DIDWebVHLimits{}, fmt.Errorf("MaxBytes may be at most %d (5 MiB)", DIDWebVHMaxLogBytes)
	}
	caps := []struct {
		name  string
		value int
		most  int
	}{
		{"MaxEntries", d.MaxEntries, DIDWebVHMaxEntries},
		{"MaxProofs", d.MaxProofs, DIDWebVHMaxProofs},
		{"MaxUpdateKeys", d.MaxUpdateKeys, DIDWebVHMaxUpdateKeys},
		{"MaxNextKeyHashes", d.MaxNextKeyHashes, DIDWebVHMaxNextKeyHashes},
	}
	for _, c := range caps {
		if c.value > c.most {
			return DIDWebVHLimits{}, fmt.Errorf("%s may be at most %d", c.name, c.most)
		}
	}
	return d, nil
}

// DIDWebVHOptions are the optional inputs of VerifyDIDWebVHLog. At most one of
// VersionID, VersionTime and VersionNumber may be set; with none, the latest
// entry is selected.
type DIDWebVHOptions struct {
	// VersionID selects the entry with exactly this versionId.
	VersionID *string
	// VersionTime selects the entry active at this protocol time (the last
	// entry whose versionTime is at or before it).
	VersionTime *string
	// VersionNumber selects the entry with this version number.
	VersionNumber *int
	// SeenVersionID is the latest versionId seen for this DID before. The log
	// must still contain it, so a log rolled back or forked since is refused.
	SeenVersionID *string
	// Limits are the size and count limits (zero fields take the defaults).
	Limits DIDWebVHLimits
	// Timeout is for ResolveDIDWebVH only: the most time fetching and
	// verifying the log may take together (0 means DIDWebVHDefaultTimeout).
	// The deadline is checked before each entry, so a large log cannot run
	// past it. VerifyDIDWebVHLog fetches nothing and has no deadline.
	Timeout time.Duration
}

// DIDWebVHMetadata is the DID document metadata (spec 3.6.2).
type DIDWebVHMetadata struct {
	// VersionID and VersionTime are the selected entry's.
	VersionID   string `json:"versionId"`
	VersionTime string `json:"versionTime"`
	// Created and Updated are the first and last entries' versionTime.
	Created string `json:"created"`
	Updated string `json:"updated"`
	SCID    string `json:"scid"`
	// Portable, Deactivated, TTL (in seconds, as a string), Witness and
	// Watchers are the parameters active after the last entry.
	Portable    bool           `json:"portable"`
	Deactivated bool           `json:"deactivated"`
	TTL         string         `json:"ttl"`
	Witness     map[string]any `json:"witness"`
	Watchers    []string       `json:"watchers"`
}

// DIDWebVHResolution is a verified did:webvh log, resolved to one version.
type DIDWebVHResolution struct {
	// Document is the selected entry's state, exactly as the log holds it
	// (numbers as json.Number). Its id is exactly the DID.
	Document map[string]any
	// Metadata is the DID document metadata.
	Metadata DIDWebVHMetadata
	// VersionNumber is the selected entry's version number.
	VersionNumber int
	// LatestVersionID is the versionId of the log's last entry, to remember
	// so a later, shorter log can be refused.
	LatestVersionID string
}

// =============================================================================
// Reading the log (step 1 of the check order)
// =============================================================================

var webvhEntryMembers = []string{"versionId", "versionTime", "parameters", "state", "proof"}

var webvhProofMembers = map[string]bool{
	"type": true, "cryptosuite": true, "verificationMethod": true,
	"created": true, "proofPurpose": true, "proofValue": true,
}

var webvhProofRequired = []string{"type", "cryptosuite", "verificationMethod", "proofPurpose", "proofValue"}

var webvhParameters = map[string]bool{
	"method": true, "scid": true, "updateKeys": true, "nextKeyHashes": true, "witness": true,
	"watchers": true, "portable": true, "deactivated": true, "ttl": true,
}

// webvhEntry is one log line, read and shape-checked.
type webvhEntry struct {
	raw         map[string]any
	versionID   string
	versionTime string
	parameters  map[string]any
	state       map[string]any
	proofs      []map[string]any
}

// readWebvhLine reads one log line as an entry, checked for shape.
func readWebvhLine(line []byte, number int, limits DIDWebVHLimits) (*webvhEntry, error) {
	if len(line) == 0 {
		return nil, webvhInvalid("the DID log has a blank line", number)
	}
	if len(line) > limits.MaxLineBytes {
		return nil, webvhFail(DIDWebVHTooLarge, "a DID log line is longer than the limit", number)
	}
	if line[len(line)-1] == '\r' {
		return nil, webvhInvalid("the DID log uses CRLF line endings", number)
	}
	if line[0] != '{' || line[len(line)-1] != '}' {
		return nil, webvhInvalid("a DID log line is not one JSON object", number)
	}
	// encoding/json keeps the last of two repeated member names and reads a
	// lone surrogate escape as U+FFFD, so both are looked for in the raw text
	// first, in the order the Python reference meets them.
	switch pyjson.Check(line, pyjson.Options{MaxDepth: DIDWebVHMaxDepth, SafeNumbers: true}) {
	case pyjson.None:
	case pyjson.TooDeep:
		return nil, webvhInvalid("a DID log line is nested too deeply", number)
	case pyjson.Repeat:
		return nil, webvhInvalid("a DID log line repeats a member name", number)
	case pyjson.NumberOutOfRange, pyjson.NumberTooLong:
		return nil, webvhInvalid("a DID log line holds a number beyond 2^53 - 1, which not every reader holds exactly", number)
	case pyjson.NotUnicode:
		return nil, webvhInvalid("a DID log line holds text that is not valid Unicode", number)
	case pyjson.NotObject:
		return nil, webvhInvalid("a DID log line is not one JSON object", number)
	default:
		return nil, webvhInvalid("a DID log line is not valid JSON", number)
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	var entry map[string]any
	if err := dec.Decode(&entry); err != nil || entry == nil {
		return nil, webvhInvalid("a DID log line is not valid JSON", number)
	}
	for _, name := range webvhEntryMembers {
		if _, ok := entry[name]; !ok {
			return nil, webvhInvalid("a DID log entry is missing a member", number)
		}
	}
	if len(entry) != len(webvhEntryMembers) {
		return nil, webvhInvalid("a DID log entry has a member did:webvh does not define", number)
	}
	versionID, ok1 := entry["versionId"].(string)
	versionTime, ok2 := entry["versionTime"].(string)
	parameters, ok3 := entry["parameters"].(map[string]any)
	state, ok4 := entry["state"].(map[string]any)
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return nil, webvhInvalid("a DID log entry member has the wrong type", number)
	}
	rawProofs, isList := entry["proof"].([]any)
	if !isList || len(rawProofs) == 0 {
		return nil, webvhInvalid("a DID log entry's proof is not a non-empty list", number)
	}
	if len(rawProofs) > limits.MaxProofs {
		return nil, webvhFail(DIDWebVHTooLarge, "a DID log entry has more proofs than the limit", number)
	}
	proofs := make([]map[string]any, 0, len(rawProofs))
	for _, p := range rawProofs {
		m, ok := p.(map[string]any)
		if !ok {
			return nil, webvhInvalid("a DID log entry's proof is not a JSON object", number)
		}
		proofs = append(proofs, m)
	}
	return &webvhEntry{
		raw: entry, versionID: versionID, versionTime: versionTime,
		parameters: parameters, state: state, proofs: proofs,
	}, nil
}

// readWebvhLog reads and shape-checks every entry of a log.
func readWebvhLog(log []byte, limits DIDWebVHLimits) ([]*webvhEntry, error) {
	if len(log) > limits.MaxBytes {
		return nil, webvhFail(DIDWebVHTooLarge, "the DID log is larger than the limit", 0)
	}
	if bytes.HasPrefix(log, []byte{0xEF, 0xBB, 0xBF}) {
		return nil, webvhInvalid("the DID log starts with a byte order mark", 0)
	}
	if !utf8.Valid(log) {
		return nil, webvhInvalid("the DID log is not UTF-8 text", 0)
	}
	lines := bytes.Split(log, []byte("\n"))
	if len(lines[len(lines)-1]) == 0 {
		lines = lines[:len(lines)-1] // the final newline
	}
	if len(lines) == 0 {
		return nil, webvhInvalid("the DID log is empty", 0)
	}
	if len(lines) > limits.MaxEntries {
		return nil, webvhFail(DIDWebVHTooLarge, "the DID log has more entries than the limit", 0)
	}
	entries := make([]*webvhEntry, 0, len(lines))
	for i, line := range lines {
		entry, err := readWebvhLine(line, i+1, limits)
		if err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

// =============================================================================
// Hashes (spec 3.7.2, 3.7.3, 3.7.6)
// =============================================================================

// webvhMultihash is base58btc(0x12 0x20 || SHA-256(data)).
func webvhMultihash(data []byte) string {
	sum := sha256.Sum256(data)
	return b58Encode(append([]byte{0x12, 0x20}, sum[:]...))
}

func webvhJCSHash(value any) (string, error) {
	canonical, err := Canonicalize(value)
	if err != nil {
		return "", err
	}
	return webvhMultihash(canonical), nil
}

func isSHA256Multihash(text string) bool {
	raw, err := b58Decode(text)
	return err == nil && len(raw) == 34 && raw[0] == 0x12 && raw[1] == 0x20 && b58Encode(raw) == text
}

// webvhKeyHash is a pre-rotation hash: the multihash of the Multikey's UTF-8.
func webvhKeyHash(key string) string { return webvhMultihash([]byte(key)) }

// webvhStringsAndKeys returns every member name and every string value.
func webvhStringsAndKeys(value any) (keys, texts []string) {
	stack := []any{value}
	for len(stack) > 0 {
		item := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		switch v := item.(type) {
		case string:
			texts = append(texts, v)
		case map[string]any:
			for k, inner := range v {
				keys = append(keys, k)
				stack = append(stack, inner)
			}
		case []any:
			stack = append(stack, v...)
		}
	}
	return keys, texts
}

// webvhWithPlaceholder returns value with every occurrence of scid in a
// string replaced by {SCID}.
func webvhWithPlaceholder(value any, scid string) any {
	switch v := value.(type) {
	case string:
		return strings.ReplaceAll(v, scid, webvhSCIDPlaceholder)
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, inner := range v {
			out[k] = webvhWithPlaceholder(inner, scid)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, inner := range v {
			out[i] = webvhWithPlaceholder(inner, scid)
		}
		return out
	}
	return value
}

// withoutProof is a shallow copy of an entry without its proof.
func withoutProof(entry map[string]any) map[string]any {
	body := make(map[string]any, len(entry))
	for k, v := range entry {
		if k != "proof" {
			body[k] = v
		}
	}
	return body
}

// checkWebvhSCID checks that the SCID is the hash of the first entry with the
// SCID written as {SCID} (spec 3.7.2). The replacement is done on the parsed
// strings, so an escaped spelling of the SCID is replaced too. A first entry
// that names the SCID in a member name, or holds the literal {SCID}, is
// refused: readers that replace text and readers that replace values would
// hash it differently.
func checkWebvhSCID(entry map[string]any, scid string) error {
	body := withoutProof(entry)
	keys, texts := webvhStringsAndKeys(body)
	for _, k := range keys {
		if strings.Contains(k, scid) {
			return webvhInvalid("the first entry uses the SCID in a member name", 1)
		}
	}
	for _, list := range [][]string{keys, texts} {
		for _, t := range list {
			if strings.Contains(t, webvhSCIDPlaceholder) {
				return webvhInvalid("the first entry holds the literal {SCID}", 1)
			}
		}
	}
	preliminary := webvhWithPlaceholder(body, scid).(map[string]any)
	preliminary["versionId"] = webvhSCIDPlaceholder
	hash, err := webvhJCSHash(preliminary)
	if err != nil || hash != scid {
		return webvhInvalid("the SCID is not the hash of the first entry", 1)
	}
	return nil
}

// =============================================================================
// Verifying the entries (step 2 of the check order)
// =============================================================================

var webvhMethodVersion = regexp.MustCompile(`^did:webvh:(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)

func checkWebvhMethod(value any, number int) error {
	s, ok := value.(string)
	if !ok {
		return webvhInvalid("method is not a did:webvh method version", number)
	}
	if s == DIDWebVHMethod {
		return nil
	}
	m := webvhMethodVersion.FindStringSubmatch(s)
	if m == nil {
		return webvhInvalid("method is not a did:webvh method version", number)
	}
	major, _ := strconv.Atoi(m[1])
	if number > 1 && major < 1 {
		return webvhInvalid("a did:webvh log cannot move to a lower method version", number)
	}
	return webvhFail(DIDWebVHUnsupported, "only did:webvh:1.0 logs are supported", number)
}

// stringList returns value as strings when it is a list of strings.
func stringList(value any) ([]string, bool) {
	items, ok := value.([]any)
	if !ok {
		return nil, false
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		s, ok := item.(string)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

func hasRepeat(items []string) bool {
	seen := make(map[string]bool, len(items))
	for _, s := range items {
		if seen[s] {
			return true
		}
		seen[s] = true
	}
	return false
}

// webvhParams are the parameters active after an entry.
type webvhParams struct {
	updateKeys    []string
	nextKeyHashes []string
	witness       map[string]any
	watchers      []string
	portable      bool
	deactivated   bool
	ttl           int64
}

// checkWebvhParameters checks one entry's parameters and returns the
// parameters active after it (spec 3.7.1). The members are checked in a fixed
// order: unknown names, then null, then that the first entry sets method, scid
// and updateKeys, then method, scid, updateKeys, nextKeyHashes, witness,
// watchers, portable, deactivated and ttl.
func checkWebvhParameters(given map[string]any, active webvhParams, number int, limits DIDWebVHLimits) (webvhParams, error) {
	for name := range given {
		if !webvhParameters[name] {
			return webvhParams{}, webvhInvalid("the parameters hold a member did:webvh v1.0 does not define", number)
		}
	}
	for _, value := range given {
		if value == nil {
			return webvhParams{}, webvhInvalid("a did:webvh parameter is null", number)
		}
	}
	first := number == 1
	if first {
		for _, required := range []string{"method", "scid", "updateKeys"} {
			if _, ok := given[required]; !ok {
				return webvhParams{}, webvhInvalid("the first entry does not set "+required, number)
			}
		}
	}
	after := active
	if first {
		after = webvhParams{
			nextKeyHashes: []string{},
			witness:       map[string]any{},
			watchers:      []string{},
			ttl:           webvhDefaultTTL,
		}
	}

	if value, ok := given["method"]; ok {
		if err := checkWebvhMethod(value, number); err != nil {
			return webvhParams{}, err
		}
	}
	if value, ok := given["scid"]; ok {
		if !first {
			return webvhParams{}, webvhInvalid("only the first entry may set scid", number)
		}
		if s, isString := value.(string); !isString || !isWebvhSCID(s) {
			return webvhParams{}, webvhInvalid("scid is not 46 base58btc characters", number)
		}
	}
	if value, ok := given["updateKeys"]; ok {
		keys, isList := stringList(value)
		if !isList {
			return webvhParams{}, webvhInvalid("updateKeys must be a list of Multikey strings", number)
		}
		if len(keys) > limits.MaxUpdateKeys {
			return webvhParams{}, webvhFail(DIDWebVHTooLarge, "updateKeys holds more keys than the limit", number)
		}
		for _, key := range keys {
			if alg, _, err := MultikeyDecode(key); err != nil || alg != "Ed25519" {
				return webvhParams{}, webvhInvalid("an updateKeys entry is not an Ed25519 Multikey", number)
			}
		}
		if hasRepeat(keys) {
			return webvhParams{}, webvhInvalid("updateKeys lists a key twice", number)
		}
		after.updateKeys = keys
	}
	if value, ok := given["nextKeyHashes"]; ok {
		hashes, isList := stringList(value)
		if !isList {
			return webvhParams{}, webvhInvalid("nextKeyHashes must be a list of strings", number)
		}
		if len(hashes) > limits.MaxNextKeyHashes {
			return webvhParams{}, webvhFail(DIDWebVHTooLarge, "nextKeyHashes holds more hashes than the limit", number)
		}
		if hasRepeat(hashes) {
			return webvhParams{}, webvhInvalid("nextKeyHashes lists a hash twice", number)
		}
		after.nextKeyHashes = hashes
	}
	if value, ok := given["witness"]; ok {
		witness, isObject := value.(map[string]any)
		if !isObject {
			return webvhParams{}, webvhInvalid("witness must be a JSON object", number)
		}
		if len(witness) > 0 {
			return webvhParams{}, webvhFail(DIDWebVHUnsupported, "did:webvh witnesses are not supported", number)
		}
		after.witness = map[string]any{}
	}
	if value, ok := given["watchers"]; ok {
		watchers, isList := stringList(value)
		if !isList {
			return webvhParams{}, webvhInvalid("watchers must be a list of strings", number)
		}
		if hasRepeat(watchers) {
			return webvhParams{}, webvhInvalid("watchers lists a URL twice", number)
		}
		after.watchers = watchers
	}
	if value, ok := given["portable"]; ok {
		portable, isBool := value.(bool)
		if !isBool {
			return webvhParams{}, webvhInvalid("portable must be true or false", number)
		}
		if portable && !first {
			return webvhParams{}, webvhInvalid("only the first entry may set portable to true", number)
		}
		after.portable = portable
	}
	if value, ok := given["deactivated"]; ok {
		deactivated, isBool := value.(bool)
		if !isBool {
			return webvhParams{}, webvhInvalid("deactivated must be true or false", number)
		}
		after.deactivated = deactivated
	}
	if value, ok := given["ttl"]; ok {
		ttl, whole := wholeNumber(value)
		if !whole || ttl < 0 || ttl > webvhMaxTTL {
			return webvhParams{}, webvhInvalid("ttl must be a whole number of seconds from 0 to 2^31", number)
		}
		after.ttl = int64(ttl)
	}
	return after, nil
}

// wholeNumber returns a JSON number's value when it is a whole number (1 and
// 1.0 alike; every number was already checked to be within +/-(2^53 - 1), so
// the double holds it exactly).
func wholeNumber(value any) (float64, bool) {
	n, ok := value.(json.Number)
	if !ok {
		return 0, false
	}
	f, err := strconv.ParseFloat(string(n), 64)
	if err != nil || math.IsInf(f, 0) || math.IsNaN(f) || f != math.Trunc(f) {
		return 0, false
	}
	return f, true
}

// webvhProofKey returns the Multikey a log proof's did:key:<key>#<key> names
// (spec 3.7.4, 3.7.8: the body and the fragment must be the same).
func webvhProofKey(verificationMethod any, number int) (string, error) {
	const wrongShape = "a log entry proof's verificationMethod must be did:key:<key>#<key>"
	vm, ok := verificationMethod.(string)
	if !ok || !strings.HasPrefix(vm, "did:key:") {
		return "", webvhInvalid(wrongShape, number)
	}
	body, fragment, hasHash := strings.Cut(vm[len("did:key:"):], "#")
	if !hasHash || body != fragment {
		return "", webvhInvalid(wrongShape, number)
	}
	if alg, _, err := MultikeyDecode(body); err != nil || alg != "Ed25519" {
		return "", webvhInvalid("a log entry proof's key is not an Ed25519 Multikey", number)
	}
	return body, nil
}

// ed25519GroupOrder is L, the order of the Ed25519 base point.
var ed25519GroupOrder, _ = new(big.Int).SetString(
	"7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)

// strictEd25519Signature reports whether a 64-byte signature passes the
// strict decoding rules: R is a canonical encoding (y below p) that is not a
// point of small order, and S is below L. A canonical R that is not on the
// curve is left to the verification, which then fails.
func strictEd25519Signature(signature []byte) bool {
	if len(signature) != 64 {
		return false
	}
	r := signature[:32]
	point, err := decodeEdPoint(r)
	switch {
	case errors.Is(err, ErrEd25519NonCanonical):
		return false
	case err == nil:
		if point.smallOrder() {
			return false
		}
	default:
		// The only small-order encodings that do not decode are x = 0 with
		// the sign bit set: y = 1 (the identity) and y = p - 1 (order 2).
		if r[31]&0x80 != 0 {
			le := append([]byte{}, r...)
			le[31] &= 0x7F
			y := new(big.Int).SetBytes(reverseBytes(le))
			if y.Cmp(big.NewInt(1)) == 0 || y.Cmp(new(big.Int).Sub(edP, big.NewInt(1))) == 0 {
				return false
			}
		}
	}
	s := new(big.Int).SetBytes(reverseBytes(signature[32:]))
	return s.Cmp(ed25519GroupOrder) < 0
}

func reverseBytes(b []byte) []byte {
	out := make([]byte, len(b))
	for i := range b {
		out[len(b)-1-i] = b[i]
	}
	return out
}

func contains(items []string, s string) bool {
	for _, item := range items {
		if item == s {
			return true
		}
	}
	return false
}

// checkWebvhProofs checks that every proof on the entry is a valid
// eddsa-jcs-2022 proof by an authorized update key (spec 3.7.4). The signing
// input is HashData: SHA-256 of the JCS proof configuration joined with
// SHA-256 of the JCS entry without its proof. The entry's half is computed
// once and shared by every proof.
func checkWebvhProofs(entry *webvhEntry, authorized []string, number int) error {
	document := unsecuredDocument(entry.raw)
	var documentHash []byte
	for _, proof := range entry.proofs {
		for name := range proof {
			if !webvhProofMembers[name] {
				return webvhInvalid("a log entry proof has a member it may not have", number)
			}
		}
		for _, name := range webvhProofRequired {
			if _, ok := proof[name]; !ok {
				return webvhInvalid("a log entry proof is missing a member", number)
			}
		}
		if s, _ := proof["type"].(string); s != webvhProofType {
			return webvhInvalid("a log entry proof is not a DataIntegrityProof", number)
		}
		if s, _ := proof["cryptosuite"].(string); s != CryptosuiteEddsaJcs2022 {
			return webvhInvalid("a log entry proof must use eddsa-jcs-2022", number)
		}
		if s, _ := proof["proofPurpose"].(string); s != webvhProofPurpose {
			return webvhInvalid("a log entry proof's proofPurpose must be assertionMethod", number)
		}
		if created, ok := proof["created"]; ok {
			if _, err := timefmt.ParseAny(created); err != nil {
				return webvhInvalid("a log entry proof's created is not a valid time", number)
			}
		}
		key, err := webvhProofKey(proof["verificationMethod"], number)
		if err != nil {
			return err
		}
		if !contains(authorized, key) {
			return webvhInvalid("a log entry proof is not made by an authorized update key", number)
		}
		signature, err := decodeEd25519ProofValue(proof["proofValue"])
		if err != nil || !strictEd25519Signature(signature) {
			return webvhInvalid("a log entry proof's proofValue is not an Ed25519 signature", number)
		}
		unsigned := make(map[string]any, len(proof))
		for k, v := range proof {
			if k != "proofValue" {
				unsigned[k] = v
			}
		}
		_, raw, _ := MultikeyDecode(key)
		message, err := webvhSigningInput(document, &documentHash, unsigned)
		if err != nil || !verifyEd25519Strict(raw, message, signature) {
			return webvhInvalid("a log entry proof does not verify", number)
		}
	}
	return nil
}

// webvhSigningInput is HashData(entry, unsigned) for an entry whose document
// (the entry without its proof) is already split off. *documentHash holds
// SHA-256 of the canonical document once the first proof has computed it.
func webvhSigningInput(document map[string]any, documentHash *[]byte, unsigned map[string]any) ([]byte, error) {
	if *documentHash == nil {
		canonical, err := Canonicalize(document)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(canonical)
		*documentHash = sum[:]
	}
	config, err := proofConfiguration(document, unsigned)
	if err != nil {
		return nil, err
	}
	canonicalConfig, err := Canonicalize(config)
	if err != nil {
		return nil, err
	}
	configHash := sha256.Sum256(canonicalConfig)
	out := make([]byte, 0, 2*sha256.Size)
	out = append(out, configHash[:]...)
	return append(out, *documentHash...), nil
}

// checkWebvhStateID checks that the state's id parses as a bare did:webvh DID
// with the log's SCID (spec 3.6.2 step 6), and is the first entry's id: a DID
// that is not portable may not move (spec 3.7.7), and moves of a portable DID
// are not supported.
func checkWebvhStateID(state map[string]any, scid, firstID string, portable bool, number int) (string, error) {
	stateID, ok := state["id"].(string)
	if !ok {
		return "", webvhInvalid("the state has no id", number)
	}
	parsed, err := ParseDIDWebVH(stateID)
	if err != nil {
		return "", webvhInvalid("the state id is not a bare did:webvh DID", number)
	}
	if parsed.SCID != scid {
		return "", webvhInvalid("the state id's SCID is not the DID's SCID", number)
	}
	if firstID != "" && stateID != firstID {
		if !portable {
			return "", webvhInvalid("the state id changed, but the DID is not portable", number)
		}
		return "", webvhFail(DIDWebVHUnsupported, "did:webvh DIDs that move (portability) are not supported", number)
	}
	return stateID, nil
}

var webvhVersionNumber = regexp.MustCompile(`^[1-9][0-9]*$`)

// checkWebvhDeadline refuses once the resolution's deadline has passed. The
// zero time means no deadline (offline verification).
func checkWebvhDeadline(deadline time.Time) error {
	if !deadline.IsZero() && time.Now().After(deadline) {
		return webvhFail(DIDWebVHTimeout, "resolving the DID took too long", 0)
	}
	return nil
}

// verifyWebvhEntries verifies every entry in order (step 2), then that the
// DID appears. It returns the parameters active after each entry and each
// entry's versionTime. The deadline, when there is one, is checked before
// each entry.
func verifyWebvhEntries(did DIDWebVH, entries []*webvhEntry, now time.Time, limits DIDWebVHLimits, deadline time.Time) ([]webvhParams, []time.Time, error) {
	var active webvhParams
	afterEach := make([]webvhParams, 0, len(entries))
	times := make([]time.Time, 0, len(entries))
	previousID := ""
	var previousTime time.Time
	firstID := ""
	matches := 0
	scid := did.SCID
	limit := now.Add(DIDWebVHMaxFutureSeconds * time.Second)

	for i, entry := range entries {
		number := i + 1
		if err := checkWebvhDeadline(deadline); err != nil {
			return nil, nil, err
		}
		preRotation := number > 1 && len(active.nextKeyHashes) > 0
		if number > 1 && active.deactivated {
			return nil, nil, webvhInvalid("the DID log has an entry after the DID was deactivated", number)
		}
		if number > 1 && !preRotation && len(active.updateKeys) == 0 {
			return nil, nil, webvhInvalid("the DID log has an entry after updateKeys was emptied", number)
		}

		// versionId: "<number>-<entryHash>" (spec 3.6.2 step 3).
		pieces := strings.Split(entry.versionID, "-")
		if len(pieces) != 2 {
			return nil, nil, webvhInvalid("a versionId must be its number, one dash and the entry hash", number)
		}
		if !webvhVersionNumber.MatchString(pieces[0]) {
			return nil, nil, webvhInvalid("a versionId number must be written without leading zeros", number)
		}
		if n, err := strconv.Atoi(pieces[0]); len(pieces[0]) > 9 || err != nil || n != number {
			return nil, nil, webvhInvalid("the versionId numbers must run 1, 2, 3 and so on", number)
		}
		if !isSHA256Multihash(pieces[1]) {
			return nil, nil, webvhInvalid("the entry hash is not a SHA-256 multihash", number)
		}

		// versionTime (spec 3.6.2 step 4).
		moment, err := timefmt.Parse(entry.versionTime)
		if err != nil {
			return nil, nil, webvhInvalid("a versionTime is not a valid time", number)
		}
		if !strings.HasSuffix(entry.versionTime, "Z") && !strings.HasSuffix(entry.versionTime, "+00:00") {
			return nil, nil, webvhInvalid("a versionTime must be in UTC (Z or +00:00)", number)
		}
		if number > 1 && !moment.After(previousTime) {
			return nil, nil, webvhInvalid("each versionTime must be later than the one before", number)
		}
		if moment.After(limit) {
			return nil, nil, webvhInvalid("a versionTime is more than five minutes in the future", number)
		}

		// Parameters (spec 3.6.2 step 1, 3.7.1).
		given := entry.parameters
		after, err := checkWebvhParameters(given, active, number, limits)
		if err != nil {
			return nil, nil, err
		}

		// Pre-rotation (spec 3.6.2 step 7, 3.7.6).
		if preRotation {
			if _, ok := given["updateKeys"]; !ok {
				return nil, nil, webvhInvalid("under pre-rotation every entry must set updateKeys", number)
			}
			for _, key := range after.updateKeys {
				if !contains(active.nextKeyHashes, webvhKeyHash(key)) {
					return nil, nil, webvhInvalid("an updateKeys key is not committed in the previous nextKeyHashes", number)
				}
			}
			if _, ok := given["nextKeyHashes"]; !ok {
				return nil, nil, webvhInvalid("under pre-rotation every entry must set nextKeyHashes", number)
			}
		}

		// SCID (spec 3.6.2 step 5, 3.7.2).
		if number == 1 {
			if given["scid"].(string) != scid {
				return nil, nil, webvhInvalid("the log's scid is not the DID's SCID", number)
			}
			if err := checkWebvhSCID(entry.raw, scid); err != nil {
				return nil, nil, err
			}
		}

		// Entry hash (spec 3.6.2 step 3, 3.7.3).
		body := withoutProof(entry.raw)
		if number == 1 {
			body["versionId"] = scid
		} else {
			body["versionId"] = previousID
		}
		if hash, err := webvhJCSHash(body); err != nil || hash != pieces[1] {
			return nil, nil, webvhInvalid("the entry hash does not match the entry", number)
		}

		// Proofs by an authorized key (spec 3.6.2 step 2, 3.7.4, 3.7.5).
		authorized := active.updateKeys
		if number == 1 || preRotation {
			authorized = after.updateKeys
		}
		if err := checkWebvhProofs(entry, authorized, number); err != nil {
			return nil, nil, err
		}

		// The state's id (spec 3.6.2 step 6).
		stateID, err := checkWebvhStateID(entry.state, scid, firstID, after.portable, number)
		if err != nil {
			return nil, nil, err
		}
		if firstID == "" {
			firstID = stateID
		}
		if stateID == did.DID {
			matches++
		}

		active = after
		afterEach = append(afterEach, after)
		times = append(times, moment)
		previousID = entry.versionID
		previousTime = moment
	}
	if matches == 0 {
		return nil, nil, webvhInvalid("no entry's state id is the DID being resolved", 0)
	}
	return afterEach, times, nil
}

var webvhSeenNumber = regexp.MustCompile(`^[1-9][0-9]{0,8}$`)

// webvhVersionNumberOf returns the number of a versionId, or 0 when it is not
// one.
func webvhVersionNumberOf(versionID string) int {
	head, _, hasDash := strings.Cut(versionID, "-")
	if !hasDash || !webvhSeenNumber.MatchString(head) {
		return 0
	}
	n, _ := strconv.Atoi(head)
	return n
}

// =============================================================================
// Verifying a log
// =============================================================================

// VerifyDIDWebVHLog verifies a did:webvh log the caller already holds and
// resolves one version of it. It is pure and offline: nothing is fetched.
// Every entry is checked, in the order the package documentation lists (spec
// 3.6.2), and any failure refuses the whole log.
//
// now is the resolver's time (the zero time means the current time, the Go
// idiom for "no time given"): no versionTime may be more than five minutes
// after it. opts.Timeout is not used here.
//
// A refused DID or log returns a *DIDWebVHError: see the codes above;
// notFound when a query names no entry, deactivated when the selected
// version is the deactivated one. A caller mistake (two queries, bad limits, a
// SeenVersionID that is not a versionId) returns a plain error.
func VerifyDIDWebVHLog(did string, log []byte, now time.Time, opts DIDWebVHOptions) (*DIDWebVHResolution, error) {
	return verifyWebvhLog(did, log, now, opts, time.Time{})
}

// verifyWebvhLog is VerifyDIDWebVHLog with the resolution's deadline (the
// zero time: none) checked before each entry.
func verifyWebvhLog(did string, log []byte, now time.Time, opts DIDWebVHOptions, deadline time.Time) (*DIDWebVHResolution, error) {
	limits, err := opts.Limits.resolved()
	if err != nil {
		return nil, err
	}
	parsed, err := ParseDIDWebVH(did)
	if err != nil {
		return nil, err
	}
	queries := 0
	if opts.VersionID != nil {
		queries++
	}
	if opts.VersionTime != nil {
		queries++
	}
	if opts.VersionNumber != nil {
		queries++
	}
	if queries > 1 {
		return nil, errors.New("give at most one of VersionID, VersionTime and VersionNumber")
	}
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()

	entries, err := readWebvhLog(log, limits)
	if err != nil {
		return nil, err
	}
	after, times, err := verifyWebvhEntries(parsed, entries, now, limits, deadline)
	if err != nil {
		return nil, err
	}
	if opts.SeenVersionID != nil {
		seen := *opts.SeenVersionID
		seenNumber := webvhVersionNumberOf(seen)
		if seenNumber == 0 {
			return nil, errors.New("SeenVersionID is not a did:webvh versionId")
		}
		if seenNumber > len(entries) {
			return nil, webvhInvalid("the DID log is older than a version seen before", 0)
		}
		if entries[seenNumber-1].versionID != seen {
			return nil, webvhInvalid("the DID log does not include a version seen before", 0)
		}
	}

	index := len(entries) - 1
	switch {
	case opts.VersionID != nil:
		index = -1
		for i, entry := range entries {
			if entry.versionID == *opts.VersionID {
				index = i
				break
			}
		}
		if index < 0 {
			return nil, webvhFail(DIDWebVHNotFound, "no entry has that versionId", 0)
		}
	case opts.VersionNumber != nil:
		n := *opts.VersionNumber
		if n < 1 || n > len(entries) {
			return nil, webvhFail(DIDWebVHNotFound, "no entry has that version number", 0)
		}
		index = n - 1
	case opts.VersionTime != nil:
		wanted, err := timefmt.Parse(*opts.VersionTime)
		if err != nil {
			return nil, webvhInvalid("the versionTime query is not a valid time", 0)
		}
		index = -1
		for i, moment := range times {
			if !moment.After(wanted) {
				index = i
			}
		}
		if index < 0 {
			return nil, webvhFail(DIDWebVHNotFound, "the DID did not exist at that time", 0)
		}
	}

	last := after[len(after)-1]
	if index == len(entries)-1 && last.deactivated {
		// The whole log verified, so its latest version is known: a caller
		// records it, and a log from before the deactivation is then refused.
		deactivated := webvhFail(DIDWebVHDeactivated, "the DID is deactivated", 0)
		deactivated.LatestVersionID = entries[len(entries)-1].versionID
		return nil, deactivated
	}
	selected := entries[index]
	watchers := make([]string, len(last.watchers))
	copy(watchers, last.watchers)
	return &DIDWebVHResolution{
		Document: selected.state,
		Metadata: DIDWebVHMetadata{
			VersionID:   selected.versionID,
			VersionTime: selected.versionTime,
			Created:     entries[0].versionTime,
			Updated:     entries[len(entries)-1].versionTime,
			SCID:        parsed.SCID,
			Portable:    last.portable,
			Deactivated: last.deactivated,
			TTL:         strconv.FormatInt(last.ttl, 10),
			Witness:     map[string]any{},
			Watchers:    watchers,
		},
		VersionNumber:   index + 1,
		LatestVersionID: entries[len(entries)-1].versionID,
	}, nil
}

// =============================================================================
// The highest version seen, per DID
// =============================================================================

// DIDWebVHVersionRecord remembers the latest versionId resolved for each DID,
// so a later log that no longer holds that version (served truncated, or
// forked) is refused. MemoryVersionRecord keeps it in memory; a shared store
// lets several servers use one record.
type DIDWebVHVersionRecord interface {
	// Get returns the latest versionId recorded for did.
	Get(did string) (versionID string, ok bool)
	// Put records versionID as the latest version of did. A version number
	// lower than the one recorded is ignored.
	Put(did, versionID string) error
}

// DIDWebVHVersionPinner is a DIDWebVHVersionRecord that can keep a DID for
// good. VerifyWith pins every did:webvh trusted root in a record that can, so
// a flood of other DIDs never pushes a root out of the record.
type DIDWebVHVersionPinner interface {
	Pin(did string)
}

// MemoryVersionRecord is a DIDWebVHVersionRecord in memory, safe for
// concurrent use. Make one and keep it for as long as the program runs; a new
// record each time remembers nothing. VerifyWith already keeps one,
// DefaultDIDWebVHVersionRecord.
//
// It holds up to a fixed number of DIDs. When it is full, the DID used least
// recently is forgotten first. A pinned DID (Pin; VerifyWith pins every
// did:webvh trusted root) is never forgotten and does not count toward that
// number.
type MemoryVersionRecord struct {
	mu     sync.Mutex
	max    int
	seen   map[string]*list.Element
	order  *list.List        // of webvhSeen, least recently used first
	pinned map[string]string // "" while nothing is recorded for the DID
}

type webvhSeen struct{ did, versionID string }

// NewMemoryVersionRecord returns an empty record for at most maxDIDs DIDs
// (DefaultDIDWebVHRecordDIDs, 65536, when maxDIDs is 0).
func NewMemoryVersionRecord(maxDIDs int) (*MemoryVersionRecord, error) {
	if maxDIDs < 0 {
		return nil, errors.New("maxDIDs must be a positive whole number")
	}
	r := &MemoryVersionRecord{max: maxDIDs}
	r.init()
	return r, nil
}

// init fills in a zero MemoryVersionRecord. Call it with r.mu held, or before
// r is shared.
func (r *MemoryVersionRecord) init() {
	if r.max <= 0 {
		r.max = DefaultDIDWebVHRecordDIDs
	}
	if r.seen == nil {
		r.seen = map[string]*list.Element{}
		r.order = list.New()
		r.pinned = map[string]string{}
	}
}

// Get returns the latest versionId recorded for did.
func (r *MemoryVersionRecord) Get(did string) (string, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.init()
	if versionID, ok := r.pinned[did]; ok {
		return versionID, versionID != ""
	}
	if e, ok := r.seen[did]; ok {
		r.order.MoveToBack(e)
		return e.Value.(webvhSeen).versionID, true
	}
	return "", false
}

// Put records versionID as the latest version of did. A version number lower
// than the one recorded is ignored.
func (r *MemoryVersionRecord) Put(did, versionID string) error {
	number := webvhVersionNumberOf(versionID)
	if number == 0 {
		return errors.New("not a did:webvh versionId")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.init()
	if current, ok := r.pinned[did]; ok {
		if current == "" || webvhVersionNumberOf(current) <= number {
			r.pinned[did] = versionID
		}
		return nil
	}
	if e, ok := r.seen[did]; ok {
		if webvhVersionNumberOf(e.Value.(webvhSeen).versionID) <= number {
			e.Value = webvhSeen{did: did, versionID: versionID}
		}
		r.order.MoveToBack(e)
		return nil
	}
	r.seen[did] = r.order.PushBack(webvhSeen{did: did, versionID: versionID})
	for len(r.seen) > r.max {
		oldest := r.order.Front() // the DID used least recently
		r.order.Remove(oldest)
		delete(r.seen, oldest.Value.(webvhSeen).did)
	}
	return nil
}

// Pin keeps did (a trusted root) for good, whatever else is recorded: it is
// never forgotten, and it does not count toward the record's size. A version
// already recorded for it is kept.
func (r *MemoryVersionRecord) Pin(did string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.init()
	if _, ok := r.pinned[did]; ok {
		return
	}
	current := ""
	if e, ok := r.seen[did]; ok {
		current = e.Value.(webvhSeen).versionID
		r.order.Remove(e)
		delete(r.seen, did)
	}
	r.pinned[did] = current
}

var (
	defaultWebvhRecordOnce sync.Once
	defaultWebvhRecord     *MemoryVersionRecord
)

// DefaultDIDWebVHVersionRecord is the process-wide record of the highest
// did:webvh version seen per DID that VerifyWith uses whenever it resolves
// did:webvh issuers (WithDIDLogFetcher), unless the caller passes
// WithDIDWebVHVersionRecord or WithoutDIDWebVHVersionRecord. It holds
// DefaultDIDWebVHRecordDIDs DIDs, the least recently used forgotten first,
// plus every did:webvh trusted root VerifyWith pins.
func DefaultDIDWebVHVersionRecord() *MemoryVersionRecord {
	defaultWebvhRecordOnce.Do(func() { defaultWebvhRecord, _ = NewMemoryVersionRecord(0) })
	return defaultWebvhRecord
}

// =============================================================================
// Verified states a verifier reuses
// =============================================================================

// DIDWebVHStateCache keeps verified did:webvh resolutions for VerifyWith
// (WithDIDWebVHStateCache), so a busy verifier does not fetch and check the
// same log for every credential. A state is kept for at most
// DIDWebVHMaxCacheSeconds and never longer than the log's ttl asks (a ttl of 0
// is never kept). A kept state is used only while the version record has
// seen nothing newer for the DID. It holds a fixed number of DIDs; the DID
// used least recently goes first. Safe for concurrent use.
//
// Without a cache, every log the fetcher returns is checked in full, every
// time. Give a cache only together with a fetcher that serves the published
// log, and use one cache per fetcher: a cache keeps states by DID alone.
type DIDWebVHStateCache struct {
	mu    sync.Mutex
	max   int
	items map[string]*list.Element
	order *list.List       // of webvhCached, least recently used first
	clock func() time.Time // nil: time.Now
}

type webvhCached struct {
	did     string
	expires time.Time
	result  *DIDWebVHResolution
}

// NewDIDWebVHStateCache returns an empty cache for at most maxDIDs DIDs
// (DefaultDIDWebVHCacheDIDs, 1024, when maxDIDs is 0).
func NewDIDWebVHStateCache(maxDIDs int) (*DIDWebVHStateCache, error) {
	if maxDIDs < 0 {
		return nil, errors.New("maxDIDs must be a positive whole number")
	}
	c := &DIDWebVHStateCache{max: maxDIDs}
	c.init()
	return c, nil
}

// init fills in a zero DIDWebVHStateCache. Call it with c.mu held, or before
// c is shared.
func (c *DIDWebVHStateCache) init() {
	if c.max <= 0 {
		c.max = DefaultDIDWebVHCacheDIDs
	}
	if c.items == nil {
		c.items = map[string]*list.Element{}
		c.order = list.New()
	}
}

func (c *DIDWebVHStateCache) now() time.Time {
	if c.clock != nil {
		return c.clock()
	}
	return time.Now()
}

// get returns the state kept for did, or nil when there is none or it has
// expired. A nil cache keeps nothing.
func (c *DIDWebVHStateCache) get(did string) *DIDWebVHResolution {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.init()
	e, ok := c.items[did]
	if !ok {
		return nil
	}
	item := e.Value.(webvhCached)
	if !c.now().Before(item.expires) {
		c.order.Remove(e)
		delete(c.items, did)
		return nil
	}
	c.order.MoveToBack(e)
	return item.result
}

// put keeps result for did for min(DIDWebVHMaxCacheSeconds, ttl) seconds,
// replacing what was kept; a ttl of 0 keeps nothing.
func (c *DIDWebVHStateCache) put(did string, result *DIDWebVHResolution) {
	if c == nil || result == nil {
		return
	}
	seconds, err := strconv.ParseInt(result.Metadata.TTL, 10, 64)
	if err != nil {
		seconds = 0
	}
	if seconds > DIDWebVHMaxCacheSeconds {
		seconds = DIDWebVHMaxCacheSeconds
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.init()
	if e, ok := c.items[did]; ok {
		c.order.Remove(e)
		delete(c.items, did)
	}
	if seconds <= 0 {
		return
	}
	expires := c.now().Add(time.Duration(seconds) * time.Second)
	c.items[did] = c.order.PushBack(webvhCached{did: did, expires: expires, result: result})
	for len(c.items) > c.max {
		oldest := c.order.Front()
		c.order.Remove(oldest)
		delete(c.items, oldest.Value.(webvhCached).did)
	}
}

// Clear forgets every kept state.
func (c *DIDWebVHStateCache) Clear() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.items = nil
	c.init()
}

// =============================================================================
// Resolving through a fetcher
// =============================================================================

// DIDLogFetcher returns the bytes of the did:webvh log published at url (the
// URL DIDWebVHLogURL names). It decides how the log is fetched: HTTPS only, no
// redirects, public addresses only, a deadline and a size cap are the rules a
// network fetcher should keep. It may return a *DIDWebVHError to report a
// code of its own (notFound for HTTP 404 or 410, tooLarge, timeout); any other
// error is reported as fetchFailed.
type DIDLogFetcher func(url string) ([]byte, error)

// ResolveDIDWebVH resolves a did:webvh DID through fetch. The DID is checked
// first, so a bad DID is refused before anything is fetched; the log is
// fetched once, from DIDWebVHLogURL; did-witness.json and watchers are never
// fetched. Then VerifyDIDWebVHLog runs on the bytes.
//
// Fetching and verifying share one deadline, opts.Timeout after the call
// starts (DIDWebVHDefaultTimeout when 0). A fetcher cannot be interrupted, so
// one that answers after the deadline is refused with timeout ("fetching the
// DID log took too long"); an answer larger than opts.Limits.MaxBytes is
// tooLarge. The deadline is checked again before each entry and once more
// before the record is updated ("resolving the DID took too long").
//
// With a record, the version recorded before must still be in the log (it
// replaces opts.SeenVersionID), and the log's latest version is recorded once
// it verifies. Keep one record and pass it every time. now is as for
// VerifyDIDWebVHLog: the zero time means the current time.
func ResolveDIDWebVH(did string, fetch DIDLogFetcher, record DIDWebVHVersionRecord, now time.Time, opts DIDWebVHOptions) (*DIDWebVHResolution, error) {
	started := time.Now()
	if fetch == nil {
		return nil, errors.New("no DID log fetcher")
	}
	url, err := DIDWebVHLogURL(did)
	if err != nil {
		return nil, err
	}
	limits, err := opts.Limits.resolved()
	if err != nil {
		return nil, err
	}
	timeout := opts.Timeout
	if timeout < 0 {
		return nil, errors.New("Timeout must be a positive duration")
	}
	if timeout == 0 {
		timeout = DIDWebVHDefaultTimeout
	}
	if isNilValue(record) {
		record = nil
	}
	body, err := fetch(url)
	if err != nil {
		var refused *DIDWebVHError
		if errors.As(err, &refused) {
			return nil, refused
		}
		return nil, webvhFail(DIDWebVHFetchFailed, "the DID log could not be fetched", 0)
	}
	if time.Since(started) > timeout {
		return nil, webvhFail(DIDWebVHTimeout, "fetching the DID log took too long", 0)
	}
	if len(body) > limits.MaxBytes {
		return nil, webvhFail(DIDWebVHTooLarge, "the DID log is larger than the limit", 0)
	}
	deadline := started.Add(timeout)
	if record != nil {
		opts.SeenVersionID = nil
		if seen, ok := record.Get(did); ok {
			opts.SeenVersionID = &seen
		}
	}
	result, err := verifyWebvhLog(did, body, now, opts, deadline)
	if err != nil {
		// A log that verifies but ends in a deactivation is recorded too, so
		// a copy of the log from before the deactivation is refused later.
		var refused *DIDWebVHError
		if record != nil && errors.As(err, &refused) && refused.LatestVersionID != "" {
			if putErr := recordWebvhLatest(record, did, refused.LatestVersionID); putErr != nil {
				return nil, putErr
			}
		}
		return nil, err
	}
	if err := checkWebvhDeadline(deadline); err != nil {
		return nil, err
	}
	if record != nil {
		if err := recordWebvhLatest(record, did, result.LatestVersionID); err != nil {
			return nil, err
		}
	}
	return result, nil
}

// recordWebvhLatest records versionID for did unless the record already holds
// a later version (another verifier sharing the record may have put one since
// this one read it).
func recordWebvhLatest(record DIDWebVHVersionRecord, did, versionID string) error {
	if current, ok := record.Get(did); ok && webvhVersionNumberOf(current) > webvhVersionNumberOf(versionID) {
		return nil
	}
	return record.Put(did, versionID)
}

// resolveWebvhForVerifier returns the latest state of a did:webvh DID for
// credential verification, checked against the current time. A state the
// cache keeps is used while record has seen nothing newer for the DID (and is
// then recorded when record has nothing); otherwise the log is fetched and
// verified in full (ResolveDIDWebVH), and the cache keeps the new state.
func resolveWebvhForVerifier(did string, fetch DIDLogFetcher, record DIDWebVHVersionRecord, cache *DIDWebVHStateCache) (*DIDWebVHResolution, error) {
	if cached := cache.get(did); cached != nil {
		seen, ok := "", false
		if record != nil {
			seen, ok = record.Get(did)
		}
		if !ok || seen == cached.LatestVersionID {
			if record != nil && !ok {
				if err := record.Put(did, cached.LatestVersionID); err != nil {
					return nil, err
				}
			}
			return cached, nil
		}
	}
	result, err := ResolveDIDWebVH(did, fetch, record, time.Time{}, DIDWebVHOptions{})
	if err != nil {
		return nil, err
	}
	cache.put(did, result)
	return result, nil
}
