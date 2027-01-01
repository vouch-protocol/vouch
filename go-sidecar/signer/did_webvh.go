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
// an earlier entry. Log proofs are checked with the aligned signing input and
// strict Ed25519 only, never with the older signing input. The DID syntax,
// the log URL and every check above run in the Rust core
// (vouch_parse_did_webvh, vouch_verify_did_webvh_log), the code every Vouch
// Protocol SDK runs; Go keeps fetching, the deadline, the version record and
// the state cache. When resolving, the deadline is checked before and after
// the core verifies the log; the size and count limits bound that work.
package signer

import (
	"container/list"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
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

// webvhParse runs the core's did:webvh DID syntax check: the parts and the
// log URL, or the refusal.
func webvhParse(did string) (DIDWebVH, string, error) {
	out, err := core.ParseDidWebvh(did)
	if err != nil {
		return DIDWebVH{}, "", coreError(err)
	}
	var answer struct {
		SCID  string   `json:"scid"`
		Host  string   `json:"host"`
		Port  int      `json:"port"`
		Path  []string `json:"path"`
		URL   string   `json:"url"`
		Error *struct {
			Code string `json:"code"`
			Text string `json:"text"`
		} `json:"error"`
	}
	if err := core.Into(out, &answer); err != nil {
		return DIDWebVH{}, "", err
	}
	if answer.Error != nil {
		return DIDWebVH{}, "", webvhFail(answer.Error.Code, answer.Error.Text, 0)
	}
	path := answer.Path
	if path == nil {
		path = []string{}
	}
	return DIDWebVH{DID: did, SCID: answer.SCID, Host: answer.Host, Port: answer.Port, Path: path}, answer.URL, nil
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
	parsed, _, err := webvhParse(did)
	return parsed, err
}

// IsDIDWebVH reports whether did starts with "did:webvh:".
func IsDIDWebVH(did string) bool { return strings.HasPrefix(did, DIDWebVHPrefix) }

// LogURL is the HTTPS URL of the DID's log (spec 3.4), or "" for a DID the
// syntax check refuses.
func (d DIDWebVH) LogURL() string {
	_, url, err := webvhParse(d.DID)
	if err != nil {
		return ""
	}
	return url
}

// DIDWebVHLogURL returns the HTTPS URL of a did:webvh DID's log (spec 3.4):
// https://{host}[:{port}]/{path}/did.jsonl, or
// https://{host}[:{port}]/.well-known/did.jsonl with no path. Each path
// segment is decoded once and encoded again with uppercase hex.
//
//	did:webvh:{SCID}:example.com -> https://example.com/.well-known/did.jsonl
//	did:webvh:{SCID}:example.com%3A3000:dids:issuer -> https://example.com:3000/dids/issuer/did.jsonl
func DIDWebVHLogURL(did string) (string, error) {
	_, url, err := webvhParse(did)
	return url, err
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
// Verifying a log
// =============================================================================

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

// checkWebvhDeadline refuses once the resolution's deadline (the zero time:
// none) has passed.
func checkWebvhDeadline(deadline time.Time) error {
	if !deadline.IsZero() && time.Now().After(deadline) {
		return webvhFail(DIDWebVHTimeout, "resolving the DID took too long", 0)
	}
	return nil
}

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
// zero time: none) checked before and after the core's check.
func verifyWebvhLog(did string, log []byte, now time.Time, opts DIDWebVHOptions, deadline time.Time) (*DIDWebVHResolution, error) {
	limits, err := opts.Limits.resolved()
	if err != nil {
		return nil, err
	}
	if now.IsZero() {
		now = time.Now()
	}
	options := map[string]any{"limits": map[string]any{
		"maxBytes":         limits.MaxBytes,
		"maxEntries":       limits.MaxEntries,
		"maxLineBytes":     limits.MaxLineBytes,
		"maxProofs":        limits.MaxProofs,
		"maxUpdateKeys":    limits.MaxUpdateKeys,
		"maxNextKeyHashes": limits.MaxNextKeyHashes,
	}}
	if opts.VersionID != nil {
		options["versionId"] = *opts.VersionID
	}
	if opts.VersionTime != nil {
		options["versionTime"] = *opts.VersionTime
	}
	if opts.VersionNumber != nil {
		options["versionNumber"] = *opts.VersionNumber
	}
	if opts.SeenVersionID != nil {
		options["seenVersionId"] = *opts.SeenVersionID
	}
	if err := core.CheckExactJSON(options); err != nil {
		return nil, err
	}
	if err := checkWebvhDeadline(deadline); err != nil {
		return nil, err
	}
	out, err := core.VerifyDidWebvhLog(map[string]any{
		"did":     did,
		"logB64":  base64.StdEncoding.EncodeToString(log),
		"now":     formatProtocolTime(now),
		"options": options,
		// A deactivated answer then names the log's latest versionId too.
		"withLatestVersionId": true,
	})
	if err != nil {
		return nil, coreError(err)
	}
	var answer struct {
		Document        map[string]any   `json:"document"`
		Metadata        DIDWebVHMetadata `json:"metadata"`
		VersionNumber   int              `json:"versionNumber"`
		LatestVersionID string           `json:"latestVersionId"`
		Error           *struct {
			Code  string `json:"code"`
			Text  string `json:"text"`
			Entry int    `json:"entry"`
		} `json:"error"`
	}
	if err := core.IntoNumbers(out, &answer); err != nil {
		return nil, err
	}
	if answer.Error != nil {
		refused := webvhFail(answer.Error.Code, answer.Error.Text, answer.Error.Entry)
		if refused.Code == DIDWebVHDeactivated {
			// The whole log verified (only then is a deactivation reported):
			// its latest version is known, for the caller's record.
			refused.LatestVersionID = answer.LatestVersionID
		}
		return nil, refused
	}
	if err := checkWebvhDeadline(deadline); err != nil {
		return nil, err
	}
	if answer.Metadata.Witness == nil {
		answer.Metadata.Witness = map[string]any{}
	}
	if answer.Metadata.Watchers == nil {
		answer.Metadata.Watchers = []string{}
	}
	return &DIDWebVHResolution{
		Document:        answer.Document,
		Metadata:        answer.Metadata,
		VersionNumber:   answer.VersionNumber,
		LatestVersionID: answer.LatestVersionID,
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
		if unusableAnswer(err) {
			return nil, webvhFail(DIDWebVHInvalidDID, "the DID log is not UTF-8 text", 0)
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
