// Package policy reads vouch-policy.json, the one policy file every Vouch
// Protocol component reads, with the same checks and the same error strings
// as the Python reference (vouch/policy) and the TypeScript SDK
// (packages/sdk-ts/src/policy). Go reads JSON only.
//
// Load finds the file (an explicit path, VOUCH_POLICY, ./vouch-policy.json),
// reads it as a regular file of at most 1 MiB that only its owner can change,
// parses it strictly (no byte-order mark, duplicate keys, NaN or Infinity,
// lone surrogates, nesting deeper than 64), checks every key and value, and
// reports every problem in one error, one line each:
//
//	<source>: <JSON pointer>: <message>
//
// The whole document is checked. The sidecar then uses the sections it reads:
// target, signing, rules, checks.requireResource, network.allowedHosts and
// network.allowedOrigins.
package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/paths"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/pqdefault"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// MaxPolicyBytes is the largest policy file read.
const MaxPolicyBytes = 1024 * 1024

// DefaultPolicyFile is where Load looks after VOUCH_POLICY.
const DefaultPolicyFile = "vouch-policy.json"

// Error is a policy that cannot be used. Its text holds every problem, one
// per line.
type Error struct{ Lines []string }

func (e *Error) Error() string { return strings.Join(e.Lines, "\n") }

func newError(line string) *Error { return &Error{Lines: []string{line}} }

// Signing is what a signer will sign. Durations are in seconds.
type Signing struct {
	DefaultValidity int64
	MaxValidity     int64
	// Hybrid is signing.hybrid: sign with the post-quantum proof set (true
	// unless the file says false).
	Hybrid         bool
	Consent        string
	AllowAnyAction bool
	// AllowGrants lets the sidecar sign an intent that names a delegatee
	// (a grant). Off by default.
	AllowGrants bool
}

// The robotics log limits: the default and the hard ceiling an operator may
// raise them to. A longer log is checked in segments.
const (
	DefaultRoboticsMaxInputBytes int64 = 64 * 1024 * 1024
	DefaultRoboticsMaxItems      int64 = 1000000
	RoboticsCeilingBytes         int64 = 1024 * 1024 * 1024
	RoboticsCeilingItems         int64 = 50000000
)

// Robotics holds the limits for the robotics log checks and fork check: the
// largest input in bytes and the most items in one list.
type Robotics struct {
	MaxInputBytes int64
	MaxItems      int64
}

// Network holds the settings the sidecar serves under.
type Network struct {
	ReplayStore   string
	DIDResolution bool
	FetchHosts    []string
	// FetchBudget is network.fetchBudget in seconds (default 20): no fetch
	// is started once this much time has passed in a check. A fetch already
	// started is bounded by the fetch function's own time limit.
	FetchBudget    int64
	AllowedHosts   []string
	AllowedOrigins []string
}

// PinnedKey is one trust.keys entry: Multikey text. MLDSA is an ML-DSA key
// of any level ("u", base64url): a did:key names only its Ed25519 key, so its
// ML-DSA key is pinned here.
type PinnedKey struct {
	Ed25519   string
	MLDSA     string
	SLHDSA128 string
}

// Tier is one freshness tier.
type Tier struct {
	// RequireSession is the tier's requireSession, or nil when it is not
	// written: the guard then asks for a live pass whenever the policy names
	// a vitals service, even one added in code after the file was read.
	RequireSession *bool
	TrustThreshold float64
	// StatusMaxAge is in seconds: the written value, else the tier's
	// default. "0s" is exactly zero.
	StatusMaxAge int64
	// IntentSealMaxAge is the tier's intentSealMaxAge in seconds, or nil
	// when it is not written (or written as null).
	IntentSealMaxAge *int64
	// Authority is the tier's written authority section, or nil when the
	// policy does not write one.
	Authority *TierAuthority
}

// TierAuthority is a tier's authority-state settings.
type TierAuthority struct {
	EnforceEpoch      bool
	RequireLiveCosign bool
}

// AuditPolicy is the policy's "audit" member: where a guard records each
// decision. Recording is on unless the policy turns it off, in
// vouch-audit.jsonl next to the policy file.
type AuditPolicy struct {
	// Off is "audit": false.
	Off bool
	// File is the file the policy names, as written: next to the policy when
	// it is not a whole path. "" means vouch-audit.jsonl there.
	File string
	// Required refuses a call whose entry could not be written.
	Required bool
	// Written is whether the policy wrote an "audit" member at all.
	Written bool
}

// Policy is a loaded, checked policy.
type Policy struct {
	Version         int
	Target          string
	Issuers         []string
	Roots           []string
	RequireResource bool
	Revocation      bool
	Chain           string
	// RevokedListFile is checks.revokedList, the file "vouch revoke" keeps,
	// when the policy names it (see RevokedList).
	RevokedListFile string
	MaxLifetime     int64
	// MaxGrantLifetime is credential.maxGrantLifetime: the longest a grant
	// may last, in seconds, or 0 for no limit. With it, every grant in a
	// chain must end, and end at most this long after it starts.
	MaxGrantLifetime int64
	// RequireSuites lists the cryptosuites a credential's proofs must
	// include (credential.requireSuites), in the order written. Empty: no
	// such rule.
	RequireSuites []string
	Rules         *RuleSet
	Network       Network
	Signing       Signing
	Robotics      Robotics
	Source        string
	// file is the whole path of the file Load read, also when the program has
	// since gone to another folder.
	file string
	// text is the policy's JSON text, as read. A guard names the policy in
	// its audit trail by it.
	text []byte
	// Audit is where a guard records each decision ("audit").
	Audit AuditPolicy

	// Keys is trust.keys: a pinned key per DID.
	Keys map[string]PinnedKey
	// AcceptDelegates is trust.acceptDelegates as written (nil when not
	// written); see DelegatesAccepted.
	AcceptDelegates *bool
	// AllowAnyIssuer is trust.allowAnyIssuer.
	AllowAnyIssuer bool
	// ClockSkew, MaxPresentationLifetime (seconds), RequirePostQuantum and
	// MaxBytes are the credential section. RequirePostQuantum is true unless
	// the file says false: a credential or grant with no verified
	// post-quantum proof is refused.
	ClockSkew               int64
	MaxPresentationLifetime int64
	RequirePostQuantum      bool
	// RequirePostQuantumJobCards is credential.requirePostQuantumJobCards: a
	// call under a job card is refused unless the card's owner has an
	// ML-DSA key pinned in trust.keys and the card names that key. The
	// agent's own call is left as it is.
	RequirePostQuantumJobCards bool
	MaxBytes                   int64
	// DefaultTier and Tiers are the freshness section.
	DefaultTier string
	Tiers       map[string]Tier
	// TrustedVitals and Quorum are the heartbeat section.
	TrustedVitals []string
	Quorum        int64
	// ClientVitals and ClientInterval are heartbeat.client: the vitals
	// service (its http:// or https:// address) this sidecar sends its own
	// heartbeats to, and how often, in seconds. Empty: it sends none.
	ClientVitals   string
	ClientInterval int64
}

// DelegatesAccepted reports whether an issuer that is not listed is
// accepted when its credential carries a delegation chain from a root:
// trust.acceptDelegates, which is on by default whenever roots are set.
func (p *Policy) DelegatesAccepted() bool {
	if p.AcceptDelegates == nil {
		return len(p.Roots) > 0
	}
	return *p.AcceptDelegates && len(p.Roots) > 0
}

// ChainRoots are the trusted starting points of a delegation chain: the
// roots, or when there are none, the issuers and the DIDs of pinned keys.
func (p *Policy) ChainRoots() []string {
	if len(p.Roots) > 0 {
		return append([]string(nil), p.Roots...)
	}
	out := append([]string(nil), p.Issuers...)
	for did := range p.Keys {
		if !contains(out, did) {
			out = append(out, did)
		}
	}
	sort.Strings(out)
	return out
}

// isACaller reports whether trust accepts calls this DID signs on its own.
func (p *Policy) isACaller(did string) bool {
	_, pinned := p.Keys[did]
	return p.AllowAnyIssuer || pinned || contains(p.Issuers, did) || contains(p.Roots, did)
}

// SignerMaySign reports whether a signer with this DID may sign something: the
// rules name it, a "*" rule counts for it or would under a grant (see
// SignerRules), or signing.allowAnyAction is set.
func (p *Policy) SignerMaySign(did string) bool {
	if p.Signing.AllowAnyAction || len(p.Rules.byDID[did]) > 0 {
		return true
	}
	return len(p.Rules.byDID[Any]) > 0 && (p.isACaller(did) || p.DelegatesAccepted())
}

// SignerRules are the rules a signer with this DID is held to. A rule that
// names the DID always counts. A "*" rule is for the callers trust accepts, so
// it counts for a signer that is one of them: its DID is an issuer, a pinned
// key or a root (or trust.allowAnyIssuer is set), or underGrant is true: it
// signs under a grant, with its signatures checked, that starts at a root.
func (p *Policy) SignerRules(did string, underGrant bool) *RuleSet {
	if len(p.Rules.byDID[Any]) == 0 || p.isACaller(did) || (underGrant && p.DelegatesAccepted()) {
		return p.Rules
	}
	named := map[string][]Rule{}
	if own := p.Rules.byDID[did]; did != Any && len(own) > 0 {
		named[did] = own
	}
	// Every block's except lists still hold.
	return &RuleSet{byDID: named, fences: p.Rules.fences}
}

// CheckSigner is the start-up check of a signer.
func (p *Policy) CheckSigner(did string) error {
	if !p.SignerMaySign(did) {
		shown, star := cut(did), ""
		if len(p.Rules.byDID[Any]) > 0 {
			star = ` (a "*" rule is for the callers in "trust", and this DID is not one)`
		}
		return newError(fmt.Sprintf(`the signer has no rules for its own DID %s%s. Add what it may sign to "rules", for example `+
			`{"did": "%s", "allow": [{"action": "read_report", "target": "files", "resource": "reports/**"}]}`, shown, star, shown))
	}
	return nil
}

// Find returns the file the search order names: path, else VOUCH_POLICY,
// else ./vouch-policy.json. An explicit path or VOUCH_POLICY is returned
// whether or not it exists, so a typo is an error, never a fall-through.
func Find(path string, getenv func(string) string) string {
	if path != "" {
		return path
	}
	if named := strings.TrimSpace(getenv("VOUCH_POLICY")); named != "" {
		return named
	}
	if _, err := os.Lstat(DefaultPolicyFile); err == nil {
		return DefaultPolicyFile
	}
	return ""
}

// NoPolicyPlaces names every place a policy can come from.
const NoPolicyPlaces = "no policy file: pass one in code (or --policy), set VOUCH_POLICY, or put vouch-policy.json in the working directory"

// NoPolicyMessage is what Load answers when it finds none, in the same words as
// the TypeScript loader. The command is in the Python package.
const NoPolicyMessage = NoPolicyPlaces + ". To write one: pip install vouch-protocol, then vouch policy init --root yourcompany.com"

// Load finds, reads and checks the policy file. VOUCH_REPLAY_STORE overrides
// network.replayStore.
func Load(path string) (*Policy, error) {
	file := Find(path, os.Getenv)
	if file == "" {
		return nil, newError(NoPolicyMessage)
	}
	if ext := strings.ToLower(filepath.Ext(file)); ext == ".yaml" || ext == ".yml" {
		return nil, newError(file + ": the sidecar and the Go SDK read a policy as JSON only. Write it as vouch-policy.json")
	}
	raw, err := ReadFile(file)
	if err != nil {
		return nil, err
	}
	p, err := Parse(raw, file, os.Getenv)
	if err != nil {
		return nil, err
	}
	p.file = paths.AsWritten(file)
	return p, nil
}

// ReadFile reads a policy file under the file rules.
func ReadFile(file string) ([]byte, error) {
	raw, err := readOwnFile(file, "policy file")
	if errors.Is(err, os.ErrNotExist) {
		return nil, newError(fmt.Sprintf("%s: there is no such file. To make it: pip install vouch-protocol, then "+
			"vouch policy init %s --root yourcompany.com", file, ShellQuote(file)))
	}
	return raw, err
}

// readOwnFile reads a file only this user (or root) can change, under the
// policy file's rules: a regular file of at most 1 MiB. kind names it in the
// errors. The error is os.ErrNotExist when there is no such file.
func readOwnFile(file, kind string) ([]byte, error) {
	unreadable := func(why string) error {
		return newError(fmt.Sprintf("%s: cannot read the %s (%s)", file, kind, why))
	}
	f, err := openPolicy(file)
	if errors.Is(err, os.ErrNotExist) {
		return nil, os.ErrNotExist
	}
	if err != nil {
		return nil, unreadable(errorKind(err))
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, unreadable(errorKind(err))
	}
	if !info.Mode().IsRegular() {
		return nil, unreadable("not a regular file")
	}
	if othersCanWrite(info) {
		fix := "to fix it, run: chmod go-w " + ShellQuote(file)
		if ownedByAnother(info) {
			fix = "it belongs to another user"
		}
		return nil, newError(fmt.Sprintf("%s: %s can be changed by other users (%s)", file, kind, fix))
	}
	tooLarge := newError(fmt.Sprintf("%s: %s is larger than 1 MiB", file, kind))
	if info.Size() > MaxPolicyBytes {
		return nil, tooLarge
	}
	raw, err := io.ReadAll(io.LimitReader(f, MaxPolicyBytes+1))
	if err != nil {
		// Never a part of the file taken for the whole.
		return nil, unreadable(errorKind(err))
	}
	if len(raw) > MaxPolicyBytes {
		return nil, tooLarge
	}
	return raw, nil
}

var plainName = regexp.MustCompile(`^[A-Za-z0-9_@%+=:,./-]+$`)

// ShellQuote is a file name as a POSIX shell reads it.
func ShellQuote(text string) string {
	if plainName.MatchString(text) {
		return text
	}
	return "'" + strings.ReplaceAll(text, "'", `'"'"'`) + "'"
}

func errorKind(err error) string {
	var pathErr *os.PathError
	if errors.As(err, &pathErr) {
		err = pathErr.Err
	}
	switch {
	case errors.Is(err, os.ErrNotExist):
		return "FileNotFoundError"
	case errors.Is(err, os.ErrPermission):
		return "PermissionError"
	}
	return "OSError"
}

// Parse checks a policy document read from source.
func Parse(raw []byte, source string, getenv func(string) string) (*Policy, error) {
	if len(raw) >= 3 && raw[0] == 0xef && raw[1] == 0xbb && raw[2] == 0xbf {
		return nil, newError(source + ": not valid JSON (it starts with a byte-order mark)")
	}
	text := string(raw)
	if !utf8Valid(raw) {
		return nil, newError(source + ": not valid JSON (not UTF-8 text)")
	}
	doc, problems, whole, err := parseStrictJSON(text)
	if errors.Is(err, errTooDeep) {
		return nil, newError(fmt.Sprintf("%s: nested more than %d levels", source, MaxDepth))
	}
	if err != nil {
		near := ""
		var at *syntaxError
		if errors.As(err, &at) {
			near = fmt.Sprintf(" (near line %d)", at.line)
		}
		return nil, newError(source + ": not valid JSON" + near)
	}
	r := &reader{source: source, whole: whole}
	for _, pr := range problems {
		r.err(pr.pointer, pr.message)
	}
	p, err := r.policy(doc, getenv)
	if p != nil {
		p.text = append([]byte(nil), raw...)
	}
	return p, err
}

// FromDocument checks an already-parsed document (for tests and callers that
// hold one).
func FromDocument(doc interface{}, source string, getenv func(string) string) (*Policy, error) {
	r := &reader{source: source}
	p, err := r.policy(doc, getenv)
	if p != nil {
		p.text, _ = json.Marshal(doc)
	}
	return p, err
}

// -- the checks ------------------------------------------------------------------

var (
	durationRE = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})([smhd])$`)
	didRE      = regexp.MustCompile(`^did:[a-z0-9]+:\S+$`)
	hostRE     = regexp.MustCompile(`^[A-Za-z0-9.-]+(:[0-9]{1,5})?$`)
	originRE   = regexp.MustCompile(`^(https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?|chrome-extension://[a-p]{32}|moz-extension://[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$`)
	multikeyRE = regexp.MustCompile(`^z[1-9A-HJ-NP-Za-km-z]+$`)
	// An SLH-DSA-SHA2-128s Multikey is base64url ("u"), not base58btc.
	slhdsa128MultikeyRE = regexp.MustCompile(`^u[A-Za-z0-9_-]{46}$`)
	// An ML-DSA Multikey of any level: "u", then base64url.
	mldsaMultikeyRE = regexp.MustCompile(`^u[A-Za-z0-9_-]+$`)
	replayRE        = regexp.MustCompile(`(?s)^(memory|(redis|rediss|unix)://.+)$`)
	urlRE           = regexp.MustCompile(`^https?://`)
	unitSecs        = map[string]int64{"s": 1, "m": 60, "h": 3600, "d": 86400}
)

const (
	day          = 86400
	lifetimeMax  = 12 * 3600
	nameMax      = 256
	listMax      = 10000
	hostsMax     = 1000
	defaultMaxLT = 3600
)

var limits = map[string][2]int64{
	"maxLifetime":             {1, lifetimeMax},
	"maxPresentationLifetime": {1, 366 * day},
	"maxGrantLifetime":        {60, 400 * day},
	"clockSkew":               {0, 120},
	"statusMaxAge":            {0, 366 * day},
	"intentSealMaxAge":        {1, day},
	"fetchBudget":             {1, 300},
	"clientInterval":          {1, day},
	"vitalsInterval":          {1, day},
	"livePassValidity":        {1, 30 * day},
	"maxTtl":                  {1, 30 * day},
	"maxRequestAge":           {1, day},
	"defaultValidity":         {1, lifetimeMax},
	"maxValidity":             {1, lifetimeMax},
}

var tiers = []string{"routine", "sensitive", "critical"}

// tierDefaults is each tier's statusMaxAge (seconds) and trustThreshold when
// the policy leaves them out, as in Python and TypeScript.
var tierDefaults = map[string]struct {
	statusMaxAge   int64
	trustThreshold float64
}{
	"routine":   {30 * day, 0.5},
	"sensitive": {day, 0.75},
	"critical":  {3600, 0.9},
}

// HumanDuration writes seconds the way the file does ("1h", "90s").
func HumanDuration(seconds int64) string {
	for _, u := range []struct {
		unit string
		size int64
	}{{"d", 86400}, {"h", 3600}, {"m", 60}} {
		if seconds >= u.size && seconds%u.size == 0 {
			return fmt.Sprintf("%d%s", seconds/u.size, u.unit)
		}
	}
	return fmt.Sprintf("%ds", seconds)
}

func duration(v interface{}) (int64, bool) {
	s, ok := v.(string)
	if !ok {
		return 0, false
	}
	m := durationRE.FindStringSubmatch(s)
	if m == nil {
		return 0, false
	}
	n, _ := strconv.ParseInt(m[1], 10, 64)
	return n * unitSecs[m[2]], true
}

func isName(v interface{}) bool {
	s, ok := v.(string)
	if !ok || s == "" || len([]rune(s)) > nameMax {
		return false
	}
	for _, c := range s {
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

type obj = map[string]interface{}

type reader struct {
	source string
	errors []string
	// whole holds the text of each whole number too big for a float64 to
	// hold exactly, by pointer, as the file wrote it.
	whole map[string]string
}

// shown is a value as Python's repr shows it. A whole number too big for a
// float64 to hold exactly is shown as the file wrote it, as Python does.
func (r *reader) shown(pointer string, v interface{}) string {
	if f, isNum := v.(float64); isNum {
		if text, ok := r.whole[pointer]; ok {
			if g, err := strconv.ParseFloat(text, 64); err == nil && g == f {
				return text
			}
		}
	}
	return pyRepr(v)
}

func (r *reader) err(pointer, message string) {
	line := fmt.Sprintf("%s: %s: %s", r.source, pointer, message)
	if pointer == "" {
		line = r.source + ": " + message
	}
	for _, e := range r.errors {
		if e == line {
			return
		}
	}
	r.errors = append(r.errors, line)
}

func sortedKeys(m obj) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func (r *reader) obj(v interface{}, pointer string, allowed ...string) obj {
	if v == nil {
		return obj{}
	}
	o, ok := v.(obj)
	if !ok {
		r.err(pointer, "must be an object")
		return obj{}
	}
	for _, k := range sortedKeys(o) {
		known := false
		for _, a := range allowed {
			if a == k {
				known = true
				break
			}
		}
		if !known {
			r.err(pointer, fmt.Sprintf("unknown key %q", cut(k)))
		}
	}
	return o
}

func (r *reader) boolean(s obj, key, p string, fallback bool) bool {
	v, ok := s[key]
	if !ok {
		return fallback
	}
	b, isBool := v.(bool)
	if !isBool {
		r.err(p+"/"+key, "must be a boolean")
		return fallback
	}
	return b
}

func (r *reader) integer(s obj, key, p string, fallback, lo, hi int64) int64 {
	v, ok := s[key]
	if !ok {
		return fallback
	}
	f, isNum := v.(float64) // a decimal ("8.0") is not an integer, as in Python
	if !isNum || f != math.Trunc(f) || math.IsInf(f, 0) {
		r.err(p+"/"+key, "must be an integer")
		return fallback
	}
	// Compared as written, so a whole number past 64 bits is out of range,
	// as in Python, and never wraps around.
	if f < float64(lo) || f > float64(hi) {
		r.err(p+"/"+key, fmt.Sprintf("must be between %d and %d", lo, hi))
		return fallback
	}
	return int64(f)
}

// ceiling reads an integer from lo up to a hard ceiling, refused above it
// with a fixed reason.
func (r *reader) ceiling(s obj, key, p string, fallback, lo, ceiling int64, unit string) int64 {
	v, ok := s[key]
	if !ok {
		return fallback
	}
	f, isNum := v.(float64)
	if !isNum || f != math.Trunc(f) || math.IsInf(f, 0) {
		r.err(p+"/"+key, "must be an integer")
		return fallback
	}
	if f < float64(lo) {
		r.err(p+"/"+key, fmt.Sprintf("must be at least %d", lo))
		return fallback
	}
	if f > float64(ceiling) {
		r.err(p+"/"+key, fmt.Sprintf("is above the hard ceiling of %d %s; check a longer log in segments", ceiling, unit))
		return fallback
	}
	return int64(f)
}

// asNumber reads any number, whether written as an integer or a decimal.
func asNumber(v interface{}) (float64, bool) {
	switch x := v.(type) {
	case float64:
		return x, true
	case decimal:
		return float64(x), true
	}
	return 0, false
}

func numText(f float64) string {
	return strconv.FormatFloat(f, 'f', -1, 64)
}

func (r *reader) number(s obj, key, p string, fallback, lo, hi float64, aboveLo bool) float64 {
	v, ok := s[key]
	if !ok {
		return fallback
	}
	f, isNum := asNumber(v)
	// NaN is no number, and compares false with every bound: a document
	// built in code can hold it, where a file cannot.
	if !isNum || math.IsNaN(f) {
		r.err(p+"/"+key, "must be a number")
		return fallback
	}
	if (aboveLo && f <= lo) || (!aboveLo && f < lo) || f > hi {
		low := numText(lo)
		if aboveLo {
			low = "more than " + low
		}
		r.err(p+"/"+key, fmt.Sprintf("must be between %s and %s", low, numText(hi)))
		return fallback
	}
	return f
}

func (r *reader) seconds(s obj, key, p string, fallback int64, limit string) int64 {
	v, ok := s[key]
	if !ok {
		return fallback
	}
	lim := limits[limit]
	n, isDur := duration(v)
	if !isDur {
		r.err(p+"/"+key, `must be a duration like "90s", "5m", "1h" or "30d"`)
		return fallback
	}
	if n < lim[0] || n > lim[1] {
		r.err(p+"/"+key, fmt.Sprintf("must be between %s and %s", HumanDuration(lim[0]), HumanDuration(lim[1])))
		return fallback
	}
	return n
}

func (r *reader) str(s obj, key, p string, maxLen int) (string, bool) {
	v, ok := s[key]
	if !ok {
		return "", false
	}
	t, isStr := v.(string)
	if !isStr {
		r.err(p+"/"+key, "must be a string")
		return "", false
	}
	if len([]rune(t)) > maxLen {
		r.err(p+"/"+key, fmt.Sprintf("must be at most %d characters", maxLen))
		return "", false
	}
	return t, true
}

func (r *reader) name(v interface{}, pointer string) (string, bool) {
	s, ok := v.(string)
	if !ok || s == "" {
		r.err(pointer, "must be a non-empty string")
		return "", false
	}
	if !isName(s) {
		r.err(pointer, fmt.Sprintf("must be at most %d characters, with no control characters", nameMax))
		return "", false
	}
	return s, true
}

func (r *reader) listOf(s obj, key, p string, maxItems int) []interface{} {
	v, ok := s[key]
	if !ok {
		return nil
	}
	l, isList := v.([]interface{})
	if !isList {
		r.err(p+"/"+key, "must be a list")
		return nil
	}
	if len(l) > maxItems {
		r.err(p+"/"+key, fmt.Sprintf("must have at most %d items", maxItems))
		return nil
	}
	return l
}

func (r *reader) unique(items []interface{}, pointer string) {
	var seen []interface{}
	for i, item := range items {
		switch item.(type) {
		case string, float64, decimal, bool:
			for _, s := range seen {
				if s == item {
					r.err(fmt.Sprintf("%s/%d", pointer, i), fmt.Sprintf("%q is listed twice", cut(fmt.Sprint(item))))
					break
				}
			}
		}
		seen = append(seen, item)
	}
}

func hasSpaceOrControl(s string) bool {
	for _, c := range s {
		if c <= 0x20 || (c >= 0x7f && c <= 0x9f) || c == 0x85 || c == 0xa0 || c == 0x1680 ||
			(c >= 0x2000 && c <= 0x200a) || c == 0x2028 || c == 0x2029 || c == 0x202f || c == 0x205f || c == 0x3000 {
			return true
		}
	}
	return false
}

func (r *reader) did(v interface{}, pointer string, root bool) (string, bool) {
	message := "is not a DID"
	if root {
		message = "is not a DID or a domain name"
	}
	s, ok := v.(string)
	if !ok || s == "" || len(s) > 2048 || hasSpaceOrControl(s) {
		r.err(pointer, message)
		return "", false
	}
	if strings.HasPrefix(s, "did:") {
		if !didRE.MatchString(s) {
			r.err(pointer, message)
			return "", false
		}
	} else {
		if !root {
			r.err(pointer, message)
			return "", false
		}
		s = strings.ToLower(s)
		host := strings.SplitN(s, ":", 2)[0]
		if !strings.Contains(host, ".") && host != "localhost" {
			r.err(pointer, message)
			return "", false
		}
	}
	out, err := signer.NormalizeTrustedRoot(s)
	if err != nil {
		r.err(pointer, message)
		return "", false
	}
	return out, true
}

func (r *reader) dids(s obj, key, p string, root bool, maxItems int) []string {
	items := r.listOf(s, key, p, maxItems)
	r.unique(items, p+"/"+key)
	var out []string
	for i, item := range items {
		if d, ok := r.did(item, fmt.Sprintf("%s/%s/%d", p, key, i), root); ok && !contains(out, d) {
			out = append(out, d)
		}
	}
	return out
}

// RequireSuiteNames are the cryptosuites credential.requireSuites can name.
var RequireSuiteNames = []string{"eddsa-jcs-2022", "mldsa44-jcs-2024", "mldsa65-jcs-2024", "slhdsa128-jcs-2024"}

const notASuite = `must be "eddsa-jcs-2022", "mldsa44-jcs-2024", "mldsa65-jcs-2024" or "slhdsa128-jcs-2024"`

func (r *reader) suites(s obj, key, p string) []string {
	items := r.listOf(s, key, p, len(RequireSuiteNames))
	r.unique(items, p+"/"+key)
	var out []string
	for i, item := range items {
		name, ok := item.(string)
		known := false
		for _, suite := range RequireSuiteNames {
			known = known || (ok && suite == name)
		}
		if !known {
			r.err(fmt.Sprintf("%s/%s/%d", p, key, i), notASuite)
			continue
		}
		seen := false
		for _, have := range out {
			seen = seen || have == name
		}
		if !seen {
			out = append(out, name)
		}
	}
	return out
}

func (r *reader) hosts(s obj, key, p string) []string {
	items := r.listOf(s, key, p, hostsMax)
	r.unique(items, p+"/"+key)
	var out []string
	for i, item := range items {
		h, ok := item.(string)
		if !ok || len(h) > 253 || !hostRE.MatchString(h) {
			r.err(fmt.Sprintf("%s/%s/%d", p, key, i), "is not a host name")
			continue
		}
		out = append(out, strings.ToLower(h))
	}
	return out
}

func (r *reader) origins(s obj, key, p string) []string {
	items := r.listOf(s, key, p, hostsMax)
	r.unique(items, p+"/"+key)
	var out []string
	for i, item := range items {
		o, ok := item.(string)
		if !ok || !originRE.MatchString(o) {
			r.err(fmt.Sprintf("%s/%s/%d", p, key, i), `is not an origin like "https://app.example.com"`)
			continue
		}
		if o = asABrowserSends(o); !slices.Contains(out, o) {
			out = append(out, o)
		}
	}
	return out
}

// asABrowserSends is origin in small letters, without the port that goes
// without saying.
func asABrowserSends(origin string) string {
	origin = strings.ToLower(origin)
	scheme, rest, _ := strings.Cut(origin, "://")
	host, port, _ := strings.Cut(rest, ":")
	n, err := strconv.Atoi(port)
	if err != nil {
		return origin
	}
	if scheme == "http" && n == 80 || scheme == "https" && n == 443 {
		return scheme + "://" + host
	}
	return scheme + "://" + host + ":" + strconv.Itoa(n)
}

// anyMLDSA is what a pinned key's mldsa member takes: an ML-DSA key of any
// level.
const anyMLDSA = "ML-DSA"

func (r *reader) multikey(v interface{}, pointer, want string) bool {
	s, ok := v.(string)
	shape := multikeyRE
	switch want {
	case "SLH-DSA-SHA2-128s":
		shape = slhdsa128MultikeyRE
	case anyMLDSA:
		shape = mldsaMultikeyRE
	}
	if !ok || len(s) > 4096 || !shape.MatchString(s) {
		// A post-quantum key is written in base64url ("u"), as the W3C
		// draft writes it; one in base58btc ("z") is refused by name.
		if want != "Ed25519" && ok && strings.HasPrefix(s, "z") {
			r.err(pointer, signer.ReasonPQKeyNotBase64URL)
			return false
		}
		r.err(pointer, fmt.Sprintf("is not an %s Multikey", want))
		return false
	}
	alg, _, err := signer.MultikeyDecode(s)
	if err != nil {
		if want == "Ed25519" && strings.HasPrefix(err.Error(), "Ed25519 Multikey: ") {
			r.err(pointer, "is a weak Ed25519 key")
			return false
		}
		r.err(pointer, fmt.Sprintf("is not an %s Multikey", want))
		return false
	}
	if alg != want && !(want == anyMLDSA && (alg == signer.AlgorithmMLDSA44 ||
		alg == signer.AlgorithmMLDSA65 || alg == signer.AlgorithmMLDSA87)) {
		r.err(pointer, fmt.Sprintf("is not an %s Multikey", want))
		return false
	}
	return true
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func (r *reader) policy(doc interface{}, getenv func(string) string) (*Policy, error) {
	d, ok := doc.(obj)
	if !ok {
		r.err("/", "policy must be a JSON object")
		return nil, &Error{Lines: r.errors}
	}
	r.obj(d, "", "$schema", "version", "description", "target", "trust", "credential", "checks", "rules", "freshness", "network", "heartbeat", "signing", "robotics", "audit")
	if v, has := d["version"]; !has {
		r.err("/version", "version is required")
	} else if v == "1" {
		r.err("/version", `must be the number 1, not the text "1": take the quotes away`)
	} else if f, isNum := v.(float64); !isNum || f != 1 {
		r.err("/version", fmt.Sprintf("unsupported version %s; this loader reads version 1", cut(r.shown("/version", v))))
	}
	r.str(d, "$schema", "", 2048)
	r.str(d, "description", "", 4096)
	p := &Policy{Version: 1, Source: r.source}
	_, targetWritten := d["target"]
	if targetWritten {
		p.Target, _ = r.name(d["target"], "/target")
	}

	// trust
	t := r.obj(d["trust"], "/trust", "issuers", "keys", "roots", "acceptDelegates", "allowAnyIssuer")
	if raw, has := t["keys"]; has {
		keys, isObj := raw.(obj)
		switch {
		case !isObj:
			r.err("/trust/keys", "must be an object")
		case len(keys) > listMax:
			r.err("/trust/keys", fmt.Sprintf("must have at most %d keys", listMax))
		default:
			seen := map[string]bool{}
			for _, rawDID := range sortedKeys(keys) {
				kp := "/trust/keys/" + pointerToken(cut(rawDID))
				did, okDID := r.did(rawDID, kp, true)
				edOK := false
				var pinned PinnedKey
				if k, isKeyObj := keys[rawDID].(obj); isKeyObj {
					r.obj(k, kp, "ed25519", "mldsa", "slhdsa128")
					if _, hasEd := k["ed25519"]; !hasEd {
						r.err(kp, "ed25519 is required")
					} else {
						edOK = r.multikey(k["ed25519"], kp+"/ed25519", "Ed25519")
						pinned.Ed25519, _ = k["ed25519"].(string)
					}
					if ml, hasML := k["mldsa"]; hasML {
						if r.multikey(ml, kp+"/mldsa", anyMLDSA) {
							pinned.MLDSA, _ = ml.(string)
						}
					}
					if slh, hasSLH := k["slhdsa128"]; hasSLH {
						if r.multikey(slh, kp+"/slhdsa128", "SLH-DSA-SHA2-128s") {
							pinned.SLHDSA128, _ = slh.(string)
						}
					}
				} else {
					edOK = r.multikey(keys[rawDID], kp, "Ed25519")
					pinned.Ed25519, _ = keys[rawDID].(string)
				}
				if okDID && seen[did] {
					r.err(kp, fmt.Sprintf("%q is listed twice", cut(did)))
				} else if okDID && edOK {
					seen[did] = true
					if p.Keys == nil {
						p.Keys = map[string]PinnedKey{}
					}
					p.Keys[did] = pinned
				}
			}
		}
	}
	accept, hasAccept := t["acceptDelegates"]
	acceptTrue := false
	if hasAccept {
		b, isBool := accept.(bool)
		if !isBool {
			r.err("/trust/acceptDelegates", "must be a boolean")
		}
		acceptTrue = isBool && b
		if isBool {
			p.AcceptDelegates = &b
		}
	}
	p.Issuers = r.dids(t, "issuers", "/trust", false, listMax)
	p.Roots = r.dids(t, "roots", "/trust", true, listMax)
	p.AllowAnyIssuer = r.boolean(t, "allowAnyIssuer", "/trust", false)

	// credential
	c := r.obj(d["credential"], "/credential", "maxLifetime", "maxPresentationLifetime", "clockSkew", "requirePostQuantum", "requirePostQuantumJobCards", "requireSuites", "maxBytes", "maxGrantLifetime")
	p.MaxLifetime = r.seconds(c, "maxLifetime", "/credential", defaultMaxLT, "maxLifetime")
	p.MaxPresentationLifetime = r.seconds(c, "maxPresentationLifetime", "/credential", 30*day, "maxPresentationLifetime")
	p.MaxGrantLifetime = r.seconds(c, "maxGrantLifetime", "/credential", 0, "maxGrantLifetime")
	p.ClockSkew = r.seconds(c, "clockSkew", "/credential", 30, "clockSkew")
	p.RequirePostQuantum = r.boolean(c, "requirePostQuantum", "/credential", pqdefault.On())
	p.RequirePostQuantumJobCards = r.boolean(c, "requirePostQuantumJobCards", "/credential", false)
	p.RequireSuites = r.suites(c, "requireSuites", "/credential")
	p.MaxBytes = r.integer(c, "maxBytes", "/credential", 262144, 1024, 4194304)

	// checks
	ch := r.obj(d["checks"], "/checks", "revocation", "chain", "requireResource", "revokedList")
	p.Chain = "auto"
	if v, has := ch["chain"]; has {
		s, _ := v.(string)
		if s != "auto" && s != "required" && s != "optional" {
			r.err("/checks/chain", `must be "auto", "required" or "optional"`)
		} else {
			p.Chain = s
		}
	}
	p.Revocation = r.boolean(ch, "revocation", "/checks", true)
	p.RequireResource = r.boolean(ch, "requireResource", "/checks", true)
	if v, has := ch["revokedList"]; has {
		p.RevokedListFile, _ = r.name(v, "/checks/revokedList")
	}

	p.Rules = r.rules(d, p.Target, targetWritten)

	// freshness
	f := r.obj(d["freshness"], "/freshness", "defaultTier", "authorityEpochMaxStep", "tiers")
	p.DefaultTier = "routine"
	if v, has := f["defaultTier"]; has {
		if s, _ := v.(string); !contains(tiers, s) {
			r.err("/freshness/defaultTier", "must be one of routine, sensitive, critical")
		} else {
			p.DefaultTier = s
		}
	}
	p.Tiers = map[string]Tier{}
	tiersIn := r.obj(f["tiers"], "/freshness/tiers", tiers...)
	for _, name := range tiers {
		tp := "/freshness/tiers/" + name
		tv := r.obj(tiersIn[name], tp, "statusMaxAge", "requireSession", "trustThreshold", "authority", "intentSealMaxAge")
		defaults := tierDefaults[name]
		threshold := r.number(tv, "trustThreshold", tp, defaults.trustThreshold, 0, 1, false)
		var authority *TierAuthority
		if _, has := tv["authority"]; has {
			a := r.obj(tv["authority"], tp+"/authority", "enforceEpoch", "requireLiveCosign")
			// A setting the section leaves out takes the tier's default, as
			// in Python and TypeScript: a partly written section never turns
			// a check off.
			epoch, cosign := tierAuthorityDefaults(name)
			authority = &TierAuthority{
				EnforceEpoch:      r.boolean(a, "enforceEpoch", tp+"/authority", epoch),
				RequireLiveCosign: r.boolean(a, "requireLiveCosign", tp+"/authority", cosign),
			}
		}
		// intentSealMaxAge applies only where the policy writes it (null
		// is "no seal"); a written value is enforced by every guard.
		var sealAge *int64
		if v, has := tv["intentSealMaxAge"]; has && v != nil {
			age := r.seconds(tv, "intentSealMaxAge", tp, 0, "intentSealMaxAge")
			sealAge = &age
		}
		maxAge := r.seconds(tv, "statusMaxAge", tp, defaults.statusMaxAge, "statusMaxAge")
		var requireSession *bool
		if _, has := tv["requireSession"]; has {
			said := r.boolean(tv, "requireSession", tp, true)
			requireSession = &said
		}
		p.Tiers[name] = Tier{
			RequireSession:   requireSession,
			TrustThreshold:   threshold,
			StatusMaxAge:     maxAge,
			IntentSealMaxAge: sealAge,
			Authority:        authority,
		}
	}
	r.integer(f, "authorityEpochMaxStep", "/freshness", 1, 1, 1000000)

	// network
	n := r.obj(d["network"], "/network", "replayStore", "didResolution", "fetchHosts", "fetchBudget", "allowedHosts", "allowedOrigins", "workers", "maxPending", "maxPendingPerHost")
	store, hasStore := n["replayStore"]
	if !hasStore {
		store = "memory"
	}
	if override := strings.TrimSpace(getenv("VOUCH_REPLAY_STORE")); override != "" {
		store = override
	}
	if s, isStr := store.(string); !isStr || !replayRE.MatchString(s) {
		// Never echo the value: a Redis URL can carry a password.
		r.err("/network/replayStore", `must be "memory" or a redis://, rediss:// or unix:// URL`)
		p.Network.ReplayStore = "memory"
	} else {
		p.Network.ReplayStore = s
	}
	p.Network.DIDResolution = r.boolean(n, "didResolution", "/network", true)
	p.Network.FetchHosts = r.hosts(n, "fetchHosts", "/network")
	p.Network.FetchBudget = r.seconds(n, "fetchBudget", "/network", 20, "fetchBudget")
	p.Network.AllowedHosts = r.hosts(n, "allowedHosts", "/network")
	p.Network.AllowedOrigins = r.origins(n, "allowedOrigins", "/network")
	r.integer(n, "workers", "/network", 8, 1, 256)
	r.integer(n, "maxPending", "/network", 64, 1, 65536)
	if v, has := n["maxPendingPerHost"]; has && v != nil {
		r.integer(n, "maxPendingPerHost", "/network", 1, 1, 65536)
	}

	// heartbeat
	h := r.obj(d["heartbeat"], "/heartbeat", "vitals", "quorum", "client", "vitalsService")
	cl := r.obj(h["client"], "/heartbeat/client", "vitals", "interval")
	if url, has := r.str(cl, "vitals", "/heartbeat/client", 2048); has && !urlRE.MatchString(url) {
		r.err("/heartbeat/client/vitals", "must be an http:// or https:// URL")
	} else if has {
		p.ClientVitals = url
	}
	p.ClientInterval = r.seconds(cl, "interval", "/heartbeat/client", 60, "clientInterval")
	vitalsServices := r.dids(h, "vitals", "/heartbeat", false, 16)
	quorum := r.integer(h, "quorum", "/heartbeat", 1, 1, 16)
	p.TrustedVitals, p.Quorum = vitalsServices, quorum
	if _, has := h["vitalsService"]; has {
		r.vitalsService(h["vitalsService"])
	}

	// signing
	sg := r.obj(d["signing"], "/signing", "defaultValidity", "maxValidity", "hybrid", "consent", "allowAnyAction", "allowGrants")
	p.Signing.DefaultValidity = r.seconds(sg, "defaultValidity", "/signing", 300, "defaultValidity")
	p.Signing.MaxValidity = r.seconds(sg, "maxValidity", "/signing", 3600, "maxValidity")
	if p.Signing.DefaultValidity > p.Signing.MaxValidity {
		r.err("/signing/defaultValidity", "default validity is longer than the maximum")
	}
	p.Signing.Consent = "never"
	if v, has := sg["consent"]; has {
		s, _ := v.(string)
		if s != "never" && s != "first-use" && s != "always" {
			r.err("/signing/consent", `must be "never", "first-use" or "always"`)
		} else {
			p.Signing.Consent = s
		}
	}
	p.Signing.Hybrid = r.boolean(sg, "hybrid", "/signing", pqdefault.On())
	p.Signing.AllowAnyAction = r.boolean(sg, "allowAnyAction", "/signing", false)
	p.Signing.AllowGrants = r.boolean(sg, "allowGrants", "/signing", false)

	// robotics
	rb := r.obj(d["robotics"], "/robotics", "maxInputBytes", "maxItems")
	p.Robotics.MaxInputBytes = r.ceiling(rb, "maxInputBytes", "/robotics", DefaultRoboticsMaxInputBytes, 1024*1024, RoboticsCeilingBytes, "bytes")
	p.Robotics.MaxItems = r.ceiling(rb, "maxItems", "/robotics", DefaultRoboticsMaxItems, 10000, RoboticsCeilingItems, "items")

	p.Audit = r.audit(d["audit"])

	if p.Chain == "required" && len(p.Roots) == 0 {
		r.err("/checks/chain", "a chain is required but trust.roots is empty, so nothing says where a chain may start")
	}
	if acceptTrue && len(p.Roots) == 0 {
		r.err("/trust/acceptDelegates", "accepting delegates needs trust.roots")
	}
	most := int64(len(vitalsServices))
	if most < 1 {
		most = 1
	}
	if quorum > most {
		r.err("/heartbeat/quorum", "quorum is larger than the number of trusted vitals services")
	}
	if len(r.errors) > 0 {
		return nil, &Error{Lines: r.errors}
	}
	return p, nil
}

// audit reads "audit": false, true, or {"file"?, "required"?}, with the
// same messages as the core and Python.
func (r *reader) audit(v interface{}) AuditPolicy {
	const p = "/audit"
	switch x := v.(type) {
	case nil:
		return AuditPolicy{}
	case bool:
		return AuditPolicy{Off: !x, Written: true}
	case obj:
		out := AuditPolicy{Written: true}
		s := r.obj(x, p, "file", "required")
		if f, has := s["file"]; has {
			file, isText := f.(string)
			switch {
			case !isText || file == "":
				r.err(p+"/file", "must be a non-empty string")
			case utf8.RuneCountInString(file) > 4096 || hasControlOrDelete(file):
				r.err(p+"/file", "must be at most 4096 characters, with no control characters")
			default:
				out.File = file
			}
		}
		out.Required = r.boolean(s, "required", p, false)
		return out
	}
	r.err(p, `must be false, true, or an object with "file" and "required"`)
	return AuditPolicy{Written: true}
}

// hasControlOrDelete reports a character below a space, or DEL.
func hasControlOrDelete(s string) bool {
	for _, c := range s {
		if c < 0x20 || c == 0x7f {
			return true
		}
	}
	return false
}

func (r *reader) vitalsService(v interface{}) {
	p := "/heartbeat/vitalsService"
	s := r.obj(v, p, "agents", "acceptAnyDidKey", "interval", "maxMissed", "livePassValidity", "requireAudience", "quorumMembers", "initialTrust", "decayLambda", "maxTtl", "scope", "maxRequestAge", "requireActionLeafHashes")
	r.dids(s, "quorumMembers", p, false, 16)
	if l, isList := s["quorumMembers"].([]interface{}); isList && len(l) == 1 {
		r.err(p+"/quorumMembers", "must name no vitals services, or 2 to 16")
	}
	if _, has := s["scope"]; has {
		items := r.listOf(s, "scope", p, 64)
		if l, isList := s["scope"].([]interface{}); isList && len(l) == 0 {
			r.err(p+"/scope", "must name at least one scope")
		}
		for i, item := range items {
			r.name(item, fmt.Sprintf("%s/scope/%d", p, i))
		}
	}
	interval := r.seconds(s, "interval", p, 60, "vitalsInterval")
	livePass := r.seconds(s, "livePassValidity", p, 120, "livePassValidity")
	if livePass < interval {
		r.err(p+"/livePassValidity", "a live pass must last at least one interval")
	}
	r.dids(s, "agents", p, false, 100000)
	r.boolean(s, "acceptAnyDidKey", p, false)
	r.integer(s, "maxMissed", p, 2, 0, 1000)
	r.boolean(s, "requireAudience", p, true)
	r.number(s, "initialTrust", p, 1, 0, 1, false)
	r.number(s, "decayLambda", p, 0.01, 0, 10, true)
	r.seconds(s, "maxTtl", p, 3600, "maxTtl")
	r.seconds(s, "maxRequestAge", p, 120, "maxRequestAge")
	r.boolean(s, "requireActionLeafHashes", p, true)
}

func (r *reader) rules(d obj, target string, targetWritten bool) *RuleSet {
	raw, has := d["rules"]
	if !has {
		return &RuleSet{byDID: map[string][]Rule{}}
	}
	before := len(r.errors)
	blocks, isList := raw.([]interface{})
	if !isList {
		r.err("/rules", "must be a list")
		return &RuleSet{byDID: map[string][]Rule{}}
	}
	if len(blocks) > listMax {
		r.err("/rules", fmt.Sprintf("must have at most %d items", listMax))
		return &RuleSet{byDID: map[string][]Rule{}}
	}
	set := &RuleSet{byDID: map[string][]Rule{}}
	for i, b := range blocks {
		bp := fmt.Sprintf("/rules/%d", i)
		block, isObj := b.(obj)
		if !isObj {
			r.err(bp, "must be an object")
			continue
		}
		r.obj(block, bp, "did", "allow")
		did, _ := block["did"].(string)
		notADID := did != Any && (did == "" || len(did) > 2048 || !didRE.MatchString(did) || hasControl(did))
		if notADID {
			r.err(bp+"/did", `must be a DID or "*"`)
		}
		allow, isAllow := block["allow"].([]interface{})
		if !isAllow {
			r.err(bp+"/allow", "must be a list")
			continue
		}
		for _, e := range allow {
			if entry, isEntry := e.(obj); isEntry {
				if _, fenced := entry["except"]; fenced {
					if problem := blockDIDProblem(did); problem != "" && !notADID {
						r.err(bp+"/did", problem)
					}
					break
				}
			}
		}
		if len(allow) > listMax {
			r.err(bp+"/allow", fmt.Sprintf("must have at most %d items", listMax))
			continue
		}
		for j, e := range allow {
			ep := fmt.Sprintf("%s/allow/%d", bp, j)
			entry, isEntry := e.(obj)
			if !isEntry {
				r.err(ep, "must be an object")
				continue
			}
			r.obj(entry, ep, "id", "action", "target", "resource", "tier", "except")
			action, _ := r.name(entry["action"], ep+"/action")
			entryTarget := target
			if v, hasTarget := entry["target"]; hasTarget {
				entryTarget, _ = r.name(v, ep+"/target")
			} else if target == "" && !targetWritten {
				r.err(ep, "has no target and the policy has no top-level target")
			}
			resource, isStr := entry["resource"].(string)
			pattern := ""
			switch {
			case !isStr || resource == "":
				r.err(ep+"/resource", "must be a non-empty string")
			case len([]rune(resource)) > 4096:
				r.err(ep+"/resource", "must be at most 4096 characters")
			default:
				var err error
				if pattern, err = NormalizePattern(resource); err != nil {
					r.err(ep+"/resource", patternProblem(err))
				}
			}
			var excepts []string
			if value, hasExcept := entry["except"]; hasExcept {
				excepts = r.excepts(value, ep+"/except", pattern)
			}
			id := ""
			if v, hasID := entry["id"]; hasID {
				s, isIDStr := v.(string)
				if !isIDStr || len([]rune(s)) > 256 {
					r.err(ep+"/id", "must be a string of at most 256 characters")
				}
				id = s
			}
			tier := ""
			if v, hasTier := entry["tier"]; hasTier {
				s, _ := v.(string)
				if !contains(tiers, s) {
					r.err(ep+"/tier", "must be one of routine, sensitive, critical")
				}
				tier = s
			}
			if id == "" {
				id = fmt.Sprintf("%s#%d", did, j)
			}
			set.byDID[did] = append(set.byDID[did], Rule{Action: action, Target: entryTarget, Resource: pattern, ID: id, Tier: tier, Except: excepts})
		}
	}
	if len(r.errors) > before {
		return &RuleSet{byDID: map[string][]Rule{}}
	}
	return set.withFences()
}

// excepts checks an allow entry's except list and returns its patterns,
// normalised. resource is the entry's own pattern, normalised, or "" when it
// does not load.
func (r *reader) excepts(value any, p, resource string) []string {
	if problem := exceptListProblem(value); problem != "" {
		r.err(p, problem)
		return nil
	}
	var out []string
	for k, pattern := range value.([]interface{}) {
		normalised, problem := normalizeExcept(pattern, resource)
		if problem != "" {
			r.err(fmt.Sprintf("%s/%d", p, k), problem)
			continue
		}
		out = append(out, normalised)
	}
	return out
}

func hasControl(s string) bool {
	for _, c := range s {
		if c < 0x20 || (c >= 0x7f && c <= 0x9f) {
			return true
		}
	}
	return false
}

// pyRepr writes a value the way the Python reference prints it in a message.
func pyRepr(v interface{}) string {
	switch x := v.(type) {
	case nil:
		return "None"
	case bool:
		if x {
			return "True"
		}
		return "False"
	case float64:
		if x == float64(int64(x)) {
			return strconv.FormatInt(int64(x), 10)
		}
		return strconv.FormatFloat(x, 'g', -1, 64)
	case decimal:
		// Python prints a float with a point: 1.0, 2.5.
		f := float64(x)
		if f == float64(int64(f)) && math.Abs(f) < 1e16 {
			return strconv.FormatInt(int64(f), 10) + ".0"
		}
		return strconv.FormatFloat(f, 'g', -1, 64)
	case string:
		return x
	}
	return fmt.Sprint(v)
}

func utf8Valid(b []byte) bool {
	return utf8.Valid(b)
}

// VouchDir is Vouch Protocol's own folder: $VOUCH_DIR, default ~/.vouch. A
// leading ~ is read by paths.ExpandHome, the way Python's os.path.expanduser
// reads it.
func VouchDir(getenv func(string) string) (string, error) {
	dir := strings.TrimSpace(getenv("VOUCH_DIR"))
	if dir == "" {
		dir = "~/.vouch"
	}
	return paths.ExpandHome(dir)
}

// CLIPolicyPath is policy.json in VouchDir. The sidecar is a service and never
// reads it; it is here for tools that do.
func CLIPolicyPath(getenv func(string) string) string {
	dir, _ := VouchDir(getenv)
	return paths.Join(dir, "policy.json")
}

// tierAuthorityDefaults is a tier's enforceEpoch and requireLiveCosign when
// its authority section does not set them (the shared defaults).
func tierAuthorityDefaults(tier string) (enforceEpoch, requireLiveCosign bool) {
	switch tier {
	case "routine":
		return false, false
	case "sensitive":
		return true, false
	default:
		return true, true
	}
}
