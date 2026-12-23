package policy

import (
	"errors"
	"log"
	"regexp"
	"strings"
	"sync"
	"unicode"
)

// Any is the rules wildcard: a block for any issuer, or any action or target.
const Any = "*"

// Stable reasons, the same strings as vouch/policy/rules.py.
const (
	Allowed                    = "allowed"
	ReasonUnknownDID           = "unknown did"
	ReasonNoMatchingRule       = "no matching rule"
	ReasonResourceOutsideScope = "resource outside scope"
	ReasonInvalidResource      = "invalid resource"
)

const maxPatternSegments = 64

var errTooManySegments = errors.New("resource pattern has too many segments")

// Rule is one allow entry: action and target match exactly (or "*"),
// resource globs by segment.
type Rule struct {
	Action, Target, Resource, ID, Tier string
}

// RuleSet is the policy's rules by DID.
type RuleSet struct {
	byDID map[string][]Rule
}

// Decision is the rules' answer for one call.
type Decision struct {
	Allow  bool
	Reason string
	RuleID string
	Tier   string
}

func hasControlChars(s string) bool {
	for _, c := range s {
		if c < 0x20 || (c >= 0x7f && c <= 0x9f) {
			return true
		}
	}
	return false
}

// disguised turns what a server may read as a "/", a "." or a ";" once it has
// the resource into that character: a backslash and the percent-encoded forms.
var disguised = strings.NewReplacer("\\", "/", "%2e", ".", "%2E", ".", "%2f", "/", "%2F", "/", "%5c", "/", "%5C", "/",
	"%3b", ";", "%3B", ";")

// spaces are the characters read as a space, for a regular expression class:
// the space, and the Unicode spaces that look like one.
const spaces = ` \x{00a0}\x{1680}\x{2000}-\x{200b}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}\x{feff}`

// method is an HTTP method word: any HTTP token, as in "GET", "M-SEARCH" or "*".
const method = "[!#$%&'*+.^_\x60|~0-9A-Za-z-]+"

// urlStart is the start of a web address: an optional method word and one
// space, then a scheme of two or more characters and "://", as an HTTP guard
// writes the resource of a request. One letter is a drive.
var urlStart = regexp.MustCompile("^(?:" + method + " )?[A-Za-z][A-Za-z0-9+.-]+://")

// urlLike is what a URL reader may take for the start of a web address: after
// any slashes or spaces, an optional method word and spaces, then a scheme of
// two or more characters, ":" and a "/" or "\". One letter is a drive.
var urlLike = regexp.MustCompile(`^[/\\` + spaces + `]*(?:` + method + `[` + spaces + `]+)?[A-Za-z][A-Za-z0-9+.-]+:[/\\]`)

// aSpace is one of those spaces.
var aSpace = regexp.MustCompile(`^[` + spaces + `]$`)

// schemeInName is a scheme anywhere in a name, as in "proxy/https://...".
var schemeInName = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]+:[/\\]`)

// oddHostInName is a scheme in a name followed by a host that holds a "?",
// "#", "@" or "\" before the next "/": a URL reader would read less of it as
// the host.
var oddHostInName = regexp.MustCompile(`(?i)[A-Za-z][A-Za-z0-9+.-]+:[/\\]+[^/]*?(?:[?#@\\]|%3f|%23)`)

// hostCharacters is what a web address's host name holds besides letters of
// other scripts.
const hostCharacters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_~"

// encodedInPath is what a web address's path may not hold: "/", "\", "?" and
// "#", encoded.
var encodedInPath = regexp.MustCompile(`(?i)%(?:2f|5c|3f|23)`)

// mark is where a name's query-like part starts: the first "?" or "#", plain
// or encoded.
var mark = regexp.MustCompile(`(?i)[?#]|%3f|%23`)

// warned holds the patterns already warned about, so each warning shows once.
var warned sync.Map

// IsURL reports whether a resource or pattern starts as a web address in its
// one form, read with its host as a segment and its query or fragment as one
// piece.
func IsURL(value string) bool {
	return urlStart.MatchString(value)
}

// LooksLikeURL reports whether a value starts as a web address, in its one
// form or not.
func LooksLikeURL(value string) bool {
	return IsURL(value) || urlLike.MatchString(value)
}

// splitTail returns the path part and the tail: everything from the first "?"
// or "#", the query or fragment, or "" when there is none.
func splitTail(value string) (string, string) {
	if i := strings.IndexAny(value, "?#"); i >= 0 {
		return value[:i], value[i:]
	}
	return value, ""
}

// URLTail is the query or fragment of a web address, from its first "?" or
// "#". It is "" when there is none or the value is not a web address.
func URLTail(value string) string {
	if !IsURL(value) {
		return ""
	}
	_, tail := splitTail(value)
	return tail
}

// URLParts splits a web address into its "METHOD scheme://" start, its host,
// its path (from the first "/" after the host to the tail), the non-empty
// segments of that path, and its tail.
func URLParts(value string) (start, host, path string, parts []string, tail string) {
	n := len(urlStart.FindString(value))
	rest, tail := splitTail(value[n:])
	host, path = rest, ""
	if cut := strings.IndexByte(rest, '/'); cut >= 0 {
		host, path = rest[:cut], rest[cut:]
	}
	for _, s := range strings.Split(path, "/") {
		if s != "" {
			parts = append(parts, s)
		}
	}
	return value[:n], host, path, parts, tail
}

// inHostName reports whether a host name may hold c: an ASCII letter or digit,
// ".", "-", "_" or "~", a letter or mark of another script, and in a rule a
// "*".
func inHostName(c rune, pattern bool) bool {
	if strings.ContainsRune(hostCharacters, c) || (pattern && c == '*') {
		return true
	}
	return c >= 0x80 && (unicode.IsLetter(c) || unicode.IsMark(c))
}

// hostProblem says what is wrong with a web address's host, in a few words,
// or "". A host is a name or an IPv6 address in brackets, then an optional ":"
// and port number. A rule may write "*" in the name and the port.
func hostProblem(host, scheme string, pattern bool) string {
	if host == "" {
		if scheme == "file" {
			return ""
		}
		return "it has no host"
	}
	for _, c := range host {
		switch {
		case c == '@':
			return `its host holds "@" and a user name; leave them out`
		case c == '%':
			return `its host holds "%"`
		case aSpace.MatchString(string(c)):
			return "its host holds a space"
		}
	}
	var port string
	if host[0] == '[' {
		end := strings.IndexByte(host, ']')
		inside := "["
		if end > 1 {
			inside = host[1:end]
		}
		for _, c := range inside {
			if !strings.ContainsRune("0123456789abcdefABCDEF:.", c) {
				return `its host holds "` + string(c) + `"`
			}
		}
		port = host[end+1:]
	} else {
		name, after, colon := strings.Cut(host, ":")
		if name == "" {
			return "it has no host"
		}
		for _, c := range name {
			if !inHostName(c, pattern) {
				return `its host holds "` + string(c) + `"`
			}
		}
		if colon {
			port = ":" + after
		}
	}
	if port != "" && port[0] != ':' {
		return `its host holds "` + string([]rune(port)[0]) + `"`
	}
	if port != "" {
		ok := len(port) > 1
		for _, c := range port[1:] {
			ok = ok && (('0' <= c && c <= '9') || (pattern && c == '*'))
		}
		if !ok {
			return "its port is not a number"
		}
	}
	return ""
}

// urlProblem says what breaks a web address's one form, in a few words, or
// "": a backslash anywhere, a host out of its form (see hostProblem), or a
// "//" or an encoded "/", "\", "?" or "#" in its path.
func urlProblem(value string, pattern bool) string {
	start, host, path, _, _ := URLParts(value)
	if strings.Contains(value, "\\") {
		return "it holds a backslash"
	}
	words := strings.Split(start[:len(start)-3], " ")
	if problem := hostProblem(host, strings.ToLower(words[len(words)-1]), pattern); problem != "" {
		return problem
	}
	if strings.Contains(path, "//") {
		return `its path holds "//"`
	}
	if encodedInPath.MatchString(path) {
		return `its path holds an encoded "/", "\", "?" or "#"`
	}
	return ""
}

// shown is the text as a server may read it once it decodes "%2e", "%2f",
// "%5c", "%3b" and a backslash.
func shown(text string) string {
	return disguised.Replace(text)
}

// isDot reports whether a piece is "." or ".." up to its first ";", as some
// servers read "..;".
func isDot(piece string) bool {
	piece, _, _ = strings.Cut(piece, ";")
	return piece == "." || piece == ".."
}

// tailHasADotPart is true when a query or fragment holds a "." or ".." part
// between "/" or "\", plain or encoded. "?v=1.2" holds none.
func tailHasADotPart(tail string) bool {
	for _, piece := range strings.Split(shown(tail), "/") {
		if isDot(piece) {
			return true
		}
	}
	return false
}

// joinURL returns the normalised form of a web address: its start, its host,
// its path segments, then the tail as it was written, after a "/" when one
// stood before it.
func joinURL(start, host, path string, parts []string, tail string) string {
	joined := start + host
	for _, part := range parts {
		joined += "/" + part
	}
	if tail != "" && strings.HasSuffix(path, "/") {
		joined += "/"
	}
	return joined + tail
}

// segmentsOf returns the segments of a normalised resource or pattern. In a
// web address the host is a segment, also when empty, and the tail is never
// split: it stays on the path segment before it, or is a segment of its own
// after a "/" or right after the host. A rule's "**" host is a "*" and a "**",
// so it takes a host first. Anything else splits at every "/".
func segmentsOf(value string) []string {
	if !IsURL(value) {
		return strings.Split(value, "/")
	}
	start, host, path, parts, tail := URLParts(value)
	hosts := []string{host}
	if host == "**" {
		hosts = []string{"*", "**"}
	}
	segments := append(append([]string{start[:len(start)-2]}, hosts...), parts...)
	if tail != "" {
		if len(parts) > 0 && !strings.HasSuffix(path, "/") {
			segments[len(segments)-1] += tail
		} else {
			segments = append(segments, tail)
		}
	}
	return segments
}

// nameBreak splits a name at every "/", "?" and "#", plain or encoded.
var nameBreak = regexp.MustCompile(`(?i)[/?#]|%3f|%23`)

// hidesAClimb is true when a name holds a "." or ".." segment that only shows
// once a server decodes it, such as "%2e%2e/", "..%2f" or "..\". The name
// counts whole, split at every "/", "?" and "#", plain or encoded, so a hidden
// one is found wherever it sits.
func hidesAClimb(value string) bool {
	for _, seg := range nameBreak.Split(value, -1) {
		text := shown(seg)
		if text == seg {
			continue
		}
		for _, piece := range strings.Split(text, "/") {
			if isDot(piece) {
				return true
			}
		}
	}
	return false
}

// nameOutOfForm reports whether a name that is not a web address is unusable:
// it starts like a web address, hides a "." or ".." part, has one before a ";"
// or after its first "?" or "#", holds a "scheme:/" and a "." or ".." part
// anywhere, or holds a "scheme:/" and then a host with a "?", "#", "@" or
// backslash in it.
func nameOutOfForm(value string) bool {
	if urlLike.MatchString(value) || hidesAClimb(value) || oddHostInName.MatchString(value) {
		return true
	}
	for _, part := range strings.Split(value, "/") {
		if isDot(part) && part != "." && part != ".." {
			return true
		}
	}
	if at := mark.FindStringIndex(value); at != nil && tailHasADotPart(value[at[0]:]) {
		return true
	}
	if !schemeInName.MatchString(value) {
		return false
	}
	for _, piece := range strings.FieldsFunc(value, func(c rune) bool { return strings.ContainsRune("/\\?#", c) }) {
		if isDot(piece) {
			return true
		}
	}
	return false
}

// NormalizeResource normalises a resource for matching, or returns false when
// it is unusable: empty, control characters, climbing above its root, text that
// starts like a web address but is not in its one form, a web address with a
// "." or ".." part, or a name that is unusable.
//
// A web address has one form: an optional method word (any HTTP method, such as
// "GET" or "M-SEARCH") and one space, then a scheme of two or more characters,
// "://" and a host, then an optional path, query and fragment. Its host is a
// name of ASCII letters and digits, ".", "-", "_", "~" and letters of other
// scripts, or an IPv6 address in brackets, then an optional ":" and port
// number. Only "file:" may leave it empty. A backslash anywhere, or "//",
// "%2f", "%5c", "%3f" or "%23" in its path, makes it unusable, and so does a
// "." or ".." part in its path or between slashes in its query or fragment,
// also when written "%2e", "%2f" or "%5c". It keeps its query or fragment, from
// the first "?" or "#", as it was written. A single letter before ":/" is a
// drive, as in "C:/reports" or "C://reports", and stays a name.
//
// Any other name reads "?" and "#" as text. It is unusable when it has a "." or
// ".." part after its first "?" or "#" (plain or written "%3f" or "%23"), when
// it hides one anywhere behind percent-encoding or a backslash, or when it
// holds a "scheme:/" anywhere and a "." or ".." part anywhere. It is unusable
// too when a "scheme:/" in it is followed by a host that holds a "?", "#"
// (plain or encoded), "@" or backslash before the next "/".
//
// Everywhere, a part counts as "." or ".." when it is one up to its first ";"
// (plain or written "%3b"), as in "..;", because some servers drop what
// follows a ";".
func NormalizeResource(value string) (string, bool) {
	if value == "" || hasControlChars(value) {
		return "", false
	}
	if IsURL(value) {
		if urlProblem(value, false) != "" {
			return "", false
		}
		start, host, path, parts, tail := URLParts(value)
		for _, part := range append([]string{host}, parts...) {
			if isDot(shown(part)) {
				return "", false
			}
		}
		if tailHasADotPart(tail) {
			return "", false
		}
		return joinURL(start, host, path, parts, tail), true
	}
	if nameOutOfForm(value) {
		return "", false
	}
	var parts []string
	for _, seg := range strings.Split(value, "/") {
		switch seg {
		case "", ".":
			continue
		case "..":
			if len(parts) == 0 {
				return "", false
			}
			parts = parts[:len(parts)-1]
			continue
		}
		parts = append(parts, seg)
	}
	if len(parts) == 0 {
		return "", false
	}
	return strings.Join(parts, "/"), true
}

// patternError is why a resource pattern does not load, in a few plain words.
type patternError string

func (e patternError) Error() string { return string(e) }

// urlFormSaid is how a web address is written, as the reason a rule does not
// load says.
const urlFormSaid = "a web address is written scheme://host/path or METHOD scheme://host/path"

const aDotPart = `it has a "." or ".." part`
const notAWholePart = `it has a "**" that is not a whole part`

// NormalizePattern normalises a rule's resource pattern, refusing "." and
// ".." segments, "**" inside a segment, more than 64 segments, and text that
// starts like a web address but is not in its one form (see NormalizeResource).
// In a web address the query or fragment is one piece, as in a resource, so
// "**" cannot stand in one. One that ends in "/**", as `vouch policy init` once
// wrote it, loads without that "/**", which allows less, and a warning says so
// once.
func NormalizePattern(value string) (string, error) {
	if value == "" {
		return "", errors.New("resource pattern must be a non-empty string")
	}
	if hasControlChars(value) {
		return "", patternError("it holds a control character")
	}
	var parts []string
	var normalised, tail string
	dropped := false
	if IsURL(value) {
		if problem := urlProblem(value, true); problem != "" {
			return "", patternError(urlFormSaid + ", but " + problem)
		}
		var start, host, path string
		start, host, path, parts, tail = URLParts(value)
		if strings.HasSuffix(tail, "/**") && !strings.Contains(tail[:len(tail)-3], "**") {
			tail, dropped = tail[:len(tail)-3], true
		}
		normalised = joinURL(start, host, path, parts, tail)
		// The method word is checked too: a "**" in it is not a whole part.
		parts = append([]string{start, host}, parts...)
	} else if urlLike.MatchString(value) {
		return "", patternError(urlFormSaid + ", but this one does not start that way")
	} else {
		for _, s := range strings.Split(value, "/") {
			if s != "" {
				parts = append(parts, s)
			}
		}
		normalised = strings.Join(parts, "/")
	}
	if normalised == "" {
		return "", patternError("it has nothing but slashes")
	}
	// Counted at every "/", a query's too, as it always was.
	if len(strings.FieldsFunc(normalised, func(c rune) bool { return c == '/' })) > maxPatternSegments {
		return "", errTooManySegments
	}
	for _, s := range parts {
		if s == "." || s == ".." {
			return "", patternError(aDotPart)
		}
		if isDot(s) {
			return "", patternError(aDotPart + ` before a ";"`)
		}
		if strings.Contains(s, "**") && s != "**" {
			return "", patternError(notAWholePart)
		}
	}
	if tailHasADotPart(tail) {
		return "", patternError(aDotPart)
	}
	// A "**" in the query or fragment, or written right before it, is not a
	// whole segment.
	before := normalised[:len(normalised)-len(tail)]
	before = before[strings.LastIndexByte(before, '/')+1:]
	if segs := segmentsOf(normalised); tail != "" && (strings.Contains(before, "**") || strings.Contains(segs[len(segs)-1], "**")) {
		return "", patternError(notAWholePart)
	}
	if dropped {
		if _, seen := warned.LoadOrStore(value, true); !seen {
			log.Printf("Vouch Protocol rules: %q ends in /** after a ? or #. A query has nothing under it, "+
				"so this rule now allows only %q. Write it that way to stop this warning.", value, normalised)
		}
	}
	return normalised, nil
}

// segmentMatches reports whether a pattern, where "*" stands for any text up to
// a "/", covers the text. Not a regular expression: a pattern would be compiled
// anew at each call.
//
// Only a segment that holds the query or fragment of a web address has a "/"
// in it. Its pieces between "/" are matched one by one, as path segments are,
// so a "*" never reaches past a "/".
func segmentMatches(pattern, text string) bool {
	if strings.Contains(pattern, "/") || strings.Contains(text, "/") {
		isSlash := func(c rune) bool { return c == '/' }
		mine, theirs := strings.FieldsFunc(pattern, isSlash), strings.FieldsFunc(text, isSlash)
		if len(mine) != len(theirs) {
			return false
		}
		for i := range mine {
			if !pieceMatches(mine[i], theirs[i]) {
				return false
			}
		}
		return true
	}
	return pieceMatches(pattern, text)
}

func pieceMatches(pattern, text string) bool {
	pieces := strings.Split(pattern, "*")
	if len(pieces) == 1 {
		return text == pattern
	}
	start, middle, end := pieces[0], pieces[1:len(pieces)-1], pieces[len(pieces)-1]
	if len(start)+len(end) > len(text) || !strings.HasPrefix(text, start) || !strings.HasSuffix(text, end) {
		return false
	}
	text = text[len(start) : len(text)-len(end)]
	for _, piece := range middle {
		at := strings.Index(text, piece)
		if at < 0 {
			return false
		}
		text = text[at+len(piece):]
	}
	return true
}

// fits reports whether one pattern segment matches one resource segment. In a
// web address a segment that is only a query or fragment matches a pattern
// segment that starts with the same "?" or "#", never a bare "*".
func fits(pattern, segment string, url bool) bool {
	if url && (strings.HasPrefix(segment, "?") || strings.HasPrefix(segment, "#")) && !strings.HasPrefix(pattern, segment[:1]) {
		return false
	}
	return segmentMatches(pattern, segment)
}

// matchSegments reports whether the segments of a resource match those of a
// pattern. A "**" takes as few segments as it can. When what follows it does
// not fit, only the last "**" takes one more: an earlier one would gain nothing.
// url says the resource is a web address.
func matchSegments(pattern, resource []string, url bool) bool {
	at, place := 0, 0
	last, took := -1, -1 // the last "**", and where what follows it was tried
	for place < len(resource) {
		switch {
		case at < len(pattern) && pattern[at] == "**":
			last, took = at, place
			at++
		case at < len(pattern) && fits(pattern[at], resource[place], url):
			at++
			place++
		case last >= 0:
			took++
			at, place = last+1, took
		default:
			return false
		}
	}
	for _, segment := range pattern[at:] {
		if segment != "**" {
			return false
		}
	}
	return true
}

// ResourceMatches reports whether a normalised resource matches a pattern.
func ResourceMatches(pattern, resource string) bool {
	return matchSegments(segmentsOf(pattern), segmentsOf(resource), IsURL(resource))
}

// CoversEverythingUnder reports whether one rule for the DID (or for "*")
// allows the resource and everything under it, at any depth. A grant for "r"
// covers "r/a/b" too, so the pattern must end in "**" after a part that
// matches r or a parent of it, and the same rule must match "r/**". "r/*" is
// one level only.
func (rs *RuleSet) CoversEverythingUnder(did, action, target, resource string) bool {
	normalised, ok := NormalizeResource(resource)
	under, okUnder := NormalizeResource(strings.TrimRight(resource, "/") + "/**")
	if !ok || !okUnder {
		return false
	}
	segments, below := segmentsOf(normalised), segmentsOf(under)
	rules := append([]Rule{}, rs.byDID[Any]...)
	if did != Any {
		rules = append(rules, rs.byDID[did]...)
	}
	for _, rule := range rules {
		if !((rule.Action == Any || rule.Action == action) && (rule.Target == Any || rule.Target == target)) {
			continue
		}
		pattern := segmentsOf(rule.Resource)
		if pattern[len(pattern)-1] == "**" && matchSegments(pattern, segments, IsURL(normalised)) &&
			matchSegments(pattern, below, IsURL(under)) {
			return true
		}
	}
	return false
}

// Check decides one call: the caller's block and the "*" block are both
// consulted, and any allow wins.
func (rs *RuleSet) Check(did, action, target, resource string) Decision {
	normalised, ok := NormalizeResource(resource)
	if !ok {
		return Decision{Reason: ReasonInvalidResource}
	}
	var rules []Rule
	if did != Any {
		rules = append(rules, rs.byDID[did]...)
	}
	rules = append(rules, rs.byDID[Any]...)
	if len(rules) == 0 {
		return Decision{Reason: ReasonUnknownDID}
	}
	actMatched := false
	for _, rule := range rules {
		if !((rule.Action == Any || rule.Action == action) && (rule.Target == Any || rule.Target == target)) {
			continue
		}
		actMatched = true
		if ResourceMatches(rule.Resource, normalised) {
			return Decision{Allow: true, Reason: Allowed, RuleID: rule.ID, Tier: rule.Tier}
		}
	}
	if actMatched {
		return Decision{Reason: ReasonResourceOutsideScope}
	}
	return Decision{Reason: ReasonNoMatchingRule}
}
