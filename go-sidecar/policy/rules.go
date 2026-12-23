package policy

import (
	"errors"
	"log"
	"regexp"
	"strings"
	"sync"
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

// disguised turns what a server may read as a "/" or a "." once it has the
// resource into that character: a backslash and the percent-encoded forms.
var disguised = strings.NewReplacer("\\", "/", "%2e", ".", "%2E", ".", "%2f", "/", "%2F", "/", "%5c", "/", "%5C", "/")

// urlStart is the start of a web address: an optional method word and a
// space, then a scheme and "://", as an HTTP guard writes the resource of a
// request.
var urlStart = regexp.MustCompile(`^(?:[A-Za-z]+ )?[A-Za-z][A-Za-z0-9+.-]*://`)

// warned holds the patterns already warned about, so each warning shows once.
var warned sync.Map

// IsURL reports whether a resource or pattern is a web address, read with its
// query or fragment as one piece.
func IsURL(value string) bool {
	return urlStart.MatchString(value)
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

// URLParts splits a web address into its "METHOD scheme://" start, its path
// part, the non-empty segments of that path, and its tail.
func URLParts(value string) (start, path string, parts []string, tail string) {
	n := len(urlStart.FindString(value))
	path, tail = splitTail(value[n:])
	for _, s := range strings.Split(path, "/") {
		if s != "" {
			parts = append(parts, s)
		}
	}
	return value[:n], path, parts, tail
}

// tailHasADotPart is true when a query or fragment holds a "." or ".." part
// between "/" or "\". "?v=1.2" holds none.
func tailHasADotPart(tail string) bool {
	for _, piece := range strings.FieldsFunc(tail, func(c rune) bool { return c == '/' || c == '\\' }) {
		if piece == "." || piece == ".." {
			return true
		}
	}
	return false
}

// joinURL returns the normalised form of a web address: its start, its path
// segments, then the tail as it was written, after a "/" when one stood before
// it.
func joinURL(start, path string, parts []string, tail string) string {
	joined := start + strings.Join(parts, "/")
	if tail != "" && len(parts) > 0 && strings.HasSuffix(path, "/") {
		joined += "/"
	}
	return joined + tail
}

// segmentsOf returns the segments of a normalised resource or pattern. In a
// web address the tail is never split: it stays on the segment before it, or
// is a segment of its own after a "/". Anything else splits at every "/".
func segmentsOf(value string) []string {
	if !IsURL(value) {
		return strings.Split(value, "/")
	}
	path, tail := splitTail(value)
	var segments []string
	for _, s := range strings.Split(path, "/") {
		if s != "" {
			segments = append(segments, s)
		}
	}
	if tail != "" {
		if n := len(segments); n > 0 && !strings.HasSuffix(path, "/") {
			segments[n-1] += tail
		} else {
			segments = append(segments, tail)
		}
	}
	return segments
}

// hidesAClimb is true when a "." or ".." segment only shows once a server
// decodes it, such as "%2e%2e/", "..%2f" or "..\". In a web address only the
// path part counts: its query is not a path. Any other name counts whole,
// split at every "/", "?" and "#", so a hidden one is found wherever it sits.
func hidesAClimb(value string) bool {
	var segments []string
	if IsURL(value) {
		path, _ := splitTail(value)
		segments = strings.Split(path, "/")
	} else {
		segments = strings.FieldsFunc(value, func(c rune) bool { return c == '/' || c == '?' || c == '#' })
	}
	for _, seg := range segments {
		shown := disguised.Replace(seg)
		if shown == seg {
			continue
		}
		for _, piece := range strings.Split(shown, "/") {
			if piece == "." || piece == ".." {
				return true
			}
		}
	}
	return false
}

// NormalizeResource normalises a resource for matching, or returns false when
// it is unusable: empty, control characters, climbing above its root, a "." or
// ".." segment written so that only a server that decodes it would see it, a
// "." or ".." part between slashes after the first "?" or "#", or a web address
// with a "." or ".." part in its path. A web address keeps its query or
// fragment, from the first "?" or "#", as it was written, and its path has no
// "." or ".." to resolve. Any other name reads "?" and "#" as text, but one with
// a "." or ".." part after them leads to different places when read as a path
// or cut there, so it is refused.
func NormalizeResource(value string) (string, bool) {
	if value == "" || hasControlChars(value) || hidesAClimb(value) {
		return "", false
	}
	if _, tail := splitTail(value); tailHasADotPart(tail) {
		return "", false
	}
	if IsURL(value) {
		start, path, parts, tail := URLParts(value)
		for _, part := range parts {
			if part == "." || part == ".." {
				return "", false
			}
		}
		return joinURL(start, path, parts, tail), true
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

// NormalizePattern normalises a rule's resource pattern, refusing "." and
// ".." segments, "**" inside a segment and more than 64 segments. In a web
// address the query or fragment is one piece, as in a resource, so "**"
// cannot stand in one. One that ends in "/**", as `vouch policy init` once
// wrote it, loads without that "/**", which allows less, and a warning says so
// once.
func NormalizePattern(value string) (string, error) {
	if value == "" {
		return "", errors.New("resource pattern must be a non-empty string")
	}
	if hasControlChars(value) {
		return "", errors.New("resource pattern contains control characters")
	}
	var parts []string
	var normalised, tail string
	dropped := false
	if IsURL(value) {
		var start, path string
		start, path, parts, tail = URLParts(value)
		if strings.HasSuffix(tail, "/**") && !strings.Contains(tail[:len(tail)-3], "**") {
			tail, dropped = tail[:len(tail)-3], true
		}
		normalised = joinURL(start, path, parts, tail)
	} else {
		for _, s := range strings.Split(value, "/") {
			if s != "" {
				parts = append(parts, s)
			}
		}
		normalised = strings.Join(parts, "/")
	}
	if normalised == "" {
		return "", errors.New("resource pattern is empty after normalisation")
	}
	// Counted at every "/", a query's too, as it always was.
	if len(strings.FieldsFunc(normalised, func(c rune) bool { return c == '/' })) > maxPatternSegments {
		return "", errTooManySegments
	}
	errDots := errors.New("resource pattern must not contain '.' or '..' segments")
	errStars := errors.New("'**' must be a whole segment, not part of one")
	for _, s := range parts {
		if s == "." || s == ".." {
			return "", errDots
		}
		if strings.Contains(s, "**") && s != "**" {
			return "", errStars
		}
	}
	if tailHasADotPart(tail) {
		return "", errDots
	}
	// The query or fragment is joined to the segment before it, which can then
	// no longer be a whole "**".
	if segs := segmentsOf(normalised); tail != "" && strings.Contains(segs[len(segs)-1], "**") {
		return "", errStars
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

// matchSegments reports whether the segments of a resource match those of a
// pattern. A "**" takes as few segments as it can. When what follows it does
// not fit, only the last "**" takes one more: an earlier one would gain nothing.
func matchSegments(pattern, resource []string) bool {
	at, place := 0, 0
	last, took := -1, -1 // the last "**", and where what follows it was tried
	for place < len(resource) {
		switch {
		case at < len(pattern) && pattern[at] == "**":
			last, took = at, place
			at++
		case at < len(pattern) && segmentMatches(pattern[at], resource[place]):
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
	return matchSegments(segmentsOf(pattern), segmentsOf(resource))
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
		if pattern[len(pattern)-1] == "**" && matchSegments(pattern, segments) && matchSegments(pattern, below) {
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
