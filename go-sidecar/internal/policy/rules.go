package policy

import (
	"errors"
	"regexp"
	"strings"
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

// NormalizeResource normalises a resource for matching, or returns false when
// it is unusable (empty, control characters, or climbing above its root).
func NormalizeResource(value string) (string, bool) {
	if value == "" || hasControlChars(value) {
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

// NormalizePattern normalises a rule's resource pattern, refusing "." and
// ".." segments, "**" inside a segment and more than 64 segments.
func NormalizePattern(value string) (string, error) {
	if value == "" {
		return "", errors.New("resource pattern must be a non-empty string")
	}
	if hasControlChars(value) {
		return "", errors.New("resource pattern contains control characters")
	}
	var segs []string
	for _, s := range strings.Split(value, "/") {
		if s != "" {
			segs = append(segs, s)
		}
	}
	if len(segs) == 0 {
		return "", errors.New("resource pattern is empty after normalisation")
	}
	if len(segs) > maxPatternSegments {
		return "", errTooManySegments
	}
	for _, s := range segs {
		if s == "." || s == ".." {
			return "", errors.New("resource pattern must not contain '.' or '..' segments")
		}
		if strings.Contains(s, "**") && s != "**" {
			return "", errors.New("'**' must be a whole segment, not part of one")
		}
	}
	return strings.Join(segs, "/"), nil
}

func segmentMatches(pattern, segment string) bool {
	var b strings.Builder
	b.WriteString("^")
	for i, piece := range strings.Split(pattern, "*") {
		if i > 0 {
			b.WriteString("[^/]*")
		}
		b.WriteString(regexp.QuoteMeta(piece))
	}
	b.WriteString("$")
	return regexp.MustCompile(b.String()).MatchString(segment)
}

func matchSegments(pattern, resource []string) bool {
	if len(pattern) == 0 {
		return len(resource) == 0
	}
	if pattern[0] == "**" {
		for k := 0; k <= len(resource); k++ {
			if matchSegments(pattern[1:], resource[k:]) {
				return true
			}
		}
		return false
	}
	if len(resource) == 0 {
		return false
	}
	return segmentMatches(pattern[0], resource[0]) && matchSegments(pattern[1:], resource[1:])
}

// ResourceMatches reports whether a normalised resource matches a pattern.
func ResourceMatches(pattern, resource string) bool {
	return matchSegments(strings.Split(pattern, "/"), strings.Split(resource, "/"))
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
