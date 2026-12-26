// Package help gives one or two plain sentences on what to do next for a
// refusal or an error, and one fixed code for a refused chain of grants or a
// credential used again, so a program can match on it.
//
// Both live in one table, scripts/reference/help.json, and data.go is
// generated from it. This file is the lookup. It follows vouch/_help.py step
// by step, and the shared cases in test-vectors/refusal-help/cases.json check
// that every language finds the same help and the same code for the same text.
//
// Help and codes are fixed text. They never repeat what the caller sent.
package help

import (
	"regexp"
	"strings"
	"unicode"
)

// fit returns the text in each gap when text fits the template, else false.
// Every gap holds at least one character, and each middle piece is placed at
// its first possible spot, so all languages read the gaps the same way.
func fit(parts []string, text string) ([]string, bool) {
	first := parts[0]
	if !strings.HasPrefix(text, first) {
		return nil, false
	}
	pos := len(first)
	var gaps []string
	for _, piece := range parts[1 : len(parts)-1] {
		if pos+1 > len(text) {
			return nil, false
		}
		at := strings.Index(text[pos+1:], piece)
		if at < 0 {
			return nil, false
		}
		at += pos + 1
		gaps = append(gaps, text[pos:at])
		pos = at + len(piece)
	}
	last := parts[len(parts)-1]
	end := len(text) - len(last)
	if end < pos+1 || !strings.HasSuffix(text, last) {
		return nil, false
	}
	gaps = append(gaps, text[pos:end])
	return gaps, true
}

func lookupPair(rows []pair, key string) (string, bool) {
	for _, r := range rows {
		if r.key == key {
			return r.help, true
		}
	}
	return "", false
}

func reasonKey(reason string, small bool) (string, bool) {
	if _, ok := lookupPair(reasonRows, reason); ok {
		return reason, true
	}
	if !small {
		return "", false
	}
	for _, t := range templateRows {
		if _, ok := fit(t.parts, reason); ok {
			return t.value, true
		}
	}
	return "", false
}

func detailHelp(key, detail string) (string, bool) {
	for _, rows := range detailTable {
		if rows.reason != key {
			continue
		}
		if h, ok := lookupPair(rows.exact, detail); ok {
			return h, true
		}
		if len(detail) > maxLookupBytes {
			return "", false
		}
		for _, t := range rows.templates {
			if _, ok := fit(t.parts, detail); ok {
				return t.value, true
			}
		}
		return "", false
	}
	return "", false
}

func isSpace(r rune) bool {
	return unicode.IsSpace(r) || (r >= 0x1c && r <= 0x1f)
}

// find is the one walk through the table: the key of the row a text belongs
// to, and the detail that still counts for it. Help and code both start from
// the row it finds, so they never disagree on which row that is.
func find(reason, detail string, depth int) (string, string, bool) {
	small := len(reason) <= maxLookupBytes
	if key, ok := reasonKey(reason, small); ok {
		return key, detail, true
	}
	if !small || depth >= maxDepth {
		return "", "", false
	}
	for _, w := range wrapperRows {
		if gaps, ok := fit(w.parts, reason); ok {
			return find(gaps[w.inner], "", depth+1)
		}
	}
	for _, p := range prefixes {
		if strings.HasPrefix(reason, p) && len(reason) > len(p) {
			return find(reason[len(p):], "", depth+1)
		}
	}
	if i := strings.Index(reason, ":"); i >= 0 {
		head := strings.TrimFunc(reason[:i], isSpace)
		if alias, ok := lookupPair(kindAliases, head); ok {
			head = alias
		}
		for _, k := range kinds {
			if k == head {
				// The text after the kind has the row when it has one.
				rest := strings.TrimPrefix(reason[i+1:], " ")
				if rest != "" {
					if key, _, ok := find(rest, "", depth+1); ok {
						return key, "", true
					}
				}
				return k, "", true
			}
		}
	}
	return "", "", false
}

// row is find for what a caller gives. An empty reason has no row. A reason or
// detail that holds a zero byte has no row either, because the C ABI reads a
// text only up to a zero byte.
func row(reason, detail string) (string, string, bool) {
	if reason == "" || strings.ContainsRune(reason, 0) || strings.ContainsRune(detail, 0) {
		return "", "", false
	}
	return find(reason, detail, 0)
}

// For is the help for a refusal reason, and its detail when there is one. It
// reports false when the table has no help for the text. A refusal is never
// held back for want of help.
func For(reason, detail string) (string, bool) {
	key, detail, ok := row(reason, detail)
	if !ok {
		return "", false
	}
	if detail != "" {
		if h, found := detailHelp(key, detail); found {
			return h, true
		}
	}
	return lookupPair(reasonRows, key)
}

// ForCase is For, with the help for one case of the reason, such as which
// check failed, when the caller knows the case (VerifierCase). The case's help
// is used when the table has it for this exact reason and detail; otherwise
// the case changes nothing.
func ForCase(reason, detail, name string) (string, bool) {
	return ForCaseAt(reason, detail, name, "")
}

// timeForm is the only form of time a case's time sentence takes.
var timeForm = regexp.MustCompile(`^(?:` + timePattern + `)$`)

// ForCaseAt is ForCase, with a time the case's help may name, such as when a
// request stopped being valid. The table's sentence for it is added only after
// the case's own help, and only when time is written exactly as UTC ISO 8601
// with Z. A caller hands over only a time it has checked: one from a signature
// that holds.
func ForCaseAt(reason, detail, name, time string) (string, bool) {
	if name != "" && !strings.ContainsRune(reason, 0) {
		for _, r := range caseRows {
			if r.reason == reason && r.name == name && (r.detail == "" || r.detail == detail) {
				return timed(reason, name, r.help, time), true
			}
		}
	}
	return For(reason, detail)
}

// timed is text with the case's time sentence, when the case has one and
// time is written exactly as UTC ISO 8601 with Z; else text.
func timed(reason, name, text, time string) string {
	if !timeForm.MatchString(time) {
		return text
	}
	for _, t := range caseTimeRows {
		if t.reason == reason && t.name == name {
			return text + " " + t.before + time + t.after
		}
	}
	return text
}

// VerifierCase is the case of "credential did not verify" that fits what the
// verifier found: its refusal text, and its cause (for the log) when it gave
// one. It reports false when no case fits, so the general help stays. A
// refusal for the validity window has a case only when the signature was
// checked too, because only then are the times the signer's.
func VerifierCase(reason, cause string) (string, bool) {
	for _, r := range verifierCaseRows {
		if r.reason == reason && r.cause == cause {
			return r.name, true
		}
	}
	return "", false
}

// CodeFor is the fixed code for a refusal reason, and its detail when there is
// one: one of RefusalCodes, spelled the same in every language, such as
// "scope_exceeds_parent" or "nonce_replay". It reports false when the refusal
// has no code. A code is for showing, logging and testing. Never decide on it
// whether a call may run.
//
//	code, ok := help.CodeFor("credential already used", "") // "nonce_replay", true
func CodeFor(reason, detail string) (string, bool) {
	key, detail, ok := row(reason, detail)
	if !ok {
		return "", false
	}
	if detail != "" {
		for _, r := range detailCodeRows {
			if r.reason == key && r.detail == detail {
				return r.code, true
			}
		}
	}
	return lookupPair(codeRows, key)
}

// RefusalCodes is every fixed code a refusal can carry, in a new list the
// caller may change.
func RefusalCodes() []string {
	return append([]string(nil), refusalCodes...)
}

func groupHelp(name string) string {
	for _, g := range groupRows {
		if g.name == name {
			return g.help
		}
	}
	return ""
}

func message(text string, exitCode *int, depth int) (string, bool) {
	if h, ok := For(text, ""); ok {
		return h, true
	}
	if len(text) <= maxLookupBytes {
		if depth == 0 {
			for _, p := range toolPrefixes {
				if strings.HasPrefix(text, p) {
					if inner, ok := message(text[len(p):], nil, 1); ok {
						return inner, true
					}
					return groupHelp(toolGroup), true
				}
			}
		}
		for _, g := range groupRows {
			for _, p := range g.prefixes {
				if strings.HasPrefix(text, p) {
					return g.help, true
				}
			}
			for _, c := range g.contains {
				if strings.Contains(text, c) {
					return g.help, true
				}
			}
		}
		fields := strings.SplitN(text, ": ", 3)
		if len(fields) == 3 && (fields[1] == "" || strings.HasPrefix(fields[1], "/")) {
			return groupHelp(shapeGroup), true
		}
	}
	if exitCode != nil {
		for _, g := range groupRows {
			for _, e := range g.exits {
				if e == *exitCode {
					return g.help, true
				}
			}
		}
	}
	return "", false
}

// ForMessage is the help for an error a command or a server prints, by its
// text. Known reasons get their own help, then the message groups, then the
// exit code (nil when there is none). Text that matches nothing gets the
// general help for an unexpected error, so the answer is never empty.
func ForMessage(text string, exitCode *int) string {
	if h, ok := message(strings.TrimFunc(text, isSpace), exitCode, 0); ok {
		return h
	}
	return groupHelp(fallbackGroup)
}

// ForGroup is the help for a message group, for code that knows its group
// already.
func ForGroup(name string) (string, bool) {
	for _, g := range groupRows {
		if g.name == name {
			return g.help, true
		}
	}
	return "", false
}
