// Package pyjson reads JSON text by the rules of the Python reference, which
// parses with json.loads: NaN and Infinity refused, numbers checked as they
// are read, repeated member names found when their object closes, and the
// first problem met in document order decides the answer. The Go sidecar uses
// it for requests, identity files and allow-lists, so it refuses the same
// texts as the Python and TypeScript sidecars, for the same reason.
package pyjson

import (
	"math"
	"strconv"
	"unicode/utf8"
)

// Problem says why a JSON text is refused. None means it is accepted.
type Problem int

// The problems, in the order they are looked for.
const (
	None Problem = iota
	// TooDeep: objects and lists nest deeper than Options.MaxDepth. A
	// pre-scan of the raw text finds it before anything else.
	TooDeep
	// NotUTF8: the bytes are not UTF-8 text.
	NotUTF8
	// NotJSON: a syntax error, NaN or Infinity, a leading byte order mark, or
	// more text after the value.
	NotJSON
	// NumberOutOfRange: a number beyond plus or minus 2^53-1, with
	// Options.SafeNumbers.
	NumberOutOfRange
	// NumberTooLong: a whole number written with more than MaxIntDigits
	// digits, which Python cannot read.
	NumberTooLong
	// Repeat: an object names the same member twice.
	Repeat
	// NotUnicode: a string or a member name holds half of a UTF-16
	// surrogate pair on its own (\ud800 with no \udc00..\udfff after it).
	NotUnicode
	// NotObject: the text is JSON, but not an object.
	NotObject
)

// MaxSafeInteger is the largest whole number a JSON double holds exactly.
const MaxSafeInteger = 1<<53 - 1

// MaxIntDigits is the longest whole number Python's int() reads from text.
const MaxIntDigits = 4300

// Options are the rules beyond JSON itself.
type Options struct {
	// MaxDepth, when above zero, is how deeply objects and lists may nest.
	MaxDepth int
	// SafeNumbers refuses numbers beyond plus or minus 2^53-1, as the signing
	// requests do. Without it only whole numbers longer than MaxIntDigits
	// digits are refused.
	SafeNumbers bool
	// AllowRepeats reads a repeated member name as json.loads does by
	// default (the last copy wins) instead of refusing it.
	AllowRepeats bool
	// ShapeBeforeUnicode looks for a value that is not an object before text
	// that is not valid Unicode, as the Python identity file reader does.
	// Requests are checked the other way round.
	ShapeBeforeUnicode bool
}

// Check reads raw by the rules and returns the first problem: nesting depth
// (a pre-scan of the raw text), then UTF-8, then what the parse meets first
// in document order (invalid JSON, a number, a repeated name when its object
// closes), then text that is not valid Unicode, then a value that is not an
// object (those two the other way round with ShapeBeforeUnicode).
func Check(raw []byte, o Options) Problem {
	if o.MaxDepth > 0 && Depth(raw) > o.MaxDepth {
		return TooDeep
	}
	if !utf8.Valid(raw) {
		return NotUTF8
	}
	s := scanner{raw: raw, opts: o}
	if p := s.document(); p != None {
		return p
	}
	if o.ShapeBeforeUnicode && !s.object {
		return NotObject
	}
	if s.loneSurrogate {
		return NotUnicode
	}
	if !s.object {
		return NotObject
	}
	return None
}

// Depth returns how deeply objects and lists nest in raw: each '[' or '{'
// outside a string opens a level and each ']' or '}' closes one. Strings are
// skipped with their escapes. It reads any text, JSON or not, without
// parsing it.
func Depth(raw []byte) int {
	depth, deepest := 0, 0
	inString := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if inString {
			switch c {
			case '\\':
				i++
			case '"':
				inString = false
			}
			continue
		}
		switch c {
		case '"':
			inString = true
		case '[', '{':
			depth++
			if depth > deepest {
				deepest = depth
			}
		case ']', '}':
			depth--
		}
	}
	return deepest
}

// HasLoneSurrogate reports whether JSON text escapes half of a UTF-16
// surrogate pair on its own. A high half joins the low half escaped right
// after it, as json.loads joins them.
func HasLoneSurrogate(raw []byte) bool {
	inString := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if !inString {
			if c == '"' {
				inString = true
			}
			continue
		}
		switch c {
		case '"':
			inString = false
		case '\\':
			if i+1 >= len(raw) {
				return false
			}
			if raw[i+1] != 'u' {
				i++
				continue
			}
			unit, ok := hexUnit(raw, i+2)
			if !ok {
				return false // not JSON; the parse refuses it
			}
			switch {
			case isHigh(unit):
				if !lowAfter(raw, i+6) {
					return true
				}
				i += 11
			case isLow(unit):
				return true
			default:
				i += 5
			}
		}
	}
	return false
}

// frame is one open object or list.
type frame struct {
	object   bool
	names    map[string]struct{}
	repeated bool
}

type scanner struct {
	raw  []byte
	pos  int
	opts Options

	// object is true when the text is an object.
	object bool
	// loneSurrogate is true when a string or name holds a lone surrogate.
	loneSurrogate bool
}

func (s *scanner) skipSpace() {
	for s.pos < len(s.raw) {
		switch s.raw[s.pos] {
		case ' ', '\t', '\n', '\r':
			s.pos++
		default:
			return
		}
	}
}

func (s *scanner) at(c byte) bool { return s.pos < len(s.raw) && s.raw[s.pos] == c }

// document reads one value and nothing after it but white space. It reads
// iteratively, so no text can exhaust the stack.
func (s *scanner) document() Problem {
	// json.loads refuses text that starts with a byte order mark.
	if len(s.raw) >= 3 && s.raw[0] == 0xEF && s.raw[1] == 0xBB && s.raw[2] == 0xBF {
		return NotJSON
	}
	s.skipSpace()
	s.object = s.at('{')
	var stack []*frame
	for {
		// A value starts here.
		s.skipSpace()
		if s.pos >= len(s.raw) {
			return NotJSON
		}
		switch c := s.raw[s.pos]; {
		case c == '{':
			s.pos++
			s.skipSpace()
			if s.at('}') {
				s.pos++
				break // an empty object repeats nothing
			}
			f := &frame{object: true, names: map[string]struct{}{}}
			stack = append(stack, f)
			if p := s.member(f); p != None {
				return p
			}
			continue
		case c == '[':
			s.pos++
			s.skipSpace()
			if s.at(']') {
				s.pos++
				break
			}
			stack = append(stack, &frame{})
			continue
		case c == '"':
			if _, ok := s.str(false); !ok {
				return NotJSON
			}
		case c == 'n':
			if !s.literal("null") {
				return NotJSON
			}
		case c == 't':
			if !s.literal("true") {
				return NotJSON
			}
		case c == 'f':
			if !s.literal("false") {
				return NotJSON
			}
		case c == '-' || (c >= '0' && c <= '9'):
			if p := s.number(); p != None {
				return p
			}
		default:
			// NaN, Infinity and anything else.
			return NotJSON
		}

		// A value ended. Close what it ends, then find the next value.
		for {
			if len(stack) == 0 {
				s.skipSpace()
				if s.pos != len(s.raw) {
					return NotJSON
				}
				return None
			}
			f := stack[len(stack)-1]
			s.skipSpace()
			if f.object && s.at('}') || !f.object && s.at(']') {
				s.pos++
				stack = stack[:len(stack)-1]
				if f.repeated && !s.opts.AllowRepeats {
					return Repeat
				}
				continue
			}
			if !s.at(',') {
				return NotJSON
			}
			s.pos++
			if f.object {
				s.skipSpace()
				if p := s.member(f); p != None {
					return p
				}
			}
			break
		}
	}
}

// member reads a member name and its colon.
func (s *scanner) member(f *frame) Problem {
	if !s.at('"') {
		return NotJSON
	}
	name, ok := s.str(true)
	if !ok {
		return NotJSON
	}
	if _, seen := f.names[name]; seen {
		f.repeated = true
	}
	f.names[name] = struct{}{}
	s.skipSpace()
	if !s.at(':') {
		return NotJSON
	}
	s.pos++
	return None
}

func (s *scanner) literal(word string) bool {
	if len(s.raw)-s.pos < len(word) || string(s.raw[s.pos:s.pos+len(word)]) != word {
		return false
	}
	s.pos += len(word)
	return true
}

// str reads a string starting at its opening quote. With decode it returns
// the text with lone surrogates kept as their own three bytes (WTF-8), so two
// names that differ only there stay different, as they do in Python.
func (s *scanner) str(decode bool) (string, bool) {
	s.pos++ // the opening quote
	var out []byte
	for {
		if s.pos >= len(s.raw) {
			return "", false
		}
		c := s.raw[s.pos]
		switch {
		case c == '"':
			s.pos++
			return string(out), true
		case c < 0x20:
			return "", false
		case c != '\\':
			if decode {
				out = append(out, c)
			}
			s.pos++
			continue
		}
		// An escape.
		if s.pos+1 >= len(s.raw) {
			return "", false
		}
		e := s.raw[s.pos+1]
		if e != 'u' {
			var ch byte
			switch e {
			case '"', '\\', '/':
				ch = e
			case 'b':
				ch = '\b'
			case 'f':
				ch = '\f'
			case 'n':
				ch = '\n'
			case 'r':
				ch = '\r'
			case 't':
				ch = '\t'
			default:
				return "", false
			}
			if decode {
				out = append(out, ch)
			}
			s.pos += 2
			continue
		}
		unit, ok := hexUnit(s.raw, s.pos+2)
		if !ok {
			return "", false
		}
		s.pos += 6
		r := rune(unit)
		if isHigh(unit) {
			// json.loads joins a high half with a low half escaped right
			// after it. Four characters after \u that are not hex digits
			// are an error there too.
			if s.pos+1 < len(s.raw) && s.raw[s.pos] == '\\' && s.raw[s.pos+1] == 'u' {
				next, ok := hexUnit(s.raw, s.pos+2)
				if !ok {
					return "", false
				}
				if isLow(next) {
					r = 0x10000 + (rune(unit)-0xD800)<<10 + (rune(next) - 0xDC00)
					s.pos += 6
				}
			}
		}
		if r >= 0xD800 && r <= 0xDFFF {
			s.loneSurrogate = true
			if decode {
				out = append(out, 0xE0|byte(r>>12), 0x80|byte(r>>6)&0x3F, 0x80|byte(r)&0x3F)
			}
			continue
		}
		if decode {
			out = utf8.AppendRune(out, r)
		}
	}
}

// number reads a number the way json.loads does: the longest prefix that is
// a JSON number (so "1." reads 1 and then fails on the dot), checked as soon
// as it is read.
func (s *scanner) number() Problem {
	start := s.pos
	digit := func(i int) bool { return i < len(s.raw) && s.raw[i] >= '0' && s.raw[i] <= '9' }
	if s.at('-') {
		s.pos++
	}
	switch {
	case s.pos < len(s.raw) && s.raw[s.pos] >= '1' && s.raw[s.pos] <= '9':
		for s.pos++; digit(s.pos); s.pos++ {
		}
	case s.at('0'):
		s.pos++
	default:
		return NotJSON
	}
	whole := true
	if s.at('.') && digit(s.pos+1) {
		whole = false
		for s.pos += 2; digit(s.pos); s.pos++ {
		}
	}
	if s.at('e') || s.at('E') {
		end := s.pos + 1
		if end < len(s.raw) && (s.raw[end] == '+' || s.raw[end] == '-') {
			end++
		}
		if digit(end) {
			whole = false
			for s.pos = end + 1; digit(s.pos); s.pos++ {
			}
		}
	}
	text := string(s.raw[start:s.pos])
	digits := len(text)
	if text[0] == '-' {
		digits--
	}
	switch {
	case s.opts.SafeNumbers && whole:
		// 2^53-1 has 16 digits.
		if digits > 16 {
			return NumberOutOfRange
		}
		if v, err := strconv.ParseInt(text, 10, 64); err != nil || v > MaxSafeInteger || v < -MaxSafeInteger {
			return NumberOutOfRange
		}
	case s.opts.SafeNumbers:
		// Python reads the double, then compares: 2^53-1 + 0.5 reads as 2^53.
		if v, _ := strconv.ParseFloat(text, 64); !(math.Abs(v) <= MaxSafeInteger) {
			return NumberOutOfRange
		}
	case whole && digits > MaxIntDigits:
		return NumberTooLong
	}
	return None
}

func isHigh(unit int) bool { return unit >= 0xD800 && unit <= 0xDBFF }
func isLow(unit int) bool  { return unit >= 0xDC00 && unit <= 0xDFFF }

// lowAfter reports whether raw[at:] escapes a low surrogate.
func lowAfter(raw []byte, at int) bool {
	if at+1 >= len(raw) || raw[at] != '\\' || raw[at+1] != 'u' {
		return false
	}
	unit, ok := hexUnit(raw, at+2)
	return ok && isLow(unit)
}

// hexUnit reads the four hex digits at raw[at:].
func hexUnit(raw []byte, at int) (int, bool) {
	if at < 0 || at+4 > len(raw) {
		return 0, false
	}
	unit := 0
	for _, c := range raw[at : at+4] {
		unit <<= 4
		switch {
		case c >= '0' && c <= '9':
			unit |= int(c - '0')
		case c >= 'a' && c <= 'f':
			unit |= int(c-'a') + 10
		case c >= 'A' && c <= 'F':
			unit |= int(c-'A') + 10
		default:
			return 0, false
		}
	}
	return unit, true
}
