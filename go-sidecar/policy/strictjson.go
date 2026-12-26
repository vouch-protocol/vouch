package policy

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
)

// MaxDepth is the deepest nesting a policy file may have.
const MaxDepth = 64

// MaxIntDigits is the longest integer a policy file may hold, in digits.
const MaxIntDigits = 4300

// problem is something wrong inside an otherwise readable document.
type problem struct{ pointer, message string }

var errTooDeep = errors.New("nested too deeply")

type syntaxError struct {
	msg  string
	line int // the line the parser stopped at, counted from 1
}

func (e *syntaxError) Error() string { return e.msg }

// pointerToken is one JSON pointer reference token (RFC 6901 escaping).
func pointerToken(key string) string {
	return strings.ReplaceAll(strings.ReplaceAll(key, "~", "~0"), "/", "~1")
}

func cut(value string) string {
	if len([]rune(value)) <= 80 {
		return value
	}
	return string([]rune(value)[:77]) + "..."
}

var numberRE = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?`)

// jsonReader is a strict JSON reader: it reports duplicate keys and numbers
// too large to be finite by JSON pointer, and refuses lone surrogates,
// integers longer than 4,300 digits and nesting deeper than 64. Objects
// become map[string]interface{}, numbers float64. Mirrors
// vouch/policy/_file.py and packages/sdk-ts/src/policy/strict-json.ts.
type jsonReader struct {
	text     string
	i        int
	problems []problem
	// whole holds, by pointer, the text of each whole number too big for a
	// float64 to hold exactly, so a message can show it as written.
	whole map[string]string
}

func (r *jsonReader) fail(what string) {
	at := r.i
	if at > len(r.text) {
		at = len(r.text)
	}
	panic(&syntaxError{fmt.Sprintf("%s at offset %d", what, r.i), strings.Count(r.text[:at], "\n") + 1})
}

func (r *jsonReader) ws() {
	for r.i < len(r.text) && strings.IndexByte(" \t\n\r", r.text[r.i]) >= 0 {
		r.i++
	}
}

func (r *jsonReader) str() string {
	if r.i >= len(r.text) || r.text[r.i] != '"' {
		r.fail("expected a string")
	}
	r.i++
	var units []uint16
	var out strings.Builder
	flush := func() {
		if len(units) == 0 {
			return
		}
		// Pair the UTF-16 units; a unit left unpaired is a lone surrogate.
		for k := 0; k < len(units); k++ {
			u := units[k]
			switch {
			case u >= 0xd800 && u <= 0xdbff:
				if k+1 < len(units) && units[k+1] >= 0xdc00 && units[k+1] <= 0xdfff {
					out.WriteRune(utf16.DecodeRune(rune(u), rune(units[k+1])))
					k++
				} else {
					r.fail("lone surrogate")
				}
			case u >= 0xdc00 && u <= 0xdfff:
				r.fail("lone surrogate")
			default:
				out.WriteRune(rune(u))
			}
		}
		units = units[:0]
	}
	for {
		if r.i >= len(r.text) {
			r.fail("unterminated string")
		}
		ch := r.text[r.i]
		if ch == '"' {
			r.i++
			break
		}
		if ch == '\\' {
			if r.i+1 >= len(r.text) {
				r.fail("bad escape")
			}
			esc := r.text[r.i+1]
			r.i += 2
			if esc == 'u' {
				if r.i+4 > len(r.text) {
					r.fail("bad \\u escape")
				}
				v, err := strconv.ParseUint(r.text[r.i:r.i+4], 16, 16)
				if err != nil {
					r.fail("bad \\u escape")
				}
				units = append(units, uint16(v))
				r.i += 4
				continue
			}
			flush()
			switch esc {
			case '"':
				out.WriteByte('"')
			case '\\':
				out.WriteByte('\\')
			case '/':
				out.WriteByte('/')
			case 'b':
				out.WriteByte('\b')
			case 'f':
				out.WriteByte('\f')
			case 'n':
				out.WriteByte('\n')
			case 'r':
				out.WriteByte('\r')
			case 't':
				out.WriteByte('\t')
			default:
				r.fail("bad escape")
			}
			continue
		}
		flush()
		if ch < 0x20 {
			r.fail("control character in a string")
		}
		out.WriteByte(ch)
		r.i++
	}
	flush()
	return out.String()
}

func (r *jsonReader) value(pointer string, depth int) interface{} {
	r.ws()
	if r.i >= len(r.text) {
		r.fail("unexpected end")
	}
	ch := r.text[r.i]
	if (ch == '{' || ch == '[') && depth+1 > MaxDepth {
		panic(errTooDeep)
	}
	switch {
	case ch == '{':
		r.i++
		out := map[string]interface{}{}
		var dups []string
		r.ws()
		if r.i < len(r.text) && r.text[r.i] == '}' {
			r.i++
			return out
		}
		for {
			r.ws()
			key := r.str()
			r.ws()
			if r.i >= len(r.text) || r.text[r.i] != ':' {
				r.fail(`expected ":"`)
			}
			r.i++
			item := r.value(pointer+"/"+pointerToken(key), depth+1)
			if _, seen := out[key]; seen {
				found := false
				for _, d := range dups {
					if d == key {
						found = true
					}
				}
				if !found {
					dups = append(dups, key)
				}
			}
			out[key] = item
			r.ws()
			if r.i < len(r.text) && r.text[r.i] == ',' {
				r.i++
				continue
			}
			if r.i < len(r.text) && r.text[r.i] == '}' {
				r.i++
				break
			}
			r.fail(`expected "," or "}"`)
		}
		at := pointer
		if at == "" {
			at = "/"
		}
		for _, d := range dups {
			r.problems = append(r.problems, problem{at, fmt.Sprintf("duplicate key %q", cut(d))})
		}
		return out
	case ch == '[':
		r.i++
		out := []interface{}{}
		r.ws()
		if r.i < len(r.text) && r.text[r.i] == ']' {
			r.i++
			return out
		}
		for {
			out = append(out, r.value(fmt.Sprintf("%s/%d", pointer, len(out)), depth+1))
			r.ws()
			if r.i < len(r.text) && r.text[r.i] == ',' {
				r.i++
				continue
			}
			if r.i < len(r.text) && r.text[r.i] == ']' {
				r.i++
				break
			}
			r.fail(`expected "," or "]"`)
		}
		return out
	case ch == '"':
		return r.str()
	case strings.HasPrefix(r.text[r.i:], "true"):
		r.i += 4
		return true
	case strings.HasPrefix(r.text[r.i:], "false"):
		r.i += 5
		return false
	case strings.HasPrefix(r.text[r.i:], "null"):
		r.i += 4
		return nil
	case ch == '-' || (ch >= '0' && ch <= '9'):
		m := numberRE.FindStringSubmatch(r.text[r.i:])
		if m == nil {
			r.fail("bad number")
		}
		r.i += len(m[0])
		if m[2] == "" && m[3] == "" && len(m[1]) > MaxIntDigits {
			r.fail("integer too long")
		}
		f, err := strconv.ParseFloat(m[0], 64)
		if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
			at := pointer
			if at == "" {
				at = "/"
			}
			r.problems = append(r.problems, problem{at, "NaN and Infinity are not allowed"})
			return nanValue{}
		}
		if m[2] != "" || m[3] != "" {
			return decimal(f)
		}
		if math.Abs(f) >= 1<<53 {
			if r.whole == nil {
				r.whole = map[string]string{}
			}
			r.whole[pointer] = m[0]
		}
		return f
	}
	r.fail("unexpected text")
	return nil
}

// decimal is a number written with a "." or an exponent ("8.0", "1e3").
// Python reads those as floats, so an integer setting refuses one even when
// its value is whole; every other check treats it as a number.
type decimal float64

// nanValue stands in for a number the reader refused, so it fails every
// type check after the pointer was reported.
type nanValue struct{}

// parseStrictJSON reads text as strict JSON. whole holds the text of each
// whole number too big for a float64 to hold exactly, by pointer.
func parseStrictJSON(text string) (doc interface{}, problems []problem, whole map[string]string, err error) {
	r := &jsonReader{text: text}
	defer func() {
		if rec := recover(); rec != nil {
			switch e := rec.(type) {
			case *syntaxError:
				err = e
			case error:
				if errors.Is(e, errTooDeep) {
					err = errTooDeep
					return
				}
				panic(rec)
			default:
				panic(rec)
			}
		}
	}()
	doc = r.value("", 0)
	r.ws()
	if r.i != len(r.text) {
		r.fail("text after the document")
	}
	return doc, r.problems, r.whole, nil
}
