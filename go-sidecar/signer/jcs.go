// JSON Canonicalization Scheme (JCS) per RFC 8785.
//
// Mirrors vouch/jcs.py and typescript/src/jcs.ts. Cross-implementation
// interop is REQUIRED: Python, TypeScript, and Go MUST produce byte-identical
// output for the same input. Verified against test-vectors/jcs/vectors.json.
//
// Conformance: RFC 8785 §3.2 (object members sorted by code-point order),
// §3.2.2 (number formatting via ECMAScript ToString), §3.2.4 (string
// escaping per JSON.stringify rules).

package signer

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Canonicalize returns the RFC 8785 canonical form of the given Go value
// as a UTF-8 byte sequence. Maps with string keys are sorted by code-point
// order, integers render without exponents, strings are escaped per JSON.
func Canonicalize(value any) ([]byte, error) {
	var buf bytes.Buffer
	if err := canonWrite(&buf, value); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// CanonicalizeString returns the canonical form as a string. Useful for
// debugging and cross-language test vector comparison.
func CanonicalizeString(value any) (string, error) {
	b, err := Canonicalize(value)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// CanonicalizeJSON canonicalizes a JSON document supplied as raw bytes.
// Numbers retain integer form when expressible as int64; non-integers use
// strconv.FormatFloat with -1 precision (matches ECMA ToString for
// non-extreme magnitudes). For full RFC 8785 ECMA ToString fidelity on
// extreme floats, callers should prefer Canonicalize over typed Go values.
func CanonicalizeJSON(input []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(input))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return Canonicalize(v)
}

func canonWrite(buf *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		buf.WriteString("null")
		return nil
	case bool:
		if x {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
		return nil
	case string:
		return writeJSONString(buf, x)
	case json.Number:
		return writeJSONNumber(buf, string(x))
	case int:
		buf.WriteString(strconv.FormatInt(int64(x), 10))
		return nil
	case int8:
		buf.WriteString(strconv.FormatInt(int64(x), 10))
		return nil
	case int16:
		buf.WriteString(strconv.FormatInt(int64(x), 10))
		return nil
	case int32:
		buf.WriteString(strconv.FormatInt(int64(x), 10))
		return nil
	case int64:
		buf.WriteString(strconv.FormatInt(x, 10))
		return nil
	case uint:
		buf.WriteString(strconv.FormatUint(uint64(x), 10))
		return nil
	case uint8:
		buf.WriteString(strconv.FormatUint(uint64(x), 10))
		return nil
	case uint16:
		buf.WriteString(strconv.FormatUint(uint64(x), 10))
		return nil
	case uint32:
		buf.WriteString(strconv.FormatUint(uint64(x), 10))
		return nil
	case uint64:
		buf.WriteString(strconv.FormatUint(x, 10))
		return nil
	case float32:
		return writeFloat(buf, float64(x))
	case float64:
		return writeFloat(buf, x)
	case []any:
		return writeArray(buf, x)
	case map[string]any:
		return writeObject(buf, x)
	}

	// Fallback: try to coerce via JSON round-trip. This handles structs,
	// custom types, and json.Marshaler implementations.
	raw, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("jcs: cannot serialize value of type %T", v)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var any2 any
	if err := dec.Decode(&any2); err != nil {
		return fmt.Errorf("jcs: round-trip failed for type %T: %w", v, err)
	}
	return canonWrite(buf, any2)
}

func writeArray(buf *bytes.Buffer, arr []any) error {
	buf.WriteByte('[')
	for i, item := range arr {
		if i > 0 {
			buf.WriteByte(',')
		}
		if err := canonWrite(buf, item); err != nil {
			return err
		}
	}
	buf.WriteByte(']')
	return nil
}

func writeObject(buf *bytes.Buffer, obj map[string]any) error {
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	// RFC 8785 §3.2: sort by Unicode code-point order. For UTF-8 strings,
	// byte-wise comparison of UTF-8 happens to coincide with code-point
	// order, so sort.Strings is correct.
	sort.Strings(keys)

	buf.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			buf.WriteByte(',')
		}
		if err := writeJSONString(buf, k); err != nil {
			return err
		}
		buf.WriteByte(':')
		if err := canonWrite(buf, obj[k]); err != nil {
			return err
		}
	}
	buf.WriteByte('}')
	return nil
}

// writeJSONNumber writes integers exactly, as the Python reference and the
// Rust core do, and every other number by ECMAScript Number::toString.
func writeJSONNumber(buf *bytes.Buffer, s string) error {
	if i, err := strconv.ParseInt(s, 10, 64); err == nil {
		buf.WriteString(strconv.FormatInt(i, 10))
		return nil
	}
	if u, err := strconv.ParseUint(s, 10, 64); err == nil {
		buf.WriteString(strconv.FormatUint(u, 10))
		return nil
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		return writeFloat(buf, f)
	}
	return fmt.Errorf("jcs: cannot parse number %q", s)
}

// writeFloat writes a number by ECMAScript Number::toString (ECMA-262
// 6.1.6.1.20), which RFC 8785 3.2.2.3 requires: the shortest digits that read
// back as the same double, laid out positionally between 1e-6 and 1e21 and with
// an exponent ("1e-7", "1.5e+21") outside that range. Negative zero is 0.
func writeFloat(buf *bytes.Buffer, f float64) error {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return errors.New("jcs: cannot serialize NaN or Infinity")
	}
	if f == 0 {
		buf.WriteByte('0')
		return nil
	}
	if f < 0 {
		buf.WriteByte('-')
		f = -f
	}
	// strconv's shortest form "d.ddde±XX" carries the same digits as
	// ECMAScript; only the layout differs.
	text := strconv.FormatFloat(f, 'e', -1, 64)
	mantissa, exponentText, _ := strings.Cut(text, "e")
	digits := strings.Replace(mantissa, ".", "", 1)
	exponent, err := strconv.Atoi(exponentText)
	if err != nil {
		return fmt.Errorf("jcs: cannot format number %v", f)
	}
	k := len(digits)
	n := exponent + 1 // f = 0.digits * 10^n
	switch {
	case k <= n && n <= 21:
		buf.WriteString(digits)
		buf.WriteString(strings.Repeat("0", n-k))
	case 0 < n && n <= 21:
		buf.WriteString(digits[:n])
		buf.WriteByte('.')
		buf.WriteString(digits[n:])
	case -6 < n && n <= 0:
		buf.WriteString("0.")
		buf.WriteString(strings.Repeat("0", -n))
		buf.WriteString(digits)
	default:
		buf.WriteByte(digits[0])
		if k > 1 {
			buf.WriteByte('.')
			buf.WriteString(digits[1:])
		}
		buf.WriteByte('e')
		if n-1 >= 0 {
			buf.WriteByte('+')
		}
		buf.WriteString(strconv.Itoa(n - 1))
	}
	return nil
}

// writeJSONString writes a string as RFC 8785 3.2.2.2 and JSON.stringify do:
// quote and backslash escaped, control characters below U+0020 as \b \t \n
// \f \r or \u00xx, and every other character as itself (U+2028 and U+2029
// included, which Go's encoding/json would escape).
func writeJSONString(buf *bytes.Buffer, s string) error {
	if !utf8.ValidString(s) {
		return errors.New("jcs: string is not valid UTF-8")
	}
	const hex = "0123456789abcdef"
	buf.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\t':
			buf.WriteString(`\t`)
		case '\n':
			buf.WriteString(`\n`)
		case '\f':
			buf.WriteString(`\f`)
		case '\r':
			buf.WriteString(`\r`)
		default:
			if c < 0x20 {
				buf.WriteString(`\u00`)
				buf.WriteByte(hex[c>>4])
				buf.WriteByte(hex[c&0xf])
			} else {
				buf.WriteByte(c)
			}
		}
	}
	buf.WriteByte('"')
	return nil
}
