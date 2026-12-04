// Package jcs is the JSON Canonicalization Scheme (JCS) per RFC 8785, run by
// the Rust core (internal/core), so every language produces the same bytes
// from one implementation. Checked against test-vectors/jcs/vectors.json.

package jcs

import (
	"encoding/json"
	"errors"
	"reflect"
	"unicode/utf8"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
)

// Canonicalize returns the RFC 8785 canonical form of the given Go value as
// UTF-8 bytes. The value is first written as JSON (encoding/json), so any
// value encoding/json can write is accepted; whole numbers within 64 bits are
// written exactly. A string that is not UTF-8, NaN and Infinity are refused.
func Canonicalize(value any) ([]byte, error) {
	if err := checkStrings(reflect.ValueOf(value), 0); err != nil {
		return nil, err
	}
	text, err := core.Marshal(value)
	if err != nil {
		var unsupported *json.UnsupportedValueError
		if errors.As(err, &unsupported) {
			return nil, errors.New("jcs: cannot serialize NaN or Infinity")
		}
		return nil, err
	}
	return CanonicalizeJSON(text)
}

// CanonicalizeString returns the canonical form as a string.
func CanonicalizeString(value any) (string, error) {
	b, err := Canonicalize(value)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// CanonicalizeJSON canonicalizes a JSON document supplied as raw bytes: one
// UTF-8 JSON value and nothing after it but white space, with no lone
// surrogate escapes.
func CanonicalizeJSON(input []byte) ([]byte, error) {
	if !utf8.Valid(input) {
		return nil, errors.New("jcs: the text is not UTF-8")
	}
	out, err := core.Canonicalize(input)
	if err != nil {
		return nil, errors.New("jcs: " + err.Error())
	}
	return out, nil
}

// checkStrings refuses a string that is not UTF-8 anywhere in the value
// (encoding/json would otherwise write it as U+FFFD and a different text
// would be signed).
func checkStrings(v reflect.Value, depth int) error {
	if depth > 10000 || !v.IsValid() {
		return nil
	}
	switch v.Kind() {
	case reflect.String:
		if !utf8.ValidString(v.String()) {
			return errors.New("jcs: string is not valid UTF-8")
		}
	case reflect.Interface, reflect.Pointer:
		if !v.IsNil() {
			return checkStrings(v.Elem(), depth+1)
		}
	case reflect.Slice, reflect.Array:
		if v.Kind() == reflect.Slice && v.Type().Elem().Kind() == reflect.Uint8 {
			return nil // written as base64
		}
		for i := 0; i < v.Len(); i++ {
			if err := checkStrings(v.Index(i), depth+1); err != nil {
				return err
			}
		}
	case reflect.Map:
		it := v.MapRange()
		for it.Next() {
			if err := checkStrings(it.Key(), depth+1); err != nil {
				return err
			}
			if err := checkStrings(it.Value(), depth+1); err != nil {
				return err
			}
		}
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).IsExported() {
				if err := checkStrings(v.Field(i), depth+1); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
