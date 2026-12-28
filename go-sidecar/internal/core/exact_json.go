package core

import (
	"encoding"
	"encoding/json"
	"errors"
	"reflect"
	"unicode/utf8"
)

// ErrNotUTF8 is the walk's refusal of text that is not UTF-8.
var ErrNotUTF8 = errors.New("a string is not UTF-8")

// maxWalkDepth bounds the walk, so a value that refers to itself through a
// pointer is refused instead of walked forever.
const maxWalkDepth = 10000

// CheckExactJSON refuses a value the core would read as another value: one
// that holds a string that is not UTF-8, or a float that is a whole number
// outside the 64-bit range (CheckWholeFloat). JSON would carry such a string
// as U+FFFD, and such a float as "1e+21", so two different Go values would
// share one signing input. It walks every value encoding/json writes:
// strings, map keys and values, slices, arrays, struct fields, pointers and
// interfaces, typed ones ([]string, []float64, map[string]string, a struct)
// as well as map[string]any and []any. Every call that hands the core a
// document to sign or verify runs it, in the signer and robotics packages.
func CheckExactJSON(value any) error {
	return walk(reflect.ValueOf(value), 0, true)
}

// CheckUTF8Only is CheckExactJSON without the whole-number rule: it checks
// text only. It is for a value whose digest is taken over the bytes Go writes,
// or one that is read again before the core sees it. Anything signed or
// verified as it is takes CheckExactJSON.
func CheckUTF8Only(value any) error {
	return walk(reflect.ValueOf(value), 0, false)
}

var (
	jsonMarshalerType = reflect.TypeOf((*json.Marshaler)(nil)).Elem()
	textMarshalerType = reflect.TypeOf((*encoding.TextMarshaler)(nil)).Elem()
)

func walk(v reflect.Value, depth int, exact bool) error {
	if !v.IsValid() {
		return nil
	}
	if depth > maxWalkDepth {
		return errors.New("a value is nested too deeply")
	}
	// The common shapes first, without reflection.
	if v.CanInterface() {
		switch x := v.Interface().(type) {
		case string:
			if !utf8.ValidString(x) {
				return ErrNotUTF8
			}
			return nil
		case float64:
			if exact {
				return CheckWholeFloat(x)
			}
			return nil
		case map[string]any:
			for k, item := range x {
				if !utf8.ValidString(k) {
					return ErrNotUTF8
				}
				if err := walk(reflect.ValueOf(item), depth+1, exact); err != nil {
					return err
				}
			}
			return nil
		case []any:
			for _, item := range x {
				if err := walk(reflect.ValueOf(item), depth+1, exact); err != nil {
					return err
				}
			}
			return nil
		}
	}
	if (v.Kind() == reflect.Pointer || v.Kind() == reflect.Interface) && v.IsNil() {
		return nil
	}
	// A type that writes its own JSON hands the core those bytes as they are,
	// and the core refuses bytes that are not UTF-8. A type that writes itself
	// as text is quoted by encoding/json, so its text is checked here. Like
	// encoding/json, a method on the pointer counts when the value is
	// addressable (a slice element, or a field reached through a pointer),
	// and a JSON method wins over a text one.
	addressable := v.Kind() != reflect.Pointer && v.CanAddr()
	if addressable && reflect.PointerTo(v.Type()).Implements(jsonMarshalerType) {
		return nil
	}
	if v.Type().Implements(jsonMarshalerType) {
		return nil
	}
	if addressable && reflect.PointerTo(v.Type()).Implements(textMarshalerType) && v.Addr().CanInterface() {
		return checkMarshaledText(v.Addr().Interface().(encoding.TextMarshaler))
	}
	if v.Type().Implements(textMarshalerType) && v.CanInterface() {
		return checkMarshaledText(v.Interface().(encoding.TextMarshaler))
	}
	switch v.Kind() {
	case reflect.String:
		if !utf8.ValidString(v.String()) {
			return ErrNotUTF8
		}
	case reflect.Float32, reflect.Float64:
		if exact {
			return CheckWholeFloat(v.Float())
		}
	case reflect.Pointer, reflect.Interface:
		return walk(v.Elem(), depth+1, exact)
	case reflect.Map:
		iter := v.MapRange()
		for iter.Next() {
			key := iter.Key()
			// encoding/json writes a key of string kind as the string itself,
			// whatever text method its type has, so check that string.
			if key.Kind() == reflect.String {
				if !utf8.ValidString(key.String()) {
					return ErrNotUTF8
				}
			} else if err := walk(key, depth+1, exact); err != nil {
				return err
			}
			if err := walk(iter.Value(), depth+1, exact); err != nil {
				return err
			}
		}
	case reflect.Slice:
		// []byte is written as base64.
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return nil
		}
		fallthrough
	case reflect.Array:
		for i := 0; i < v.Len(); i++ {
			if err := walk(v.Index(i), depth+1, exact); err != nil {
				return err
			}
		}
	case reflect.Struct:
		t := v.Type()
		for i := 0; i < t.NumField(); i++ {
			field := t.Field(i)
			// encoding/json skips unexported fields (but not embedded ones,
			// whose exported fields it promotes) and fields tagged "-".
			if (!field.IsExported() && !field.Anonymous) || field.Tag.Get("json") == "-" {
				continue
			}
			if err := walk(v.Field(i), depth+1, exact); err != nil {
				return err
			}
		}
	}
	return nil
}

// checkMarshaledText checks the text a TextMarshaler writes, which
// encoding/json puts in the signing input as a JSON string.
func checkMarshaledText(m encoding.TextMarshaler) error {
	text, err := m.MarshalText()
	if err != nil {
		return err
	}
	if !utf8.Valid(text) {
		return ErrNotUTF8
	}
	return nil
}
