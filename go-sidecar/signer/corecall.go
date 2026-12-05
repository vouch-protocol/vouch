package signer

import (
	"encoding"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
)

// errNotUTF8 is checkUTF8's refusal.
var errNotUTF8 = errors.New("a string is not UTF-8")

// maxUTF8Depth bounds checkUTF8's walk, so a value that refers to itself
// through a pointer is refused instead of walked forever.
const maxUTF8Depth = 10000

// checkUTF8 refuses a value that holds a string that is not UTF-8 (JSON
// would carry it as U+FFFD, so the core would see a different value, and two
// different Go values would share one signing input). It walks every value
// encoding/json writes: strings, map keys and values, slices, arrays, struct
// fields, pointers and interfaces, typed ones ([]string, map[string]string,
// a struct) as well as map[string]any and []any.
func checkUTF8(value any) error {
	return checkUTF8Value(reflect.ValueOf(value), 0)
}

var (
	jsonMarshalerType = reflect.TypeOf((*json.Marshaler)(nil)).Elem()
	textMarshalerType = reflect.TypeOf((*encoding.TextMarshaler)(nil)).Elem()
)

func checkUTF8Value(v reflect.Value, depth int) error {
	if !v.IsValid() {
		return nil
	}
	if depth > maxUTF8Depth {
		return errors.New("a value is nested too deeply")
	}
	// The common shapes first, without reflection.
	if v.CanInterface() {
		switch x := v.Interface().(type) {
		case string:
			if !utf8.ValidString(x) {
				return errNotUTF8
			}
			return nil
		case map[string]any:
			for k, item := range x {
				if !utf8.ValidString(k) {
					return errNotUTF8
				}
				if err := checkUTF8Value(reflect.ValueOf(item), depth+1); err != nil {
					return err
				}
			}
			return nil
		case []any:
			for _, item := range x {
				if err := checkUTF8Value(reflect.ValueOf(item), depth+1); err != nil {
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
			return errNotUTF8
		}
	case reflect.Pointer, reflect.Interface:
		return checkUTF8Value(v.Elem(), depth+1)
	case reflect.Map:
		iter := v.MapRange()
		for iter.Next() {
			key := iter.Key()
			// encoding/json writes a key of string kind as the string itself,
			// whatever text method its type has, so check that string.
			if key.Kind() == reflect.String {
				if !utf8.ValidString(key.String()) {
					return errNotUTF8
				}
			} else if err := checkUTF8Value(key, depth+1); err != nil {
				return err
			}
			if err := checkUTF8Value(iter.Value(), depth+1); err != nil {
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
			if err := checkUTF8Value(v.Index(i), depth+1); err != nil {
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
			if err := checkUTF8Value(v.Field(i), depth+1); err != nil {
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
		return errNotUTF8
	}
	return nil
}

// coreError turns a core refusal into a Go error with the reference's text
// (the core prefixes its own error kind, "json error: ").
func coreError(err error) error {
	var ce *core.Error
	if errors.As(err, &ce) {
		return errors.New(coreText(ce.Msg))
	}
	return err
}

// coreText strips the core's error-kind prefix from a message.
func coreText(msg string) string {
	for _, prefix := range []string{"json error: ", "crypto error: ", "invalid did: "} {
		if strings.HasPrefix(msg, prefix) {
			return msg[len(prefix):]
		}
	}
	return msg
}

// proofRules runs one Data Integrity proof or key-format rule of the core
// (vouch_proof_rules) and decodes its answer. secrets are spliced into the
// request and wiped after the call. A refusal comes back with the
// reference's text.
func proofRules(op string, request map[string]any, secrets map[string][]byte) (map[string]any, error) {
	request["op"] = op
	if err := checkUTF8(request); err != nil {
		return nil, err
	}
	out, err := core.ProofRules(request, secrets)
	if err != nil {
		return nil, coreError(err)
	}
	var answer map[string]any
	if err := core.Into(out, &answer); err != nil {
		return nil, err
	}
	return answer, nil
}

// formatProtocolTime writes t as a protocol time, keeping a fraction of a
// second when it has one (the core reads it at microsecond precision).
func formatProtocolTime(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.999999999Z")
}

// strictIssuerOf returns the issuer DID of a credential whose issuer is a
// string (or the first entry of a list), else "".
func strictIssuerOf(credential map[string]any) string {
	switch v := credential["issuer"].(type) {
	case string:
		return v
	case []any:
		if len(v) > 0 {
			s, _ := v[0].(string)
			return s
		}
	}
	return ""
}

// b64std is standard base64, the form the core reads bytes in.
func b64std(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
