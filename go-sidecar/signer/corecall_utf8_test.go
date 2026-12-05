package signer

import (
	"encoding/json"
	"testing"
)

// checkUTF8 walks every value encoding/json writes, typed containers
// included, so two different Go values never share one signing input.
func TestCheckUTF8WalksTypedContainers(t *testing.T) {
	type inner struct {
		Tags []string          `json:"tags"`
		Meta map[string]string `json:"meta"`
	}
	type outer struct {
		inner
		Name    string `json:"name"`
		Skipped string `json:"-"`
		private string
	}
	bad := map[string]any{
		"string":                  "x\xff",
		"[]string":                []string{"VerifiableCredential", "x\xff"},
		"[]any holding []string":  []any{[]string{"\xfe"}},
		"map[string]string value": map[string]string{"k": "\xff"},
		"map[string]string key":   map[string]string{"\xff": "v"},
		"nested typed":            map[string][]map[string]string{"a": {{"b": "\xfe"}}},
		"array":                   [2]string{"ok", "\xff"},
		"pointer":                 &[]string{"\xff"},
		"struct field":            outer{Name: "\xff"},
		"embedded struct field":   outer{inner: inner{Tags: []string{"\xff"}}},
		"map in embedded struct":  outer{inner: inner{Meta: map[string]string{"\xff": "v"}}},
		"[]map[string]any":        []map[string]any{{"k": "\xff"}},
		"map[string]any of typed": map[string]any{"credentialSubject": map[string]string{"id": "\xff"}},
	}
	for name, value := range bad {
		if checkUTF8(value) == nil {
			t.Errorf("%s: accepted a string that is not UTF-8", name)
		}
	}
	selfRef := map[string]any{}
	selfRef["me"] = selfRef
	if checkUTF8(selfRef) == nil {
		t.Error("a value that holds itself was walked as finite")
	}
	good := map[string]any{
		"nil":                nil,
		"string":             "ok é ✓",
		"[]string":           []string{"VerifiableCredential", "VouchCredential"},
		"map[string]string":  map[string]string{"k": "v"},
		"[]byte (base64)":    []byte{0xff, 0xfe},
		"json.RawMessage":    json.RawMessage(`{"a":1}`),
		"skipped fields":     outer{Name: "ok", Skipped: "\xff", private: "\xff"},
		"numbers and bools":  []any{1, 2.5, true, map[string]int{"a": 1}},
		"nil pointer":        (*string)(nil),
		"nil map in a slice": []map[string]string{nil},
	}
	for name, value := range good {
		if err := checkUTF8(value); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
