package signer

import (
	"encoding/json"
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
)

// core.CheckExactJSON walks every value encoding/json writes, typed containers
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
		if core.CheckExactJSON(value) == nil {
			t.Errorf("%s: accepted a string that is not UTF-8", name)
		}
	}
	selfRef := map[string]any{}
	selfRef["me"] = selfRef
	if core.CheckExactJSON(selfRef) == nil {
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
		if err := core.CheckExactJSON(value); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// ptrText writes itself as text through a method on its pointer.
type ptrText struct{ s string }

func (p *ptrText) MarshalText() ([]byte, error) { return []byte(p.s), nil }

// ptrJSON writes its own JSON through a method on its pointer, and also has
// a text method that encoding/json never calls for it.
type ptrJSON struct{ s string }

func (p *ptrJSON) MarshalJSON() ([]byte, error) { return []byte(`"ok"`), nil }
func (p *ptrJSON) MarshalText() ([]byte, error) { return []byte(p.s), nil }

// A pointer-receiver text method is called by encoding/json on an
// addressable value (a slice element, a field behind a pointer), so its text
// is checked there too.
func TestCheckUTF8UsesPointerMethodsOnAddressableValues(t *testing.T) {
	type wrap struct {
		Items []ptrText `json:"items"`
	}
	type field struct {
		Item ptrText `json:"item"`
	}
	bad := map[string]any{
		"slice element":         wrap{Items: []ptrText{{"x\xff"}}},
		"field behind pointer":  &field{Item: ptrText{"\xfe"}},
		"array behind pointer":  &[1]ptrText{{"\xff"}},
		"pointer in a slice":    []*ptrText{{"\xff"}},
		"slice of the bad type": []ptrText{{"\xff"}},
	}
	for name, value := range bad {
		if _, err := json.Marshal(value); err != nil {
			t.Fatalf("%s: encoding/json refused it: %v", name, err)
		}
		if core.CheckExactJSON(value) == nil {
			t.Errorf("%s: accepted text that is not UTF-8", name)
		}
	}
	good := map[string]any{
		"valid text in a slice":           wrap{Items: []ptrText{{"ok é"}}},
		"json method wins over text":      []ptrJSON{{"\xff"}},
		"not addressable, fields skipped": field{Item: ptrText{"\xff"}},
	}
	for name, value := range good {
		if err := core.CheckExactJSON(value); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// textKey has a text method, but encoding/json writes a map key of string
// kind as the string itself, so the string is what must be valid UTF-8.
type textKey string

func (k textKey) MarshalText() ([]byte, error) { return []byte("fine"), nil }

func TestCheckUTF8ChecksStringKeysThemselves(t *testing.T) {
	if core.CheckExactJSON(map[textKey]int{"x\xff": 1}) == nil {
		t.Fatal("a map key of string kind with invalid UTF-8 passed")
	}
	if err := core.CheckExactJSON(map[textKey]int{"x": 1}); err != nil {
		t.Fatalf("a valid string key was refused: %v", err)
	}
}
