package signer

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestJCSVector checks every case of the shared RFC 8785 vector
// (test-vectors/jcs/vectors.json), which the Python, TypeScript and Rust
// implementations also pass.
func TestJCSVector(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "jcs", "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Vectors []struct {
			Name      string          `json:"name"`
			Input     json.RawMessage `json:"input"`
			Canonical string          `json:"canonical"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Vectors) < 30 {
		t.Fatalf("only %d cases", len(v.Vectors))
	}
	for _, c := range v.Vectors {
		decoder := json.NewDecoder(bytes.NewReader(c.Input))
		decoder.UseNumber()
		var value any
		if err := decoder.Decode(&value); err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		got, err := Canonicalize(value)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if string(got) != c.Canonical {
			t.Fatalf("%s:\n got %s\nwant %s", c.Name, got, c.Canonical)
		}
		// The same value given as Go floats canonicalizes the same way.
		var plain any
		if err := json.Unmarshal(c.Input, &plain); err != nil {
			t.Fatal(err)
		}
		if again, err := Canonicalize(plain); err != nil || string(again) != c.Canonical {
			t.Fatalf("%s (float64): got %s (%v), want %s", c.Name, again, err, c.Canonical)
		}
	}
}

func TestJCSWholeNumbersAboveInt64(t *testing.T) {
	for in, want := range map[float64]string{1e19: "10000000000000000000", 9.3e18: "9300000000000000000", 1e20: "100000000000000000000"} {
		got, err := Canonicalize(in)
		if err != nil || string(got) != want {
			t.Fatalf("%v: %s (%v), want %s", in, got, err, want)
		}
	}
}

// RFC 8785 3.2.3 sorts member names by their UTF-16 code units, which puts a
// character outside the Basic Multilingual Plane (a surrogate pair, D800 and
// up) before U+E000..U+FFFF, unlike UTF-8 byte order.
func TestJCSSortsNamesByUTF16CodeUnits(t *testing.T) {
	got, err := Canonicalize(map[string]any{"｡": 1, "\U0001F600": 2, "": 3, "\U00020000": 4, "a": 5, "": 6, "ab": 7})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"":6,"a":5,"ab":7,"` + "\U0001F600" + `":2,"` + "\U00020000" + `":4,"` + "" + `":3,"` + "｡" + `":1}`
	if string(got) != want {
		t.Fatalf("got %s\nwant %s", got, want)
	}
}

// CanonicalizeJSON reads one UTF-8 JSON value exactly: no text after it, no
// bytes that are not UTF-8 and no lone surrogate escapes, any of which would
// otherwise be signed as some other text.
func TestCanonicalizeJSONRefusesWhatItCannotReadExactly(t *testing.T) {
	esc := func(s string) string { return strings.ReplaceAll(s, "~u", "\\u") }
	for _, text := range []string{
		`{"a":1} x`, `{"a":1}{"b":2}`, `{"a":1} {}`, `[1] 2`,
		"{\"a\":\"\xff\"}", "{\"a\":\"\xed\xa0\x80\"}",
		esc(`{"a":"~ud800"}`), esc(`{"a":"~udc00"}`), esc(`{"~ud800":1}`), esc(`{"a":"~ud800~ud800~udc00"}`),
	} {
		if out, err := CanonicalizeJSON([]byte(text)); err == nil {
			t.Fatalf("%q was read as %s", text, out)
		}
	}
	for text, want := range map[string]string{
		"{\"b\":1,\"a\":2}\n ":              `{"a":2,"b":1}`,
		esc(`{"a":"~ud83d~ude00"}`):         `{"a":"` + "\U0001F600" + `"}`,
		esc(`{"a":"\\ud800"}`):              esc(`{"a":"\\ud800"}`),
		`{"n":18446744073709551615}`:        `{"n":18446744073709551615}`,
		`{"n":-9223372036854775808}`:        `{"n":-9223372036854775808}`,
		`{"n":18446744073709551617}`:        `{"n":18446744073709552000}`,
		`{"n":-9223372036854775809}`:        `{"n":-9223372036854776000}`,
		`{"n":999999999999999999999}`:       `{"n":1e+21}`,
		`{"n":100000000000000000000000000}`: `{"n":1e+26}`,
	} {
		got, err := CanonicalizeJSON([]byte(text))
		if err != nil || string(got) != want {
			t.Fatalf("%q: %s (%v), want %s", text, got, err, want)
		}
	}
}
