package signer

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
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
