package readfile

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestHalfOfATextIsNotTakenForTheWhole(t *testing.T) {
	seen := []string{`{"a":`, `{"a": 1`, `{"a": 1}`, `{"a": 1}`, "later"}
	read := func() ([]byte, error) {
		text := seen[0]
		seen = seen[1:]
		return []byte(text), nil
	}
	if got, err := settled(read); err != nil || string(got) != `{"a": 1}` {
		t.Fatalf("%s, %v", got, err)
	}
	if _, err := settled(func() ([]byte, error) { return nil, errors.New("gone") }); err == nil {
		t.Fatal("an error is given back")
	}
}

func TestRegular(t *testing.T) {
	path := filepath.Join(t.TempDir(), "grant.json")
	if err := os.WriteFile(path, make([]byte, 9000), 0o600); err != nil {
		t.Fatal(err)
	}
	for limit, want := range map[int64]int{10: 11, 1 << 20: 9000} {
		if got, err := Regular(path, limit); err != nil || len(got) != want {
			t.Fatalf("limit %d: %d bytes, %v", limit, len(got), err)
		}
	}
	if _, err := Regular(t.TempDir(), 10); err == nil {
		t.Fatal("a folder is no file")
	}
}
