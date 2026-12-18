package signer

// The shared grant-epoch vector (test-vectors/grant-epoch/vector.json,
// computed from vouch/guard/_epochs.py) against the Go rule.

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type vectorEpochs struct {
	epochs map[string]any
	fails  bool
}

// Epoch answers from the vector: a value that is not an epoch is no answer.
func (v vectorEpochs) Epoch(did string) (int64, bool, error) {
	if v.fails {
		return 0, false, errors.New("down")
	}
	raw, present := v.epochs[did]
	if !present {
		return 0, false, nil
	}
	epoch, ok := grantEpochValue(raw)
	return epoch, ok, nil
}

func TestGrantEpochVector(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "grant-epoch", "vector.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Cases []struct {
			Name  string `json:"name"`
			Links []struct {
				Subject any `json:"subject"`
				Intent  any `json:"intent"`
			} `json:"links"`
			Epochs       map[string]any `json:"epochs"`
			SourceFails  bool           `json:"source_fails"`
			Expected     *string        `json:"expected"`
			ExpectedCode *string        `json:"expected_code"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	if len(vector.Cases) < 30 {
		t.Fatalf("only %d cases", len(vector.Cases))
	}
	for _, c := range vector.Cases {
		t.Run(c.Name, func(t *testing.T) {
			links := make([]DelegationLink, 0, len(c.Links))
			for _, link := range c.Links {
				subject, _ := link.Subject.(string)
				intent, _ := link.Intent.(map[string]any)
				links = append(links, DelegationLink{Subject: subject, Intent: intent})
			}
			got := grantEpochRefusal(links, vectorEpochs{epochs: c.Epochs, fails: c.SourceFails})
			if c.ExpectedCode != nil {
				if code, _, _ := strings.Cut(got, ":"); code != *c.ExpectedCode {
					t.Fatalf("note %q, want code %q", got, *c.ExpectedCode)
				}
				return
			}
			want := ""
			if c.Expected != nil {
				want = *c.Expected
			}
			if got != want {
				t.Fatalf("note %q, want %q", got, want)
			}
		})
	}
}

func TestGrantEpochValueReadsJSONNumbers(t *testing.T) {
	for _, tc := range []struct {
		in   any
		want int64
		ok   bool
	}{
		{json.Number("3"), 3, true},
		{json.Number("3.0"), 3, true},
		{json.Number("3.5"), 0, false},
		{json.Number("-1"), 0, false},
		{json.Number("9007199254740991"), MaxGrantEpoch, true},
		{json.Number("9007199254740992"), 0, false},
		{json.Number("1e400"), 0, false},
		{"3", 0, false},
		{true, 0, false},
		{nil, 0, false},
	} {
		got, ok := grantEpochValue(tc.in)
		if ok != tc.ok || (ok && got != tc.want) {
			t.Fatalf("%#v: got %d %v, want %d %v", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}
