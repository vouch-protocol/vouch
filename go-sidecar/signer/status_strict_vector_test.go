package signer

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The Go side of the shared strict status-list vector
// (test-vectors/bitstring-status-list/strict-profile.json).
type strictStatusVector struct {
	Now              string `json:"now"`
	ClockSkewSeconds int64  `json:"clockSkewSeconds"`
	MaxDecodedBytes  int    `json:"max_decoded_bytes"`
	MinBits          int    `json:"min_bits"`
	ProfileCases     []struct {
		Name                 string `json:"name"`
		CredentialStatus     any    `json:"credentialStatus"`
		StatusListCredential any    `json:"statusListCredential"`
		Expected             struct {
			Bit   *bool `json:"bit"`
			Error bool  `json:"error"`
		} `json:"expected"`
	} `json:"profile_cases"`
	CredentialCases []struct {
		Name        string                    `json:"name"`
		Credential  map[string]any            `json:"credential"`
		StatusLists map[string]map[string]any `json:"statusLists"`
		Expected    string                    `json:"expected"`
	} `json:"credential_cases"`
}

func loadStrictStatusVector(t *testing.T) strictStatusVector {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "bitstring-status-list", "strict-profile.json"))
	if err != nil {
		t.Fatalf("read vector: %v", err)
	}
	var v strictStatusVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parse vector: %v", err)
	}
	if len(v.ProfileCases) == 0 || len(v.CredentialCases) == 0 {
		t.Fatal("vector has no cases")
	}
	return v
}

func TestStrictStatusVectorLimits(t *testing.T) {
	v := loadStrictStatusVector(t)
	if v.MaxDecodedBytes != MaxDecodedBitstringBytes || v.MinBits != DefaultBitstringLength {
		t.Fatalf("limits: vector %d/%d, Go %d/%d", v.MaxDecodedBytes, v.MinBits, MaxDecodedBitstringBytes, DefaultBitstringLength)
	}
}

func TestStrictStatusVectorProfile(t *testing.T) {
	v := loadStrictStatusVector(t)
	for _, c := range v.ProfileCases {
		t.Run(c.Name, func(t *testing.T) {
			cs, ok1 := c.CredentialStatus.(map[string]any)
			sl, ok2 := c.StatusListCredential.(map[string]any)
			var (
				bit bool
				err error
			)
			if !ok1 || !ok2 {
				err = errors.New("not an object")
			} else {
				bit, err = VerifyStatus(cs, sl)
			}
			switch {
			case c.Expected.Error && err == nil:
				t.Fatalf("accepted (bit %v), want an error", bit)
			case !c.Expected.Error && err != nil:
				t.Fatalf("refused: %v", err)
			case !c.Expected.Error && c.Expected.Bit != nil && bit != *c.Expected.Bit:
				t.Fatalf("bit = %v, want %v", bit, *c.Expected.Bit)
			}
		})
	}
}

func TestStrictStatusVectorCredential(t *testing.T) {
	v := loadStrictStatusVector(t)
	for _, c := range v.CredentialCases {
		t.Run(c.Name, func(t *testing.T) {
			lists := c.StatusLists
			got := CheckCredentialStatus(c.Credential, StatusCheckOptions{
				Fetch: func(url string) (map[string]any, error) {
					if l, ok := lists[url]; ok {
						return l, nil
					}
					return nil, errors.New("not found")
				},
				Now:              v.Now,
				ClockSkewSeconds: v.ClockSkewSeconds,
			})
			if got.Reason != c.Expected {
				t.Fatalf("reason = %q (%s), want %q", got.Reason, got.Detail, c.Expected)
			}
			if got.OK != (c.Expected == StatusCheckOK || c.Expected == StatusCheckNone) {
				t.Fatalf("ok = %v for %q", got.OK, got.Reason)
			}
			if strings.Contains(got.Detail, "not found") {
				t.Fatalf("detail echoes a fetch error: %q", got.Detail)
			}
		})
	}
}

func TestCheckCredentialStatusRefusesCallerErrors(t *testing.T) {
	v := loadStrictStatusVector(t)
	c := v.CredentialCases[0]
	for name, opts := range map[string]StatusCheckOptions{
		"skew over 120": {Fetch: func(string) (map[string]any, error) { return nil, nil }, Now: v.Now, ClockSkewSeconds: 121},
		"negative skew": {Fetch: func(string) (map[string]any, error) { return nil, nil }, Now: v.Now, ClockSkewSeconds: -1},
		"naive now":     {Fetch: func(string) (map[string]any, error) { return nil, nil }, Now: "2026-01-15T00:00:00"},
		"no fetcher":    {Now: v.Now},
	} {
		if got := CheckCredentialStatus(c.Credential, opts); got.OK || got.Reason != StatusCheckUnavailable {
			t.Errorf("%s: got %+v", name, got)
		}
	}
}
