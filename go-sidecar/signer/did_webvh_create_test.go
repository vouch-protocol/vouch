package signer

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func webvhSeed(n uint64) []byte {
	seed := make([]byte, 32)
	for i := 0; i < 8; i++ {
		seed[31-i] = byte(n >> (8 * i))
	}
	return seed
}

// test-vectors/did-webvh "create": the same key, domain, path and time give
// the reference's DID and log bytes.
func TestCreateDIDWebVHLogVector(t *testing.T) {
	var v struct {
		Create []struct {
			Name     string   `json:"name"`
			Seed     uint64   `json:"seed"`
			Domain   string   `json:"domain"`
			Path     []string `json:"path"`
			Now      string   `json:"now"`
			Expected struct {
				DID string `json:"did"`
				URL string `json:"url"`
				Log string `json:"log"`
			} `json:"expected"`
		} `json:"create"`
	}
	if err := json.Unmarshal(readVector(t, "did-webvh", "vector.json"), &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Create) == 0 {
		t.Fatal("no create cases")
	}
	for _, c := range v.Create {
		now, _ := time.Parse(time.RFC3339, c.Now)
		did, log, err := CreateDIDWebVHLog(webvhSeed(c.Seed), c.Domain, c.Path, now)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if did != c.Expected.DID || string(log) != c.Expected.Log {
			t.Errorf("%s: got %s\n%s", c.Name, did, log)
		}
		if url, _ := DIDWebVHLogURL(did); url != c.Expected.URL {
			t.Errorf("%s: url %s", c.Name, url)
		}
		// The private key form gives the same.
		did2, log2, err := CreateDIDWebVHLog(ed25519.NewKeyFromSeed(webvhSeed(c.Seed)), c.Domain, c.Path, now)
		if err != nil || did2 != did || string(log2) != string(log) {
			t.Errorf("%s: private key form differs: %v", c.Name, err)
		}
		if _, err := VerifyDIDWebVHLog(did, log, now, DIDWebVHOptions{}); err != nil {
			t.Errorf("%s: does not verify: %v", c.Name, err)
		}
	}
}

func TestCreateDIDWebVHLogChangedLogsAreRefused(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	did, log, err := CreateDIDWebVHLog(webvhSeed(7), "example.com", nil, now)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSuffix(string(log), "\n")
	var entry map[string]any
	if err := json.Unmarshal([]byte(line), &entry); err != nil {
		t.Fatal(err)
	}
	refused := func(name string, text string, at time.Time) {
		t.Helper()
		_, err := VerifyDIDWebVHLog(did, []byte(text), at, DIDWebVHOptions{})
		var e *DIDWebVHError
		if !errors.As(err, &e) {
			t.Errorf("%s: not refused: %v", name, err)
		}
	}
	// A bad entry hash.
	bad := cloneMap(t, entry)
	vid := bad["versionId"].(string)
	last := "a"
	if strings.HasSuffix(vid, "a") {
		last = "b"
	}
	bad["versionId"] = vid[:len(vid)-1] + last
	b, _ := json.Marshal(bad)
	refused("entry hash", string(b)+"\n", now)
	// A broken chain: a second entry that does not chain to the first.
	second := cloneMap(t, entry)
	second["versionId"] = "2-QmUni12HE8NGkk9eSmijWiRnJKQqRh7A3mCQQanpKCa6hq"
	second["versionTime"] = "2026-01-01T00:00:01Z"
	s, _ := json.Marshal(second)
	refused("broken chain", string(log)+string(s)+"\n", now.Add(2*time.Second))
	// A changed state.
	changed := cloneMap(t, entry)
	changed["state"].(map[string]any)["id"] = strings.Replace(did, "example.com", "evil.com", 1)
	c, _ := json.Marshal(changed)
	refused("changed state", string(c)+"\n", now)
	// Another key's log under this DID.
	_, other, _ := CreateDIDWebVHLog(webvhSeed(8), "example.com", nil, now)
	refused("other key", string(other), now)
}

func TestCreateDIDWebVHLogRefusesBadDomains(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, domain := range []string{"localhost", "127.0.0.1", "example", "exa/mple.com", "a.com:1:2"} {
		_, _, err := CreateDIDWebVHLog(webvhSeed(1), domain, nil, now)
		var e *DIDWebVHError
		if !errors.As(err, &e) || e.Code == "" {
			t.Errorf("%s: %v", domain, err)
		}
	}
	if _, _, err := CreateDIDWebVHLog(webvhSeed(1), "example.com", []string{"..", "x"}, now); err == nil {
		t.Error("a dot-dot path was taken")
	}
	if _, _, err := CreateDIDWebVHLog(make([]byte, 31), "example.com", nil, now); err == nil {
		t.Error("a short key was taken")
	}
}
