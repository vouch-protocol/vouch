package signer

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// test-vectors/did-webvh: every DID splits into the same parts and URL as the
// Python reference, and every log resolves to the same document and metadata
// or fails with the same code, text and entry.

type webvhVectorError struct {
	Code  string `json:"code"`
	Text  string `json:"text"`
	Entry *int   `json:"entry"`
}

type webvhVector struct {
	Defaults map[string]int `json:"defaults"`
	Parse    []struct {
		Name     string `json:"name"`
		Intent   string `json:"intent"`
		DID      string `json:"did"`
		Expected struct {
			SCID  string            `json:"scid"`
			Host  string            `json:"host"`
			Port  *int              `json:"port"`
			Path  []string          `json:"path"`
			URL   string            `json:"url"`
			Error *webvhVectorError `json:"error"`
		} `json:"expected"`
	} `json:"parse"`
	Logs []struct {
		Name    string  `json:"name"`
		Intent  string  `json:"intent"`
		Source  string  `json:"source"`
		DID     string  `json:"did"`
		Log     *string `json:"log"`
		LogB64  *string `json:"log_b64"`
		Now     string  `json:"now"`
		Options struct {
			VersionID     *string        `json:"versionId"`
			VersionTime   *string        `json:"versionTime"`
			VersionNumber *int           `json:"versionNumber"`
			SeenVersionID *string        `json:"seenVersionId"`
			Limits        map[string]int `json:"limits"`
		} `json:"options"`
		Expected struct {
			Document        json.RawMessage   `json:"document"`
			Metadata        json.RawMessage   `json:"metadata"`
			VersionNumber   int               `json:"versionNumber"`
			LatestVersionID string            `json:"latestVersionId"`
			Error           *webvhVectorError `json:"error"`
		} `json:"expected"`
	} `json:"logs"`
}

func loadWebvhVector(t *testing.T) webvhVector {
	t.Helper()
	var v webvhVector
	if err := json.Unmarshal(readVector(t, "did-webvh", "vector.json"), &v); err != nil {
		t.Fatalf("parse vector: %v", err)
	}
	if len(v.Parse) != 86 || len(v.Logs) != 185 {
		t.Fatalf("vector has %d parse and %d log cases, want 86 and 185", len(v.Parse), len(v.Logs))
	}
	return v
}

func webvhLimitsFrom(t *testing.T, m map[string]int) DIDWebVHLimits {
	t.Helper()
	var l DIDWebVHLimits
	for name, value := range m {
		switch name {
		case "maxBytes":
			l.MaxBytes = value
		case "maxEntries":
			l.MaxEntries = value
		case "maxLineBytes":
			l.MaxLineBytes = value
		case "maxProofs":
			l.MaxProofs = value
		case "maxUpdateKeys":
			l.MaxUpdateKeys = value
		case "maxNextKeyHashes":
			l.MaxNextKeyHashes = value
		default:
			t.Fatalf("unknown limit %q", name)
		}
	}
	return l
}

func TestDIDWebVHVectorDefaults(t *testing.T) {
	v := loadWebvhVector(t)
	d := DefaultDIDWebVHLimits()
	want := map[string]int{
		"maxBytes": d.MaxBytes, "maxEntries": d.MaxEntries, "maxLineBytes": d.MaxLineBytes,
		"maxProofs": d.MaxProofs, "maxUpdateKeys": d.MaxUpdateKeys, "maxNextKeyHashes": d.MaxNextKeyHashes,
		"maxDepth": DIDWebVHMaxDepth, "maxFutureSeconds": DIDWebVHMaxFutureSeconds,
	}
	if len(v.Defaults) != len(want) {
		t.Fatalf("defaults %v, want %v", v.Defaults, want)
	}
	for name, value := range want {
		if v.Defaults[name] != value {
			t.Errorf("default %s = %d, vector says %d", name, value, v.Defaults[name])
		}
	}
}

func TestDIDWebVHVectorParse(t *testing.T) {
	v := loadWebvhVector(t)
	passed := 0
	for _, c := range v.Parse {
		got, err := ParseDIDWebVH(c.DID)
		if c.Expected.Error != nil {
			var refused *DIDWebVHError
			if !errors.As(err, &refused) {
				t.Errorf("%s: %q accepted (%v), want %+v", c.Name, c.DID, err, *c.Expected.Error)
				continue
			}
			if refused.Code != c.Expected.Error.Code || refused.Text != c.Expected.Error.Text || refused.Entry != 0 {
				t.Errorf("%s: got %s %q, want %s %q", c.Name, refused.Code, refused.Text, c.Expected.Error.Code, c.Expected.Error.Text)
				continue
			}
			if refused.Code != c.Intent {
				t.Errorf("%s: code %s, intent %s", c.Name, refused.Code, c.Intent)
				continue
			}
			if _, err := DIDWebVHLogURL(c.DID); err == nil {
				t.Errorf("%s: DIDWebVHLogURL accepted a refused DID", c.Name)
				continue
			}
			passed++
			continue
		}
		if err != nil {
			t.Errorf("%s: %q refused: %v", c.Name, c.DID, err)
			continue
		}
		wantPort := 0
		if c.Expected.Port != nil {
			wantPort = *c.Expected.Port
		}
		url, urlErr := DIDWebVHLogURL(c.DID)
		if got.DID != c.DID || got.SCID != c.Expected.SCID || got.Host != c.Expected.Host || got.Port != wantPort ||
			strings.Join(got.Path, "\x00") != strings.Join(c.Expected.Path, "\x00") || len(got.Path) != len(c.Expected.Path) ||
			urlErr != nil || url != c.Expected.URL || c.Intent != "ok" {
			t.Errorf("%s: got %+v %q (%v), want %+v", c.Name, got, url, urlErr, c.Expected)
			continue
		}
		passed++
	}
	t.Logf("parse vectors: %d/%d", passed, len(v.Parse))
}

func TestDIDWebVHVectorLogs(t *testing.T) {
	v := loadWebvhVector(t)
	passed := 0
	for _, c := range v.Logs {
		var log []byte
		switch {
		case c.Log != nil:
			log = []byte(*c.Log)
		case c.LogB64 != nil:
			raw, err := base64.StdEncoding.DecodeString(*c.LogB64)
			if err != nil {
				t.Fatalf("%s: log_b64: %v", c.Name, err)
			}
			log = raw
		default:
			t.Fatalf("%s: no log", c.Name)
		}
		now, err := ParseProtocolTime(c.Now)
		if err != nil {
			t.Fatalf("%s: now: %v", c.Name, err)
		}
		opts := DIDWebVHOptions{
			VersionID:     c.Options.VersionID,
			VersionTime:   c.Options.VersionTime,
			VersionNumber: c.Options.VersionNumber,
			SeenVersionID: c.Options.SeenVersionID,
			Limits:        webvhLimitsFrom(t, c.Options.Limits),
		}
		result, err := VerifyDIDWebVHLog(c.DID, log, now, opts)
		if c.Expected.Error != nil {
			want := *c.Expected.Error
			wantEntry := 0
			if want.Entry != nil {
				wantEntry = *want.Entry
			}
			var refused *DIDWebVHError
			if !errors.As(err, &refused) {
				t.Errorf("%s: got (%v, %v), want %s %q entry %d", c.Name, result != nil, err, want.Code, want.Text, wantEntry)
				continue
			}
			if refused.Code != want.Code || refused.Text != want.Text || refused.Entry != wantEntry || refused.Code != c.Intent {
				t.Errorf("%s: got %s %q entry %d, want %s %q entry %d", c.Name,
					refused.Code, refused.Text, refused.Entry, want.Code, want.Text, wantEntry)
				continue
			}
			passed++
			continue
		}
		if err != nil {
			t.Errorf("%s: refused: %v", c.Name, err)
			continue
		}
		if c.Intent != "ok" {
			t.Errorf("%s: accepted, intent %s", c.Name, c.Intent)
			continue
		}
		if !sameCanonicalJSON(t, result.Document, c.Expected.Document) {
			t.Errorf("%s: document differs", c.Name)
			continue
		}
		if docID(result.Document) != c.DID {
			t.Errorf("%s: document id %q", c.Name, docID(result.Document))
			continue
		}
		metadata, _ := json.Marshal(result.Metadata)
		if !sameCanonicalJSON(t, metadata, c.Expected.Metadata) {
			t.Errorf("%s: metadata %s, want %s", c.Name, metadata, c.Expected.Metadata)
			continue
		}
		if result.VersionNumber != c.Expected.VersionNumber || result.LatestVersionID != c.Expected.LatestVersionID {
			t.Errorf("%s: version %d latest %q, want %d %q", c.Name, result.VersionNumber, result.LatestVersionID,
				c.Expected.VersionNumber, c.Expected.LatestVersionID)
			continue
		}
		passed++
	}
	t.Logf("log vectors: %d/%d", passed, len(v.Logs))
}

// sameCanonicalJSON compares a decoded value (or JSON text) with JSON text by
// their JCS forms.
func sameCanonicalJSON(t *testing.T, got any, want json.RawMessage) bool {
	t.Helper()
	var gotText []byte
	switch g := got.(type) {
	case []byte:
		gotText = g
	default:
		raw, err := Canonicalize(g)
		if err != nil {
			t.Fatalf("canonicalize: %v", err)
		}
		gotText = raw
	}
	a, errA := CanonicalizeJSON(gotText)
	b, errB := CanonicalizeJSON(want)
	return errA == nil && errB == nil && bytes.Equal(a, b)
}

// Every suite log the vector names is the file in test-vectors/did-webvh/suite,
// byte for byte.
func TestDIDWebVHVectorSuiteFiles(t *testing.T) {
	v := loadWebvhVector(t)
	used := map[string]bool{}
	for _, c := range v.Logs {
		if c.Source == "vouch" {
			continue
		}
		_, path, ok := strings.Cut(c.Source, " vectors/")
		if !ok || !strings.HasSuffix(path, "/did.jsonl") || c.Log == nil {
			t.Fatalf("%s: source %q", c.Name, c.Source)
		}
		name := strings.ReplaceAll(strings.TrimSuffix(path, "/did.jsonl"), "/", "--") + ".jsonl"
		used[name] = true
		raw := readVector(t, "did-webvh", "suite", name)
		if string(raw) != *c.Log {
			t.Errorf("%s: suite/%s differs from the vector's log", c.Name, name)
		}
	}
	files, err := filepath.Glob(filepath.Join("..", "..", "test-vectors", "did-webvh", "suite", "*.jsonl"))
	if err != nil || len(files) != len(used) || len(used) != 26 {
		t.Fatalf("suite files %d, used %d (%v)", len(files), len(used), err)
	}
	for _, f := range files {
		if _, err := os.Stat(f); err != nil || !used[filepath.Base(f)] {
			t.Errorf("suite file %s is not used", f)
		}
	}
}
