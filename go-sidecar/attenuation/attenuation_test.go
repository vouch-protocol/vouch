package attenuation

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type vectorCase struct {
	Name        string                 `json:"name"`
	Request     map[string]interface{} `json:"request"`
	RequestJSON *string                `json:"requestJson"`
	Inflate     *struct {
		Path  []interface{} `json:"path"`
		Char  string        `json:"char"`
		Count int           `json:"count"`
	} `json:"inflate"`
	Expect map[string]interface{} `json:"expect"`
}

// requestText builds the request a case sends: requestJson as is, otherwise
// the request with the inflate value set first.
func requestText(t *testing.T, c vectorCase) string {
	t.Helper()
	if c.RequestJSON != nil {
		return *c.RequestJSON
	}
	if c.Inflate != nil {
		var node interface{} = c.Request
		path := c.Inflate.Path
		for i, step := range path {
			last := i == len(path)-1
			switch key := step.(type) {
			case string:
				m := node.(map[string]interface{})
				if last {
					m[key] = strings.Repeat(c.Inflate.Char, c.Inflate.Count)
				} else {
					node = m[key]
				}
			case float64:
				arr := node.([]interface{})
				if last {
					arr[int(key)] = strings.Repeat(c.Inflate.Char, c.Inflate.Count)
				} else {
					node = arr[int(key)]
				}
			}
		}
	}
	b, err := json.Marshal(c.Request)
	if err != nil {
		t.Fatalf("%s: marshal: %v", c.Name, err)
	}
	return string(b)
}

// The Go validator MUST produce the same verdicts as the Rust core and the
// Python reference on the shared interop vectors.
func TestGoMatchesDelegationVectors(t *testing.T) {
	path := filepath.Join("..", "..", "test-vectors", "delegation-attenuation", "vector.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var doc struct {
		Cases []vectorCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	if len(doc.Cases) == 0 {
		t.Fatal("no cases")
	}

	for _, c := range doc.Cases {
		var verdict map[string]interface{}
		if err := json.Unmarshal([]byte(ValidateChainJSON(requestText(t, c))), &verdict); err != nil {
			t.Fatalf("%s: verdict not json: %v", c.Name, err)
		}
		if verdict["valid"] != c.Expect["valid"] {
			t.Errorf("%s: valid mismatch: got %v", c.Name, verdict)
			continue
		}
		if c.Expect["valid"] == false {
			if verdict["code"] != c.Expect["code"] {
				t.Errorf("%s: code mismatch: got %v want %v", c.Name, verdict, c.Expect)
			}
			for _, field := range []string{"dimension", "limit", "linkIndex", "reason"} {
				if want, ok := c.Expect[field]; ok {
					if verdict[field] != want {
						t.Errorf("%s: %s mismatch: got %v want %v", c.Name, field, verdict[field], want)
					}
				}
			}
		}
	}
}

func TestRateComparisonIsExactAndDoesNotWrap(t *testing.T) {
	// Under 10 per hour: 240 per day is a burst of 240, 1 per minute is 60 in
	// an hour, 2 per 12 minutes is 10 in an hour.
	if RateWithin(240, 86400, 10, 3600) || RateWithin(1, 60, 10, 3600) || !RateWithin(2, 720, 10, 3600) {
		t.Fatal("burst-safe rate rule is wrong")
	}
	if !RateWithin(10, 3600, 10, 3600) || RateWithin(11, 3600, 10, 3600) || !RateWithin(0, 1, 0, 1) {
		t.Fatal("equal and zero rates compared wrongly")
	}
	// Largest values: the product would wrap a uint64 without the 128-bit check.
	if RateWithin(MaxSafeInteger, 1, MaxSafeInteger, MaxSafeInteger) {
		t.Fatal("a huge repeated child rate was allowed")
	}
	if !RateWithin(MaxSafeInteger, MaxSafeInteger, MaxSafeInteger, MaxSafeInteger) {
		t.Fatal("equal maximal rates refused")
	}
	if RateWithin(1, 0, 1, 1) || RateWithin(-1, 1, 1, 1) {
		t.Fatal("a non-positive window or negative limit was allowed")
	}
	for _, w := range []string{"P99999999999999999999D", "PT9007199254740992S", "P1Y", "PT", "P", "P1DT", "pt1h", "PT1H1D"} {
		if _, err := ParseDurationSeconds(w); err == nil {
			t.Errorf("duration %q accepted", w)
		}
	}
	if s, err := ParseDurationSeconds("PT9007199254740991S"); err != nil || s != MaxSafeInteger {
		t.Fatalf("largest duration: %d %v", s, err)
	}
}

func TestResourceSafety(t *testing.T) {
	for _, r := range []string{
		"https://x/a/../b", "https://x/a/./b", "https://x/a/%2e%2E/b", "https://x/a\\b",
		"https://x/a%2fb", "https://x/a%5Cb", "https://x/a\x00b", "https://x/a\x7fb", "..",
	} {
		if !ResourceIsUnsafe(r) {
			t.Errorf("%q not refused", r)
		}
	}
	for _, r := range []string{"https://x/a/b..c", "https://x/a/.well-known", "https://x/a?x=../..", "https://x/a#.."} {
		if ResourceIsUnsafe(r) {
			t.Errorf("%q refused", r)
		}
	}
}

func TestEncodedSizeIsTheJCSLength(t *testing.T) {
	v := map[string]interface{}{"b": map[string]interface{}{}, "a": []interface{}{"x\"y", 1.0, 2.5, true, nil, "é\n"}}
	n, err := EncodedSize(v)
	if err != nil {
		t.Fatal(err)
	}
	// {"a":["x\"y",1,2.5,true,null,"é\n"],"b":{}} with é as two UTF-8 bytes.
	if want := len(`{"a":["x\"y",1,2.5,true,null,"`) + 2 + len(`\n"],"b":{}}`); n != want {
		t.Fatalf("size %d, want %d", n, want)
	}
	deep := interface{}("x")
	for i := 0; i < MaxJSONNesting+1; i++ {
		deep = []interface{}{deep}
	}
	if _, err := EncodedSize(deep); err == nil {
		t.Fatal("over-deep value measured")
	}
	if _, err := EncodedSize(math.Inf(1)); err == nil {
		t.Fatal("infinity measured")
	}
}

func TestValidateChainJSONRefusesTextGoWouldRepair(t *testing.T) {
	base := `{"chain":[{"issuer":"a","subject":"b","intent":{"action":"%s"}}],"nowIso":"2026-04-26T10:00:00Z"}`
	for _, bad := range []string{`\ud800`, `\udc00x`, `\ud800\u0041`, "\xff"} {
		var v map[string]interface{}
		_ = json.Unmarshal([]byte(ValidateChainJSON(strings.Replace(base, "%s", bad, 1))), &v)
		if v["code"] != "malformed_delegation" {
			t.Errorf("%q: %v", bad, v)
		}
	}
	var v map[string]interface{}
	_ = json.Unmarshal([]byte(ValidateChainJSON(`{"chain":[{"issuer":"a","subject":"b","policy":{"x":1e400}}],"nowIso":"2026-04-26T10:00:00Z"}`)), &v)
	if v["code"] != "malformed_delegation" {
		t.Errorf("1e400: %v", v)
	}
	_ = json.Unmarshal([]byte(ValidateChainJSON(strings.Replace(base, "%s", `\ud83d\ude00`, 1))), &v)
	if v["valid"] != true {
		t.Errorf("a surrogate pair was refused: %v", v)
	}
}

func FuzzValidateChainJSONNeverPanics(f *testing.F) {
	f.Add(`{"chain":[{"issuer":"a","subject":"b","rate":{"limit":1,"window":"PT1H"}}],"nowIso":"2026-04-26T10:00:00Z"}`)
	f.Fuzz(func(t *testing.T, s string) {
		var v map[string]interface{}
		if err := json.Unmarshal([]byte(ValidateChainJSON(s)), &v); err != nil {
			t.Fatalf("verdict not JSON for %q", s)
		}
	})
}
