package timefmt

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

type timeVector struct {
	Parse []struct {
		Input        string `json:"input"`
		Note         string `json:"note"`
		Valid        bool   `json:"valid"`
		EpochSeconds int64  `json:"epoch_seconds"`
		Nanos        int    `json:"nanos"`
	} `json:"parse"`
	NonString []json.RawMessage `json:"non_string"`
	Compare   []struct {
		A        string `json:"a"`
		B        string `json:"b"`
		Expected int    `json:"expected"`
		Note     string `json:"note"`
	} `json:"compare"`
	Window []struct {
		Now              string `json:"now"`
		ValidFrom        string `json:"validFrom"`
		ValidUntil       string `json:"validUntil"`
		ClockSkewSeconds int64  `json:"clockSkewSeconds"`
		Expected         string `json:"expected"`
		Note             string `json:"note"`
	} `json:"window"`
	ClockSkew []struct {
		Input json.RawMessage `json:"input"`
		Valid bool            `json:"valid"`
	} `json:"clock_skew"`
}

func loadVector(t *testing.T) timeVector {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "test-vectors", "time", "vector.json"))
	if err != nil {
		t.Fatalf("read vector: %v", err)
	}
	var v timeVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parse vector: %v", err)
	}
	if len(v.Parse) == 0 || len(v.Window) == 0 || len(v.ClockSkew) == 0 {
		t.Fatal("vector is missing sections")
	}
	return v
}

func TestTimeVectorParse(t *testing.T) {
	v := loadVector(t)
	for _, c := range v.Parse {
		got, err := Parse(c.Input)
		if !c.Valid {
			if err == nil {
				t.Errorf("%s (%q): accepted, want refused", c.Note, c.Input)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s (%q): refused: %v", c.Note, c.Input, err)
			continue
		}
		if got.Unix() != c.EpochSeconds || got.Nanosecond() != c.Nanos {
			t.Errorf("%s (%q): got %d.%09d, want %d.%09d", c.Note, c.Input, got.Unix(), got.Nanosecond(), c.EpochSeconds, c.Nanos)
		}
	}
}

func TestTimeVectorNonString(t *testing.T) {
	v := loadVector(t)
	// The Go API takes a string, so a JSON value of any other type never
	// reaches Parse: a boundary reading JSON must check the type first.
	for _, raw := range v.NonString {
		var x any
		if err := json.Unmarshal(raw, &x); err != nil {
			t.Fatalf("non_string entry %s: %v", raw, err)
		}
		if _, isString := x.(string); isString {
			t.Fatalf("non_string entry %s is a string", raw)
		}
		if _, err := ParseAny(x); err == nil {
			t.Errorf("non_string entry %s accepted", raw)
		}
	}
}

func TestTimeVectorCompare(t *testing.T) {
	v := loadVector(t)
	for _, c := range v.Compare {
		a, errA := Parse(c.A)
		b, errB := Parse(c.B)
		if errA != nil || errB != nil {
			t.Fatalf("%s: parse: %v %v", c.Note, errA, errB)
		}
		if got := a.Compare(b); got != c.Expected {
			t.Errorf("%s: compare = %d, want %d", c.Note, got, c.Expected)
		}
	}
}

func TestTimeVectorWindow(t *testing.T) {
	v := loadVector(t)
	for _, c := range v.Window {
		now, err1 := Parse(c.Now)
		from, err2 := Parse(c.ValidFrom)
		until, err3 := Parse(c.ValidUntil)
		if err1 != nil || err2 != nil || err3 != nil {
			t.Fatalf("%s: parse: %v %v %v", c.Note, err1, err2, err3)
		}
		if err := CheckSkew(c.ClockSkewSeconds); err != nil {
			t.Fatalf("%s: skew: %v", c.Note, err)
		}
		if got := WindowState(now, &from, &until, c.ClockSkewSeconds); got != c.Expected {
			t.Errorf("%s: window = %q, want %q", c.Note, got, c.Expected)
		}
	}
}

// skewFromJSON is how a JSON boundary reads a clock skew: only an integer
// literal in int64 range is a candidate, then CheckSkew decides.
func skewFromJSON(raw json.RawMessage) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return err
	}
	n, ok := v.(json.Number)
	if !ok {
		return ErrClockSkew
	}
	i, err := strconv.ParseInt(n.String(), 10, 64)
	if err != nil {
		return ErrClockSkew
	}
	return CheckSkew(i)
}

func TestTimeVectorClockSkew(t *testing.T) {
	v := loadVector(t)
	for _, c := range v.ClockSkew {
		err := skewFromJSON(c.Input)
		if c.Valid && err != nil {
			t.Errorf("skew %s refused: %v", c.Input, err)
		}
		if !c.Valid && err == nil {
			t.Errorf("skew %s accepted", c.Input)
		}
	}
}

func TestParseRefusesHostileShapes(t *testing.T) {
	for _, s := range []string{
		"", "2026-04-26T10:00:00", "2026-04-26T10:00:00.", "2026-04-26T10:00:00.Z",
		"2026-04-26T10:00:00+0", "2026-04-26T10:00:00+00:0", "2026-04-26T10:00:00+00:000",
		"2026-04-26T10:00:00-24:00", "2026-04-26T10:00:00+aa:00", "2026-04-26T10:00:00.12a3Z",
		"2026-04-26T10:00:00Z\x00", "2026-04-26T10:00:00 Z", "9999-12-31T23:59:59.9999999999Z",
	} {
		if _, err := Parse(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestParseKeepsNanoseconds(t *testing.T) {
	a, _ := Parse("2026-04-26T10:00:00.000000001Z")
	b, _ := Parse("2026-04-26T10:00:00Z")
	if !a.After(b) || a.Sub(b) != time.Nanosecond {
		t.Fatalf("fraction lost: %v vs %v", a, b)
	}
}

func TestWindowStateExtremesDoNotOverflow(t *testing.T) {
	lo, _ := Parse("0001-01-01T00:00:00Z")
	hi, _ := Parse("9999-12-31T23:59:59Z")
	if got := WindowState(hi, &lo, &lo, 120); got != WindowExpired {
		t.Fatalf("far future now: %q", got)
	}
	if got := WindowState(lo, &hi, &hi, 120); got != WindowNotYetValid {
		t.Fatalf("far past now: %q", got)
	}
}

func FuzzParseNeverPanics(f *testing.F) {
	f.Add("2026-04-26T10:00:00.123+05:30")
	f.Fuzz(func(t *testing.T, s string) {
		if tm, err := Parse(s); err == nil && (tm.Year() < 1 || tm.Year() > 9999) {
			t.Fatalf("instant out of range accepted: %q", s)
		}
	})
}
