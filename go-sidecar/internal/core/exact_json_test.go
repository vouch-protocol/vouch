package core

import (
	"errors"
	"strings"
	"testing"
)

// One walk for the signer and robotics packages: it reaches typed slices,
// structs and float32 as well as map[string]any and []any.
func TestTheExactJSONWalkReachesEveryShape(t *testing.T) {
	type amount struct {
		N      float64 `json:"n"`
		Hidden float64 `json:"-"`
	}
	wide := []any{
		1e21,
		map[string]any{"a": []any{map[string]any{"n": -1e21}}},
		[]float64{1, 1e21},
		[]map[string]any{{"n": 18446744073709551616.0}},
		map[string]float64{"n": 1e300},
		amount{N: 1e21},
		&amount{N: 1e21},
		[2]any{0, float32(1e21)},
	}
	for i, v := range wide {
		err := CheckExactJSON(v)
		var refused *WholeNumberError
		if !errors.As(err, &refused) || !strings.Contains(err.Error(), "is outside the 64-bit range") {
			t.Fatalf("case %d: %v", i, err)
		}
		if err := CheckUTF8Only(v); err != nil {
			t.Fatalf("case %d, text only: %v", i, err)
		}
	}
	for i, v := range []any{1e19, 18446744073709549568.0, -9223372036854775808.0, 1.5, 1e-300, amount{Hidden: 1e21}, nil} {
		if err := CheckExactJSON(v); err != nil {
			t.Fatalf("inside the range %d: %v", i, err)
		}
	}
	for i, v := range []any{"x\xff", map[string]any{"x\xff": 1}, []string{"ok", "\xfe"}} {
		if err := CheckExactJSON(v); !errors.Is(err, ErrNotUTF8) {
			t.Fatalf("text %d: %v", i, err)
		}
		if err := CheckUTF8Only(v); !errors.Is(err, ErrNotUTF8) {
			t.Fatalf("text %d, text only: %v", i, err)
		}
	}
	// A value that holds itself is refused, not walked forever.
	type node struct{ Next *node }
	loop := &node{}
	loop.Next = loop
	if err := CheckExactJSON(loop); err == nil || !strings.Contains(err.Error(), "nested too deeply") {
		t.Fatalf("a loop: %v", err)
	}
}
