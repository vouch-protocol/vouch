package core

import (
	"fmt"
	"math"
	"strconv"
)

// WholeNumberError is the core's refusal for a whole number outside the
// 64-bit range, made in Go for a float64 before the core sees it.
type WholeNumberError struct{ Msg string }

func (e *WholeNumberError) Error() string { return e.Msg }

const (
	twoTo64 = 18446744073709551616.0
	twoTo63 = 9223372036854775808.0
)

// CheckWholeFloat refuses a float64 that is a whole number outside the
// 64-bit range, with the core's message. A float64 keeps no difference
// between 1e+21 and the whole number it stands for, and json.Unmarshal reads
// a long amount into one, so such a value has no exact reading in a signed
// document. encoding/json writes it as "1e+21", which the core reads as a
// double. Read the document with UseNumber, or write the amount as text.
func CheckWholeFloat(f float64) error {
	if f != math.Trunc(f) || (f < twoTo64 && f >= -twoTo63) {
		return nil
	}
	digits := strconv.FormatFloat(f, 'f', -1, 64)
	if len(digits) > 40 {
		digits = digits[:40]
	}
	return &WholeNumberError{fmt.Sprintf("the whole number %s is outside the 64-bit range, so it has no exact JSON reading", digits)}
}
