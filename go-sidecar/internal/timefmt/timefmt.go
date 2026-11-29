// Package timefmt reads every protocol time in the Go port with one strict
// grammar, the same in every Vouch Protocol implementation:
//
//	YYYY-MM-DDTHH:MM:SS[.fraction](Z | +HH:MM | -HH:MM)
//
// T and Z are upper case and nothing else may appear in the string. Years run
// from 0001 to 9999, days are real calendar days, hours 00-23, minutes and
// seconds 00-59 (no leap second). The fraction has 1 to 9 digits and is kept
// at full precision (a time.Time holds nanoseconds). The offset is at most
// 23:59 either way, and the instant it names, moved to UTC, must still fall in
// the years 0001-9999. Clock skew is 0 to 120 whole seconds.
//
// test-vectors/time/vector.json is the shared contract.
package timefmt

import (
	"errors"
	"fmt"
	"time"
)

// MaxClockSkewSeconds is the largest clock skew a verifier accepts.
const MaxClockSkewSeconds = 120

// ErrProtocolTime is wrapped by every parse error.
var ErrProtocolTime = errors.New("not a protocol time")

// ErrClockSkew is returned for a clock skew outside 0..120 seconds.
var ErrClockSkew = fmt.Errorf("clock skew must be between 0 and %d seconds", MaxClockSkewSeconds)

var (
	minInstant = time.Date(1, 1, 1, 0, 0, 0, 0, time.UTC)
	maxInstant = time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.UTC)
)

func digits(s string, from, n int) (int, bool) {
	v := 0
	for i := from; i < from+n; i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return 0, false
		}
		v = v*10 + int(c-'0')
	}
	return v, true
}

func daysIn(year, month int) int {
	switch month {
	case 2:
		if year%4 == 0 && (year%100 != 0 || year%400 == 0) {
			return 29
		}
		return 28
	case 4, 6, 9, 11:
		return 30
	}
	return 31
}

func refuse(s string) error {
	if len(s) > 64 {
		s = s[:64]
	}
	return fmt.Errorf("%w: %q", ErrProtocolTime, s)
}

// Parse reads a protocol time and returns the instant in UTC.
func Parse(s string) (time.Time, error) {
	// Fixed part: "YYYY-MM-DDTHH:MM:SS" is 19 bytes.
	if len(s) < 20 || s[4] != '-' || s[7] != '-' || s[10] != 'T' || s[13] != ':' || s[16] != ':' {
		return time.Time{}, refuse(s)
	}
	year, ok1 := digits(s, 0, 4)
	month, ok2 := digits(s, 5, 2)
	day, ok3 := digits(s, 8, 2)
	hour, ok4 := digits(s, 11, 2)
	minute, ok5 := digits(s, 14, 2)
	second, ok6 := digits(s, 17, 2)
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 {
		return time.Time{}, refuse(s)
	}
	i := 19
	nanos := 0
	if s[i] == '.' {
		i++
		start := i
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			i++
		}
		n := i - start
		if n < 1 || n > 9 {
			return time.Time{}, refuse(s)
		}
		frac, _ := digits(s, start, n)
		for k := n; k < 9; k++ {
			frac *= 10
		}
		nanos = frac
	}
	if i >= len(s) {
		return time.Time{}, refuse(s)
	}
	offset := 0
	switch s[i] {
	case 'Z':
		if i+1 != len(s) {
			return time.Time{}, refuse(s)
		}
	case '+', '-':
		if i+6 != len(s) || s[i+3] != ':' {
			return time.Time{}, refuse(s)
		}
		oh, okH := digits(s, i+1, 2)
		om, okM := digits(s, i+4, 2)
		if !okH || !okM || oh > 23 || om > 59 {
			return time.Time{}, refuse(s)
		}
		offset = oh*3600 + om*60
		if s[i] == '-' {
			offset = -offset
		}
	default:
		return time.Time{}, refuse(s)
	}
	if year < 1 || year > 9999 || month < 1 || month > 12 || day < 1 || day > daysIn(year, month) ||
		hour > 23 || minute > 59 || second > 59 {
		return time.Time{}, refuse(s)
	}
	t := time.Date(year, time.Month(month), day, hour, minute, second, nanos, time.UTC).
		Add(-time.Duration(offset) * time.Second)
	if t.Before(minInstant) || t.After(maxInstant) {
		return time.Time{}, refuse(s)
	}
	return t, nil
}

// ParseAny parses a decoded JSON value, refusing anything that is not a string.
func ParseAny(v any) (time.Time, error) {
	s, ok := v.(string)
	if !ok {
		return time.Time{}, fmt.Errorf("%w: a protocol time is a string, not %T", ErrProtocolTime, v)
	}
	return Parse(s)
}

// CheckSkew returns ErrClockSkew unless seconds is within 0..120.
func CheckSkew(seconds int64) error {
	if seconds < 0 || seconds > MaxClockSkewSeconds {
		return ErrClockSkew
	}
	return nil
}

// Window states returned by WindowState.
const (
	WindowOK          = "ok"
	WindowNotYetValid = "not_yet_valid"
	WindowExpired     = "expired"
	WindowInverted    = "inverted"
)

// WindowState places now against [from - skew, until + skew] at full
// precision. A nil bound is open on that side. An inverted window (from after
// until) is reported first. skew must already have passed CheckSkew.
func WindowState(now time.Time, from, until *time.Time, skewSeconds int64) string {
	skew := time.Duration(skewSeconds) * time.Second
	if from != nil && until != nil && from.After(*until) {
		return WindowInverted
	}
	if from != nil && from.Sub(now) > skew {
		return WindowNotYetValid
	}
	if until != nil && now.Sub(*until) > skew {
		return WindowExpired
	}
	return WindowOK
}

// Format renders t as YYYY-MM-DDTHH:MM:SSZ (whole seconds, UTC).
func Format(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05Z")
}
