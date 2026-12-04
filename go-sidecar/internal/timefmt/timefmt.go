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
// The grammar, the clock-skew rule and the window check run in the Rust core
// (vouch_time_rules), with the reference's refusal texts; this package keeps
// the conversions to and from time.Time. test-vectors/time/vector.json is the
// shared contract.
package timefmt

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
)

// MaxClockSkewSeconds is the largest clock skew a verifier accepts.
const MaxClockSkewSeconds = 120

// ErrProtocolTime is wrapped by every parse error.
var ErrProtocolTime = errors.New("not a protocol time")

// ErrClockSkew is returned for a clock skew outside 0..120 seconds.
var ErrClockSkew = fmt.Errorf("clock skew must be between 0 and %d seconds", MaxClockSkewSeconds)

// refusal is a parse error with the core's text that wraps ErrProtocolTime.
type refusal struct{ msg string }

func (r *refusal) Error() string { return r.msg }
func (r *refusal) Unwrap() error { return ErrProtocolTime }

func rules(request map[string]any) (map[string]any, error) {
	out, err := core.TimeRules(request)
	if err != nil {
		var ce *core.Error
		if errors.As(err, &ce) {
			return nil, &refusal{msg: strings.TrimPrefix(ce.Msg, "json error: ")}
		}
		return nil, err
	}
	var answer map[string]any
	if err := core.Into(out, &answer); err != nil {
		return nil, err
	}
	return answer, nil
}

// parseValue reads a decoded JSON value as a protocol time.
func parseValue(v any) (time.Time, error) {
	answer, err := rules(map[string]any{"op": "parse", "value": v})
	if err != nil {
		return time.Time{}, err
	}
	seconds, _ := answer["epochSeconds"].(float64)
	nanos, _ := answer["nanos"].(float64)
	return time.Unix(int64(seconds), int64(nanos)).UTC(), nil
}

// Parse reads a protocol time and returns the instant in UTC.
func Parse(s string) (time.Time, error) {
	return parseValue(s)
}

// ParseAny parses a decoded JSON value, refusing anything that is not a string.
func ParseAny(v any) (time.Time, error) {
	return parseValue(v)
}

// CheckSkew returns ErrClockSkew unless seconds is within 0..120.
func CheckSkew(seconds int64) error {
	if _, err := rules(map[string]any{"op": "checkSkew", "seconds": seconds}); err != nil {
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

// text writes t as a protocol time at full precision.
func text(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.999999999Z")
}

// WindowState places now against [from - skew, until + skew] at full
// precision. A nil bound is open on that side. An inverted window (from after
// until) is reported first. skew must already have passed CheckSkew.
func WindowState(now time.Time, from, until *time.Time, skewSeconds int64) string {
	request := map[string]any{"op": "window", "now": text(now), "clockSkewSeconds": skewSeconds}
	if from != nil {
		request["validFrom"] = text(*from)
	}
	if until != nil {
		request["validUntil"] = text(*until)
	}
	answer, err := rules(request)
	if err != nil {
		// Only an instant outside the years 0001-9999 or a skew outside
		// 0..120 is refused; the window is then empty.
		return WindowInverted
	}
	state, _ := answer["state"].(string)
	return state
}

// Format renders t as YYYY-MM-DDTHH:MM:SSZ (whole seconds, UTC).
func Format(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05Z")
}
