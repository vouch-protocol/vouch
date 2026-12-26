package signer

import (
	"errors"
	"math"
	"strings"
	"testing"
	"time"
)

// The core's keep-until is a float of seconds. Turned into a time it never
// lands before validUntil plus 120 seconds, for any microsecond fraction.
func TestKeepUntilIsNeverBeforeTheEndOfTheLargestSkew(t *testing.T) {
	base := time.Date(2026, 6, 1, 12, 1, 0, 0, time.UTC)
	for micros := int64(0); micros < 1_000_000; micros += 7 {
		until := base.Add(time.Duration(micros) * time.Microsecond)
		exact := until.Add(120 * time.Second)
		float := float64(until.UnixMicro())/1e6 + 120
		if got := keepUntil(float); got.Before(exact) {
			t.Fatalf("validUntil %s: kept until %s, before %s", until.Format(time.RFC3339Nano), got.Format(time.RFC3339Nano), exact.Format(time.RFC3339Nano))
		}
	}
	if got := keepUntil(math.Floor(1.8e9)); !got.After(time.Unix(1.8e9, 0)) {
		t.Fatalf("a whole second is not rounded up: %s", got)
	}
}

// A validUntil with a fraction of a second stays used at every moment a
// verifier with the largest skew still accepts it.
func TestFractionalEndStaysUsedToTheLastMoment(t *testing.T) {
	s := didKeySigner(t)
	cred, _ := s.Sign(SignOptions{Intent: validIntent()})
	from := asString(cred["validFrom"])
	until := strings.TrimSuffix(asString(cred["validUntil"]), "Z") + ".000018Z"
	edited := resign(t, s, cred, func(c, _ map[string]any) { c["validUntil"] = until })
	end, err := time.Parse(time.RFC3339Nano, until)
	if err != nil {
		t.Fatal(err)
	}
	store := NewMemoryReplayStore(0)
	at := func(when string, skew int64) (bool, error) {
		ok, _, err := VerifyWith(edited, WithoutPinnedDidKey(), WithNow(when), WithClockSkew(skew), WithReplayStore(store))
		return ok, err
	}
	if ok, err := at(from, 0); !ok || err != nil {
		t.Fatalf("first, no skew: %v %v", ok, err)
	}
	last := end.Add(120 * time.Second)
	for _, before := range []time.Duration{500, 150, 100, 50, 1, 0} {
		ok, err := at(last.Add(-before).Format(time.RFC3339Nano), 120)
		if ok || !errors.Is(err, ErrCredentialAlreadyUsed) {
			t.Fatalf("%v before the end of the largest skew: ok=%v err=%v", before, ok, err)
		}
	}
}
