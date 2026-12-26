package signer

import (
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/timefmt"
)

// The bounds of credential.maxGrantLifetime, in seconds: one minute to 400
// days.
const (
	MinGrantLifetime      = 60
	MaxGrantLifetimeLimit = 400 * 86400
)

// GrantTooLong says which grant breaks credential.maxGrantLifetime. windows
// holds one {validFrom, validUntil} pair per grant, root first. It returns the
// index of the first grant that lasts longer than limit seconds, or whose
// start or end is missing or not a protocol time, and -1 when every grant
// keeps the limit. A grant that lasts exactly limit keeps it. A limit of 0 or
// less is no limit. test-vectors/grant-lifetime holds every language to the
// same answers.
func GrantTooLong(windows [][2]any, limit int64) int {
	if limit <= 0 {
		return -1
	}
	most := time.Duration(limit) * time.Second
	for i, w := range windows {
		from, errFrom := timefmt.ParseAny(w[0])
		until, errUntil := timefmt.ParseAny(w[1])
		if errFrom != nil || errUntil != nil || until.Sub(from) > most {
			return i
		}
	}
	return -1
}
