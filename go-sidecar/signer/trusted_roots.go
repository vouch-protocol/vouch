// Trusted roots: the DIDs a delegation chain may start from.
//
// A bare domain is short for its did:web identifier: "yourcompany.com" means
// "did:web:yourcompany.com" (and "yourcompany.com:8443" means
// "did:web:yourcompany.com%3A8443"). Full DIDs are kept as they are, after a
// did:web identifier is checked against the did:web rules. Both are parsed
// exactly as the Python reference parses them (vouch.trusted_roots and
// vouch.did_web.parse_did_web); test-vectors/trusted-roots is the contract.

package signer

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
)

// ErrTrustedRoot is wrapped by every NormalizeTrustedRoot error.
var ErrTrustedRoot = errors.New("a trusted root is a DID or a domain name")

// NormalizeTrustedRoot returns the DID a trusted root names: a full DID as it
// is, or a bare domain (with an optional port) as its did:web identifier.
func NormalizeTrustedRoot(value string) (string, error) {
	answer, err := core.NormalizeTrustedRoot(map[string]any{"root": value})
	if err != nil {
		msg := coreText(err.Error())
		msg = strings.TrimPrefix(msg, "did:webvh: ")
		return "", fmt.Errorf("%w: %s", ErrTrustedRoot, msg)
	}
	var out struct {
		DID string `json:"did"`
	}
	if err := core.Into(answer, &out); err != nil {
		return "", err
	}
	return out.DID, nil
}

// inetAtonAccepts reports whether the BSD inet_aton (which Python's
// socket.inet_aton uses) reads host as an IPv4 address: one to four parts,
// each decimal, octal (leading 0) or hex (0x), the last part filling the
// remaining bytes.
func inetAtonAccepts(host string) bool {
	parts := strings.Split(host, ".")
	if len(parts) == 0 || len(parts) > 4 {
		return false
	}
	for i, part := range parts {
		v, ok := inetAtonPart(part)
		if !ok {
			return false
		}
		limit := uint64(255)
		if i == len(parts)-1 {
			limit = (uint64(1) << (8 * uint(5-len(parts)))) - 1
		}
		if v > limit {
			return false
		}
	}
	return true
}

func inetAtonPart(s string) (uint64, bool) {
	base := 10
	digits := s
	switch {
	case len(s) >= 2 && (s[:2] == "0x" || s[:2] == "0X"):
		base, digits = 16, s[2:]
	case len(s) > 1 && s[0] == '0':
		base, digits = 8, s[1:]
	}
	if digits == "" {
		return 0, false
	}
	v, err := strconv.ParseUint(digits, base, 64)
	if err != nil || v > 0xffffffff {
		return 0, false
	}
	return v, true
}
