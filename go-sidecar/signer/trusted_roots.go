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
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// ErrTrustedRoot is wrapped by every NormalizeTrustedRoot error.
var ErrTrustedRoot = errors.New("a trusted root is a DID or a domain name")

var (
	didWebLabelRE    = regexp.MustCompile(`^[A-Za-z0-9-]{1,63}$`)
	didWebPortRE     = regexp.MustCompile(`^[1-9][0-9]{0,4}$`)
	didWebSegmentRE  = regexp.MustCompile(`^[A-Za-z0-9._~!$&'()*+,;=@%-]+$`)
	didWebPercentRE  = regexp.MustCompile(`%([0-9A-Fa-f]{2})`)
	didWebHostPortRE = regexp.MustCompile(`^([^%]*)%3[Aa]([^%]*)$`)
)

// NormalizeTrustedRoot returns the DID a trusted root names: a full DID as it
// is, or a bare domain (with an optional port) as its did:web identifier.
func NormalizeTrustedRoot(value string) (string, error) {
	if value == "" || value != strings.TrimSpace(value) {
		return "", ErrTrustedRoot
	}
	if strings.HasPrefix(value, "did:") {
		parts := strings.SplitN(value, ":", 3)
		if len(parts) != 3 || parts[1] == "" || parts[2] == "" || strings.IndexFunc(value, unicode.IsSpace) >= 0 {
			return "", fmt.Errorf("%w: not a DID: %q", ErrTrustedRoot, truncateText(value))
		}
		if strings.HasPrefix(value, "did:web:") {
			if err := checkDIDWeb(value); err != nil {
				return "", fmt.Errorf("%w: %v", ErrTrustedRoot, err)
			}
		}
		// A did:webvh root is that exact DID: its SCID pins one log, so it is
		// never widened to the domain or to the did:web DID there.
		if IsDIDWebVH(value) {
			if _, err := ParseDIDWebVH(value); err != nil {
				return "", fmt.Errorf("%w: %v", ErrTrustedRoot, err)
			}
		}
		return value, nil
	}
	// Every colon becomes %3A, as did:web writes the colon before a port; a
	// second colon (a path-like shorthand) then fails the host rules.
	did := "did:web:" + strings.ReplaceAll(value, ":", "%3A")
	if err := checkDIDWeb(did); err != nil {
		return "", fmt.Errorf("%w: not a DID or a domain name: %q (for example yourcompany.com)", ErrTrustedRoot, truncateText(value))
	}
	return did, nil
}

// checkDIDWeb applies the did:web rules: the host is LDH (or punycode) labels
// of 1 to 63 characters with no leading or trailing hyphen, at most 253
// characters, no empty label (so no trailing dot), and not an IP address in
// any form inet_aton accepts; the only percent-encoding in the host part is
// %3A before a port of 1 to 65535; every path segment is non-empty and, once
// its percent-escapes are decoded, is not "." or ".." and holds no '/', '\',
// '?', '#', '%', control character or space.
func checkDIDWeb(did string) error {
	if !strings.HasPrefix(did, "did:web:") {
		return errors.New("not a did:web identifier")
	}
	parts := strings.Split(did[len("did:web:"):], ":")
	host, segments := parts[0], parts[1:]
	if strings.Contains(host, "%") {
		m := didWebHostPortRE.FindStringSubmatch(host)
		if m == nil {
			return errors.New("a did:web host may only percent-encode the colon before a port")
		}
		host = m[1]
		if !didWebPortRE.MatchString(m[2]) {
			return errors.New("a did:web port must be 1 to 65535")
		}
		if p, err := strconv.Atoi(m[2]); err != nil || p > 65535 {
			return errors.New("a did:web port must be 1 to 65535")
		}
	}
	if host == "" || len(host) > 253 {
		return errors.New("a did:web host must be 1 to 253 characters")
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if !didWebLabelRE.MatchString(label) || label[0] == '-' || label[len(label)-1] == '-' {
			return errors.New("a did:web host must be letters, digits, hyphens and dots")
		}
	}
	if allDigits(labels[len(labels)-1]) || inetAtonAccepts(host) {
		return errors.New("a did:web host must be a domain name, not an IP address")
	}
	for _, seg := range segments {
		if !didWebSegmentRE.MatchString(seg) {
			return errors.New("a did:web path segment is empty or holds a forbidden character")
		}
		if strings.Contains(didWebPercentRE.ReplaceAllString(seg, ""), "%") {
			return errors.New("a did:web path segment holds a broken percent-escape")
		}
		decoded := didWebPercentRE.ReplaceAllStringFunc(seg, func(esc string) string {
			b, _ := strconv.ParseUint(esc[1:], 16, 8)
			return string(rune(b))
		})
		if decoded == "." || decoded == ".." || strings.IndexFunc(decoded, segmentForbidden) >= 0 {
			return errors.New("a did:web path segment holds a forbidden character")
		}
	}
	return nil
}

func segmentForbidden(r rune) bool {
	return r <= 0x20 || r == 0x7f || strings.ContainsRune(`/\?#%`, r)
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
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
