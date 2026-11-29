// Trusted roots: the DIDs a delegation chain may start from.
//
// A bare domain is short for its did:web identifier: "yourcompany.com" means
// "did:web:yourcompany.com" (and "yourcompany.com:8443" means
// "did:web:yourcompany.com%3A8443"). Full DIDs are kept as they are, after a
// did:web identifier is checked against the did:web rules every
// implementation shares.

package signer

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// ErrTrustedRoot is wrapped by every NormalizeTrustedRoot error.
var ErrTrustedRoot = errors.New("a trusted root is a DID or a domain name")

// NormalizeTrustedRoot returns the DID a trusted root names: a full DID as it
// is, or a bare domain (with an optional port) as its did:web identifier.
func NormalizeTrustedRoot(value string) (string, error) {
	if value == "" || value != strings.TrimSpace(value) {
		return "", ErrTrustedRoot
	}
	if strings.HasPrefix(value, "did:") {
		parts := strings.SplitN(value, ":", 3)
		if len(parts) != 3 || parts[1] == "" || parts[2] == "" || strings.ContainsAny(value, " \t\r\n\v\f") {
			return "", fmt.Errorf("%w: not a DID: %q", ErrTrustedRoot, truncateText(value))
		}
		if parts[1] == "web" {
			if err := checkDIDWeb(value); err != nil {
				return "", fmt.Errorf("%w: %v", ErrTrustedRoot, err)
			}
		}
		return value, nil
	}
	did := "did:web:" + strings.Replace(value, ":", "%3A", 1)
	if err := checkDIDWeb(did); err != nil {
		return "", fmt.Errorf("%w: not a DID or a domain name: %q (for example yourcompany.com)", ErrTrustedRoot, truncateText(value))
	}
	return did, nil
}

// checkDIDWeb applies the did:web rules: the host is LDH (or punycode)
// labels and not an IP literal, an optional %3A port is 1-65535 and is the
// only percent-encoding decoded, and each path segment is non-empty, not ".."
// or ".", and holds no '/', '?', '#', '\', '%', '@' or whitespace.
func checkDIDWeb(did string) error {
	rest := strings.TrimPrefix(did, "did:web:")
	if rest == did || rest == "" {
		return errors.New("not a did:web identifier")
	}
	segments := strings.Split(rest, ":")
	host := segments[0]
	port := ""
	if i := strings.Index(strings.ToLower(host), "%3a"); i >= 0 {
		host, port = host[:i], host[i+3:]
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 || port != strconv.Itoa(p) {
			return errors.New("did:web port must be 1-65535")
		}
	}
	if err := checkDNSHost(host); err != nil {
		return err
	}
	for _, seg := range segments[1:] {
		if seg == "" || seg == "." || seg == ".." || strings.ContainsAny(seg, "/?#\\%@ \t\r\n\v\f") {
			return fmt.Errorf("did:web path segment %q is not allowed", truncateText(seg))
		}
	}
	return nil
}

func checkDNSHost(host string) error {
	if host == "" || len(host) > 253 {
		return errors.New("did:web host is empty or too long")
	}
	labels := strings.Split(host, ".")
	allNumeric := true
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("did:web host %q is not a domain name", truncateText(host))
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			switch {
			case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '-':
				allNumeric = false
			case c >= '0' && c <= '9':
			default:
				return fmt.Errorf("did:web host %q is not a domain name", truncateText(host))
			}
		}
	}
	if allNumeric {
		return errors.New("did:web host must not be an IP address")
	}
	return nil
}
