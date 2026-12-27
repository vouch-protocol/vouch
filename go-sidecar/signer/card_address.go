// How the addresses on an Agent Card are read, and what a did:web speaks for.
// The Python reference is vouch.guard._cards.

package signer

import (
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// Python's \s, for a regular expression.
const spaces = `\t-\r\x1c-\x20\x85\xa0\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}`

var (
	// Text that starts as an address does: a web, WebSocket or gRPC scheme, a
	// gRPC name, any scheme with "//", or "//" alone.
	startsAsAddress = regexp.MustCompile(
		`(?i)^(?:(?:https?|wss?|grpcs?|dns|ipv4|ipv6):[^` + spaces + `]|[a-z][a-z0-9+.-]*:[/\\]{2}|[/\\]{2})`)
	// A host and a port, as gRPC takes them.
	hostAndPort = regexp.MustCompile(
		`(?i)^(?:[a-z][a-z0-9+.-]*:)?(?:[^` + spaces + `/\\?#@]*@)?` +
			`(\[[^` + spaces + `\]]+\]|localhost|(?:0x[0-9a-f]*|[0-9]+)(?:\.(?:0x[0-9a-f]*|[0-9]+)){0,3}` +
			`|(?:[^` + spaces + `/\\?#@:\[\].\x{3002}]+[.\x{3002}])+(?:[\p{L}\p{Nl}\p{No}]{2,}|xn--[a-z0-9-]+)[.\x{3002}]?)` +
			`:[0-9]{1,5}(?:[/\\?#][^` + spaces + `]*)?$`)
	ipv4Numbers = regexp.MustCompile(`(?i)^(?:0x[0-9a-f]*|[0-9]+)(?:\.(?:0x[0-9a-f]*|[0-9]+)){0,3}$`)
	tenantName  = regexp.MustCompile(`^[A-Za-z0-9._~!$&'()*+,=-]+$`)
	// An address every URL reader takes apart the same way.
	plainParts = regexp.MustCompile(
		`^(?:([Hh][Tt][Tt][Pp][Ss]?)://)?(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9_.-]+)(?::([1-9][0-9]{0,4}))?(/[!"$-\[\]-~]*)?$`)
	numberLabel = regexp.MustCompile(`^(?:[0-9]+|0[xX][0-9A-Fa-f]*)$`)
	plainName   = regexp.MustCompile(`^[A-Za-z0-9._~-]+$`)
)

// plainTenant: the tenant adds one piece to the path, and no more.
func plainTenant(value any) bool {
	if value == nil || value == "" {
		return true
	}
	text, ok := value.(string)
	return ok && tenantName.MatchString(text) && strings.Trim(text, ".") != ""
}

// namesAnAddress: a member's name ends in the word url, uri or endpoint.
func namesAnAddress(name string) bool {
	name = strings.TrimSuffix(name, "\n")
	ends := []string{name}
	if strings.HasSuffix(name, "s") || strings.HasSuffix(name, "S") {
		ends = append(ends, name[:len(name)-1])
	}
	letter := func(r rune) bool { return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' }
	upper := func(r rune) bool { return r >= 'A' && r <= 'Z' }
	lower := func(r rune) bool { return r >= 'a' && r <= 'z' }
	digit := func(r rune) bool { return r >= '0' && r <= '9' }
	for _, end := range ends {
		runes := []rune(end)
		for _, word := range []string{"url", "uri", "endpoint"} {
			at := len(runes) - len(word)
			if at < 0 {
				continue
			}
			tail := strings.ReplaceAll(strings.ReplaceAll(string(runes[at:]), "İ", "i"), "ı", "i")
			if !strings.EqualFold(tail, word) {
				continue
			}
			if at == 0 || !letter(runes[at-1]) ||
				((lower(runes[at-1]) || digit(runes[at-1])) && upper(runes[at])) ||
				(upper(runes[at]) && lower(runes[at+1])) {
				return true
			}
		}
	}
	return false
}

// isAddress: text in a member A2A does not define is an address.
func isAddress(name, value string) bool {
	unmarked := strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, norm.NFKC.String(value))
	text := trimmedAddress(unmarked)
	if text == "" {
		return false
	}
	if startsAsAddress.MatchString(text) {
		return true
	}
	words := strings.FieldsFunc(text, isPythonSpace)
	alone := strings.IndexFunc(text, isPythonSpace) < 0
	if len(words) > 0 {
		if found := hostAndPort.FindStringSubmatch(words[0]); found != nil {
			if !ipv4Numbers.MatchString(found[1]) {
				return true
			}
			// Numbers in prose or a time are no address: a reader takes them
			// only alone, and as an address outside 0.0.0.0/8.
			if alone && isIPv4Number(found[1]) {
				return true
			}
		}
	}
	return alone && namesAnAddress(name)
}

// isIPv4Number: the numbers stand for an IPv4 address, as inet_aton reads them,
// outside 0.0.0.0/8.
func isIPv4Number(host string) bool {
	parts := strings.Split(host, ".")
	var numbers []uint64
	for _, part := range parts {
		digits, base := part, 10
		switch {
		case len(part) >= 2 && strings.EqualFold(part[:2], "0x"):
			digits, base = part[2:], 16
			if digits == "" {
				digits = "0"
			}
		case len(part) > 1 && part[0] == '0':
			digits, base = part[1:], 8
		}
		if len(digits) > 12 {
			return false
		}
		n, err := strconv.ParseUint(digits, base, 64)
		if err != nil {
			return false
		}
		numbers = append(numbers, n)
	}
	room := uint64(1) << (8 * (5 - len(parts)))
	last := len(numbers) - 1
	if numbers[last] >= room || slices.ContainsFunc(numbers[:last], func(n uint64) bool { return n > 255 }) {
		return false
	}
	value := numbers[last]
	for i, n := range numbers[:last] {
		value += n << (24 - 8*i)
	}
	return value >= 1<<24
}

// trimmedAddress is the text without what the loosest URL reader drops.
func trimmedAddress(value string) string {
	text := strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(value)
	return strings.TrimFunc(text, func(r rune) bool {
		return isPythonSpace(r) || unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zs, unicode.Zl, unicode.Zp)
	})
}

// plainAddress: every reader takes value for the same https address. On this
// computer http will do, and so will a host and port alone.
func plainAddress(value string) bool {
	parts := plainParts.FindStringSubmatch(value)
	if parts == nil || !utf8.ValidString(value) {
		return false
	}
	scheme, host, port, rest := parts[1], parts[2], parts[3], parts[4]
	if port != "" {
		if n, err := strconv.Atoi(port); err != nil || n > 65535 {
			return false
		}
	}
	if !plainHost(host) {
		return false
	}
	if scheme == "" {
		return loopbackHost(host) && port != "" && rest == ""
	}
	return strings.EqualFold(scheme, "https") || loopbackHost(host)
}

func plainHost(host string) bool {
	if strings.HasPrefix(host, "[") {
		address, err := netip.ParseAddr(strings.Trim(host, "[]"))
		return err == nil && address.Is6()
	}
	labels := strings.Split(host, ".")
	if len(host) > 253 || slices.ContainsFunc(labels, func(l string) bool { return l == "" || len(l) >= 64 }) {
		return false
	}
	if !numberLabel.MatchString(labels[len(labels)-1]) {
		return true
	}
	// Numbers: some readers take 127.1 or 0x7f.1 for 127.0.0.1.
	address, err := netip.ParseAddr(host)
	return err == nil && address.Is4() && address.String() == host
}

func loopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	address, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return false
	}
	return address.String() == "::1" || (address.Is4() && address.IsLoopback())
}

// httpsAddress: a plain address that starts with https://, the only kind a
// did:web speaks for.
func httpsAddress(value string) bool {
	return plainAddress(value) && len(value) >= 8 && strings.EqualFold(value[:8], "https://")
}

func allCover(grants []map[string]any, value any) bool {
	url, ok := value.(string)
	if !ok {
		return false
	}
	for _, intent := range grants {
		if intent == nil {
			return false
		}
		target, named := intent["target"]
		if !named {
			continue // it covers what the grant before it does
		}
		if list, many := target.([]any); many {
			if !slices.Contains(list, any(url)) {
				return false
			}
		} else if target != url {
			return false
		}
	}
	return true
}

// unquote decodes %XX escapes and leaves any other "%" as it is.
func unquote(text string) string {
	var out []byte
	for i := 0; i < len(text); i++ {
		if text[i] == '%' && i+2 < len(text) {
			if n, err := strconv.ParseUint(text[i+1:i+3], 16, 8); err == nil {
				out = append(out, byte(n))
				i += 2
				continue
			}
		}
		out = append(out, text[i])
	}
	return strings.ToValidUTF8(string(out), "\ufffd")
}

func isPlainName(segment string) bool {
	return plainName.MatchString(segment) && strings.Trim(segment, ".") != ""
}

// ownsURL: the did:web issuer speaks for the https url. It is the did:web of
// the url's host, or one on that host whose path the url's path sits under.
func ownsURL(issuer, url string) bool {
	rest, web := strings.CutPrefix(issuer, didWebPrefix)
	if !web {
		return false
	}
	pieces := strings.Split(rest, ":")
	if pieces[0] == "" {
		return false
	}
	var didPath []string
	for _, piece := range pieces[1:] {
		segment := unquote(piece)
		if !isPlainName(segment) {
			return false
		}
		didPath = append(didPath, segment)
	}
	if !httpsAddress(url) {
		return false
	}
	parts := plainParts.FindStringSubmatch(url)
	host := strings.ToLower(strings.Trim(parts[2], "[]"))
	if port := parts[3]; port != "" && port != "443" {
		host += "%3A" + port
	}
	if pieces[0] != host {
		return false
	}
	if len(didPath) == 0 {
		return true
	}
	path, _, _ := strings.Cut(parts[4], "?")
	var urlPath []string
	if path != "" {
		for _, piece := range strings.Split(path, "/")[1:] {
			urlPath = append(urlPath, unquote(piece))
		}
	}
	if len(urlPath) > 0 && urlPath[len(urlPath)-1] == "" {
		urlPath = urlPath[:len(urlPath)-1]
	}
	if len(urlPath) < len(didPath) || !slices.Equal(urlPath[:len(didPath)], didPath) {
		return false
	}
	return !slices.ContainsFunc(urlPath, func(s string) bool { return !isPlainName(s) })
}
