package policy

import (
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"
)

// Any is the rules wildcard: a block for any issuer, or any action or target.
const Any = "*"

// Stable reasons, the same strings as vouch/policy/rules.py.
const (
	Allowed                    = "allowed"
	ReasonUnknownDID           = "unknown did"
	ReasonNoMatchingRule       = "no matching rule"
	ReasonResourceOutsideScope = "resource outside scope"
	ReasonInvalidResource      = "invalid resource"
)

const maxPatternSegments = 64

// maxLength is the longest resource or rule that is read, in characters (code
// points, as Python counts them). A longer one is unusable, so no input takes
// long to read.
const maxLength = 16384

// tooLong reports whether a resource or rule is longer than maxLength
// characters, counted cheaply.
func tooLong(value string) bool {
	return len(value) > maxLength && utf8.RuneCountInString(value) > maxLength
}

var errTooManySegments = errors.New("resource pattern has too many segments")

// Rule is one allow entry: action and target match exactly (or "*"),
// resource globs by segment. Except holds the entry's except patterns,
// normalised: what they cover is refused whatever any rule allows (see
// RuleSet.Check).
type Rule struct {
	Action, Target, Resource, ID, Tier string
	Except                             []string
}

// RuleSet is the policy's rules by DID.
type RuleSet struct {
	byDID map[string][]Rule
	// fences are every block's entries that have an except list, by DID. A
	// RuleSet made from part of another (Policy.SignerRules) keeps them all,
	// so a fence holds wherever a check names its block.
	fences map[string][]Rule
}

// Decision is the rules' answer for one call.
type Decision struct {
	Allow  bool
	Reason string
	RuleID string
	Tier   string
	// Fence is the id of the entry whose except refused the call, for the
	// server's own log only. A refusal never shows it to the caller.
	Fence string
	// NotPlain, with Fence, is true when the call was refused because its
	// resource is not written plain (see plainProblem), which that except needs,
	// and false when the except covers it.
	NotPlain bool
	// PlainProblem, with NotPlain, is why the resource is not plain, in a few
	// words that start with "it" or "its" (see PlainCallProblem), for the
	// server's own log and the owner only.
	PlainProblem string
}

// FenceNote is, for the server's log, the entry whose except refused the call
// and why, or "" when none did. The caller's refusal never names it.
func (d Decision) FenceNote() string {
	switch {
	case d.Fence == "":
		return ""
	case d.NotPlain:
		note := "the resource is not written plain, which the except in rule " + d.Fence + " needs"
		if d.PlainProblem == "" {
			return note
		}
		why := d.PlainProblem
		if len(why) > 200 {
			why = why[:197] + "..."
		}
		return note + ": " + why
	default:
		return "an except in rule " + d.Fence
	}
}

// An allow entry's except list: at most maxExcepts patterns, each at most
// maxExceptLength characters (code points, as Python counts them).
const (
	maxExcepts      = 64
	maxExceptLength = 4096
)

func hasControlChars(s string) bool {
	for _, c := range s {
		if c < 0x20 || (c >= 0x7f && c <= 0x9f) {
			return true
		}
	}
	return false
}

// lookAlikeSlashes are the slashes and backslashes that some tools turn into
// plain ones: fullwidth slash and backslash, division slash, fraction slash,
// big solidus, set minus, small reverse solidus, yen sign and won sign.
const lookAlikeSlashes = "\uff0f\uff3c\u2215\u2044\u29f8\u2216\ufe68\u00a5\u20a9"

// disguised turns what a server may read as a "/" or a "." once it has decoded
// the resource into that character: a backslash and the look-alike dots
// (fullwidth, one dot leader, small full stop, two dot leader and its vertical
// form), the fullwidth ";" and "?", and the look-alike slashes.
var disguised = strings.NewReplacer("\\", "/", "\uff0e", ".", "\u2024", ".", "\ufe52", ".", "\u2025", "..", "\ufe30", "..",
	"\uff1b", ";", "\uff1f", "?",
	"\uff0f", "/", "\uff3c", "/", "\u2215", "/", "\u2044", "/", "\u29f8", "/",
	"\u2216", "/", "\ufe68", "/", "\u00a5", "/", "\u20a9", "/")

// escapes finds a run of percent escapes, decoded together as UTF-8.
var escapes = regexp.MustCompile(`(?:%[0-9A-Fa-f]{2})+`)

// ownPorts is the port each scheme uses when an address names none. Its one
// form leaves it out, as a web guard does.
var ownPorts = map[string]int{"http": 80, "ws": 80, "https": 443, "wss": 443, "ftp": 21}

// keptInPath is what a URL's path keeps as it is: letters, digits, "-", ".",
// "_", "~" and "!$&()*+,;=:@/". A query and fragment keep "?" too.
const keptInPath = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~!$&()*+,;=:@/"

// unescaped is what an escape stands for that is written plain.
const unescaped = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~"

func isHex(c byte) bool {
	return ('0' <= c && c <= '9') || ('a' <= c && c <= 'f') || ('A' <= c && c <= 'F')
}

// urlText returns a URL's path, or its query or fragment with query, in the
// one form both HTTP guards sign and the rules read a web address in. Each
// percent escape is written in upper case, and one that stands for a letter,
// digit, "-", ".", "_" or "~" is written plain. A "%" that starts no escape
// becomes "%25". Any other byte than a letter, digit, "-", ".", "_", "~" or
// one of "!$&()*+,;=:@/" (and "?" in a query) is written as its escape. So
// "/files/café", "/files/caf%c3%a9" and "/%66iles/caf%C3%A9" are all
// "/files/caf%C3%A9". An escaped "/", "?", "#" or ";" stays escaped. Same as
// Python's vouch.policy.rules.url_text.
func urlText(text string, query bool) string {
	const upper = "0123456789ABCDEF"
	var out strings.Builder
	for at := 0; at < len(text); at++ {
		c := text[at]
		if c == '%' && at+2 < len(text) && isHex(text[at+1]) && isHex(text[at+2]) {
			value, _ := strconv.ParseUint(text[at+1:at+3], 16, 8)
			if strings.IndexByte(unescaped, byte(value)) >= 0 {
				out.WriteByte(byte(value))
			} else {
				out.WriteString("%" + string(upper[value>>4]) + string(upper[value&15]))
			}
			at += 2
			continue
		}
		if strings.IndexByte(keptInPath, c) >= 0 || (query && c == '?') {
			out.WriteByte(c)
		} else {
			out.WriteString("%" + string(upper[c>>4]) + string(upper[c&15]))
		}
	}
	return out.String()
}

// lookAlikeDots turns the look-alike dots into plain ones, and the fullwidth
// ";" and "?", which end a part for some servers once mapped, into the plain
// ones.
var lookAlikeDots = strings.NewReplacer("\uff0e", ".", "\u2024", ".", "\ufe52", ".", "\u2025", "..", "\ufe30", "..",
	"\uff1b", ";", "\uff1f", "?")

// spaces are the characters read as a space, for a regular expression class:
// the space, and the Unicode spaces that look like one.
const spaces = ` \x{00a0}\x{1680}\x{2000}-\x{200b}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}\x{feff}`

// method is a method word: a letter, then letters, digits, "_" and "-", as in
// "GET" or "M-SEARCH". A rule may write "*" or "**" for any method.
const method = `(?:[A-Za-z][A-Za-z0-9_-]*|\*\*?)`

// urlStart is the start of a web address: an optional method word and one
// space, then a scheme of two or more characters and "://", as an HTTP guard
// writes the resource of a request. One letter is a drive. Anything else
// before the space makes the whole text a name.
var urlStart = regexp.MustCompile("^(?:" + method + " )?[A-Za-z][A-Za-z0-9+.-]+://")

// urlLike is what a URL reader may take for the start of a web address: after
// any slashes or spaces, an optional method word and spaces, then a scheme of
// two or more characters, ":" and a "/" or "\". One letter is a drive.
var urlLike = regexp.MustCompile(`^[/\\` + spaces + `]*(?:` + method + `[` + spaces + `]+)?[A-Za-z][A-Za-z0-9+.-]+:[/\\]`)

// startPieces splits a start that is not in the one form, to say what is
// wrong with it.
var startPieces = regexp.MustCompile(`^([/\\` + spaces + `]*)(?:(` + method + `)([` + spaces + `]+))?([A-Za-z][A-Za-z0-9+.-]+):([/\\]*)`)

// aSpace is one of those spaces.
var aSpace = regexp.MustCompile(`^[` + spaces + `]$`)

// droppedAtEnds reports whether the dot check drops c at an end of a piece
// before it decides whether the piece is "." or "..": a tab, a space, "+" (a
// space in a query), the Unicode spaces, the zero-width space and the
// byte-order mark, as some tools drop them, and the control characters, which
// a name may hold written as escapes. Written out the same in every language;
// never a library's own idea of white space.
func droppedAtEnds(c rune) bool {
	switch c {
	case '\t', ' ', '+', 0xa0, 0x1680, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff:
		return true
	}
	return (0x2000 <= c && c <= 0x200b) || c < 0x20 || (0x7f <= c && c <= 0x9f)
}

// twiceEscaped is an escaped "%" before the escape of a ".", "/" or "\", which
// a server that decodes twice reads as that character.
var twiceEscaped = regexp.MustCompile(`(?i)%25(?:2e|2f|5c)`)

// numberLabel is a host name's last label that a URL reader takes for a
// number: digits, or "0x" and hex digits. A host that ends in one is read as an
// IPv4 address.
var numberLabel = regexp.MustCompile(`^(?:[0-9]+|0[xX][0-9A-Fa-f]*)$`)

// octet is one number of an IPv4 address the one way every reader writes it:
// 0 to 255, with no leading zeros.
const octet = `(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])`

var (
	dottedQuad = regexp.MustCompile(`^` + octet + `(?:\.` + octet + `){3}$`)
	anOctet    = regexp.MustCompile(`^` + octet + `$`)
)

// inAPart is where a web address's path part splits for a "*": at ";" and its
// escape.
var inAPart = regexp.MustCompile(`(?i);|%3b`)

// schemeInName is a scheme anywhere in a name, as in "proxy/https://...": two
// or more ASCII letters, digits, "+", "." and "-", starting with a letter.
var schemeInName = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]+:[/\\]`)

// oddHostInName is a scheme in a name followed by a host that holds a "?",
// "#", "@" or "\", one written encoded or as a look-alike, or an encoded "/",
// before the next "/": a URL reader may read less of it as the host.
var oddHostInName = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]+:[/\\]+)[^/]*?([?#@\\` + lookAlikeSlashes +
	`\x{ff20}\x{fe6b}]|(?i:%3f|%23|%40|%5c|%2f))`)

// fetched holds the schemes a URL client fetches. Their addresses have a host
// and no user name; only "file:" may leave the host empty.
var fetched = map[string]bool{"http": true, "https": true, "ws": true, "wss": true, "ftp": true, "file": true}

// letters are the ASCII letters.
const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"

// hostCharacters is what a web address's host name holds besides letters of
// other scripts.
const hostCharacters = letters + "0123456789.-_~"

// encodedInPath is what a web address's path may not hold: "/", "\", "?" and
// "#", encoded.
var encodedInPath = regexp.MustCompile(`(?i)%(?:2f|5c|3f|23)`)

// mark is where a name's query-like part starts: the first "?" or "#", plain
// or encoded.
var mark = regexp.MustCompile(`(?i)[?#]|%3f|%23`)

// warned holds the patterns already warned about, so each warning shows once.
var warned sync.Map

// IsURL reports whether a resource or pattern starts as a web address in its
// one form, read with its host as a segment and its query or fragment as one
// piece.
func IsURL(value string) bool {
	return urlStart.MatchString(value)
}

// LooksLikeURL reports whether a value starts as a web address, in its one
// form or not.
func LooksLikeURL(value string) bool {
	return IsURL(value) || urlLike.MatchString(value)
}

// splitTail returns the path part and the tail: everything from the first "?"
// or "#", the query or fragment, or "" when there is none.
func splitTail(value string) (string, string) {
	if i := strings.IndexAny(value, "?#"); i >= 0 {
		return value[:i], value[i:]
	}
	return value, ""
}

// URLTail is the query or fragment of a web address, from its first "?" or
// "#". It is "" when there is none or the value is not a web address.
func URLTail(value string) string {
	if !IsURL(value) {
		return ""
	}
	_, tail := splitTail(value)
	return tail
}

// URLParts splits a web address into its "METHOD scheme://" start, its host,
// its path (from the first "/" after the host to the tail), the segments of
// that path, and its tail. A "/" at the end of the path leaves an empty last
// segment; a path of "/" alone has none.
func URLParts(value string) (start, host, path string, parts []string, tail string) {
	n := len(urlStart.FindString(value))
	rest, tail := splitTail(value[n:])
	host, path = rest, ""
	if cut := strings.IndexByte(rest, '/'); cut >= 0 {
		host, path = rest[:cut], rest[cut:]
	}
	if strings.Trim(path, "/") != "" {
		parts = strings.Split(path, "/")[1:]
	}
	return value[:n], host, path, parts, tail
}

// authorityNames are the names in the text between a web address's "//" and
// its path that a tool may read as a folder: the user name and password, and
// the host name without its port. An IPv6 address in brackets is none.
func authorityNames(authority string) []string {
	var names []string
	user, host, at := strings.Cut(authority, "@")
	if at {
		names = strings.Split(user, ":")
	} else {
		host = authority
	}
	if !strings.HasPrefix(host, "[") {
		name, _, _ := strings.Cut(host, ":")
		names = append(names, name)
	}
	return names
}

// inHostName reports whether a host name may hold c: an ASCII letter or digit,
// ".", "-", "_" or "~", a letter or mark of another script from the shared list
// (see scripts/gen_host_letters.py), and in a rule a "*".
func inHostName(c rune, pattern bool) bool {
	if strings.ContainsRune(hostCharacters, c) || (pattern && c == '*') {
		return true
	}
	at := sort.Search(len(hostLetterBounds), func(i int) bool { return hostLetterBounds[i] > c })
	return at%2 == 1
}

// isUpperLetter reports whether c is an upper-case letter outside ASCII that a
// host may otherwise hold (see scripts/gen_host_letters.py).
func isUpperLetter(c rune) bool {
	at := sort.Search(len(hostUpperBounds), func(i int) bool { return hostUpperBounds[i] > c })
	return c > 0x7f && at%2 == 1
}

// hostProblem says what is wrong with the text between a web address's "//"
// and its path, in a few words, or "". It is a host: a name or an IPv6 address
// in brackets, then an optional ":" and port number. A rule may write "*" in
// the name and the port. For a scheme a URL client fetches (http, https, ws,
// wss, ftp, file) that is all, and only "file:" may leave the host empty. Any
// other scheme may leave it empty, or put one plain user name before it, as in
// "git@" or "name:secret@".
func hostProblem(authority, scheme string, pattern bool) string {
	isFetched := fetched[scheme]
	user, host, at := strings.Cut(authority, "@")
	if !at {
		user, host = "", authority
	}
	if at && isFetched {
		return `"` + scheme + `:" takes no user name before the host; write ` + scheme + "://host/path"
	}
	if strings.Contains(user, "%") {
		return `its user name or password holds "%"; leave the password out of the rule, and ` +
			`write the user name as plain text`
	}
	if strings.Contains(host, "%") {
		return `its host holds "%"; write the host as plain text, with no zone id, or name a ` +
			`local socket with a plain name rule, such as unix/var/run/docker.sock`
	}
	for _, c := range authority {
		if aSpace.MatchString(string(c)) {
			return "its host holds a space; take it out"
		}
	}
	if strings.Contains(host, "@") {
		return `it holds a second "@" before its path, so no rule can allow it`
	}
	if at {
		bad := ""
		for _, c := range user {
			if !strings.ContainsRune(hostCharacters+":", c) {
				bad = string(c)
				break
			}
		}
		if bad == "" && strings.Count(user, ":") > 1 {
			bad = ":"
		}
		if user == "" || bad != "" {
			said := "is empty"
			if bad != "" {
				said = `holds "` + bad + `"`
			}
			return "its user name before the host " + said + `; write it exactly, with letters, ` +
				`digits, ".", "-", "_", "~" and at most one ":"`
		}
		if host == "" {
			return "it has a user name and no host; write the host after the @"
		}
	}
	if strings.Contains(host, ",") {
		return "it names more than one host; a rule names one host, so write one rule for each"
	}
	if host == "" {
		if isFetched && scheme != "file" {
			return `"` + scheme + `:" needs a host; write ` + scheme + "://host/path"
		}
		return ""
	}
	if scheme == "file" && len(host) == 2 && strings.IndexByte(letters, host[0]) >= 0 && host[1] == ':' {
		return "it has a drive where the host goes; write three slashes before the drive, as in file:///C:/data"
	}
	var port string
	if host[0] == '[' {
		end := strings.IndexByte(host, ']')
		if end < 0 {
			return `its IPv6 address needs its closing "]"`
		}
		ok := end > 1
		for _, c := range host[1:end] {
			ok = ok && strings.ContainsRune("0123456789abcdefABCDEF:.", c)
		}
		if !ok {
			return `its IPv6 address in brackets holds only hex digits, ":" and "."`
		}
		port = host[end+1:]
	} else {
		name, after, colon := strings.Cut(host, ":")
		if name == "" {
			return "it has a port and no host name; write the host before the port"
		}
		for _, c := range name {
			if !inHostName(c, pattern) {
				return `its host holds "` + string(c) + `"; write a host of letters and marks from Unicode 15.0, ` +
					`digits, ".", "-", "_" and "~", or its xn-- form`
			}
		}
		if colon {
			port = ":" + after
		}
	}
	if port != "" && port[0] != ':' {
		return `its host holds "` + string([]rune(port)[0]) + `" after "]"; write a port as :8443`
	}
	if port != "" {
		ok := len(port) > 1
		for _, c := range port[1:] {
			ok = ok && (('0' <= c && c <= '9') || (pattern && c == '*'))
		}
		if !ok {
			return "its port is not a number; write it as digits, as in :8443"
		}
		if number := strings.TrimLeft(port[1:], "0"); !strings.Contains(port, "*") {
			if value, err := strconv.Atoi(number); number == "" || len(number) > 5 || err != nil || value > 65535 {
				return "its port is not between 1 and 65535; write a port in that range, as in :8443"
			}
		}
	}
	if isFetched {
		for _, c := range host[:len(host)-len(port)] {
			if isUpperLetter(c) {
				return `its host holds the upper-case letter "` + string(c) + `"; write the host in lower case`
			}
		}
		if !strings.HasPrefix(host, "[") {
			return numberHostProblem(host[:len(host)-len(port)], pattern)
		}
	}
	return ""
}

// numberHostProblem says what is wrong with a host name that a URL reader
// takes for an IPv4 address, as its last label is a number, or "". It must be
// one written as four numbers from 0 to 255 with no leading zeros, as the web
// guards sign it; a rule may write "*" for whole numbers, as in "10.0.0.*".
// "127.1", "0x7f.0.0.1" and "010.0.0.1" are read as "127.0.0.1" and
// "8.0.0.1", so the reason names that form.
func numberHostProblem(name string, pattern bool) string {
	labels := strings.Split(name, ".")
	last := labels[len(labels)-1]
	if len(labels) > 1 && last == "" {
		last = labels[len(labels)-2]
	}
	if !numberLabel.MatchString(last) || dottedQuad.MatchString(name) {
		return ""
	}
	address := ""
	if pattern && strings.Contains(name, "*") {
		fits := len(labels) == 4
		for _, label := range labels {
			fits = fits && (strings.Contains(label, "*") || anOctet.MatchString(label))
		}
		if fits {
			return ""
		}
	} else {
		address = ipv4(labels)
	}
	if address != "" {
		return "its host " + name + " is read as the IP address " + address + "; write " + address
	}
	return "its host ends in a number, so it is read as an IP address, but it is not four numbers " +
		"from 0 to 255; write the address that way, as in 127.0.0.1"
}

// ipv4 returns the IPv4 address a URL reader takes a host's labels for, as
// four numbers, or "" when it takes none (the WHATWG URL rules: a label is a
// decimal number, an octal one after a "0", or a hex one after "0x"; the last
// stands for the bytes the others leave). A label may have any number of zeros
// in front, as "00000000000251" is 169. Same as Python's _ipv4.
func ipv4(labels []string) string {
	if len(labels) > 1 && labels[len(labels)-1] == "" {
		labels = labels[:len(labels)-1]
	}
	if len(labels) > 4 {
		return ""
	}
	numbers := make([]uint64, 0, len(labels))
	for _, label := range labels {
		digits, base := label, 10
		if strings.HasPrefix(label, "0x") || strings.HasPrefix(label, "0X") {
			digits, base = label[2:], 16
		} else if len(label) > 1 && label[0] == '0' {
			digits, base = label[1:], 8
		}
		allowed := "0123456789abcdefABCDEF"[:base]
		if base == 16 {
			allowed = "0123456789abcdefABCDEF"
		}
		if digits == "" && base != 16 {
			return ""
		}
		for at := 0; at < len(digits); at++ {
			if strings.IndexByte(allowed, digits[at]) < 0 {
				return ""
			}
		}
		if digits = strings.TrimLeft(digits, "0"); len(digits) > 12 {
			return ""
		}
		number := uint64(0)
		if digits != "" {
			number, _ = strconv.ParseUint(digits, base, 64)
		}
		numbers = append(numbers, number)
	}
	last := numbers[len(numbers)-1]
	for _, number := range numbers[:len(numbers)-1] {
		if number > 255 {
			return ""
		}
	}
	if last >= uint64(1)<<(8*(5-len(numbers))) {
		return ""
	}
	value := last
	for at, number := range numbers[:len(numbers)-1] {
		value += number << (8 * (3 - at))
	}
	out := make([]string, 4)
	for at := range out {
		out[at] = strconv.FormatUint(value>>(8*(3-at))&255, 10)
	}
	return strings.Join(out, ".")
}

// methodAndScheme returns the method word (or "") and the scheme, in lower
// case, of a web address's start.
func methodAndScheme(start string) (string, string) {
	words := strings.Split(start[:len(start)-3], " ")
	method := ""
	if len(words) == 2 {
		method = words[0]
	}
	return method, strings.ToLower(words[len(words)-1])
}

// urlProblem says what breaks a web address's one form, in a few words, or
// "": a "*" for its method in a call, a control character written as an
// escape, an escaped escape of a ".", "/" or "\", a backslash anywhere, a space
// at its end or before a last "/", a host out of its form (see hostProblem),
// or a "//" or an encoded "/", "\", "?" or "#" in its path.
func urlProblem(value string, pattern bool) string {
	start, host, path, _, tail := URLParts(value)
	method, scheme := methodAndScheme(start)
	if !pattern && strings.HasPrefix(method, "*") {
		return "a call names its method"
	}
	if !utf8.ValidString(value) {
		return "it holds bytes that are not UTF-8 text"
	}
	if plain, ok := decoded(value); ok && hasControlChars(plain) {
		return "its escapes spell a control character, such as %0A or %00; take it out"
	}
	if twiceEscaped.MatchString(value) {
		return `it holds %252e, %252f or %255c, which a server that decodes twice reads as ".", "/" ` +
			`or "\"; no rule can allow that`
	}
	if strings.Contains(value, "\\") {
		return `it holds a backslash; write "/" instead`
	}
	end := value
	if tail == "" {
		end = strings.TrimRight(value, "/")
	}
	if last := []rune(end); len(last) > 0 && aSpace.MatchString(string(last[len(last)-1])) {
		return "it ends with a space; take it out"
	}
	if problem := hostProblem(host, scheme, pattern); problem != "" {
		return problem
	}
	if strings.Contains(path, "//") {
		return `its path holds "//"; write one "/", as no rule can allow a path with "//"`
	}
	if encodedInPath.MatchString(path) {
		return `its path holds an encoded "/", "\", "?" or "#"; no rule can allow that, so ask ` +
			`for the address with its path decoded`
	}
	return ""
}

// startProblem says what is wrong with the start of text that looks like a web
// address but is not in its one form, in a few words.
func startProblem(value string) string {
	found := startPieces.FindStringSubmatch(value)
	lead, method, gap, scheme, slashes := found[1], found[2], found[3], found[4], found[5]
	switch {
	case lead != "":
		return `it has a "/", "\" or space before its start; begin with the method word or scheme`
	case method != "" && gap != " ":
		return "it has more than one space, or another kind of space, after the method word; write one plain space"
	case strings.Contains(slashes, "\\"):
		return `it has a backslash after "` + scheme + `:"; write "//"`
	}
	return `it has one "/" after "` + scheme + `:"; write two`
}

// decoded is the text with every percent escape decoded, a run of them at a
// time as UTF-8, and false when one does not spell UTF-8 text. A "%" that
// starts no escape stays as it is.
func decoded(text string) (string, bool) {
	ok := true
	plain := escapes.ReplaceAllStringFunc(text, func(run string) string {
		raw, _ := hex.DecodeString(strings.ReplaceAll(run, "%", ""))
		ok = ok && utf8.Valid(raw)
		return string(raw)
	})
	return plain, ok
}

// shown is the text as a server may read it once it decodes it: every percent
// escape decoded (see decoded), then a backslash and the look-alike slashes
// read as "/" and the look-alike dots as dots. False when an escape does not
// spell UTF-8 text.
func shown(text string) (string, bool) {
	plain, ok := decoded(text)
	return disguised.Replace(plain), ok
}

// bare returns text without what the dot check drops at both of its ends (see
// droppedAtEnds), a character at a time.
func bare(text string) string {
	for text != "" {
		c, size := utf8.DecodeRuneInString(text)
		if c == utf8.RuneError || !droppedAtEnds(c) {
			break
		}
		text = text[size:]
	}
	for text != "" {
		c, size := utf8.DecodeLastRuneInString(text)
		if c == utf8.RuneError || !droppedAtEnds(c) {
			break
		}
		text = text[:len(text)-size]
	}
	return text
}

// readsAsDots reports whether a piece is "." or ".." up to its first ";", "?"
// or "#", once what some tools drop at both ends is gone (see droppedAtEnds). A
// look-alike dot counts as a dot, and a fullwidth ";" or "?" as the plain one.
func readsAsDots(piece string) bool {
	piece = lookAlikeDots.Replace(piece)
	if end := strings.IndexAny(piece, ";?#"); end >= 0 {
		piece = piece[:end]
	}
	piece = bare(piece)
	return piece == "." || piece == ".."
}

// isDot reports whether a part reads as "." or "..", as some servers read
// "..;", ".. ", " ..", "..%20" and "..%00", and a reader that takes a "?" or
// "#" for the end of a path reads "..?x". So it does when its escapes are
// decoded once more, as a server that decodes twice reads it.
func isDot(piece string) bool {
	if readsAsDots(piece) {
		return true
	}
	if !strings.Contains(piece, "%") {
		return false
	}
	again, ok := shown(piece)
	if !ok || again == piece {
		return false
	}
	for _, part := range strings.Split(again, "/") {
		if readsAsDots(part) {
			return true
		}
	}
	return false
}

// hasADotPart is true when text holds a "." or ".." part between "/" or "\",
// plain, encoded or written with look-alikes, or an escape that does not
// spell UTF-8 text. "?v=1.2" holds none.
func hasADotPart(text string) bool {
	seen, ok := shown(text)
	if !ok {
		return true
	}
	for _, piece := range strings.Split(seen, "/") {
		if isDot(piece) {
			return true
		}
	}
	return false
}

// tailHasADotPart is true when a web address's query or fragment holds a "."
// or ".." piece, plain, encoded or written with look-alikes, or an escape that
// does not spell UTF-8 text. Pieces split at "/", "&", "=", ";", "#" and "?".
// So "?file=../b", "?dir=..", "?x=..&y=." and "?next=..%2F.." hold one, and
// "?v=1.2" and "?range=1..5" do not.
func tailHasADotPart(tail string) bool {
	seen, ok := shown(tail)
	if !ok {
		return true
	}
	for _, piece := range strings.FieldsFunc(seen, func(c rune) bool { return strings.ContainsRune("/&=;#?", c) }) {
		if isDot(piece) {
			return true
		}
	}
	return false
}

// oneForm returns a web address in its one form, as a rule and a call are
// read: the method word in upper case, the scheme in lower case and the port
// without leading zeros. For
// http, https, ws, wss, ftp and file also the host's ASCII letters in lower
// case, no port when it is the scheme's own, and the path, query and fragment
// as urlText writes them. Another scheme keeps its host, path and tail as
// written, as its reader may not decode them. Same as Python's _one_form.
func oneForm(start, host, path string, parts []string, tail string) string {
	method, scheme := methodAndScheme(start)
	user, name := "", host
	if at := strings.LastIndexByte(host, '@'); at >= 0 {
		user, name = host[:at+1], host[at+1:]
	}
	port := ""
	if strings.HasPrefix(name, "[") {
		end := strings.IndexByte(name, ']') + 1
		name, port = name[:end], name[end:]
	} else if colon := strings.IndexByte(name, ':'); colon >= 0 {
		name, port = name[:colon], name[colon:]
	}
	if len(port) > 1 && !strings.Contains(port, "*") {
		port = ":" + strings.TrimLeft(port[1:], "0")
	}
	if fetched[scheme] {
		name = strings.Map(func(c rune) rune {
			if 'A' <= c && c <= 'Z' {
				return c + 'a' - 'A'
			}
			return c
		}, name)
		if own, known := ownPorts[scheme]; known && len(port) > 1 && !strings.Contains(port, "*") {
			if number, err := strconv.Atoi(port[1:]); err == nil && number == own {
				port = ""
			}
		}
		written := make([]string, len(parts))
		for i, part := range parts {
			written[i] = urlText(part, false)
		}
		parts = written
		if strings.HasPrefix(tail, "?") {
			query, fragment, mark := strings.Cut(tail[1:], "#")
			tail = "?" + urlText(query, true)
			if mark {
				tail += "#" + urlText(fragment, true)
			}
		} else if tail != "" {
			tail = "#" + urlText(tail[1:], true)
		}
	}
	if method != "" {
		// The method word is ASCII (see method), so upper case keeps its length.
		method = strings.ToUpper(method) + " "
	}
	return joinURL(method+scheme+"://", user+name+port, path, parts, tail)
}

// joinURL returns the normalised form of a web address: its start, its host,
// its path segments, then the tail as it was written, after the "/" of a path
// that is "/" alone.
func joinURL(start, host, path string, parts []string, tail string) string {
	var joined strings.Builder
	joined.WriteString(start + host)
	for _, part := range parts {
		joined.WriteString("/")
		joined.WriteString(part)
	}
	if tail != "" && path == "/" {
		joined.WriteString("/")
	}
	joined.WriteString(tail)
	return joined.String()
}

// view returns how a normalised resource or pattern is matched: its segments,
// and the query or fragment that is matched apart from them. Only a web
// address has one, from its first "?" or "#", and a pattern matched against
// one is cut there too, also one written as a name. In a web address the host
// is a segment, also when empty, and a "/" at the end of the path leaves an
// empty last segment. A rule's "**" host is a "*" and a "**", so it takes a
// host first. Anything else splits at every "/".
func view(value string, url bool) ([]string, string) {
	if !url {
		return strings.Split(value, "/"), ""
	}
	if IsURL(value) {
		start, host, _, parts, tail := URLParts(value)
		hosts := []string{host}
		if host == "**" {
			hosts = []string{"*:*", "**"}
		}
		return append(append([]string{start[:len(start)-2]}, hosts...), parts...), tail
	}
	head, tail := splitTail(value)
	var segments []string
	for _, segment := range strings.Split(head, "/") {
		if segment != "" {
			segments = append(segments, segment)
		}
	}
	return segments, tail
}

// nameBreak splits a name at every "/", "?" and "#", plain or encoded.
var nameBreak = regexp.MustCompile(`(?i)[/?#]|%3f|%23`)

// hidesAClimb is true when a name holds a "." or ".." segment that only shows
// once a server decodes it, such as "%2e%2e/", "..%2f", "..\" or the
// look-alikes "\uff0e\uff0e\uff0f". The name
// counts whole, split at every "/", "?" and "#", plain or encoded, so a hidden
// one is found wherever it sits.
func hidesAClimb(value string) bool {
	for _, seg := range nameBreak.Split(value, -1) {
		text, ok := shown(seg)
		if !ok {
			return true
		}
		if text == seg {
			continue
		}
		for _, piece := range strings.Split(text, "/") {
			if isDot(piece) {
				return true
			}
		}
	}
	return false
}

// nameOutOfForm reports whether a name that is not a web address is unusable:
// it starts like a web address, hides a "." or ".." part, has one written
// another way (see isDot) or after its first "?" or "#", holds a "scheme:/" and
// a "." or ".." part anywhere, or holds a "scheme:/" and then a host with a
// character a URL reader may end the host at.
func nameOutOfForm(value string) bool {
	if urlLike.MatchString(value) || hidesAClimb(value) || oddHostInName.MatchString(value) {
		return true
	}
	seen, _ := shown(value)
	for _, part := range strings.Split(seen, "/") {
		if isDot(part) && part != "." && part != ".." {
			return true
		}
	}
	if at := mark.FindStringIndex(value); at != nil && hasADotPart(value[at[0]:]) {
		return true
	}
	if !schemeInName.MatchString(value) {
		return false
	}
	for _, piece := range strings.FieldsFunc(value, func(c rune) bool { return strings.ContainsRune("/\\?#", c) }) {
		if isDot(piece) {
			return true
		}
	}
	return false
}

// NormalizeResource normalises a resource for matching, or returns false when
// it is unusable: empty, control characters, climbing above its root, text that
// starts like a web address but is not in its one form, a web address with a
// "." or ".." part, or a name that is unusable.
//
// A web address has one form: an optional method word and one space, then a
// scheme of two or more characters, "://" and a host, then an optional path,
// query and fragment. A method word is a letter, then letters, digits, "_" and
// "-", such as "GET" or "M-SEARCH"; a rule may write "*" or "**" there for any
// method. Its host is a name of ASCII letters and digits, ".", "-", "_", "~"
// and the letters and marks of other scripts that Unicode 15.0 has (see
// scripts/gen_host_letters.py), or an IPv6 address in brackets, then an
// optional ":" and port number. For the schemes a URL client fetches (http,
// https, ws, wss, ftp and file) that is all, and only "file:" may leave the
// host empty. Any other scheme may leave the host empty, as in
// "sqlite:///data/app.db", or put one plain user name before it, as in
// "ssh://git@github.com/org". A backslash anywhere, a space at its end, or
// "//", "%2f", "%5c", "%3f" or "%23" in its path, makes it unusable, and so
// does a "." or ".." part in its host name, user name or path or as any piece
// of its query or fragment, also when written "%2e", "%2f" or "%5c", a control
// character written as an escape, or "%252e", "%252f" or "%255c". For the
// schemes a URL client fetches, a host that ends in a number is read as an
// IPv4 address, so it is unusable unless it is four numbers from 0 to 255 with
// no leading zeros: "127.1" and "0x7f.0.0.1" are unusable. Its method word is
// read in upper case. A resource longer than 16384 characters is unusable.
// It keeps its query or fragment, from the first "?" or "#", as it was
// written, and the "/" at the end of its path. A single letter
// before ":/" is a drive, as in "C:/reports" or "C://reports", and stays a
// name. So is text with any other word before the space, such as
// "G.T https://h": it gets a name's checks.
//
// Any other name reads "?" and "#" as text. It is unusable when it has a "." or
// ".." part after its first "?" or "#" (plain or written "%3f" or "%23"), when
// it hides one anywhere behind percent-encoding or a backslash, or when it
// holds a "scheme:/" anywhere and a "." or ".." part anywhere. It is unusable
// too when a "scheme:/" in it is followed by a host that holds a "?", "#" or
// "@", a backslash, one of those or a "/" written "%3f", "%23", "%40", "%5c" or
// "%2f", or a look-alike slash or "@", before the next "/". A scheme there is
// two or more ASCII letters, digits, "+", "." and "-", starting with a letter.
//
// Everywhere, a part counts as "." or ".." when it is one up to its first ";",
// "?" or "#" (plain or written "%3b") once what some tools drop at both of its
// ends is gone: a tab, a space, "+", U+00A0, U+1680, U+2000 to U+200B, U+2028,
// U+2029, U+202F, U+205F, U+3000, U+FEFF and the control characters, as in
// "..;", ".. ", " .." or "..%20". It counts too when it is one once its
// escapes are decoded again, as in "..%2500". The look-alikes U+FF0E, U+2024
// and U+FE52 count as ".", U+2025 and U+FE30 as "..", U+FF1B and U+FF1F as ";"
// and "?", and U+FF0F, U+FF3C, U+2215, U+2044, U+29F8, U+2216, U+FE68, U+00A5
// and U+20A9 as "/", because some tools turn them into those characters.
func NormalizeResource(value string) (string, bool) {
	if value == "" || tooLong(value) || hasControlChars(value) {
		return "", false
	}
	if IsURL(value) {
		if urlProblem(value, false) != "" {
			return "", false
		}
		start, host, path, parts, tail := URLParts(value)
		for _, part := range append(authorityNames(host), parts...) {
			if hasADotPart(part) {
				return "", false
			}
		}
		if tailHasADotPart(tail) {
			return "", false
		}
		return oneForm(start, host, path, parts, tail), true
	}
	if nameOutOfForm(value) {
		return "", false
	}
	var parts []string
	for _, seg := range strings.Split(value, "/") {
		switch seg {
		case "", ".":
			continue
		case "..":
			if len(parts) == 0 {
				return "", false
			}
			parts = parts[:len(parts)-1]
			continue
		}
		parts = append(parts, seg)
	}
	if len(parts) == 0 {
		return "", false
	}
	return strings.Join(parts, "/"), true
}

// patternError is why a resource pattern does not load, in a few plain words.
type patternError string

func (e patternError) Error() string { return string(e) }

// urlFormSaid is how a web address is written, as the reason a rule does not
// load says.
const urlFormSaid = "a web address is written scheme://host/path or METHOD scheme://host/path"

const (
	aDotPart    = `it has a "." or ".." part; write the path it leads to instead`
	readsAsADot = `it has a part that reads as "." or "..", such as "..;", ".. " or "..%20"; no request ` +
		`with such a part is allowed, so leave it out`
	aDotName       = `its host or user name reads as "." or "..", so no call can match it`
	notAWholePart  = `it has a "**" inside a part; write "*" there, or "**" alone between "/"`
	starBeforeTail = `it has a "**" right before its query or fragment; write "*" there, or end the rule with ` +
		`"**", which covers any query`
	starInTail = `it has a "**" inside its query or fragment; "**" may only end it`
	notUTF8    = "its percent escapes do not spell UTF-8 text, so no call can match it"
)

// NormalizePattern normalises a rule's resource pattern, refusing "." and
// ".." segments, "**" inside a segment, more than 64 segments, and text that
// starts like a web address but is not in its one form (see NormalizeResource).
// In a web address the query or fragment is matched apart from the path, as
// in a resource, so a "**" may only end it. One that ends in "/**", as `vouch policy init` once
// wrote it, loads without that "/**", which allows less, and a warning says so
// once.
func NormalizePattern(value string) (string, error) {
	if value == "" {
		return "", errors.New("resource pattern must be a non-empty string")
	}
	if tooLong(value) {
		return "", patternError("it is longer than " + strconv.Itoa(maxLength) +
			" characters; write a shorter rule, with * or ** for the long parts")
	}
	if hasControlChars(value) {
		return "", patternError("it holds a control character")
	}
	if _, ok := decoded(value); !ok {
		return "", patternError(notUTF8)
	}
	var parts, segments, names []string
	var normalised, shown, tail string
	dropped := false
	if IsURL(value) {
		if problem := urlProblem(value, true); problem != "" {
			return "", patternError(urlFormSaid + ", but " + problem)
		}
		var start, host, path string
		start, host, path, parts, tail = URLParts(value)
		if strings.HasSuffix(tail, "/**") && !strings.Contains(tail[:len(tail)-3], "**") {
			tail, dropped = tail[:len(tail)-3], true
			if last := []rune(tail); aSpace.MatchString(string(last[len(last)-1])) {
				return "", patternError(urlFormSaid + ", but it ends with a space; take it out")
			}
		}
		normalised = joinURL(start, host, path, parts, tail)
		shown = oneForm(start, host, path, parts, tail)
		segments = append([]string{host}, parts...)
		names = authorityNames(host)
	} else if urlLike.MatchString(value) {
		return "", patternError(urlFormSaid + ", but " + startProblem(value))
	} else {
		if odd := oddHostInName.FindStringSubmatch(value); odd != nil {
			return "", patternError(`the host after "` + odd[1] + `" holds "` + odd[2] + `" before the next "/", so no call can match it`)
		}
		if hidesAClimb(value) {
			// As a call's name is read: once more decoded, no call can match.
			return "", patternError(readsAsADot)
		}
		for _, s := range strings.Split(value, "/") {
			if s != "" {
				segments = append(segments, s)
			}
		}
		normalised = strings.Join(segments, "/")
		shown = normalised
	}
	if normalised == "" {
		return "", patternError("it has nothing but slashes")
	}
	// Counted at every "/", a query's too, as it always was.
	if len(strings.FieldsFunc(normalised, func(c rune) bool { return c == '/' })) > maxPatternSegments {
		return "", errTooManySegments
	}
	for _, name := range names {
		if isDot(name) {
			return "", patternError(aDotName)
		}
	}
	for _, s := range segments {
		if s == "." || s == ".." {
			return "", patternError(aDotPart)
		}
		if isDot(s) {
			return "", patternError(readsAsADot)
		}
		if strings.Contains(s, "**") && s != "**" {
			return "", patternError(notAWholePart)
		}
	}
	// A web address's path, read once its escapes are decoded, as a call's
	// is: no call with such a part is allowed.
	for _, part := range parts {
		if hasADotPart(part) {
			return "", patternError(readsAsADot)
		}
	}
	if tailHasADotPart(tail) {
		return "", patternError(aDotPart)
	}
	before := normalised[:len(normalised)-len(tail)]
	before = before[strings.LastIndexByte(before, '/')+1:]
	if tail != "" && before == "**" && (tail[1:] == "*" || tail[1:] == "**") {
		return "", patternError(`"**" already covers any query and fragment, so drop "` + tail + `"`)
	}
	if tail != "" && strings.Contains(before, "**") {
		return "", patternError(starBeforeTail)
	}
	// A "**" may end a query or fragment, where it stands for the rest.
	body := tail
	if strings.HasSuffix(tail, "**") && !strings.HasSuffix(tail, "***") {
		body = tail[:len(tail)-2]
	}
	if strings.Contains(body, "**") {
		return "", patternError(starInTail)
	}
	if dropped {
		if _, seen := warned.LoadOrStore(value, true); !seen {
			log.Printf("Vouch Protocol rules: %q ends in /** after a ? or #. A query has nothing under it, "+
				"so this rule now allows only %q. Write it that way to stop this warning.", value, shown)
		}
	}
	return shown, nil
}

// queryPieces splits a web address's query or fragment, from its "?" or "#",
// into pieces and the marks between them: at "/", "\", "&", ";", "#" and their
// percent-encoded forms, and empty pieces stay. No query is one empty piece.
func queryPieces(tail string) []string {
	if tail == "" {
		return []string{""}
	}
	pieces := []string{}
	from := 1
	for at := 1; at < len(tail); {
		width := 0
		switch {
		case strings.IndexByte(`/\&;#`, tail[at]) >= 0:
			width = 1
		case tail[at] == '%' && at+3 <= len(tail):
			switch strings.ToLower(tail[at : at+3]) {
			case "%2f", "%5c", "%26", "%3b", "%23":
				width = 3
			}
		}
		if width == 0 {
			at++
			continue
		}
		pieces = append(pieces, tail[from:at], tail[at:at+width])
		at += width
		from = at
	}
	pieces = append(pieces, tail[from:])
	pieces[0] = tail[:1] + pieces[0]
	return pieces
}

// queryFits reports whether a rule's query or fragment covers a web address's.
// A "*" stops where queryPieces splits, an empty piece matches only an empty
// piece, and a "**" that ends the rule's stands for the rest of it, empty or
// not.
func queryFits(pattern, tail string) bool {
	rest := strings.HasSuffix(pattern, "**")
	if rest {
		pattern = pattern[:len(pattern)-2]
	}
	mine, theirs := queryPieces(pattern), queryPieces(tail)
	if rest {
		mine[len(mine)-1] += "*"
		if len(theirs) > len(mine) {
			theirs = theirs[:len(mine)]
		}
	}
	if len(mine) != len(theirs) {
		return false
	}
	for at, piece := range mine {
		var ok bool
		switch {
		case at%2 == 1:
			ok = piece == theirs[at]
		case rest && at == len(mine)-1:
			ok = pieceMatches(piece, theirs[at])
		default:
			ok = (piece == "") == (theirs[at] == "") && pieceMatches(piece, theirs[at])
		}
		if !ok {
			return false
		}
	}
	return true
}

// queryKeys returns the keys of a web address's query, from its "?" to its
// "#": the text before the first "=" of each piece between "&" and ";".
func queryKeys(tail string) []string {
	if !strings.HasPrefix(tail, "?") {
		return nil
	}
	query, _, _ := strings.Cut(tail[1:], "#")
	var keys []string
	from := 0
	for at := 0; at <= len(query); at++ {
		if at == len(query) || query[at] == '&' || query[at] == ';' {
			key, _, _ := strings.Cut(query[from:at], "=")
			keys = append(keys, key)
			from = at + 1
		}
	}
	return keys
}

// keysFit reports whether each key a rule's query names (one with no "*")
// comes as many times in the address's query as in the rule's, keys compared
// in the one form. A server that reads one value per key may read the other
// one, so "?user=alice&**" does not cover "?user=alice&user=bob".
func keysFit(pattern, tail string) bool {
	named := map[string]int{}
	for _, key := range queryKeys(pattern) {
		if key != "" && !strings.Contains(key, "*") {
			named[key]++
		}
	}
	if len(named) == 0 {
		return true
	}
	theirs := map[string]int{}
	for _, key := range queryKeys(tail) {
		theirs[key]++
	}
	for key, count := range named {
		if theirs[key] != count {
			return false
		}
	}
	return true
}

// hostFits reports whether a pattern's host covers a web address's host. A
// "*" never stands for an empty host and never reaches across an "@", and the
// user name before an "@" is compared exactly. The name and the port are
// matched apart (see nameAndPortFit).
func hostFits(pattern, host string) bool {
	if host == "" || strings.Contains(pattern, "@") || strings.Contains(host, "@") {
		if pattern == host {
			return true
		}
		mine, name, at := strings.Cut(pattern, "@")
		theirs, other, there := strings.Cut(host, "@")
		return at && there && other != "" && mine == theirs && nameAndPortFit(name, other)
	}
	return nameAndPortFit(pattern, host)
}

// hostAndPort splits a host into its name and port; hasPort is false when
// there is no port.
func hostAndPort(host string) (name, port string, hasPort bool) {
	if strings.HasPrefix(host, "[") {
		end := strings.IndexByte(host, ']') + 1
		if end < len(host) {
			return host[:end], host[end+1:], true
		}
		return host[:end], "", false
	}
	return strings.Cut(host, ":")
}

// nameAndPortFit reports whether a pattern's host name and port cover a web
// address's. A name of "*" alone covers any one host name, dots and all.
// Otherwise the names are compared label by label, between the dots, and a
// "*" in a label stands for one or more characters of that label. A port of
// "*" covers any port and no port; no port covers only no port; any other
// port is compared the same way as a label.
func nameAndPortFit(pattern, host string) bool {
	name, port, hasPort := hostAndPort(pattern)
	theirName, theirPort, theyHavePort := hostAndPort(host)
	if !hasPort && theyHavePort {
		return false
	}
	if hasPort && port != "*" && (!theyHavePort || !labelFits(port, theirPort)) {
		return false
	}
	if name == "*" {
		return theirName != ""
	}
	if strings.HasPrefix(name, "[") || strings.HasPrefix(theirName, "[") {
		// An IPv6 address is one whole, never labels.
		return name == theirName
	}
	mine, theirs := strings.Split(name, "."), strings.Split(theirName, ".")
	if len(mine) != len(theirs) {
		return false
	}
	for at, label := range mine {
		if !labelFits(label, theirs[at]) {
			return false
		}
	}
	return true
}

// labelFits reports whether one label of a pattern's host covers one label of
// a host, where each "*" stands for one or more characters.
func labelFits(pattern, text string) bool {
	pieces := strings.Split(pattern, "*")
	if len(pieces) == 1 {
		return text == pattern
	}
	start, middle, end := pieces[0], pieces[1:len(pieces)-1], pieces[len(pieces)-1]
	if !strings.HasPrefix(text, start) || !strings.HasSuffix(text, end) {
		return false
	}
	at, stop := len(start), len(text)-len(end)
	for _, piece := range middle {
		if at+1 > stop {
			return false
		}
		found := strings.Index(text[at+1:stop], piece)
		if found < 0 {
			return false
		}
		at += 1 + found + len(piece)
	}
	return at < stop
}

func pieceMatches(pattern, text string) bool {
	pieces := strings.Split(pattern, "*")
	if len(pieces) == 1 {
		return text == pattern
	}
	start, middle, end := pieces[0], pieces[1:len(pieces)-1], pieces[len(pieces)-1]
	if len(start)+len(end) > len(text) || !strings.HasPrefix(text, start) || !strings.HasSuffix(text, end) {
		return false
	}
	text = text[len(start) : len(text)-len(end)]
	for _, piece := range middle {
		at := strings.Index(text, piece)
		if at < 0 {
			return false
		}
		text = text[at+len(piece):]
	}
	return true
}

// fits reports whether one pattern segment matches one resource segment, the
// one at place. In a web address the host is segment 1 (see hostFits), and the
// empty segment after a "/" at the end of the path matches only an empty one:
// a "*" alone never stands for it.
func fits(pattern, segment string, url bool, place int) bool {
	switch {
	case url && place == 1:
		return hostFits(pattern, segment)
	case url && segment == "":
		return pattern == ""
	case url && place > 1 && strings.ContainsAny(segment, ";%"):
		// A "*" in a path part stops at ";" and its escape, as in a query.
		mine, theirs := splitKeeping(inAPart, pattern), splitKeeping(inAPart, segment)
		if len(mine) != len(theirs) {
			return false
		}
		for at, piece := range mine {
			if at%2 == 1 && piece != theirs[at] || at%2 == 0 && !pieceMatches(piece, theirs[at]) {
				return false
			}
		}
		return true
	}
	return pieceMatches(pattern, segment)
}

// splitKeeping splits text where the expression matches and keeps each match
// between the pieces: piece, match, piece, ..., piece.
func splitKeeping(expression *regexp.Regexp, text string) []string {
	var out []string
	from := 0
	for _, found := range expression.FindAllStringIndex(text, -1) {
		out = append(out, text[from:found[0]], text[found[0]:found[1]])
		from = found[1]
	}
	return append(out, text[from:])
}

// matchSegments reports whether the segments of a resource match those of a
// pattern. A "**" takes as few segments as it can. When what follows it does
// not fit, only the last "**" takes one more: an earlier one would gain nothing.
// url says the resource is a web address.
func matchSegments(pattern, resource []string, url bool, fits func(pattern, segment string, url bool, place int) bool) bool {
	at, place := 0, 0
	last, took := -1, -1 // the last "**", and where what follows it was tried
	for place < len(resource) {
		switch {
		case at < len(pattern) && pattern[at] == "**":
			last, took = at, place
			at++
		case at < len(pattern) && fits(pattern[at], resource[place], url, place):
			at++
			place++
		case last >= 0:
			took++
			at, place = last+1, took
		default:
			return false
		}
	}
	for _, segment := range pattern[at:] {
		if segment != "**" {
			return false
		}
	}
	return true
}

// ResourceMatches reports whether a normalised resource matches a pattern. A
// pattern written as a web address matches only web addresses. In a web
// address the path and the query or fragment are matched apart: a pattern
// with a query or fragment matches it by queryFits, and one without allows any
// when its last segment is "*" or "**", and none otherwise.
func ResourceMatches(pattern, resource string) bool {
	url := IsURL(resource)
	if !url && IsURL(pattern) {
		return false
	}
	segments, tail := view(pattern, url)
	theirs, theirTail := view(resource, url)
	if !matchSegments(segments, theirs, url, fits) {
		return false
	}
	if tail == "?**" && !strings.HasPrefix(theirTail, "?") {
		return true
	}
	if tail != "" {
		return queryFits(tail, theirTail) && keysFit(tail, theirTail)
	}
	return theirTail == "" || endsInAny(segments)
}

// endsInAny reports whether the last segment is "*" or "**".
func endsInAny(segments []string) bool {
	return len(segments) > 0 && (segments[len(segments)-1] == "*" || segments[len(segments)-1] == "**")
}

// What a plain resource holds nowhere (see plainProblem): a character that is
// not printable ASCII; the signs, and the pairs some tools read in their own
// way; what a shell reads in its own way (a variable, as in $HOME, $1 or $@,
// and "&"), which a web address's query may hold; a part, after a "/", ":",
// "?" or "#", that starts with a space or a ":"; a part that ends in a dot or a
// space.
var (
	notASCII   = regexp.MustCompile(`[^\x20-\x7e]`)
	oddInPlain = regexp.MustCompile("[%\\\\;<>|^\"'`\\[\\]{}]|:\\$|~[0-9]|[$+@!:]\\(")
	shellSign  = regexp.MustCompile(`\$[A-Za-z0-9_@*#?!$-]|&`)
	partStart  = regexp.MustCompile(`(?:^|[/:?#])[ :]`)
	endsInDot  = regexp.MustCompile(`[. ](?:[/:?#]|$)`)
)

// endsInDollar is a part that ends in a "$", as Windows names a drive shared
// on the network, as in "//localhost/c$/x".
var endsInDollar = regexp.MustCompile(`\$(?:[/:?#]|$)`)

// optionColon is, in a name that is not a web address, an option word and a
// ":", as in "/out:x" or "-Path:x", which a tool reads as the name after the
// ":".
var optionColon = regexp.MustCompile(`(?:^|[ =@])[-/]+[A-Za-z0-9][A-Za-z0-9_.-]*:`)

// fileSchemes are schemes that read a file on this computer whatever host they
// name, as PHP reads "phar://x/y" and "zip://x#y", and fsspec reads
// "local://x/y" as the file "x/y".
var fileSchemes = map[string]bool{
	"expect": true, "glob": true, "local": true, "netdoc": true, "ogg": true, "phar": true, "php": true,
	"rar": true, "zip": true,
}

// In a name that is not a web address: a "~" that a shell or a file tool reads
// as a home folder, as in "~/x", a wildcard, a "#" inside a part, and a web
// scheme with no letter, digit or "_" before it, as some read "https:host" and
// "--url=https:host" as an address.
var (
	nameHome     = regexp.MustCompile(`(?:^|[/: =])~`)
	nameWildcard = regexp.MustCompile(`[*?]`)
	nameHash     = regexp.MustCompile(`[^/]#`)
	nameScheme   = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_])(?:https?|wss?|ftp|file):`)
	// nameLocal is "local:" with no letter, digit or "_" before it, as fsspec
	// reads "local:x/y" as the file "x/y".
	nameLocal = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_])local:`)
)

// twoColons is why a name whose first part, or an address whose host, has two
// or more ":" is not plain: a tool may read it as an IPv6 address, written
// without its brackets.
const twoColons = `its first part or host holds two or more ":", as an IPv6 address does, and no call ` +
	"to one is allowed where an except holds"

// plainProblem is why a resource is not written plain, as an except needs a
// call to be, in a few words that start with "it" or "its", or "" when it is
// plain. A server or the tool behind it may read one name in several ways (an
// escape, a stream name, a short name, a trailing dot, a wildcard, a quoted
// name, a shell variable); a plain name it reads in one. A plain name is
// printable ASCII with:
//
//   - no "%", backslash, ";", quote, backtick, "<", ">", "|", "^", "[", "]",
//     "{" or "}", so no IPv6 address either;
//   - no ":$", no "~" right before a digit, and no "(" right after "$", "+",
//     "@", "!" or ":";
//   - outside the query of a web address, no "&" and no "$" right before a
//     letter, a digit or one of _ @ * # ? ! $ -;
//   - no part, after a "/", ":", "?" or "#", that starts with a space or a ":",
//     and none that ends in a dot or a space;
//   - outside a web address, no "~" at the start or right after "/", ":", a
//     space or "=", as in "~/x", no "*", no "?", a "#" only at the start of a
//     part, as in "slack/#general", no "://", as in "--url=https://host" or
//     "jdbc:mysql://host", no web scheme after anything but a letter, a digit
//     or "_", as in "https:host/path", no "local:" there either, no first
//     part with two or more ":", as an IPv6 address has, and no option word
//     with a ":", as in "/out:x", "-Path:x" or "-out_file:x";
//   - no part that ends in a "$", as in "//localhost/c$/x", which Windows reads
//     as the drive "c:";
//   - in a web address, no "*" in its path, no "+" or "." in its scheme, as in
//     "git+https" or "compress.zlib", no scheme that reads a file whatever its
//     host (php, phar, zip, glob, rar, ogg, expect, netdoc, local), no host
//     with two or more ":", no "~" in the host of a "file:" address, no host
//     with an empty label, as in "a..example", and none that is a number
//     written another way than an IPv4 address is, as in "ssh://127.1".
//
// With pattern the text is an except, which may also hold "*". The checks run
// in this order in every language, so each names the same cause. Same as
// Python's _plain_problem.
func plainProblem(resource string, pattern bool) string {
	text := resource
	if pattern {
		text = strings.ReplaceAll(resource, "*", "x")
	}
	url := IsURL(resource)
	head := text
	if url {
		head, _ = splitTail(text)
	}
	if notASCII.MatchString(text) {
		return "it holds a character that is not printable ASCII"
	}
	if odd := oddInPlain.FindString(text); odd != "" {
		if odd == "[" || odd == "]" {
			return `it holds "` + odd + `", as an IPv6 address does, and no call to one is allowed where an except holds`
		}
		return `it holds "` + odd + `"`
	}
	if shell := shellSign.FindString(head); shell != "" {
		does := "is a variable to"
		if shell == "&" {
			does = "ends a command in"
		}
		return `it holds "` + shell + `", which ` + does + " a shell"
	}
	if partStart.MatchString(text) {
		return `it has a part that starts with a space or a ":"`
	}
	if endsInDot.MatchString(text) {
		return "it has a part that ends in a dot or a space"
	}
	if endsInDollar.MatchString(head) {
		return `it has a part that ends in "$", as in c$, which Windows reads as a whole drive`
	}
	if !url {
		if nameHome.MatchString(text) {
			return `it holds a "~", which a shell reads as a home folder`
		}
		if wildcard := nameWildcard.FindString(text); wildcard != "" {
			return `it holds "` + wildcard + `"`
		}
		if nameHash.MatchString(text) {
			return `it holds a "#" inside a part`
		}
		if strings.Contains(text, "://") {
			return `it holds "://" after its start, so a tool may read an address there`
		}
		if nameScheme.MatchString(text) {
			return `it holds a web scheme without its "//"; write a web address in full, as in https://host/path`
		}
		if nameLocal.MatchString(text) {
			return `it holds "local:", which a file tool reads as a file on this computer`
		}
		if first, _, _ := strings.Cut(text, "/"); strings.Count(first, ":") > 1 {
			return twoColons
		}
		if optionColon.MatchString(text) {
			return `it starts with an option word and a ":", as in /out:x or -Path:x, which a tool reads as the name after the ":"`
		}
		return ""
	}
	if strings.Contains(head, "*") {
		return `it holds a "*" in its path`
	}
	start, authority, _, _, _ := URLParts(resource)
	_, scheme := methodAndScheme(start)
	if strings.Contains(scheme, "+") {
		return `its scheme holds a "+", as in git+https, which a tool reads as another scheme`
	}
	if strings.Contains(scheme, ".") {
		return `its scheme holds a ".", as in compress.zlib, which a tool reads as a file on this computer`
	}
	if fileSchemes[scheme] {
		return "its scheme " + scheme + " reads a file on this computer, whatever host it names"
	}
	host := authority[strings.LastIndexByte(authority, '@')+1:]
	if strings.Count(host, ":") > 1 {
		return twoColons
	}
	if scheme == "file" && strings.Contains(host, "~") {
		return `its host holds a "~", which a tool may read as a home folder`
	}
	name, _, _ := hostAndPort(host)
	if strings.HasPrefix(name, ".") || strings.Contains(name, "..") {
		return "its host has an empty part, as in a..example"
	}
	return numberHostProblem(name, pattern)
}

// asciiLower is text with its ASCII letters in lower case and nothing else
// changed.
func asciiLower(text string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + ('a' - 'A')
		}
		return r
	}, text)
}

// fenceParts is a normalised resource (or, with pattern, an except) as a fence
// compares them: its parts, with ASCII letters in lower case. A web address is
// "method scheme://", its host and its path parts, with nothing that leaves
// the server or the path the same: no user name, query, fragment or "/" at the
// end, and no host for file. A call with no port gets its scheme's own.
func fenceParts(normalised string, pattern bool) []string {
	folded := asciiLower(normalised)
	if !IsURL(folded) {
		return strings.Split(folded, "/")
	}
	start, host, _, parts, _ := URLParts(folded)
	method, scheme := methodAndScheme(start)
	host = host[strings.LastIndexByte(host, '@')+1:]
	if scheme == "file" {
		host = ""
	}
	if _, _, hasPort := hostAndPort(host); host != "" && !pattern && !hasPort {
		if own, known := ownPorts[scheme]; known {
			host += ":" + strconv.Itoa(own)
		}
	}
	out := []string{method + " " + scheme + "://"}
	if host == "**" {
		out = append(out, "*", "**")
	} else {
		out = append(out, host)
	}
	if len(parts) > 0 && parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	return append(out, parts...)
}

// fileHost is the host of a "file:" address, in lower case and without its
// port, or "" for anything else.
func fileHost(normalised string) string {
	folded := asciiLower(normalised)
	if !IsURL(folded) {
		return ""
	}
	start, host, _, _, _ := URLParts(folded)
	if _, scheme := methodAndScheme(start); scheme != "file" {
		return ""
	}
	name, _, _ := hostAndPort(host[strings.LastIndexByte(host, '@')+1:])
	return name
}

// noScheme is the start of an address that names no scheme (see readings).
const noScheme = " ://"

// anAddress is the same, for a reading that is surely an address, as it came
// after a "//" or a user name: a fence whose host is "*" covers any host there.
const anAddress = " ?://"

// webFolder is a host as Windows names a web folder in a network path:
// "host@SSL", "host@8080" or "host@SSL@8443", which it reaches over HTTP or
// HTTPS.
var webFolder = regexp.MustCompile(`@(?:ssl|[0-9]+)(?:[@:]|$)`)

// webRoot is the part of a network path that is a web folder's root, as in
// "//host/DavWWWRoot/x", which is "x" on that host.
const webRoot = "davwwwroot"

// maxForms is the most forms a word may give (see namedBy).
const maxForms = 64

// driveStart is a name that starts with a drive, as in "c:reports" or
// "c:/reports".
var driveStart = regexp.MustCompile(`^[a-z]:`)

// numberLike is what a port reader may take for a number, as Python's int()
// takes "+8080" and "80_80".
var numberLike = regexp.MustCompile(`^[+-]?[0-9][0-9_]*$`)

// shortOptions is a group of short options, as in "-xvf". The value of the
// last one may follow it in the same word, as in "-xf/etc/x" or "-xfreports".
var shortOptions = regexp.MustCompile(`^-[a-z0-9]+`)

// Why a name is not plain when it cannot be read as an address with no scheme
// (see noSchemeProblem).
const (
	signedPort  = `it has a port written with a sign or a "_", which some tools read as a number`
	portRange   = "its port is not a number from 1 to 65535"
	zeroInFront = "its host is an IP address with a 0 in front of a number, which some tools read as " +
		"octal and others as decimal; write it as four numbers from 0 to 255 with no 0 in front"
)

// decimalIPv4 is the IPv4 address a reader that takes every number as
// decimal, with any zeros in front, takes a host's labels for, or "". Older
// readers do this, so "0127.0.0.1" is "127.0.0.1" to them and "87.0.0.1" to a
// URL reader (see ipv4). Same as Python's _decimal_ipv4.
func decimalIPv4(labels []string) string {
	if len(labels) > 1 && labels[len(labels)-1] == "" {
		labels = labels[:len(labels)-1]
	}
	if len(labels) == 0 {
		return ""
	}
	plain := make([]string, len(labels))
	for i, label := range labels {
		if label == "" || strings.Trim(label, "0123456789") != "" {
			return ""
		}
		plain[i] = strings.TrimLeft(label, "0")
		if plain[i] == "" {
			plain[i] = "0"
		}
	}
	return ipv4(plain)
}

// hostAndAfter is the host and what follows its ":" in the first part of a
// name read as an address with no scheme.
func hostAndAfter(first string) (host, after string) {
	word := first[strings.LastIndexByte(first, ' ')+1:]
	host, after, _ = strings.Cut(word[strings.LastIndexByte(word, '@')+1:], ":")
	return host, after
}

// noSchemeProblem is why the first part of a name (or an except) cannot be
// read as an address with no scheme (see noSchemeAddress), or "": its port is
// written with a sign or a "_", as in "+8080" or "80_80", which some readers
// take as 8080, or is not one from 1 to 65535, or its host is a number that a
// URL reader and a decimal reader take for two addresses (see decimalIPv4).
// Same as Python's _no_scheme_problem.
func noSchemeProblem(first string) string {
	host, after := hostAndAfter(first)
	digitsOnly := after != "" && strings.Trim(after, "0123456789") == ""
	if numberLike.MatchString(after) && !digitsOnly {
		return signedPort
	}
	if digitsOnly {
		digits := strings.TrimLeft(after, "0")
		if digits == "" || len(digits) > 5 {
			return portRange
		}
		if port, _ := strconv.Atoi(digits); port > 65535 {
			return portRange
		}
	}
	labels := strings.Split(host, ".")
	if decimal := decimalIPv4(labels); decimal != "" && decimal != ipv4(labels) {
		return zeroInFront
	}
	return ""
}

// noSchemeAddress is the first part of a name (or an except) read as an
// address with no scheme, as curl reads "api.example:8443/x" and git reads
// "git@h.example:org/x": its host, an IPv4 address in its one form, with its
// port as a URL reader takes it ("08443" is 8443), or else what follows the
// ":". nil when noSchemeProblem names a problem.
func noSchemeAddress(first string) []string {
	if noSchemeProblem(first) != "" {
		return nil
	}
	host, after := hostAndAfter(first)
	if number := ipv4(strings.Split(host, ".")); number != "" {
		host = number
	}
	if after == "" {
		return []string{host}
	}
	if strings.Trim(after, "0123456789") != "" {
		return []string{host, after}
	}
	return []string{host + ":" + strings.TrimLeft(after, "0")}
}

// isLocal reports whether a host name (with no port, in lower case) is this
// computer: empty, "localhost", "localhost.localdomain", a name that ends in
// ".localhost", or a number a URL reader takes for "0.0.0.0" or an address
// from "127.0.0.0" to "127.255.255.255". Same as Python's _is_local.
func isLocal(name string) bool {
	if name == "" || name == "localhost" || name == "localhost.localdomain" || strings.HasSuffix(name, ".localhost") {
		return true
	}
	address := ipv4(strings.Split(name, "."))
	return address == "0.0.0.0" || strings.HasPrefix(address, "127.")
}

// localPaths is an address on this computer (see isLocal) read as the name of
// its path and as a "file:" address, with and without a first part that
// starts with "~", as ssh reads "localhost/~/x" as "x" in the home folder.
// Same as Python's _local_paths.
func localPaths(path []string) [][]string {
	paths := [][]string{path}
	if len(path) > 0 && strings.HasPrefix(path[0], "~") {
		paths = append(paths, path[1:])
	}
	out := withDrives(paths)
	for _, one := range paths {
		out = append(out, append([]string{" file://", ""}, one...))
	}
	return out
}

// hostLike reports whether the first part of an except that is a name looks
// like a host: two or more labels between dots, none empty, as in
// "admin.corp.example" or "169.254.169.254", "localhost", or a number a URL
// reader takes for an IPv4 address, as in "2852039166".
func hostLike(first string) bool {
	word := first[strings.LastIndexByte(first, ' ')+1:]
	host, _, _ := strings.Cut(word[strings.LastIndexByte(word, '@')+1:], ":")
	labels := strings.Split(host, ".")
	if host == "localhost" || (host != "" && ipv4(labels) != "") {
		return true
	}
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if label == "" {
			return false
		}
	}
	return true
}

// withDrives is names, and each one that starts with a drive also without it
// and with the drive as a part of its own: "c:reports/x" is also "reports/x"
// and "c:/reports/x", as Windows reads it on the drive's current folder.
func withDrives(names [][]string) [][]string {
	out := append([][]string{}, names...)
	for _, name := range names {
		if len(name) == 0 || !driveStart.MatchString(name[0]) {
			continue
		}
		rest := name[0][2:]
		if rest == "" {
			out = append(out, name[1:])
			continue
		}
		out = append(out, append([]string{rest}, name[1:]...))
		out = append(out, append([]string{name[0][:2], rest}, name[1:]...))
	}
	return out
}

// namedBy is a word without what some tools read before the name it gives: an
// option up to its last "=", as in "--file=x" or "if=x", and a leading "@" or
// "-", as in "@x" (the file at x). A group of short options is also read from
// each place inside it, without any "@" there, as "-T/etc/x" names "/etc/x",
// "-xf/etc/x" names "/etc/x" and "-d@x" names "x". Each form is read the same
// way again, as in "x=-x169.254.169.254". Each one differs from word. With
// them, why the word is not plain, or "": a group of short options is longer
// than 64 signs or there are more than 64 forms, as no call written plain has
// that many. Same as Python's _named_by.
func namedBy(word string) (out []string, problem string) {
	out = []string{}
	seen := map[string]bool{word: true}
	todo := []string{word}
	for len(todo) > 0 {
		taken := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		value := taken[strings.LastIndexByte(taken, '=')+1:]
		forms := []string{strings.TrimLeft(value, "@-")}
		options := strings.TrimLeft(value, "@")
		group := shortOptions.FindString(options)
		if len(group) > maxForms {
			return nil, tooManyOptions
		}
		if group != "" {
			for at := 2; at <= len(group); at++ {
				forms = append(forms, strings.TrimLeft(options[at:], "@"))
			}
		}
		for _, form := range forms {
			if seen[form] {
				continue
			}
			if len(out) == maxForms {
				return nil, tooManyForms
			}
			seen[form] = true
			out = append(out, form)
			todo = append(todo, form)
		}
	}
	return out, ""
}

// Why a name is not plain when a word in it gives too many names, or when it
// names a Windows web folder.
const (
	tooManyOptions = "it has a group of more than 64 short options"
	tooManyForms   = "it can be read as more than 64 names"
	aWebFolder     = "it names a Windows web folder, as in host@SSL or host@8080, which Windows reaches over " +
		"the web"
)

// withoutWebRoot is an address with no scheme, and the same without a first
// part that is a web folder's root, as Windows reads "//host/DavWWWRoot/x" as
// "x" on that host.
func withoutWebRoot(reading []string) [][]string {
	if len(reading) > 2 && reading[2] == webRoot {
		return [][]string{reading, append(append([]string{}, reading[:2]...), reading[3:]...)}
	}
	return [][]string{reading}
}

// readings is a call (from fenceParts), and what else a tool may read it as,
// with ""; or no readings and why the call is not plain, as a tool may read it
// as an address no rule can name. A
// name may be a path on this computer, as "/etc/x" is "file:///etc/x", a name
// after a method word, an option sign or a drive, as in "GET reports",
// "--file=reports", "@reports", "-freports" or "c:reports" (see namedBy and
// withDrives), or an address without its scheme (see noSchemeAddress), also
// after an option sign, as in "--url=169.254.169.254" and
// "--url=//api.example/x". A "file:" address may be the name of its path, with
// or without its host and its drive: "file://reports/x" is "reports/x" to some.
// One with a host other than localhost is also an address with no scheme, as
// Windows reads "file://host/share/x" as the network path \\host\share\x. A
// web address on another scheme, and an address with no scheme, whose host is
// this computer (see isLocal) is also the name of its path (see localPaths), as
// PHP reads "compress.zlib:///etc/x" as the file "/etc/x" and scp reads
// "u@localhost:/etc/x" as "/etc/x". A web address whose path starts with a "~" part is also read
// without it, as ssh and scp read "host/~/x" as "x" in the home folder. An
// address with no scheme is also read without a web folder's root (see
// withoutWebRoot), and one whose host names a web folder, as in "host@SSL/x"
// or "host@8080/x", is not plain. An empty reading is the root, which everything
// is under.
func readings(call []string, host string) ([][]string, string) {
	if strings.HasSuffix(call[0], "://") {
		out := [][]string{call}
		if len(call) > 2 && strings.HasPrefix(call[2], "~") {
			out = append(out, append(append([]string{}, call[:2]...), call[3:]...))
		}
		path := call[2:]
		if !strings.HasSuffix(call[0], " file://") {
			if name, _, _ := hostAndPort(call[1]); isLocal(name) {
				out = append(out, localPaths(path)...)
			}
			return out, ""
		}
		names := [][]string{path}
		if host != "" {
			names = append(names, append([]string{host}, path...))
		}
		out = append(out, withDrives(names)...)
		if host != "" && host != "localhost" {
			name := host
			if number := ipv4(strings.Split(host, ".")); number != "" {
				name = number
			}
			out = append(out, withoutWebRoot(append([]string{anAddress, name}, path...))...)
		}
		return out, ""
	}
	names := [][]string{call}
	word := call[0][strings.LastIndexByte(call[0], ' ')+1:]
	if word != call[0] {
		names = append(names, append([]string{word}, call[1:]...))
	}
	forms, problem := namedBy(word)
	if problem != "" {
		return nil, problem
	}
	// What follows an option sign and an empty value, as in --url=//host/x, is
	// surely an address.
	bare := strings.TrimLeft(word[strings.LastIndexByte(word, '=')+1:], "@-") == ""
	type start struct {
		parts []string
		sure  bool
	}
	starts := []start{{call, false}}
	for _, named := range forms {
		name := call[1:]
		if named != "" {
			name = append([]string{named}, call[1:]...)
		}
		names = append(names, name)
		if len(name) > 0 {
			starts = append(starts, start{name, bare && named == ""})
		}
	}
	var addresses [][]string
	for _, one := range starts {
		first := one.parts[0][strings.LastIndexByte(one.parts[0], ' ')+1:]
		why := noSchemeProblem(first)
		if why == "" && webFolder.MatchString(first) {
			why = aWebFolder
		}
		if why != "" {
			return nil, why
		}
		address := noSchemeAddress(first)
		mark := noScheme
		if one.sure || strings.LastIndexByte(first, '@') > 0 {
			mark = anAddress
		}
		reading := append(append([]string{mark}, address...), one.parts[1:]...)
		addresses = append(addresses, withoutWebRoot(reading)...)
		if name, _, _ := hostAndPort(address[0]); isLocal(name) {
			addresses = append(addresses, localPaths(append(append([]string{}, address[1:]...), one.parts[1:]...))...)
		}
	}
	names = withDrives(names)
	names = append(names, append([]string{" file://", ""}, call...))
	return append(names, addresses...), ""
}

// callReadings is a call's resource as readings reads it, from the resource as
// sent: its readings and "", or none and why it is not plain. Same as Python's
// _call_readings.
func callReadings(resource string) ([][]string, string) {
	normalised, ok := NormalizeResource(resource)
	if !ok {
		return nil, "it is not a resource the rules can read"
	}
	if problem := plainProblem(resource, false); problem != "" {
		return nil, problem
	}
	if problem := plainProblem(normalised, false); problem != "" {
		return nil, problem
	}
	return readings(fenceParts(normalised, false), fileHost(normalised))
}

// PlainCallProblem is why a call's resource is not written plain, as an except
// needs it to be, in a few words that start with "it" or "its", or "" when it
// is plain. These are the words for the server's log and for the owner. A
// caller is told only "resource outside scope". Same as Python's
// plain_call_problem.
func PlainCallProblem(resource string) string {
	_, problem := callReadings(resource)
	return problem
}

// schemesFit reports whether a fence's scheme ("scheme://") fits a call's:
// every scheme fits every other, but file fits only itself.
func schemesFit(scheme, theirs string) bool {
	return scheme == theirs || (scheme != "file://" && theirs != "file://")
}

// fenceFits reports whether one part of a fence covers one part of a call
// (both from fenceParts). Where the two leave something open, it does:
//
//   - a method word that only one of them has does not count, and GET covers
//     HEAD, which many servers answer with their GET handler;
//   - a scheme fits every scheme but file, which fits only itself, as many
//     clients answer one server and path on several schemes (http and https,
//     postgres and postgresql, ssh and sftp); a fence or a call with no scheme
//     (see readings) fits every scheme;
//   - an except with no port covers every port, and one with a port also a call
//     with none, when the scheme's own port is not known;
//   - a "*" that is a host name's first label covers one label or more;
//   - a part of a name or path counts whole and up to each ":" in it, so
//     "reports/a.txt" covers "reports/a.txt:notes".
func fenceFits(pattern, segment string, url bool, place int) bool {
	if url && place == 0 && strings.HasSuffix(pattern, "://") {
		method, scheme, _ := strings.Cut(pattern, " ")
		theirs, theirScheme, _ := strings.Cut(segment, " ")
		return (schemesFit(scheme, theirScheme) || pattern == noScheme || segment == noScheme ||
			pattern == anAddress || segment == anAddress) &&
			(method == "" || method == "*" || method == "**" || method == theirs || theirs == "" ||
				(method == "get" && theirs == "head"))
	}
	if url && place == 1 {
		name, port, hasPort := hostAndPort(pattern)
		host, theirPort, theyHavePort := hostAndPort(segment)
		if hasPort && theyHavePort && port != "*" && !labelFits(port, theirPort) {
			return false
		}
		if name == "*" {
			return true
		}
		mine, labels := strings.Split(name, "."), strings.Split(host, ".")
		if mine[0] == "*" && len(labels) > len(mine) {
			labels = labels[len(labels)-len(mine):]
		}
		if len(mine) != len(labels) {
			return false
		}
		for i := range mine {
			if !labelFits(mine[i], labels[i]) {
				return false
			}
		}
		return true
	}
	return pieceMatches(pattern, segment) ||
		(strings.Contains(segment, ":") && pieceMatches(pattern+":*", segment))
}

// namesHost reports whether a fence's host (with its port) can cover the host
// of a call read as an address with no scheme. A fence with no host (a "file:"
// address) cannot. A fence whose host is "*" alone covers one that is surely an
// address (sure), as in "--url=//intranet/admin", "x@intranet/admin" or
// "file://intranet/admin", and one that has a port or looks like a host (see
// hostLike), as in "x.example/admin" or "169.254.169.254/admin", but a plain
// name such as "reports/admin" is no host.
func namesHost(fenceHost, callHost string, sure bool) bool {
	name, _, _ := hostAndPort(fenceHost)
	if name == "" {
		return false
	}
	_, _, hasPort := hostAndPort(callHost)
	return name != "*" || sure || hasPort || hostLike(callHost)
}

// fenceCovers reports whether an except covers a call: a name the except
// matches, or anything under one. With under, also whether it covers something
// under the call's resource: some first parts of the except match the resource
// whole, and what is left can match what lies below. fence is from fences and
// call from readings; an empty call is the root, and everything is under it.
func fenceCovers(fence, call []string, under bool) bool {
	if len(call) == 0 {
		return under
	}
	url := strings.HasSuffix(call[0], "://")
	if (call[0] == noScheme || call[0] == anAddress) && !namesHost(fence[1], call[1], call[0] == anAddress) {
		return false
	}
	if matchSegments(append(append([]string{}, fence...), "**"), call, url, fenceFits) {
		return true
	}
	for end := 1; under && end < len(fence); end++ {
		if matchSegments(fence[:end], call, url, fenceFits) {
			return true
		}
	}
	return false
}

// fences is an except as a fence compares it (see fenceParts). One written as
// a name whose first part looks like a host (see hostLike) is also read as an
// address with no scheme, so "169.254.169.254" covers
// "http://169.254.169.254/x" on every scheme and port, as a call written that
// way is read too. One that starts with a drive and names more is also read
// without it, so "c:/reports" covers "/reports", which Windows reads on the
// current drive.
func fences(pattern string) [][]string {
	fence := fenceParts(pattern, true)
	if strings.HasSuffix(fence[0], "://") {
		return [][]string{fence}
	}
	out := [][]string{fence}
	if len(fence) > 1 && len(fence[0]) == 2 && driveStart.MatchString(fence[0]) {
		out = append(out, fence[1:])
	}
	if !hostLike(fence[0]) {
		return out
	}
	if address := noSchemeAddress(fence[0]); address != nil {
		out = append(out, append(append([]string{noScheme}, address...), fence[1:]...))
	}
	return out
}

// entryFits is fenceFits for an entry's own pattern read as a name, where a
// "*" stands for any text: a part of the except covers it only when it covers
// every name it stands for. A "**" inside the entry is covered only by a "**",
// and a method the entry leaves open only by one the except leaves open.
func entryFits(pattern, segment string, url bool, place int) bool {
	if segment == "**" {
		return false
	}
	if url && place == 0 {
		method, scheme, _ := strings.Cut(pattern, " ")
		theirs, theirScheme, _ := strings.Cut(segment, " ")
		open := func(m string) bool { return m == "" || m == "*" || m == "**" }
		return (schemesFit(scheme, theirScheme) || pattern == noScheme) &&
			(open(method) || (method == theirs && !open(theirs)) || (method == "get" && theirs == "head"))
	}
	return fenceFits(pattern, segment, url, place)
}

// coversEntry reports whether an except (normalised) covers every name its
// entry's resource pattern (normalised) allows, so the entry would allow
// nothing. The entry's "**" at its end may stand for nothing, and a "**" alone
// for any one name or more.
func coversEntry(pattern, resource string) bool {
	entry := fenceParts(resource, false)
	url := strings.HasSuffix(entry[0], "://")
	keep := 1
	if url {
		keep = 2
	}
	for len(entry) > keep && entry[len(entry)-1] == "**" {
		entry = entry[:len(entry)-1]
	}
	if len(entry) == 1 && entry[0] == "**" {
		entry = []string{"*"}
	}
	for _, fence := range fences(pattern) {
		if strings.HasSuffix(fence[0], "://") == url &&
			matchSegments(append(append([]string{}, fence...), "**"), entry, url, entryFits) {
			return true
		}
	}
	return false
}

// patternProblem is the words for a resource pattern that does not load, as
// the policy loader names them.
func patternProblem(err error) string {
	var why patternError
	if errors.Is(err, errTooManySegments) {
		return "pattern has more than 64 segments"
	}
	if errors.As(err, &why) {
		return "pattern is not a valid resource pattern, because " + string(why)
	}
	return "pattern is not a valid resource pattern"
}

// firstPartProblem is what is wrong with the first part of an except that is a
// name, in the words of plainProblem, or "": a drive with a name right after
// it, as in "c:secret", which Windows reads in the drive's current folder, and
// a host with a port that is not one from 1 to 65535.
func firstPartProblem(first string) string {
	folded := asciiLower(first)
	if driveStart.MatchString(folded) && len(first) > 2 {
		return "it names a drive with no / after it; write " + first[:2] + "/" + first[2:]
	}
	if hostLike(folded) {
		return noSchemeProblem(folded)
	}
	return ""
}

// exceptListProblem is what is wrong with an entry's except value as a
// whole, or "".
func exceptListProblem(value any) string {
	list, isList := value.([]interface{})
	if !isList || len(list) < 1 || len(list) > maxExcepts {
		return fmt.Sprintf("must be a list of 1 to %d resource patterns", maxExcepts)
	}
	return ""
}

// normalizeExcept is one except pattern, normalised, or what is wrong with it
// in a few plain words. It covers every name it matches and everything under
// each of them. resource is the entry's own pattern, normalised, or "" when it
// does not load (the except is then checked on its own).
func normalizeExcept(value any, resource string) (string, string) {
	text, isText := value.(string)
	if !isText || text == "" {
		return "", "must be a non-empty string"
	}
	if utf8.RuneCountInString(text) > maxExceptLength {
		return "", fmt.Sprintf("must be at most %d characters", maxExceptLength)
	}
	normalised, err := NormalizePattern(text)
	if err != nil {
		return "", patternProblem(err)
	}
	if IsURL(normalised) {
		if _, _, _, _, tail := URLParts(normalised); tail != "" {
			return "", "must have no query or fragment, as an except covers a path whatever query a call adds"
		}
	}
	// Also in its one form, which a policy written back out holds.
	problem := plainProblem(text, true)
	if problem == "" {
		problem = plainProblem(normalised, true)
	}
	if problem == "" && !IsURL(normalised) {
		first, _, _ := strings.Cut(normalised, "/")
		problem = firstPartProblem(first)
	}
	if problem != "" {
		return "", "must be written plain, as a call it covers must be, but " + problem
	}
	if resource != "" {
		if coversEntry(normalised, resource) {
			return "", "covers all of the entry's resource, so the entry would allow nothing"
		}
		if !ResourceMatches(resource, normalised) {
			return "", "must lie inside the entry's resource"
		}
	}
	return normalised, ""
}

// blockDIDProblem is what is wrong with the DID of a block that has an except,
// when no caller's DID can match it, or "". Its excepts would then hold for
// nobody. A caller's DID holds no "#" or "?" (those make a DID URL) and does not
// end in ":", and a did:web or did:webvh names its domain in lower case, with no
// dot at its end, in the form webDIDProblem reads. An escape such as %3A stays
// as it is. The words name the DID to write instead only when that one loads.
// "*", the block for every caller, is no DID and is fine. Same as Python's
// block_did_problem.
func blockDIDProblem(did string) string {
	if did == Any {
		return ""
	}
	if !blockDID.MatchString(did) {
		return "is not written as a DID: did:, a method in lower case, :, and then no space, so no caller's DID matches it"
	}
	if cut := strings.IndexAny(did, "#?"); cut >= 0 {
		return withHint(`is a DID URL, as it holds "`+did[cut:cut+1]+`", so no caller's DID matches it`,
			strings.TrimRight(did[:cut], ":"))
	}
	if strings.HasSuffix(did, ":") {
		return withHint(`ends in ":", so no caller's DID matches it`, strings.TrimRight(did, ":"))
	}
	parts := strings.Split(did, ":")
	at := 0
	switch parts[1] {
	case "web":
		at = 2
	case "webvh":
		at = 3
	}
	if at == 0 {
		return ""
	}
	cannot := func(cause string) string {
		return "is not a did:" + parts[1] + " DID a caller can present, as " + cause + ", so no caller's DID matches it"
	}
	if len(parts) <= at {
		return cannot("it needs both a 46-character SCID and a domain")
	}
	var lower strings.Builder
	domain := parts[at]
	for i := 0; i < len(domain); i++ {
		if domain[i] == '%' && i+2 < len(domain) && isHex(domain[i+1]) && isHex(domain[i+2]) {
			lower.WriteString(domain[i : i+3])
			i += 2
			continue
		}
		c := domain[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		lower.WriteByte(c)
	}
	fixed := trailingDots.ReplaceAllString(lower.String(), "$1")
	if fixed == domain {
		if cause := webDIDProblem(parts, at); cause != "" {
			return cannot(cause)
		}
		return ""
	}
	shown := strings.Join(append(append(append([]string{}, parts[:at]...), fixed), parts[at+1:]...), ":")
	if fixed != lower.String() {
		return withHint("has a dot at the end of its domain, so no caller's DID matches it", shown)
	}
	return withHint("has an upper-case letter in its domain, so no caller's DID matches it", shown)
}

// withHint is problem, and the DID to write instead when that one would load.
func withHint(problem, shown string) string {
	if blockDIDProblem(shown) == "" {
		return problem + "; write " + shown
	}
	return problem
}

// trailingDots is the dots at the end of a domain, before its port if it has one.
var trailingDots = regexp.MustCompile(`\.+((?:%3[Aa][0-9]*)?)$`)

// blockDID is a DID as a block with an except must write it: "did:", a method
// in lower case, ":" and printable ASCII with no space.
var blockDID = regexp.MustCompile(`^did:[a-z0-9]+:[!-~]+$`)

// In a did:web or did:webvh DID: a sign no domain label holds, a sign no path
// segment holds, a port and an SCID.
var (
	notLabel   = regexp.MustCompile(`[^a-z0-9-]`)
	notSegment = regexp.MustCompile(`[^A-Za-z0-9._-]`)
	webPort    = regexp.MustCompile(`^[1-9][0-9]{0,4}$`)
	webSCID    = regexp.MustCompile(`^[1-9A-HJ-NP-Za-km-z]{46}$`)
	portEscape = regexp.MustCompile(`%3[Aa]`)
	allDigits  = regexp.MustCompile(`^[0-9]+$`)
)

// labelProblem is what is wrong with one label of a did:web domain, or "".
// Same as Python's _label_problem.
func labelProblem(label string) string {
	if label == "" {
		return "its domain has an empty part"
	}
	if strings.Contains(label, "%") {
		return "its domain holds an escape such as %2E"
	}
	if odd := notLabel.FindString(label); odd != "" {
		return `its domain holds "` + odd + `"`
	}
	if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
		return `a part of its domain starts or ends with "-"`
	}
	if len(label) > 63 {
		return "a part of its domain is longer than 63 characters"
	}
	return ""
}

// webDIDProblem is what keeps a did:web or did:webvh DID, split at its ":"
// with its domain at at, from the form a caller can present, in a few words,
// or "". That form is: a domain of lower-case letter, digit and hyphen labels
// that is not an IP address, then an optional "%3A" and a port from 1 to
// 65535, then path segments of letters, digits, ".", "_" and "-" that are not
// "." or "..". A did:webvh also has its 46-character SCID, and a domain of two
// labels or more that does not end in localhost. Same as Python's
// _web_did_problem.
func webDIDProblem(parts []string, at int) string {
	domain, port, _ := strings.Cut(portEscape.ReplaceAllString(parts[at], "%3a"), "%3a")
	if port != "" {
		number, _ := strconv.Atoi(port)
		if !webPort.MatchString(port) || number > 65535 {
			return "its port is not a number from 1 to 65535 with no 0 in front"
		}
	}
	if len(domain) > 253 {
		return "its domain is longer than 253 characters"
	}
	labels := strings.Split(domain, ".")
	for _, label := range labels {
		if problem := labelProblem(label); problem != "" {
			return problem
		}
	}
	last := labels[len(labels)-1]
	if allDigits.MatchString(last) || ipv4(labels) != "" {
		return "its domain is an IP address or ends in a number"
	}
	if at == 3 && !webSCID.MatchString(parts[2]) {
		return "it has no 46-character SCID before its domain"
	}
	if at == 3 && len(labels) < 2 {
		return "its domain has one part only"
	}
	if at == 3 && last == "localhost" {
		return "its domain ends in localhost"
	}
	for _, part := range parts[at+1:] {
		odd := notSegment.FindString(part)
		if part == "" {
			return `it has an empty part between two ":"`
		}
		if odd != "" {
			return `a part of its path holds "` + odd + `"`
		}
		if part == "." || part == ".." {
			return `a part of its path is "." or ".."`
		}
	}
	return ""
}

// FenceHit is the id of an entry whose except covers the resource, or "".
// With under, also one that covers anything under it, for a grant that would
// cover all of it. notPlain is true when the resource is refused because it
// is not written plain, which that entry's except needs, and false when the
// except covers it.
//
// It does not know the caller's delegation chain, so the excepts of every
// block hold, the caller's and the "*" block first, then the rest by DID;
// FenceHitChain takes the chain. Where one holds, the resource as sent and in
// its one form must be plain (see plainProblem); one that is not, or is not usable,
// counts as fenced. Same as Python's RuleSet.fence_hit with the chain left
// out.
func (rs *RuleSet) FenceHit(did, action, target, resource string, under bool) (id string, notPlain bool) {
	id, problem := rs.fencedIn(rs.everyBlock(did), action, target, resource, under)
	return id, problem != ""
}

// FenceHitChain is FenceHit for a caller whose delegation chain is known: chain
// is its DIDs, root first, or none for a caller that has no chain. Only the
// excepts in the caller's block, the "*" block and the blocks of those DIDs
// hold, for a call the entry's own action and target cover.
func (rs *RuleSet) FenceHitChain(did string, chain []string, action, target, resource string, under bool) (id string, notPlain bool) {
	id, problem := rs.fencedIn(append([]string{did, Any}, chain...), action, target, resource, under)
	return id, problem != ""
}

// everyBlock is every DID whose block has an except, the caller's and the "*"
// block first: the blocks that hold when the caller's chain is not known.
func (rs *RuleSet) everyBlock(did string) []string {
	var others []string
	for name := range rs.fences {
		others = append(others, name)
	}
	sort.Strings(others)
	return append([]string{did, Any}, others...)
}

// fencedIn is FenceHit for the excepts of the blocks of these DIDs, with why
// the resource is not plain (see PlainCallProblem), or "" when the except
// covers it.
func (rs *RuleSet) fencedIn(names []string, action, target, resource string, under bool) (id, problem string) {
	if !rs.HasExcepts() {
		return "", ""
	}
	var entries []Rule
	seen := map[string]bool{}
	for _, name := range names {
		if seen[name] {
			continue
		}
		seen[name] = true
		for _, rule := range rs.fences[name] {
			if (rule.Action == Any || rule.Action == action) && (rule.Target == Any || rule.Target == target) {
				entries = append(entries, rule)
			}
		}
	}
	if len(entries) == 0 {
		return "", ""
	}
	calls, problem := callReadings(resource)
	if problem != "" {
		return entries[0].ID, problem
	}
	for _, rule := range entries {
		for _, except := range rule.Except {
			for _, fence := range fences(except) {
				for i, call := range calls {
					// A name's other readings are addresses, and an address's a
					// name. An empty reading is a name: the root.
					address := len(call) > 0 && strings.HasSuffix(call[0], "://")
					if i > 0 && address != strings.HasSuffix(fence[0], "://") {
						continue
					}
					if fenceCovers(fence, call, under) {
						return rule.ID, ""
					}
				}
			}
		}
	}
	return "", ""
}

// HasExcepts reports whether any entry has an except list.
func (rs *RuleSet) HasExcepts() bool {
	return rs != nil && len(rs.fences) > 0
}

// withFences sets the fences from the entries with an except list.
func (rs *RuleSet) withFences() *RuleSet {
	rs.fences = map[string][]Rule{}
	for did, rules := range rs.byDID {
		for _, rule := range rules {
			if len(rule.Except) > 0 {
				rs.fences[did] = append(rs.fences[did], rule)
			}
		}
	}
	return rs
}

// CoversEverythingUnder reports whether one rule for the DID (or for "*")
// allows the resource and everything under it, at any depth. A grant for "r"
// covers "r/a/b" too, so the pattern must end in "**" after a part that
// matches r or a parent of it, and the same rule must match "r/**". "r/*" is
// one level only, and a "*" at the end of a web address rule covers any query.
// No except may reach into it. It does not know the grant the DID signs under,
// so the excepts of every block hold; CoversEverythingUnderChain takes the
// grant's DIDs.
func (rs *RuleSet) CoversEverythingUnder(did, action, target, resource string) bool {
	return rs.coversIn(rs.everyBlock(did), did, action, target, resource)
}

// CoversEverythingUnderChain is CoversEverythingUnder for a DID that signs
// under a grant: chain is the DIDs the grant names, or none for no grant, and
// only the excepts of their blocks, the DID's own and the "*" block hold.
func (rs *RuleSet) CoversEverythingUnderChain(did string, chain []string, action, target, resource string) bool {
	return rs.coversIn(append([]string{did, Any}, chain...), did, action, target, resource)
}

func (rs *RuleSet) coversIn(fencedBy []string, did, action, target, resource string) bool {
	normalised, ok := NormalizeResource(resource)
	under, okUnder := NormalizeResource(strings.TrimRight(resource, "/") + "/**")
	if !ok || !okUnder {
		return false
	}
	if fence, _ := rs.fencedIn(fencedBy, action, target, resource, true); fence != "" {
		return false
	}
	url := IsURL(normalised)
	rules := append([]Rule{}, rs.byDID[Any]...)
	if did != Any {
		rules = append(rules, rs.byDID[did]...)
	}
	for _, rule := range rules {
		if !((rule.Action == Any || rule.Action == action) && (rule.Target == Any || rule.Target == target)) {
			continue
		}
		// The same rule must match both: a "**" that can take every part below.
		pattern, tail := view(rule.Resource, url)
		if tail == "" && len(pattern) > 0 && pattern[len(pattern)-1] == "**" && ResourceMatches(rule.Resource, normalised) &&
			ResourceMatches(rule.Resource, under) {
			return true
		}
	}
	return false
}

// Check decides one call: the caller's block and the "*" block are both
// consulted, and any allow wins, unless an except covers the call.
//
// It does not know the caller's delegation chain, so the excepts of every
// block hold. CheckChain takes the chain. A fenced call gets "resource outside
// scope", as any call outside what is allowed does; only Fence on the decision
// names the entry. Same as Python's RuleSet.check without a chain.
func (rs *RuleSet) Check(did, action, target, resource string) Decision {
	return rs.decide(rs.everyBlock(did), did, action, target, resource)
}

// CheckChain is Check for a caller whose delegation chain is known: chain is
// its DIDs, root first, or none for a caller that has no chain. Only the
// excepts in the caller's block, the "*" block and the blocks of those DIDs
// hold. The other entries of a chain DID's block never allow a call.
func (rs *RuleSet) CheckChain(did string, chain []string, action, target, resource string) Decision {
	return rs.decide(append([]string{did, Any}, chain...), did, action, target, resource)
}

func (rs *RuleSet) decide(fencedBy []string, did, action, target, resource string) Decision {
	normalised, ok := NormalizeResource(resource)
	if !ok {
		return Decision{Reason: ReasonInvalidResource}
	}
	var rules []Rule
	if did != Any {
		rules = append(rules, rs.byDID[did]...)
	}
	rules = append(rules, rs.byDID[Any]...)
	if len(rules) == 0 {
		return Decision{Reason: ReasonUnknownDID}
	}
	actMatched := false
	for _, rule := range rules {
		if !((rule.Action == Any || rule.Action == action) && (rule.Target == Any || rule.Target == target)) {
			continue
		}
		actMatched = true
		if ResourceMatches(rule.Resource, normalised) {
			if fence, problem := rs.fencedIn(fencedBy, action, target, resource, false); fence != "" {
				return Decision{
					Reason: ReasonResourceOutsideScope, Fence: fence, NotPlain: problem != "", PlainProblem: problem,
				}
			}
			return Decision{Allow: true, Reason: Allowed, RuleID: rule.ID, Tier: rule.Tier}
		}
	}
	if actMatched {
		return Decision{Reason: ReasonResourceOutsideScope}
	}
	return Decision{Reason: ReasonNoMatchingRule}
}
