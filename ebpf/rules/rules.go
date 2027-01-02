// Package rules turns the kernel scope of a signed Vouch Protocol grant into
// a rule set, the same way every time.
//
// A grant's credentialSubject.intent.kernelScope is a list of entries:
//
//	{"kind": "file", "path": "/srv/project", "ops": ["read", "write"]}
//	{"kind": "file", "path": "/srv/project/deploy.sh", "ops": ["write"], "singleUse": true}
//	{"kind": "connect", "host": "api.example.com", "port": 443}
//	{"kind": "icmp", "host": "192.0.2.10"}
//
// A connect entry allows TCP and UDP to one host and port. An icmp entry
// allows ICMP echo requests (ping) to one host; without one, an agent sends
// no ICMP at all.
//
// Any entry may carry "labels" for the two-of-three breaker: "private_data"
// (data that must not leak), "untrusted_input" (content the operator does not
// control) and "exfiltration" (a way to send data out). The kernel counts which
// of the three an agent's tree has touched in one run and refuses the
// operation that would add the third.
//
// Compile applies a fixed procedure (profile ProfileID) to that list and
// returns a RuleSet. Canonical writes the rule set in the JSON
// Canonicalization Scheme (RFC 8785) and Digest hashes those bytes. Anyone who
// holds the grant can run the same procedure and compare digests, and the
// loader refuses a rule set whose digest does not match.
//
// The procedure:
//
//  1. Every entry is checked. Unknown fields, wrong types, relative paths,
//     "." or ".." path parts, malformed hosts or ports, and host names that
//     are really IPv4 addresses written another way (0x7f000001) are refused.
//  2. Paths lose repeated slashes and any trailing slash. Host names go to
//     lower case. IP addresses are written in their standard short form.
//  3. Entries with the same kind and the same path (or host and port, or
//     host for icmp) merge into one rule: the union of their operations, and
//     single use if any of them is single use. An icmp entry is never single
//     use.
//  4. Each rule's operations are sorted.
//  5. Rules are sorted by kind, then path bytes, or host bytes then port.
//  6. The result is written in canonical form, and its SHA-256 is the digest.
//
// Labels add four steps, and change nothing for a scope without them:
//
//   - The breaker is on when any entry has a non-empty labels list.
//   - When it is on, a connect or icmp entry without labels gets
//     ["exfiltration", "untrusted_input"], and a file entry that allows write must say
//     its labels ([] is allowed).
//   - A connect or icmp entry for a host name that lists labels must include
//     "exfiltration" and "untrusted_input": other names can share its addresses. Only an
//     IP address may have fewer.
//   - Merged entries take the union of their labels. When the breaker is on,
//     every rule carries its sorted labels list; when it is off, no rule
//     carries one, so the rule set and its digest are exactly as before.
package rules

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ProfileID names this version of the procedure. It is part of every rule
// set, so a change to the procedure changes every digest.
const ProfileID = "vouch-kernel-rules/1"

// Rule kinds.
const (
	KindConnect = "connect"
	KindFile    = "file"
	KindICMP    = "icmp"
)

// Operations.
const (
	OpConnect = "connect"
	OpPing    = "ping"
	OpRead    = "read"
	OpWrite   = "write"
)

// Breaker labels, in sorted order.
const (
	LabelExfiltration   = "exfiltration"
	LabelPrivateData    = "private_data"
	LabelUntrustedInput = "untrusted_input"
)

// Labels lists the breaker's three classes, sorted.
var Labels = []string{LabelExfiltration, LabelPrivateData, LabelUntrustedInput}

// Limits that are part of the profile.
const (
	// MaxPathBytes is the longest path pattern accepted, in bytes. The kernel
	// side matches paths of up to 247 bytes; a pattern leaves room beneath it.
	MaxPathBytes = 200
	// MaxEntries is the most kernel scope entries one grant may carry.
	MaxEntries = 128
	// MaxHostBytes is the longest host name accepted.
	MaxHostBytes = 253
)

// Rule is one compiled rule.
type Rule struct {
	Kind      string
	Path      string // file rules
	Host      string // connect and icmp rules
	Port      int    // connect rules
	Ops       []string
	SingleUse bool
	// Labels are the rule's breaker labels, sorted. They are written out
	// only when the rule set's Breaker is true.
	Labels []string
}

// RuleSet is the compiled kernel scope of one grant.
type RuleSet struct {
	Profile string
	Rules   []Rule
	// Breaker is true when some entry carried labels. Then every rule
	// carries its labels list, empty or not.
	Breaker bool
}

// Error is a refusal with a plain reason.
type Error struct{ msg string }

func (e *Error) Error() string { return e.msg }

func refuse(format string, args ...any) error {
	return &Error{msg: fmt.Sprintf(format, args...)}
}

// ScopeOf returns the kernel scope list of a grant: the value of
// credentialSubject.intent.kernelScope. The grant is decoded with numbers
// kept exact, so a port written as 443.0 is refused rather than rounded.
func ScopeOf(grantJSON []byte) ([]any, error) {
	dec := json.NewDecoder(strings.NewReader(string(grantJSON)))
	dec.UseNumber()
	var grant any
	if err := dec.Decode(&grant); err != nil {
		return nil, refuse("the grant is not valid JSON: %v", err)
	}
	if dec.More() {
		return nil, refuse("the grant has data after the JSON value")
	}
	obj, ok := grant.(map[string]any)
	if !ok {
		return nil, refuse("the grant is not a JSON object")
	}
	subject, ok := obj["credentialSubject"].(map[string]any)
	if !ok {
		return nil, refuse("the grant has no credentialSubject object")
	}
	intent, ok := subject["intent"].(map[string]any)
	if !ok {
		return nil, refuse("the grant has no intent object")
	}
	raw, present := intent["kernelScope"]
	if !present {
		return nil, refuse("the grant has no kernelScope")
	}
	scope, ok := raw.([]any)
	if !ok {
		return nil, refuse("kernelScope is not a list")
	}
	return scope, nil
}

// CompileGrant reads a grant's kernel scope and compiles it.
func CompileGrant(grantJSON []byte) (RuleSet, error) {
	scope, err := ScopeOf(grantJSON)
	if err != nil {
		return RuleSet{}, err
	}
	return Compile(scope)
}

// CompileGrantIn is CompileGrant for a grant of a chain whose breaker is
// on (chainBreaker, see CompileIn).
func CompileGrantIn(grantJSON []byte, chainBreaker bool) (RuleSet, error) {
	scope, err := ScopeOf(grantJSON)
	if err != nil {
		return RuleSet{}, err
	}
	return CompileIn(scope, chainBreaker)
}

// Compile turns a kernel scope list (decoded with json.Decoder.UseNumber, or
// built from Go values) into a rule set.
func Compile(scope []any) (RuleSet, error) {
	return CompileIn(scope, false)
}

// CompileIn is Compile with chainBreaker: another grant of the same chain
// turns the breaker on, so every writable file entry here must list its
// labels too. It changes what is refused, never the rule set or its digest.
func CompileIn(scope []any, chainBreaker bool) (RuleSet, error) {
	if len(scope) > MaxEntries {
		return RuleSet{}, refuse("kernelScope has %d entries; the most allowed is %d", len(scope), MaxEntries)
	}
	type fileKey struct{ path string }
	type netKey struct {
		host string
		port int
	}
	files := map[fileKey]*Rule{}
	nets := map[netKey]*Rule{}
	pings := map[string]*Rule{}
	on := breakerOn(scope)
	for i, raw := range scope {
		entry, ok := raw.(map[string]any)
		if !ok {
			return RuleSet{}, refuse("kernelScope entry %d is not an object", i+1)
		}
		kind, ok := entry["kind"].(string)
		if !ok {
			return RuleSet{}, refuse("kernelScope entry %d has no kind", i+1)
		}
		single, err := singleUse(entry, i)
		if err != nil {
			return RuleSet{}, err
		}
		switch kind {
		case KindFile:
			if err := onlyFields(entry, i, "kind", "path", "ops", "singleUse", "labels"); err != nil {
				return RuleSet{}, err
			}
			path, err := normalizePath(entry["path"], i)
			if err != nil {
				return RuleSet{}, err
			}
			ops, err := fileOps(entry["ops"], i)
			if err != nil {
				return RuleSet{}, err
			}
			labels, given, err := labelsOf(entry, i)
			if err != nil {
				return RuleSet{}, err
			}
			if (on || chainBreaker) && !given && contains(ops, OpWrite) {
				return RuleSet{}, refuse("kernelScope entry %d: with labels in use, an entry that allows write must list its labels (an empty list for none)", i+1)
			}
			key := fileKey{path}
			if r, seen := files[key]; seen {
				r.Ops = union(r.Ops, ops)
				r.SingleUse = r.SingleUse || single
				r.Labels = union(r.Labels, labels)
			} else {
				files[key] = &Rule{Kind: KindFile, Path: path, Ops: ops, SingleUse: single, Labels: union(nil, labels)}
			}
		case KindConnect:
			if err := onlyFields(entry, i, "kind", "host", "port", "ops", "singleUse", "labels"); err != nil {
				return RuleSet{}, err
			}
			host, err := normalizeHost(entry["host"], i)
			if err != nil {
				return RuleSet{}, err
			}
			port, err := portOf(entry["port"], i)
			if err != nil {
				return RuleSet{}, err
			}
			labels, err := networkLabels(entry, host, port, on, chainBreaker, i)
			if err != nil {
				return RuleSet{}, err
			}
			if raw, present := entry["ops"]; present {
				list, ok := raw.([]any)
				if !ok || len(list) != 1 || list[0] != OpConnect {
					return RuleSet{}, refuse("kernelScope entry %d: a connect entry's ops must be [\"connect\"]", i+1)
				}
			}
			key := netKey{host, port}
			if r, seen := nets[key]; seen {
				r.SingleUse = r.SingleUse || single
				r.Labels = union(r.Labels, labels)
			} else {
				nets[key] = &Rule{Kind: KindConnect, Host: host, Port: port, Ops: []string{OpConnect}, SingleUse: single, Labels: union(nil, labels)}
			}
		case KindICMP:
			if err := onlyFields(entry, i, "kind", "host", "ops", "labels"); err != nil {
				return RuleSet{}, err
			}
			host, err := normalizeHost(entry["host"], i)
			if err != nil {
				return RuleSet{}, err
			}
			labels, err := networkLabels(entry, host, 0, on, chainBreaker, i)
			if err != nil {
				return RuleSet{}, err
			}
			if raw, present := entry["ops"]; present {
				list, ok := raw.([]any)
				if !ok || len(list) != 1 || list[0] != OpPing {
					return RuleSet{}, refuse("kernelScope entry %d: an icmp entry's ops must be [\"ping\"]", i+1)
				}
			}
			if r, seen := pings[host]; seen {
				r.Labels = union(r.Labels, labels)
			} else {
				pings[host] = &Rule{Kind: KindICMP, Host: host, Ops: []string{OpPing}, Labels: union(nil, labels)}
			}
		default:
			return RuleSet{}, refuse("kernelScope entry %d has kind %q; the kinds are \"file\", \"connect\" and \"icmp\"", i+1, kind)
		}
	}
	set := RuleSet{Profile: ProfileID, Breaker: on}
	for _, r := range nets {
		set.Rules = append(set.Rules, *r)
	}
	for _, r := range files {
		set.Rules = append(set.Rules, *r)
	}
	for _, r := range pings {
		set.Rules = append(set.Rules, *r)
	}
	for i := range set.Rules {
		sort.Strings(set.Rules[i].Ops)
	}
	sortRules(set.Rules)
	return set, nil
}

func sortRules(rules []Rule) {
	sort.Slice(rules, func(a, b int) bool {
		ra, rb := rules[a], rules[b]
		if ra.Kind != rb.Kind {
			return ra.Kind < rb.Kind
		}
		if ra.Kind == KindFile {
			return ra.Path < rb.Path
		}
		if ra.Host != rb.Host {
			return ra.Host < rb.Host
		}
		return ra.Port < rb.Port
	})
}

func onlyFields(entry map[string]any, i int, allowed ...string) error {
	for name := range entry {
		ok := false
		for _, a := range allowed {
			if name == a {
				ok = true
				break
			}
		}
		if !ok {
			return refuse("kernelScope entry %d has an unknown field %q", i+1, name)
		}
	}
	return nil
}

// BreakerOn reports whether any entry of a kernel scope has a non-empty
// labels list.
func BreakerOn(scope []any) bool {
	return breakerOn(scope)
}

// breakerOn reports whether any entry has a non-empty labels list.
func breakerOn(scope []any) bool {
	for _, raw := range scope {
		entry, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if list, ok := entry["labels"].([]any); ok && len(list) > 0 {
			return true
		}
	}
	return false
}

// labelsOf returns an entry's labels, sorted, and whether it has the field.
func labelsOf(entry map[string]any, i int) ([]string, bool, error) {
	raw, present := entry["labels"]
	if !present {
		return nil, false, nil
	}
	list, ok := raw.([]any)
	if !ok {
		return nil, true, refuse("kernelScope entry %d: labels must be a list", i+1)
	}
	var out []string
	for _, item := range list {
		l, ok := item.(string)
		if !ok || !contains(Labels, l) {
			return nil, true, refuse("kernelScope entry %d: labels are \"private_data\", \"untrusted_input\" and \"exfiltration\"", i+1)
		}
		out = union(out, []string{l})
	}
	return out, true, nil
}

// dnsPort is name lookups: a connect entry for it always keeps the network
// labels.
const dnsPort = 53

// networkLabels returns a connect or icmp entry's labels: its own, or
// exfiltration and untrusted_input when the breaker is on and it lists none.
func networkLabels(entry map[string]any, host string, port int, on, chain bool, i int) ([]string, error) {
	labels, given, err := labelsOf(entry, i)
	if err != nil {
		return nil, err
	}
	if !given {
		if on {
			return []string{LabelExfiltration, LabelUntrustedInput}, nil
		}
		return nil, nil
	}
	// With the breaker off in the whole chain, empty lists change nothing.
	if !on && !chain {
		return labels, nil
	}
	if _, err := netip.ParseAddr(host); err != nil && !(contains(labels, LabelExfiltration) && contains(labels, LabelUntrustedInput)) {
		return nil, refuse("kernelScope entry %d: labels for the host name %q must include \"exfiltration\" and \"untrusted_input\", because other names can share its addresses; use an IP address for fewer", i+1, host)
	}
	if port == dnsPort && !(contains(labels, LabelExfiltration) && contains(labels, LabelUntrustedInput)) {
		return nil, refuse("kernelScope entry %d: labels for port 53 must include \"exfiltration\" and \"untrusted_input\", because name lookups carry data out and bring answers in", i+1)
	}
	return labels, nil
}

func contains(list []string, x string) bool {
	for _, y := range list {
		if y == x {
			return true
		}
	}
	return false
}

func singleUse(entry map[string]any, i int) (bool, error) {
	raw, present := entry["singleUse"]
	if !present {
		return false, nil
	}
	b, ok := raw.(bool)
	if !ok {
		return false, refuse("kernelScope entry %d: singleUse must be true or false", i+1)
	}
	return b, nil
}

func normalizePath(raw any, i int) (string, error) {
	s, ok := raw.(string)
	if !ok || s == "" {
		return "", refuse("kernelScope entry %d: a file entry needs a path", i+1)
	}
	if !utf8.ValidString(s) || strings.ContainsRune(s, 0) {
		return "", refuse("kernelScope entry %d: the path holds a byte that is not allowed", i+1)
	}
	if !strings.HasPrefix(s, "/") {
		return "", refuse("kernelScope entry %d: the path %q is not absolute", i+1, s)
	}
	var parts []string
	for _, part := range strings.Split(s, "/") {
		switch part {
		case "":
			continue
		case ".", "..":
			return "", refuse("kernelScope entry %d: the path %q contains %q", i+1, s, part)
		}
		parts = append(parts, part)
	}
	path := "/" + strings.Join(parts, "/")
	if len(path) > MaxPathBytes {
		return "", refuse("kernelScope entry %d: the path is longer than %d bytes", i+1, MaxPathBytes)
	}
	return path, nil
}

func fileOps(raw any, i int) ([]string, error) {
	list, ok := raw.([]any)
	if !ok || len(list) == 0 {
		return nil, refuse("kernelScope entry %d: a file entry needs a non-empty ops list", i+1)
	}
	var ops []string
	for _, item := range list {
		op, ok := item.(string)
		if !ok || (op != OpRead && op != OpWrite) {
			return nil, refuse("kernelScope entry %d: file ops are \"read\" and \"write\"", i+1)
		}
		ops = union(ops, []string{op})
	}
	return ops, nil
}

func union(a, b []string) []string {
	out := append([]string(nil), a...)
	for _, x := range b {
		found := false
		for _, y := range out {
			if x == y {
				found = true
				break
			}
		}
		if !found {
			out = append(out, x)
		}
	}
	sort.Strings(out)
	return out
}

func normalizeHost(raw any, i int) (string, error) {
	s, ok := raw.(string)
	if !ok || s == "" {
		return "", refuse("kernelScope entry %d: a connect entry needs a host", i+1)
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		if addr.Zone() != "" || addr.Is4In6() {
			return "", refuse("kernelScope entry %d: write the address %q without a zone or IPv4 mapping", i+1, s)
		}
		return addr.String(), nil
	}
	if strings.ContainsAny(s, ":%") {
		return "", refuse("kernelScope entry %d: %q is not a valid address", i+1, s)
	}
	for j := 0; j < len(s); j++ {
		if s[j] >= 0x80 {
			return "", refuse("kernelScope entry %d: %q is not a valid host name (use punycode for other letters)", i+1, s)
		}
	}
	host := strings.ToLower(s)
	if len(host) > MaxHostBytes {
		return "", refuse("kernelScope entry %d: the host name is too long", i+1)
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return "", refuse("kernelScope entry %d: %q is not a valid host name", i+1, s)
		}
		for j := 0; j < len(label); j++ {
			c := label[j]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", refuse("kernelScope entry %d: %q is not a valid host name (use punycode for other letters)", i+1, s)
			}
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", refuse("kernelScope entry %d: %q is not a valid host name", i+1, s)
		}
	}
	last := labels[len(labels)-1]
	if strings.Trim(last, "0123456789") == "" {
		return "", refuse("kernelScope entry %d: %q is neither an address nor a host name", i+1, s)
	}
	if isInetAtonAddress(host) {
		return "", refuse("kernelScope entry %d: %q is an IP address written another way; write it as a plain address such as 127.0.0.1", i+1, s)
	}
	return host, nil
}

// cNumber reads part the way C's strtoul(.., 0) does inside inet_aton: "0x"
// hex, a leading "0" octal, else decimal. ok is false when it is not a number.
// It mirrors c_number in core/vouch-core/src/did_web.rs.
func cNumber(part string) (uint64, bool) {
	digits, base := part, 10
	if strings.HasPrefix(part, "0x") || strings.HasPrefix(part, "0X") {
		digits, base = part[2:], 16
	} else if len(part) > 1 && part[0] == '0' {
		digits, base = part[1:], 8
	}
	if digits == "" {
		return 0, false
	}
	v, err := strconv.ParseUint(digits, base, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// isInetAtonAddress reports whether host is an IPv4 address in any form
// inet_aton accepts ("127.0.0.1", "127.1", "0x7f000001", "017700000001", ...).
// It mirrors is_inet_aton_address in core/vouch-core/src/did_web.rs.
func isInetAtonAddress(host string) bool {
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return false
	}
	values := make([]uint64, 0, len(parts))
	for _, p := range parts {
		v, ok := cNumber(p)
		if !ok {
			return false
		}
		values = append(values, v)
	}
	for _, v := range values[:len(values)-1] {
		if v > 255 {
			return false
		}
	}
	bits := uint(8 * (5 - len(parts)))
	return values[len(values)-1] < (uint64(1) << bits)
}

func portOf(raw any, i int) (int, error) {
	var n int64
	switch v := raw.(type) {
	case json.Number:
		text := v.String()
		if strings.ContainsAny(text, ".eE+") || strings.HasPrefix(text, "-") {
			return 0, refuse("kernelScope entry %d: the port must be a whole number from 1 to 65535", i+1)
		}
		parsed, err := v.Int64()
		if err != nil {
			return 0, refuse("kernelScope entry %d: the port must be a whole number from 1 to 65535", i+1)
		}
		n = parsed
	case int:
		n = int64(v)
	case int64:
		n = v
	default:
		return 0, refuse("kernelScope entry %d: the port must be a whole number from 1 to 65535", i+1)
	}
	if n < 1 || n > 65535 {
		return 0, refuse("kernelScope entry %d: the port must be a whole number from 1 to 65535", i+1)
	}
	return int(n), nil
}

// ErrDigestMismatch is returned when a rule set does not hash to the digest it
// was handed with.
var ErrDigestMismatch = errors.New("the rule set does not match its digest")
