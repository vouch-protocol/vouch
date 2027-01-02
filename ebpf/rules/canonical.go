package rules

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

// Value returns the rule set as plain JSON values, in the shape that is
// canonicalized and hashed.
func (s RuleSet) Value() map[string]any {
	rules := make([]any, 0, len(s.Rules))
	for _, r := range s.Rules {
		ops := make([]any, len(r.Ops))
		for i, op := range r.Ops {
			ops[i] = op
		}
		m := map[string]any{"kind": r.Kind, "ops": ops, "singleUse": r.SingleUse}
		if s.Breaker {
			labels := make([]any, len(r.Labels))
			for i, l := range r.Labels {
				labels[i] = l
			}
			m["labels"] = labels
		}
		switch r.Kind {
		case KindFile:
			m["path"] = r.Path
		case KindICMP:
			m["host"] = r.Host
		default:
			m["host"] = r.Host
			m["port"] = r.Port
		}
		rules = append(rules, m)
	}
	return map[string]any{"profile": s.Profile, "rules": rules}
}

// Canonical returns the rule set written in the JSON Canonicalization Scheme
// (RFC 8785).
func (s RuleSet) Canonical() []byte {
	var b strings.Builder
	writeCanonical(&b, s.Value())
	return []byte(b.String())
}

// Digest returns the rule set's digest: "u" followed by the base64url (no
// padding) encoding of the bytes 0x12 0x20 and the SHA-256 of the canonical
// form. This is the multibase, multihash shape Vouch Protocol uses for grant
// digests.
func (s RuleSet) Digest() string {
	return DigestOf(s.Canonical())
}

// DigestOf returns the digest of canonical rule set bytes.
func DigestOf(canonical []byte) string {
	sum := sha256.Sum256(canonical)
	return "u" + base64.RawURLEncoding.EncodeToString(append([]byte{0x12, 0x20}, sum[:]...))
}

// Check returns ErrDigestMismatch unless the rule set hashes to want.
func (s RuleSet) Check(want string) error {
	if got := s.Digest(); got != want {
		return fmt.Errorf("%w (expected %s, computed %s)", ErrDigestMismatch, want, got)
	}
	return nil
}

func writeCanonical(b *strings.Builder, v any) {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if x {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case int:
		b.WriteString(strconv.Itoa(x))
	case int64:
		b.WriteString(strconv.FormatInt(x, 10))
	case string:
		writeString(b, x)
	case []any:
		b.WriteByte('[')
		for i, item := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			writeCanonical(b, item)
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return utf16Less(keys[i], keys[j]) })
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			writeString(b, k)
			b.WriteByte(':')
			writeCanonical(b, x[k])
		}
		b.WriteByte('}')
	default:
		// Rule sets hold only the types above.
		panic(fmt.Sprintf("rules: cannot canonicalize %T", v))
	}
}

// writeString writes a JSON string the way RFC 8785 requires: only the
// quotation mark, the reverse solidus and control characters are escaped.
func writeString(b *strings.Builder, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}

// utf16Less orders strings by their UTF-16 code units, as RFC 8785 sorts
// object keys.
func utf16Less(a, b string) bool {
	ua, ub := utf16.Encode([]rune(a)), utf16.Encode([]rune(b))
	for i := 0; i < len(ua) && i < len(ub); i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}
