// Package attenuation implements the v1.7 capability-attenuation rule: the
// non-expansion check over the six delegation dimensions, verifier cost
// budgets, and chain-cascade revocation (Specification 9.3-9.6).
//
// It is a faithful port of core/vouch-core/src/attenuation.rs and
// vouch/attenuation.py; they MUST agree verdict-for-verdict against
// test-vectors/delegation-attenuation.
//
// Security posture: default-deny. Any malformed input or ambiguous comparison
// rejects, because delegation grants authority and a false "valid" is an
// authority-escalation bug.
//
// The rules, the same in every language:
//
//   - A dimension a link leaves out is inherited from its parent. A dimension
//     a link writes down must be well formed: null or the wrong type is
//     refused on every link, so nobody can erase a bound by writing null.
//   - A parent bound that is malformed refuses the step.
//   - A resource is refused when it holds a backslash, %2F or %5C (any case),
//     an ASCII control character, or a "." or ".." path segment (also spelled
//     with %2e), because a server that normalises the URL would land outside
//     the parent's resource.
//   - A rate may never allow a burst the parent forbids: with the parent at
//     pl per pw seconds and the child at cl per cw seconds, the child is
//     within the parent only if cl <= pl and cl * ceil(pw / cw) <= pl, in
//     exact integers.
//   - Every number in a budget or a rate is an integer of the right range.
//   - Times follow the one strict protocol grammar, compared to the
//     nanosecond.
//   - There is no fixed depth limit; a caller may set maxDepth. An encoded
//     chain larger than 1 MiB is refused, and so is JSON nested deeper than
//     128 levels.
package attenuation

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/bits"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/timefmt"
)

// MaxSafeInteger is the largest integer every language represents exactly.
const MaxSafeInteger = 9_007_199_254_740_991

// MaxJSONNesting is the deepest JSON nesting a delegation chain may use.
const MaxJSONNesting = 128

// MaxChainBytes is the largest encoded chain (compact JSON, UTF-8) a verifier
// will look at.
const MaxChainBytes = 1024 * 1024

// Verdict is the uniform result shape shared with the other implementations.
type Verdict map[string]interface{}

// ---------------------------------------------------------------------------
// Small value checks
// ---------------------------------------------------------------------------

// asFloat returns a JSON number's value. Booleans and non-finite values are
// not numbers.
func asFloat(v interface{}) (float64, bool) {
	var f float64
	switch n := v.(type) {
	case float64:
		f = n
	case float32:
		f = float64(n)
	case int:
		f = float64(n)
	case int64:
		f = float64(n)
	case int32:
		f = float64(n)
	case uint:
		f = float64(n)
	case uint64:
		f = float64(n)
	case uint32:
		f = float64(n)
	case json.Number:
		parsed, err := n.Float64()
		if err != nil {
			return 0, false
		}
		f = parsed
	default:
		return 0, false
	}
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, false
	}
	return f, true
}

// asInt returns the integer value of a JSON number with an integral value in
// [low, high] (so 2 and 2.0 are both 2).
func asInt(v interface{}, low, high int64) (int64, bool) {
	switch n := v.(type) {
	case int:
		return int64(n), int64(n) >= low && int64(n) <= high
	case int64:
		return n, n >= low && n <= high
	}
	f, ok := asFloat(v)
	if !ok || f != math.Trunc(f) || f < float64(low) || f > float64(high) {
		return 0, false
	}
	return int64(f), true
}

// nestingExceeds reports whether v nests arrays or objects deeper than limit
// levels. A scalar has depth 0 and [] has depth 1. It walks with an explicit
// stack, so hostile input cannot exhaust the goroutine stack.
func nestingExceeds(v interface{}, limit int) bool {
	type item struct {
		v     interface{}
		depth int
	}
	stack := []item{{v, 0}}
	for len(stack) > 0 {
		it := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		var children []interface{}
		switch t := it.v.(type) {
		case map[string]interface{}:
			for _, c := range t {
				children = append(children, c)
			}
		case []interface{}:
			children = t
		case []map[string]interface{}:
			for _, c := range t {
				children = append(children, c)
			}
		default:
			continue
		}
		d := it.depth + 1
		if d > limit {
			return true
		}
		for _, c := range children {
			stack = append(stack, item{c, d})
		}
	}
	return false
}

// EncodedSize returns the UTF-8 length of v as compact JSON, written the way
// the reference implementations write it (no HTML escaping, non-ASCII text
// as is). It refuses values that are not plain JSON or that nest deeper than
// MaxJSONNesting.
func EncodedSize(v interface{}) (int, error) {
	if nestingExceeds(v, MaxJSONNesting) {
		return 0, errors.New("delegation chain nests too deeply")
	}
	return encodedSize(v)
}

func encodedSize(v interface{}) (int, error) {
	switch t := v.(type) {
	case nil:
		return 4, nil
	case bool:
		if t {
			return 4, nil
		}
		return 5, nil
	case string:
		return stringSize(t), nil
	case map[string]interface{}:
		n := 2
		first := true
		for k, c := range t {
			if !first {
				n++
			}
			first = false
			cs, err := encodedSize(c)
			if err != nil {
				return 0, err
			}
			n += stringSize(k) + 1 + cs
		}
		return n, nil
	case []interface{}:
		n := 2
		for i, c := range t {
			if i > 0 {
				n++
			}
			cs, err := encodedSize(c)
			if err != nil {
				return 0, err
			}
			n += cs
		}
		return n, nil
	case []map[string]interface{}:
		n := 2
		for i, c := range t {
			if i > 0 {
				n++
			}
			cs, err := encodedSize(c)
			if err != nil {
				return 0, err
			}
			n += cs
		}
		return n, nil
	}
	if f, ok := asFloat(v); ok {
		if f == math.Trunc(f) && math.Abs(f) < 1e21 {
			return len(strconv.FormatFloat(f, 'f', -1, 64)), nil
		}
		return len(strconv.FormatFloat(f, 'g', -1, 64)), nil
	}
	// Any other Go value: measure what encoding/json writes, refusing what
	// JSON cannot carry.
	b, err := json.Marshal(v)
	if err != nil {
		return 0, fmt.Errorf("delegation chain is not plain JSON: %w", err)
	}
	return len(b), nil
}

func stringSize(s string) int {
	n := 2
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			switch {
			case c == '"' || c == '\\' || c == '\n' || c == '\r' || c == '\t' || c == '\b' || c == '\f':
				n += 2
			case c < 0x20:
				n += 6
			default:
				n++
			}
			i++
			continue
		}
		_, size := utf8.DecodeRuneInString(s[i:])
		n += size
		i += size
	}
	return n
}

// ChainBudgetExceeded returns the cost limit a delegation chain breaks, or
// "": "depth" when maxDepth >= 0 and the chain has more links, "size" when its
// compact JSON encoding is larger than MaxChainBytes. There is no default
// depth limit (pass maxDepth < 0). It errors when the chain is not plain JSON
// or nests deeper than 128 levels. Run it before checking any signature.
func ChainBudgetExceeded(chain interface{}, maxDepth int64) (string, error) {
	if maxDepth >= 0 {
		n := -1
		switch t := chain.(type) {
		case []interface{}:
			n = len(t)
		case []map[string]interface{}:
			n = len(t)
		}
		if n >= 0 && int64(n) > maxDepth {
			return "depth", nil
		}
	}
	size, err := EncodedSize(chain)
	if err != nil {
		return "", err
	}
	if size > MaxChainBytes {
		return "size", nil
	}
	return "", nil
}

// jsonEqual compares two decoded JSON values in the JSON data model: numbers
// by value (9 equals 9.0), a boolean is never a number, containers element by
// element.
func jsonEqual(a, b interface{}) bool {
	if ab, ok := a.(bool); ok {
		bb, ok := b.(bool)
		return ok && ab == bb
	}
	if _, ok := b.(bool); ok {
		return false
	}
	af, aNum := asFloat(a)
	bf, bNum := asFloat(b)
	if aNum || bNum {
		return aNum && bNum && af == bf
	}
	if as, ok := a.(string); ok {
		bs, ok := b.(string)
		return ok && as == bs
	}
	if _, ok := b.(string); ok {
		return false
	}
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	if al, ok := toList(a); ok {
		bl, ok := toList(b)
		if !ok || len(al) != len(bl) {
			return false
		}
		for i := range al {
			if !jsonEqual(al[i], bl[i]) {
				return false
			}
		}
		return true
	}
	if am, ok := a.(map[string]interface{}); ok {
		bm, ok := b.(map[string]interface{})
		if !ok || len(am) != len(bm) {
			return false
		}
		for k, av := range am {
			bv, present := bm[k]
			if !present || !jsonEqual(av, bv) {
				return false
			}
		}
		return true
	}
	return false
}

func toList(v interface{}) ([]interface{}, bool) {
	switch t := v.(type) {
	case []interface{}:
		return t, true
	case []string:
		out := make([]interface{}, len(t))
		for i, s := range t {
			out[i] = s
		}
		return out, true
	case []map[string]interface{}:
		out := make([]interface{}, len(t))
		for i, m := range t {
			out[i] = m
		}
		return out, true
	}
	return nil, false
}

// ---------------------------------------------------------------------------
// Dimension helpers
// ---------------------------------------------------------------------------

// stringSet: a string or an array of strings is a set; anything else (null
// included) is an error.
func stringSet(v interface{}) (map[string]bool, error) {
	switch t := v.(type) {
	case string:
		return map[string]bool{t: true}, nil
	case []string:
		set := map[string]bool{}
		for _, s := range t {
			set[s] = true
		}
		return set, nil
	case []interface{}:
		set := map[string]bool{}
		for _, item := range t {
			s, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("action/target array must be strings")
			}
			set[s] = true
		}
		return set, nil
	default:
		return nil, fmt.Errorf("action/target must be a string or array of strings")
	}
}

// ResourceIsUnsafe reports whether a resource could escape its parent once a
// server normalises it: a backslash, %2F or %5C in any case, an ASCII control
// character, or a "." / ".." segment (with %2e read as ".") in the part before
// the first '?' or '#'.
func ResourceIsUnsafe(resource string) bool {
	lowered := strings.ToLower(resource)
	if strings.Contains(resource, "\\") || strings.Contains(lowered, "%2f") || strings.Contains(lowered, "%5c") {
		return true
	}
	for i := 0; i < len(resource); i++ {
		if resource[i] < 0x20 || resource[i] == 0x7f {
			return true
		}
	}
	path := lowered
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	for _, segment := range strings.Split(path, "/") {
		s := strings.ReplaceAll(segment, "%2e", ".")
		if s == "." || s == ".." {
			return true
		}
	}
	return false
}

// ResourceWithin reports whether child equals parent or extends it at a '/'
// boundary (trailing slashes ignored), and child is not an unsafe resource.
func ResourceWithin(child, parent string) bool {
	if ResourceIsUnsafe(child) {
		return false
	}
	c := strings.TrimRight(child, "/")
	p := strings.TrimRight(parent, "/")
	if c == p {
		return true
	}
	return len(c) > len(p) && strings.HasPrefix(c, p) && c[len(p)] == '/'
}

// P[nM][nD][T[nH][nM][nS]]: ISO-8601 order, ASCII digits only. A month in the
// date part counts as 30 days.
var durationRE = regexp.MustCompile(`^P(?:([0-9]+)M)?(?:([0-9]+)D)?(?:T(?:([0-9]+)H)?(?:([0-9]+)M)?(?:([0-9]+)S)?)?$`)

var durationUnits = [5]uint64{2_592_000, 86_400, 3_600, 60, 1}

const maxDurationDigits = 16

// ParseDurationSeconds returns the seconds in an ISO-8601 duration
// P[nM][nD][T[nH][nM][nS]]. Digits are ASCII, every field and the total are
// at most 2^53 - 1, and at least one field is present.
func ParseDurationSeconds(v interface{}) (int64, error) {
	s, ok := v.(string)
	if !ok {
		return 0, errors.New("a duration is a string")
	}
	m := durationRE.FindStringSubmatch(s)
	if m == nil || s == "P" || s == "PT" || strings.HasSuffix(s, "T") {
		return 0, fmt.Errorf("invalid duration: %q", truncate(s))
	}
	var total uint64
	sawField := false
	for i, digits := range m[1:] {
		if digits == "" {
			continue
		}
		if len(digits) > maxDurationDigits {
			return 0, errors.New("duration field is too large")
		}
		n, err := strconv.ParseUint(digits, 10, 64)
		if err != nil {
			return 0, errors.New("duration field is too large")
		}
		hi, lo := bits.Mul64(n, durationUnits[i])
		if hi != 0 || lo > MaxSafeInteger {
			return 0, errors.New("duration is too large")
		}
		total += lo
		if total > MaxSafeInteger {
			return 0, errors.New("duration is too large")
		}
		sawField = true
	}
	if !sawField {
		return 0, fmt.Errorf("invalid duration: %q", truncate(s))
	}
	return int64(total), nil
}

func truncate(s string) string {
	if len(s) > 64 {
		return s[:64]
	}
	return s
}

// parseRate returns (limit, windowSeconds) of a rate object: the limit is an
// integer from 0 to 2^53 - 1 and the window a positive duration.
func parseRate(rate interface{}) (int64, int64, error) {
	obj, ok := rate.(map[string]interface{})
	if !ok {
		return 0, 0, errors.New("rate must be an object")
	}
	limit, ok := asInt(obj["limit"], 0, MaxSafeInteger)
	if !ok {
		return 0, 0, errors.New("rate.limit must be an integer from 0 to 2^53 - 1")
	}
	secs, err := ParseDurationSeconds(obj["window"])
	if err != nil {
		return 0, 0, err
	}
	if secs <= 0 {
		return 0, 0, errors.New("rate.window must be positive")
	}
	return limit, secs, nil
}

// RateWithin reports whether a child rate can never allow more events than its
// parent: a longer child window lets the whole child limit through in one
// burst, so it needs childLimit <= parentLimit; a shorter child window repeats
// ceil(parentWindow / childWindow) times inside one parent window, so it needs
// childLimit * ceil(...) <= parentLimit. For example, under 10 per hour: 240
// per day is refused (240 at once), 1 per minute is refused (60 in an hour),
// 2 per 12 minutes is allowed (10 in an hour). Exact integers, no overflow.
// Windows must be positive.
func RateWithin(childLimit, childWindow, parentLimit, parentWindow int64) bool {
	if childLimit < 0 || parentLimit < 0 || childWindow <= 0 || parentWindow <= 0 {
		return false
	}
	if childLimit > parentLimit {
		return false
	}
	repeats := uint64(parentWindow / childWindow)
	if parentWindow%childWindow != 0 {
		repeats++
	}
	hi, lo := bits.Mul64(uint64(childLimit), repeats)
	return hi == 0 && lo <= uint64(parentLimit)
}

// rateBroader is the negation of RateWithin, argument order (child, parent).
func rateBroader(cLimit, cSecs, pLimit, pSecs int64) bool {
	return !RateWithin(cLimit, cSecs, pLimit, pSecs)
}

// policyNotWeaker reports whether the child policy is equal to or stricter
// than the parent's. Numeric values narrow by the key's name: "max*" is a
// ceiling, "min*" a floor, and any other numeric key must be restated. Other
// values must be equal in the JSON data model (true is not 1).
func policyNotWeaker(parent, child interface{}) bool {
	pobj, ok1 := parent.(map[string]interface{})
	cobj, ok2 := child.(map[string]interface{})
	if !ok1 || !ok2 {
		return false
	}
	for k, pv := range pobj {
		cv, present := cobj[k]
		if !present {
			return false
		}
		pn, pIsNum := asFloat(pv)
		cn, cIsNum := asFloat(cv)
		switch {
		case pIsNum && cIsNum:
			switch {
			case strings.HasPrefix(k, "max"):
				if cn > pn {
					return false
				}
			case strings.HasPrefix(k, "min"):
				if cn < pn {
					return false
				}
			default:
				if cn != pn {
					return false
				}
			}
		case pIsNum != cIsNum:
			return false
		case !jsonEqual(pv, cv):
			return false
		}
	}
	return true
}

// window returns a link's (validFrom, validUntil); nil when absent. A bound
// that is present but null, not a string, or not a protocol time is an error.
func window(link map[string]interface{}) (*time.Time, *time.Time, error) {
	var vf, vu *time.Time
	if raw, present := link["validFrom"]; present {
		t, err := timefmt.ParseAny(raw)
		if err != nil {
			return nil, nil, err
		}
		vf = &t
	}
	if raw, present := link["validUntil"]; present {
		t, err := timefmt.ParseAny(raw)
		if err != nil {
			return nil, nil, err
		}
		vu = &t
	}
	return vf, vu, nil
}

func intentOf(link map[string]interface{}) map[string]interface{} {
	if m, ok := link["intent"].(map[string]interface{}); ok {
		return m
	}
	return map[string]interface{}{}
}

// MalformedDimension returns the first dimension a link writes down in a form
// that cannot be compared, or "". A present dimension must be well formed:
// action and target a string or an array of strings; resource a string that
// is not unsafe; validFrom / validUntil protocol times; rate an object with an
// integer limit and a positive duration window; policy an object nested no
// deeper than 128 levels. null is malformed everywhere.
func MalformedDimension(link map[string]interface{}) string {
	if link == nil {
		return "action"
	}
	intent := map[string]interface{}{}
	if raw, present := link["intent"]; present {
		m, ok := raw.(map[string]interface{})
		if !ok {
			return "action"
		}
		intent = m
	}
	for _, dim := range []string{"action", "target"} {
		if raw, present := intent[dim]; present {
			if _, err := stringSet(raw); err != nil {
				return dim
			}
		}
	}
	if raw, present := intent["resource"]; present {
		res, ok := raw.(string)
		if !ok || ResourceIsUnsafe(res) {
			return "resource"
		}
	}
	if _, _, err := window(link); err != nil {
		return "time"
	}
	if raw, present := link["rate"]; present {
		if _, _, err := parseRate(raw); err != nil {
			return "rate"
		}
	}
	if raw, present := link["policy"]; present {
		policy, ok := raw.(map[string]interface{})
		if !ok || nestingExceeds(policy, MaxJSONNesting) {
			return "policy"
		}
	}
	return ""
}

// nonExpansion returns the offending dimension if child broadens parent, else
// "". A malformed dimension on either side is reported as that dimension: a
// child cannot erase a bound with null, and nothing can be shown to sit
// inside a malformed parent bound.
func nonExpansion(parent, child map[string]interface{}) string {
	if dim := MalformedDimension(child); dim != "" {
		return dim
	}
	if dim := MalformedDimension(parent); dim != "" {
		return dim
	}
	pIntent := intentOf(parent)
	cIntent := intentOf(child)

	// action / target: the child set must be a subset of the parent's.
	for _, dim := range []string{"action", "target"} {
		cRaw, cHas := cIntent[dim]
		pRaw, pHas := pIntent[dim]
		if cHas && pHas {
			cSet, _ := stringSet(cRaw)
			pSet, _ := stringSet(pRaw)
			for k := range cSet {
				if !pSet[k] {
					return dim
				}
			}
		}
	}

	// resource: the child resource must be a sub-resource of the parent's.
	if cRes, cHas := cIntent["resource"]; cHas {
		if pRes, pHas := pIntent["resource"]; pHas {
			cs, _ := cRes.(string)
			ps, _ := pRes.(string)
			if !ResourceWithin(cs, ps) {
				return "resource"
			}
		}
	}

	// time: the child window within the parent's, to the nanosecond.
	cf, cu, _ := window(child)
	pf, pu, _ := window(parent)
	if cf != nil && pf != nil && cf.Before(*pf) {
		return "time"
	}
	if cu != nil && pu != nil && cu.After(*pu) {
		return "time"
	}

	// rate: never a burst the parent forbids, in exact integers.
	if cRate, cHas := child["rate"]; cHas {
		if pRate, pHas := parent["rate"]; pHas {
			cl, cs, _ := parseRate(cRate)
			pl, ps, _ := parseRate(pRate)
			if rateBroader(cl, cs, pl, ps) {
				return "rate"
			}
		}
	}

	// policy: the child must be equal to or stricter than the parent.
	pPol := parent["policy"]
	if cPol, cHas := child["policy"]; cHas && pPol != nil {
		if !policyNotWeaker(pPol, cPol) {
			return "policy"
		}
	}

	// spend: an action's intent.amount stays within the parent's maxSpend.
	if pObj, ok := pPol.(map[string]interface{}); ok {
		if capRaw, hasCap := pObj["maxSpend"]; hasCap {
			if amountRaw, hasAmount := cIntent["amount"]; hasAmount {
				amount, aOK := asFloat(amountRaw)
				limit, cOK := asFloat(capRaw)
				if !aOK || !cOK || amount > limit {
					return "policy"
				}
			}
		}
	}

	return ""
}

// Inherit returns the child's effective capability: any dimension it omits is
// inherited unchanged from its parent's effective capability (Specification
// 9.2). amount is per action and is never inherited.
func Inherit(parentEffective, child map[string]interface{}) map[string]interface{} {
	out := make(map[string]interface{}, len(child)+4)
	for k, v := range child {
		out[k] = v
	}
	cIntent := map[string]interface{}{}
	if ci, ok := child["intent"].(map[string]interface{}); ok {
		for k, v := range ci {
			cIntent[k] = v
		}
	}
	if pi, ok := parentEffective["intent"].(map[string]interface{}); ok {
		for _, k := range []string{"action", "target", "resource"} {
			if _, has := cIntent[k]; !has {
				if v, ok := pi[k]; ok {
					cIntent[k] = v
				}
			}
		}
	}
	out["intent"] = cIntent
	for _, k := range []string{"rate", "policy", "validFrom", "validUntil"} {
		if v, has := out[k]; !has || v == nil {
			if pv, ok := parentEffective[k]; ok && pv != nil {
				out[k] = pv
			}
		}
	}
	return out
}

// FirstBroaderStep walks root to leaf comparing each step against its parent's
// effective capability (inherited dimensions included) and returns the first
// offending dimension, or "". A malformed dimension on the root is reported
// too.
func FirstBroaderStep(views []map[string]interface{}) string {
	if len(views) == 0 {
		return ""
	}
	if dim := MalformedDimension(views[0]); dim != "" {
		return dim
	}
	effective := views[0]
	for _, child := range views[1:] {
		if dim := nonExpansion(effective, child); dim != "" {
			return dim
		}
		effective = Inherit(effective, child)
	}
	return ""
}

// EffectiveCapability returns a grant's effective capability, inheriting from
// the grants in its own embedded delegation chain.
func EffectiveCapability(credential map[string]interface{}, includeTime bool) map[string]interface{} {
	var effective map[string]interface{}
	if subject, ok := credential["credentialSubject"].(map[string]interface{}); ok {
		var links []interface{}
		switch v := subject["delegationChain"].(type) {
		case []interface{}:
			links = v
		case []map[string]interface{}:
			for _, m := range v {
				links = append(links, m)
			}
		}
		for _, l := range links {
			link, _ := l.(map[string]interface{})
			grant, _ := link["parentCredential"].(map[string]interface{})
			if grant == nil {
				continue
			}
			view := CapabilityView(grant, includeTime)
			if effective == nil {
				effective = view
			} else {
				effective = Inherit(effective, view)
			}
		}
	}
	own := CapabilityView(credential, includeTime)
	if effective == nil {
		return own
	}
	return Inherit(effective, own)
}

// ---------------------------------------------------------------------------
// Full chain validation
// ---------------------------------------------------------------------------

func malformed(detail string) Verdict {
	return Verdict{"valid": false, "code": "malformed_delegation", "detail": detail}
}

type span struct{ from, until *time.Time }

// ValidateChain validates a delegation chain (root -> leaf) under v1.7 rules.
//
// trustedRoots nil skips the root check (the caller anchors trust elsewhere);
// a non-nil list names the trusted roots, and an empty list trusts nobody.
// revoked are link indexes the caller resolved as revoked (each 0..2^53-1).
// budget may carry maxDepth and maxCumulativeTtlSeconds (integers 0..2^53-1);
// there is no default depth limit. skew must be 0..120.
func ValidateChain(chain []interface{}, trustedRoots []string, revoked []int, budget map[string]interface{}, nowIso string, skew int64) Verdict {
	for _, idx := range revoked {
		if idx < 0 || int64(idx) > MaxSafeInteger {
			return malformed("revokedIndices must be integers from 0 to 2^53 - 1")
		}
	}
	maxDepth := int64(-1)
	maxTTL := int64(-1)
	if raw, present := budget["maxDepth"]; present {
		n, ok := asInt(raw, 0, MaxSafeInteger)
		if !ok {
			return malformed("budget.maxDepth must be an integer from 0 to 2^53 - 1")
		}
		maxDepth = n
	}
	if raw, present := budget["maxCumulativeTtlSeconds"]; present {
		n, ok := asInt(raw, 0, MaxSafeInteger)
		if !ok {
			return malformed("budget.maxCumulativeTtlSeconds must be an integer from 0 to 2^53 - 1")
		}
		maxTTL = n
	}
	if timefmt.CheckSkew(skew) != nil {
		return malformed("clockSkewSeconds must be an integer from 0 to 120")
	}
	now, err := timefmt.Parse(nowIso)
	if err != nil {
		return malformed("nowIso: " + err.Error())
	}

	if len(chain) == 0 {
		return malformed("empty delegation chain")
	}
	if maxDepth >= 0 && int64(len(chain)) > maxDepth {
		return Verdict{"valid": false, "code": "verifier_budget_exceeded", "limit": "depth"}
	}
	over, err := ChainBudgetExceeded(chain, -1)
	if err != nil {
		return malformed(err.Error())
	}
	if over != "" {
		return Verdict{"valid": false, "code": "verifier_budget_exceeded", "limit": over}
	}

	links := make([]map[string]interface{}, len(chain))
	for i, raw := range chain {
		m, ok := raw.(map[string]interface{})
		if !ok {
			return malformed(fmt.Sprintf("link %d malformed", i))
		}
		_, iOk := m["issuer"].(string)
		_, sOk := m["subject"].(string)
		intentOK := true
		if in, present := m["intent"]; present {
			_, intentOK = in.(map[string]interface{})
		}
		if !iOk || !sOk || !intentOK {
			return malformed(fmt.Sprintf("link %d malformed", i))
		}
		links[i] = m
	}

	if trustedRoots != nil {
		rootIssuer := links[0]["issuer"].(string)
		found := false
		for _, r := range trustedRoots {
			if r == rootIssuer {
				found = true
				break
			}
		}
		if !found {
			return Verdict{"valid": false, "code": "untrusted_principal"}
		}
	}

	minRevoked := -1
	for _, idx := range revoked {
		if idx < len(links) && (minRevoked == -1 || idx < minRevoked) {
			minRevoked = idx
		}
	}
	if minRevoked != -1 {
		return Verdict{"valid": false, "code": "delegation_revoked", "linkIndex": minRevoked}
	}

	if dim := MalformedDimension(links[0]); dim != "" {
		return Verdict{"valid": false, "code": "scope_exceeds_parent", "dimension": dim}
	}
	effective := links[0]
	f0, u0, _ := window(links[0])
	windows := []span{{f0, u0}}
	for i := 1; i < len(links); i++ {
		parent, child := links[i-1], links[i]
		if parent["subject"] != child["issuer"] {
			return Verdict{"valid": false, "code": "subject_issuer_mismatch", "linkIndex": i}
		}
		if dim := nonExpansion(effective, child); dim != "" {
			return Verdict{"valid": false, "code": "scope_exceeds_parent", "dimension": dim}
		}
		effective = Inherit(effective, child)
		f, u, _ := window(effective)
		windows = append(windows, span{f, u})
	}

	// Effective validity window: the latest start and the earliest end. A
	// link without a window of its own is still bounded by its ancestors'.
	var effStart, effEnd *time.Time
	for _, w := range windows {
		if w.from != nil && (effStart == nil || w.from.After(*effStart)) {
			effStart = w.from
		}
		if w.until != nil && (effEnd == nil || w.until.Before(*effEnd)) {
			effEnd = w.until
		}
	}
	if timefmt.WindowState(now, effStart, effEnd, skew) != timefmt.WindowOK {
		return Verdict{"valid": false, "code": "outside_validity_window"}
	}

	// Cumulative TTL over each link's effective (inherited) window. A link
	// with an open end has no finite TTL, so a TTL budget refuses it.
	if maxTTL >= 0 && ttlExceeded(windows, maxTTL) {
		return Verdict{"valid": false, "code": "verifier_budget_exceeded", "limit": "cumulative_ttl"}
	}

	return Verdict{"valid": true}
}

// ttlExceeded sums each window's length in nanoseconds (exact 128-bit
// arithmetic) and compares it with maxTTL seconds.
func ttlExceeded(windows []span, maxTTL int64) bool {
	var hi, lo uint64
	for _, w := range windows {
		if w.from == nil || w.until == nil {
			return true
		}
		if !w.until.After(*w.from) {
			continue
		}
		// Windows lie in years 0001-9999, so each length fits in an int64 of
		// nanoseconds only up to ~292 years; add whole seconds and
		// nanoseconds separately instead.
		secs := uint64(w.until.Unix() - w.from.Unix())
		ns := int64(w.until.Nanosecond()) - int64(w.from.Nanosecond())
		h, l := bits.Mul64(secs, 1_000_000_000)
		var c uint64
		lo, c = bits.Add64(lo, l, 0)
		hi += h + c
		if ns >= 0 {
			lo, c = bits.Add64(lo, uint64(ns), 0)
			hi += c
		} else {
			lo, c = bits.Sub64(lo, uint64(-ns), 0)
			hi -= c
		}
	}
	lh, ll := bits.Mul64(uint64(maxTTL), 1_000_000_000)
	return hi > lh || (hi == lh && lo > ll)
}

// ValidateChainJSON is the JSON boundary matching the core. Infallible.
//
// Request: {"chain": [...], "trustedRoots"?: [str], "revokedIndices"?: [int],
// "budget"?: {"maxDepth"?: int, "maxCumulativeTtlSeconds"?: int}, "nowIso":
// str, "clockSkewSeconds"?: int}. An option that is present must be well
// formed (null included); NaN and Infinity are not JSON.
func ValidateChainJSON(requestJSON string) string {
	var parsed interface{}
	if err := json.Unmarshal([]byte(requestJSON), &parsed); err != nil {
		return marshalVerdict(malformed("request json: " + truncate(err.Error())))
	}
	req, ok := parsed.(map[string]interface{})
	if !ok {
		return marshalVerdict(malformed("request must be a JSON object"))
	}
	chain, ok := req["chain"].([]interface{})
	if !ok {
		return marshalVerdict(malformed("missing chain array"))
	}
	for _, key := range []string{"trustedRoots", "revokedIndices", "budget", "nowIso", "clockSkewSeconds"} {
		if v, present := req[key]; present && v == nil {
			return marshalVerdict(malformed(key + " must not be null"))
		}
	}
	var trusted []string
	if raw, present := req["trustedRoots"]; present {
		arr, ok := raw.([]interface{})
		if !ok {
			return marshalVerdict(malformed("trustedRoots must be a list of strings"))
		}
		trusted = make([]string, 0, len(arr))
		for _, x := range arr {
			s, ok := x.(string)
			if !ok {
				return marshalVerdict(malformed("trustedRoots must be a list of strings"))
			}
			trusted = append(trusted, s)
		}
	}
	var revoked []int
	if raw, present := req["revokedIndices"]; present {
		arr, ok := raw.([]interface{})
		if !ok {
			return marshalVerdict(malformed("revokedIndices must be a list of integers"))
		}
		for _, x := range arr {
			n, ok := asInt(x, 0, MaxSafeInteger)
			if !ok {
				return marshalVerdict(malformed("revokedIndices must be integers from 0 to 2^53 - 1"))
			}
			revoked = append(revoked, int(n))
		}
	}
	var budget map[string]interface{}
	if raw, present := req["budget"]; present {
		b, ok := raw.(map[string]interface{})
		if !ok {
			return marshalVerdict(malformed("budget must be an object"))
		}
		budget = b
	}
	skew := int64(30)
	if raw, present := req["clockSkewSeconds"]; present {
		n, ok := asInt(raw, 0, timefmt.MaxClockSkewSeconds)
		if !ok {
			return marshalVerdict(malformed("clockSkewSeconds must be an integer from 0 to 120"))
		}
		skew = n
	}
	now := ""
	if raw, present := req["nowIso"]; present {
		s, ok := raw.(string)
		if !ok {
			return marshalVerdict(malformed("nowIso must be a protocol time"))
		}
		now = s
	}
	return marshalVerdict(ValidateChain(chain, trusted, revoked, budget, now, skew))
}

func marshalVerdict(v Verdict) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// NonExpansion returns the offending dimension if child broadens parent, else
// "". It is the exported form of the rule ValidateChain applies, so credential
// verifiers and signers use the same comparison.
func NonExpansion(parent, child map[string]interface{}) string {
	return nonExpansion(parent, child)
}

// CapabilityView maps a signed Vouch credential onto the six-dimension link
// shape NonExpansion compares (Specification 9.2): action / target / resource
// from credentialSubject.intent, time from validFrom / validUntil, rate and
// policy from intent.rate / intent.policy, subject from intent.delegatee. A
// key that is present keeps its value (null included), so the comparison sees
// exactly what was signed. Mirrors vouch.attenuation.capability_view (Python
// reference).
func CapabilityView(credential map[string]interface{}, includeTime bool) map[string]interface{} {
	intent := map[string]interface{}{}
	if subject, ok := credential["credentialSubject"].(map[string]interface{}); ok {
		if in, ok := subject["intent"].(map[string]interface{}); ok {
			intent = in
		}
	}
	var issuer interface{}
	switch v := credential["issuer"].(type) {
	case string:
		issuer = v
	case []interface{}:
		if len(v) > 0 {
			issuer = v[0]
		}
	}
	dims := map[string]interface{}{}
	for _, k := range []string{"action", "target", "resource", "amount"} {
		if v, ok := intent[k]; ok {
			dims[k] = v
		}
	}
	view := map[string]interface{}{
		"issuer":  issuer,
		"subject": intent["delegatee"],
		"intent":  dims,
	}
	if includeTime {
		for _, k := range []string{"validFrom", "validUntil"} {
			if v, ok := credential[k]; ok {
				view[k] = v
			}
		}
	}
	for _, k := range []string{"rate", "policy"} {
		if v, ok := intent[k]; ok {
			view[k] = v
		}
	}
	return view
}
