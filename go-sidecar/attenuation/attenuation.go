// Package attenuation implements the v1.7 capability-attenuation rule: the
// non-expansion check over the six delegation dimensions, verifier cost
// budgets, and chain-cascade revocation (Specification 9.3-9.6).
//
// Every rule runs in the Rust core (vouch_core::attenuation, through
// internal/core), the same code every SDK calls; this package is the Go API
// over it. Checked against test-vectors/delegation-attenuation.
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
	"unicode/utf8"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
)

// MaxSafeInteger is the largest integer every language represents exactly.
const MaxSafeInteger = 9_007_199_254_740_991

// MaxJSONNesting is the deepest JSON nesting a delegation chain may have.
const MaxJSONNesting = 128

// MaxChainBytes is the largest JCS encoding a delegation chain may have.
const MaxChainBytes = 1024 * 1024

// Verdict is ValidateChain's answer: {"valid": true} or {"valid": false,
// "code", "detail", ...}.
type Verdict map[string]interface{}

// rule runs one capability rule in the core. It returns the rule's value,
// or the rule's error text.
func rule(request map[string]interface{}) (interface{}, error) {
	answer, err := core.AttenuationRules(request)
	if err != nil {
		return nil, err
	}
	var out struct {
		OK    interface{} `json:"ok"`
		Error *string     `json:"error"`
	}
	if err := json.Unmarshal(answer, &out); err != nil {
		return nil, err
	}
	if out.Error != nil {
		return nil, errors.New(*out.Error)
	}
	return out.OK, nil
}

func str(v interface{}) string {
	s, _ := v.(string)
	return s
}

func view(v interface{}) map[string]interface{} {
	m, _ := v.(map[string]interface{})
	return m
}

// plain reports whether v has a JSON form the core reads as given (no
// non-finite number, no string that is not UTF-8).
func plain(v interface{}) error {
	b, err := core.Marshal(v)
	if err != nil {
		return err
	}
	if !utf8.Valid(b) {
		return errors.New("not UTF-8")
	}
	return checkStrings(v)
}

func checkStrings(v interface{}) error {
	switch x := v.(type) {
	case string:
		if !utf8.ValidString(x) {
			return errors.New("a string is not UTF-8")
		}
	case map[string]interface{}:
		for k, item := range x {
			if !utf8.ValidString(k) {
				return errors.New("a string is not UTF-8")
			}
			if err := checkStrings(item); err != nil {
				return err
			}
		}
	case []interface{}:
		for _, item := range x {
			if err := checkStrings(item); err != nil {
				return err
			}
		}
	case []map[string]interface{}:
		for _, item := range x {
			if err := checkStrings(item); err != nil {
				return err
			}
		}
	}
	return nil
}

// nestingExceeds reports whether v nests deeper than limit levels.
func nestingExceeds(v interface{}, limit int) bool {
	type frame struct {
		v     interface{}
		depth int
	}
	stack := []frame{{v, 1}}
	for len(stack) > 0 {
		f := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		switch x := f.v.(type) {
		case map[string]interface{}:
			if f.depth > limit {
				return true
			}
			for _, item := range x {
				stack = append(stack, frame{item, f.depth + 1})
			}
		case []interface{}:
			if f.depth > limit {
				return true
			}
			for _, item := range x {
				stack = append(stack, frame{item, f.depth + 1})
			}
		case []map[string]interface{}:
			if f.depth > limit {
				return true
			}
			for _, item := range x {
				stack = append(stack, frame{item, f.depth + 1})
			}
		}
	}
	return false
}

// EncodedSize returns the UTF-8 length of the JCS (RFC 8785) form of v, the
// measure every implementation uses for the chain size guard. It refuses
// values that are not plain JSON (a non-finite number, a type JSON cannot
// carry) or that nest deeper than MaxJSONNesting.
func EncodedSize(v interface{}) (int, error) {
	if nestingExceeds(v, MaxJSONNesting) {
		return 0, errors.New("delegation chain nests too deeply")
	}
	if err := plain(v); err != nil {
		return 0, errors.New("delegation chain is not plain JSON: " + err.Error())
	}
	ok, err := rule(map[string]interface{}{"fn": "encodedSize", "value": v})
	if err != nil {
		return 0, err
	}
	n, _ := ok.(float64)
	return int(n), nil
}

// ChainBudgetExceeded returns the cost limit a delegation chain breaks, or
// "": "depth" when maxDepth >= 0 and the chain has more links, "size" when its
// JCS encoding is larger than MaxChainBytes. There is no default depth limit
// (pass maxDepth < 0). It errors when the chain is not plain JSON or nests
// deeper than 128 levels. Run it before checking any signature.
func ChainBudgetExceeded(chain interface{}, maxDepth int64) (string, error) {
	if nestingExceeds(chain, MaxJSONNesting) && maxDepth < 0 {
		return "", errors.New("delegation chain nests too deeply")
	}
	if err := plain(chain); err != nil {
		return "", errors.New("delegation chain is not plain JSON: " + err.Error())
	}
	request := map[string]interface{}{"fn": "chainBudgetExceeded", "chain": chain}
	if maxDepth >= 0 {
		request["maxDepth"] = maxDepth
	}
	ok, err := rule(request)
	if err != nil {
		return "", err
	}
	return str(ok), nil
}

// ResourceIsUnsafe reports whether a resource holds a backslash, %2F or %5C
// (any case), an ASCII control character, or a "." or ".." path segment
// (also spelled with %2e).
func ResourceIsUnsafe(resource string) bool {
	ok, err := rule(map[string]interface{}{"fn": "resourceIsUnsafe", "resource": resource})
	b, _ := ok.(bool)
	return err != nil || b
}

// ResourceWithin reports whether child is parent or a path below it (and
// neither is unsafe).
func ResourceWithin(child, parent string) bool {
	ok, err := rule(map[string]interface{}{"fn": "resourceWithin", "child": child, "parent": parent})
	b, _ := ok.(bool)
	return err == nil && b
}

// ParseDurationSeconds returns the seconds in an ISO-8601 duration
// P[nM][nD][T[nH][nM][nS]]. Digits are ASCII, every field and the total are
// at most 2^53 - 1, and at least one field is present.
func ParseDurationSeconds(v interface{}) (int64, error) {
	s, isString := v.(string)
	if !isString {
		return 0, errors.New("a duration is a string")
	}
	ok, err := rule(map[string]interface{}{"fn": "parseDurationSeconds", "value": s})
	if err != nil {
		return 0, err
	}
	n, _ := ok.(float64)
	return int64(n), nil
}

// RateWithin reports whether a child rate of childLimit per childWindow
// seconds stays within a parent rate, bursts included: cl <= pl and
// cl * ceil(pw / cw) <= pl, in exact integers. Windows must be positive.
func RateWithin(childLimit, childWindow, parentLimit, parentWindow int64) bool {
	ok, err := rule(map[string]interface{}{
		"fn":          "rateWithin",
		"childLimit":  childLimit,
		"childWindow": childWindow,
		"parentLimit": parentLimit, "parentWindow": parentWindow,
	})
	b, _ := ok.(bool)
	return err == nil && b
}

// MalformedDimension returns the first dimension a link writes down that is
// not well formed, or "".
func MalformedDimension(link map[string]interface{}) string {
	if plain(link) != nil {
		return "intent"
	}
	ok, err := rule(map[string]interface{}{"fn": "malformedDimension", "link": link})
	if err != nil {
		return "intent"
	}
	return str(ok)
}

// Inherit returns a child's effective capability: the dimensions it leaves
// out are taken from its parent's effective capability.
func Inherit(parentEffective, child map[string]interface{}) map[string]interface{} {
	ok, _ := rule(map[string]interface{}{"fn": "inherit", "parentEffective": parentEffective, "child": child})
	return view(ok)
}

// FirstBroaderStep walks views root to leaf comparing each step against its
// parent's effective capability, and returns the first offending dimension
// (a malformed dimension on the root too), or "".
func FirstBroaderStep(views []map[string]interface{}) string {
	if views == nil {
		views = []map[string]interface{}{}
	}
	if plain(views) != nil {
		return "intent"
	}
	ok, err := rule(map[string]interface{}{"fn": "firstBroaderStep", "views": views})
	if err != nil {
		return "intent"
	}
	return str(ok)
}

// EffectiveCapability returns a grant's effective capability, inheriting from
// the grants in its own embedded delegation chain.
func EffectiveCapability(credential map[string]interface{}, includeTime bool) map[string]interface{} {
	ok, _ := rule(map[string]interface{}{"fn": "effectiveCapability", "credential": credential, "includeTime": includeTime})
	return view(ok)
}

// NonExpansion returns the offending dimension if child broadens parent, else
// "". It is the rule ValidateChain applies, so credential verifiers and
// signers use the same comparison.
func NonExpansion(parent, child map[string]interface{}) string {
	if plain(parent) != nil || plain(child) != nil {
		return "intent"
	}
	ok, err := rule(map[string]interface{}{"fn": "nonExpansion", "parent": parent, "child": child})
	if err != nil {
		return "intent"
	}
	return str(ok)
}

// CapabilityView maps a signed Vouch credential onto the six-dimension link
// shape NonExpansion compares (Specification 9.2): action / target / resource
// from credentialSubject.intent, time from validFrom / validUntil, rate and
// policy from intent.rate / intent.policy, subject from intent.delegatee. A
// key that is present keeps its value (null included), so the comparison sees
// exactly what was signed.
func CapabilityView(credential map[string]interface{}, includeTime bool) map[string]interface{} {
	ok, _ := rule(map[string]interface{}{"fn": "capabilityView", "credential": credential, "includeTime": includeTime})
	return view(ok)
}

// ValidateChain validates a delegation chain (root -> leaf) under v1.7 rules.
//
// trustedRoots nil skips the root check (the caller anchors trust elsewhere);
// a non-nil list names the trusted roots, and an empty list trusts nobody.
// revoked are link indexes the caller resolved as revoked (each 0..2^53-1).
// budget may carry maxDepth and maxCumulativeTtlSeconds (integers 0..2^53-1);
// there is no default depth limit. skew must be 0..120.
func ValidateChain(chain []interface{}, trustedRoots []string, revoked []int, budget map[string]interface{}, nowIso string, skew int64) Verdict {
	if chain == nil {
		chain = []interface{}{}
	}
	request := map[string]interface{}{"chain": chain, "nowIso": nowIso, "clockSkewSeconds": skew}
	if trustedRoots != nil {
		request["trustedRoots"] = trustedRoots
	}
	if revoked != nil {
		request["revokedIndices"] = revoked
	}
	if budget != nil {
		request["budget"] = budget
	}
	text, err := core.Marshal(request)
	if err != nil {
		return Verdict{"valid": false, "code": "malformed_delegation", "detail": "the chain is not plain JSON"}
	}
	var out Verdict
	if err := json.Unmarshal([]byte(ValidateChainJSON(string(text))), &out); err != nil {
		return Verdict{"valid": false, "code": "malformed_delegation", "detail": "no verdict"}
	}
	return out
}

// ValidateChainJSON is ValidateChain as JSON text in and out.
//
// Request: {"chain": [...], "trustedRoots"?: [str], "revokedIndices"?: [int],
// "budget"?: {"maxDepth"?: int, "maxCumulativeTtlSeconds"?: int}, "nowIso":
// str, "clockSkewSeconds"?: int}. An option that is present must be well
// formed (null included); NaN and Infinity are not JSON.
func ValidateChainJSON(requestJSON string) string {
	if !utf8.ValidString(requestJSON) {
		return `{"code":"malformed_delegation","detail":"request json: not valid UTF-8 JSON text","valid":false}`
	}
	out, err := core.ValidateDelegationChain([]byte(requestJSON))
	if err != nil {
		b, _ := json.Marshal(Verdict{"valid": false, "code": "malformed_delegation", "detail": "request json: " + err.Error()})
		return string(b)
	}
	return string(out)
}
