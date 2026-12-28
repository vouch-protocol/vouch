package policy

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/jcs"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// rulesSource is where an error in Rules says it was found, as a file's name
// would.
const rulesSource = "<rules>"

// Rules are allow rules written in Go, in place of a vouch-policy.json:
//
//	gate, err := policy.NewRules(policy.WithTarget("crm"), policy.WithTrustedRoot("did:web:yourcompany.com")).
//		Allow("read_customer", "customers/**").
//		Allow("send_email", "mail/**", policy.WithTier("sensitive")).
//		Guard()
//
// Nothing is allowed by default. Rules writes the policy document a file would
// hold and reads it with the loader the file goes through (Parse), so it is
// checked the same way and a mistake gives the same message.
//
// Rules never changes: each Allow gives a new one. A mistake stays with it: Err
// says what is wrong, and Policy, Guard and json.Marshal give that error, so
// rules with a mistake in them never let a call run.
type Rules struct {
	top     obj
	entries []ruleEntry
	err     error
}

// ruleEntry is one allow entry, and whose calls it is for.
type ruleEntry struct {
	did   string
	entry obj
}

// RulesOption says something about the policy as a whole, for NewRules.
type RulesOption func(*rulesSettings)

type rulesSettings struct {
	top obj
	// The DIDs each option named; nil when the option was not given.
	root, roots, issuers *[]string
	// keys is trust.keys as WithTrustKey pins them; nil when none was.
	keys obj
	err  error
}

// name adds DIDs to one of the lists above, which counts as given from then on.
func name(list **[]string, dids []string) {
	if *list == nil {
		*list = &[]string{}
	}
	**list = append(**list, dids...)
}

// RuleOption says more about one rule, for Rules.Allow.
type RuleOption func(*ruleEntry)

// WithTarget is the policy's target: the name callers sign for, which a rule
// takes when it names none.
func WithTarget(target string) RulesOption { return section("target", target) }

// WithTrustedRoot names who may start a chain of grants (the policy's
// trust.roots): one DID, or several. A bare domain is short for its did:web.
// With none it trusts nobody.
func WithTrustedRoot(dids ...string) RulesOption {
	return func(s *rulesSettings) { name(&s.root, dids) }
}

// WithIssuers names who may call on their own, with no grant (the policy's
// trust.issuers).
func WithIssuers(dids ...string) RulesOption {
	return func(s *rulesSettings) { name(&s.issuers, dids) }
}

// WithTrustKey pins an issuer's keys (the policy's trust.keys): its Ed25519
// Multikey ("z..."), and its ML-DSA Multikey ("u...") for its post-quantum
// proof, or "" for none. A did:key names only its Ed25519 key, so pin its
// ML-DSA key here: without it, its post-quantum credentials and grants are
// refused. Once pinned, its ML-DSA proof is always required. Each DID is
// pinned once.
func WithTrustKey(did, ed25519, mldsa string) RulesOption {
	return func(s *rulesSettings) {
		if s.keys == nil {
			s.keys = obj{}
		}
		if _, twice := s.keys[did]; twice {
			s.refuse(fmt.Sprintf("the keys of %s are pinned twice: pin them once", did))
			return
		}
		pin := obj{"ed25519": ed25519}
		if mldsa != "" {
			pin["mldsa"] = mldsa
		}
		s.keys[did] = pin
	}
}

// WithSection gives any other part of a policy, as the file writes it:
//
//	policy.WithSection("credential", map[string]any{"maxLifetime": "10m"})
//
// "trust" may be given beside WithTrustedRoot, WithIssuers and
// WithTrustKey, as long as nothing in it is given twice.
func WithSection(name string, value any) RulesOption { return section(name, value) }

func section(name string, value any) RulesOption {
	return func(s *rulesSettings) {
		if name == "rules" {
			s.refuse("add rules with Allow(...), one at a time")
			return
		}
		plain, err := plainCopy(value)
		if err != nil {
			s.refuse(err.Error())
			return
		}
		held, given := s.top[name]
		if !given {
			s.top[name] = plain
			return
		}
		have, isObj := held.(obj)
		more, areObj := plain.(obj)
		if name != "trust" || !isObj || !areObj {
			s.refuse(fmt.Sprintf("%q is given twice", name))
			return
		}
		for key, v := range more {
			if _, twice := have[key]; twice {
				s.refuse(fmt.Sprintf("trust.%s is given twice", key))
				return
			}
			have[key] = v
		}
	}
}

func (s *rulesSettings) refuse(why string) {
	if s.err == nil {
		s.err = newError(why)
	}
}

// ForDID says whose calls the rule is for. Without it the rule is for every
// caller the policy trusts.
func ForDID(did string) RuleOption { return func(e *ruleEntry) { e.did = did } }

// ForTarget is the rule's target, when it is not the one WithTarget gave.
func ForTarget(target string) RuleOption { return func(e *ruleEntry) { e.entry["target"] = target } }

// WithTier is the rule's tier: "routine", "sensitive" or "critical".
func WithTier(tier string) RuleOption { return func(e *ruleEntry) { e.entry["tier"] = tier } }

// WithExcept is what the rule leaves out of its resource: 1 to 64 patterns,
// such as "reports/private/**". No other rule opens them. Given more than once,
// the patterns add up.
func WithExcept(patterns ...string) RuleOption {
	given := make([]any, 0, len(patterns))
	for _, pattern := range patterns {
		given = append(given, pattern)
	}
	return func(e *ruleEntry) {
		held, _ := e.entry["except"].([]any)
		e.entry["except"] = append(append([]any{}, held...), given...)
	}
}

// WithID is a name for the rule, shown in each decision it makes.
func WithID(id string) RuleOption { return func(e *ruleEntry) { e.entry["id"] = id } }

// NewRules starts with no rule, so it allows nothing. Add rules with Allow.
func NewRules(opts ...RulesOption) *Rules {
	s := &rulesSettings{top: obj{"version": 1}}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	for key, dids := range map[string]*[]string{"roots": s.root, "issuers": s.issuers} {
		if dids != nil {
			WithSection("trust", map[string][]string{key: *dids})(s)
		}
	}
	if s.keys != nil {
		WithSection("trust", obj{"keys": s.keys})(s)
	}
	made := &Rules{top: s.top, err: s.err}
	return made.checked()
}

// Allow gives new Rules that also allow action on resource. The rule needs
// both: action is the tool or action name, or "*" for any, and resource is what
// it may act on, a pattern such as "reports/**" (any depth) or "reports/*" (one
// level). It needs a target too, its own (ForTarget) or the one for all rules
// (WithTarget).
//
// Each rule is checked as it is added, as the file's loader checks it.
func (r *Rules) Allow(action, resource string, opts ...RuleOption) *Rules {
	if r.err != nil {
		return r
	}
	rule := ruleEntry{did: Any, entry: obj{"action": action, "resource": resource}}
	for _, opt := range opts {
		if opt != nil {
			opt(&rule)
		}
	}
	// The capacity is cut to the length, so that two Allows on the same Rules
	// never write over each other.
	held := r.entries[:len(r.entries):len(r.entries)]
	made := &Rules{top: r.top, entries: append(held, rule)}
	return made.checked()
}

// checked is r, with what is wrong with it in r.err.
func (r *Rules) checked() *Rules {
	if r.err == nil {
		_, r.err = r.read(func(string) string { return "" })
	}
	return r
}

// Err is what is wrong with these rules, or nil. It holds one line for each
// problem, as a policy file's error does:
//
//	<rules>: /rules/0/allow/1/resource: must be a non-empty string
func (r *Rules) Err() error { return r.err }

// Policy is the policy these rules are, for every place that takes one.
// VOUCH_REPLAY_STORE counts, as it does for a file.
func (r *Rules) Policy() (*Policy, error) {
	if r.err != nil {
		return nil, r.err
	}
	return r.read(os.Getenv)
}

// Guard builds the guard these rules describe, as Policy.Guard does.
func (r *Rules) Guard(opts ...signer.GuardOption) (*signer.Guard, error) {
	p, err := r.Policy()
	if err != nil {
		return nil, err
	}
	return p.Guard(opts...)
}

// MarshalJSON writes the policy file these rules are. Save it as
// vouch-policy.json when the rules outgrow the code.
func (r *Rules) MarshalJSON() ([]byte, error) {
	if r.err != nil {
		return nil, r.err
	}
	return r.text()
}

// read reads the document with the loader a file goes through.
func (r *Rules) read(getenv func(string) string) (*Policy, error) {
	raw, err := r.text()
	if err != nil {
		return nil, err
	}
	return Parse(raw, rulesSource, getenv)
}

// text is the policy document as JSON. Rules for the same caller, one after
// another, share a block, as a person would write them.
func (r *Rules) text() ([]byte, error) {
	blocks := []obj{}
	for i, e := range r.entries {
		if i == 0 || r.entries[i-1].did != e.did {
			blocks = append(blocks, obj{"did": e.did, "allow": []obj{}})
		}
		last := blocks[len(blocks)-1]
		last["allow"] = append(last["allow"].([]obj), e.entry)
	}
	document := obj{"rules": blocks}
	for name, value := range r.top {
		document[name] = value
	}
	return policyJSON(document)
}

// policyJSON is a value as the JSON a policy file would hold. A value JSON
// cannot hold (NaN, a function) and text that is not UTF-8 are refused, as no
// file could hold them.
func policyJSON(value any) ([]byte, error) {
	raw, err := jcs.Canonicalize(value)
	if err != nil {
		return nil, newError(fmt.Sprintf("%s: holds a value a policy file cannot hold (%v)", rulesSource, err))
	}
	return raw, nil
}

// plainCopy is a copy of value as plain JSON values, so that nothing the
// caller changes later changes these rules.
func plainCopy(value any) (any, error) {
	raw, err := policyJSON(value)
	if err != nil {
		return nil, err
	}
	var plain any
	if err := json.Unmarshal(raw, &plain); err != nil {
		return nil, newError(fmt.Sprintf("%s: holds a value a policy file cannot hold (%v)", rulesSource, err))
	}
	return plain, nil
}
