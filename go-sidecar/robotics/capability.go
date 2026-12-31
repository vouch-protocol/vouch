// Physical capability scope for robots (Phase 5.3), Go.
//
// Mirrors vouch/robotics/capability.py and the TypeScript SDK. Extends capability
// attenuation to the physical world: max force and speed, a slower speed cap near
// humans, allowed zones, and shift windows, carried in a signed credential so the
// bound is cryptographically enforceable. A controller checks a proposed action
// against the granted scope before actuating, and a delegated scope must attenuate
// (narrow, never broaden) its parent.
//
// CheckPhysicalAction and Attenuates accept a scope as map[string]any, which is
// both how the builder assembles it and how it arrives after a cross-language
// JSON verify (numbers as float64, arrays as []any of map[string]any). The
// coercion helpers below handle both shapes so the same scope verified in Python
// or TypeScript checks identically in Go.
package robotics

import (
	"math"
	"strings"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// PhysicalScopeType is the credential type for a physical capability scope.
const PhysicalScopeType = "PhysicalCapabilityScope"

// PhysicalAction is a proposed actuation to check against a scope. Pointer
// numerics distinguish "not specified" from a meaningful zero (0 N is a real
// force bound).
//
// NearHumans true says a person is near. NoHumansNear true says no person is
// near. With neither set the action does not say, and it is checked as if a
// person were near, so the lower near-human speed cap applies. With both set
// it is checked as near.
type PhysicalAction struct {
	ForceN     *float64
	SpeedMps   *float64
	NearHumans bool
	Zone       string // "" = not specified, unless ZoneGiven
	TimeHm     string // "HH:MM" local; "" = not specified, unless TimeHmGiven
	// ZoneGiven and TimeHmGiven say that Zone or TimeHm was given even when
	// it is "". An empty zone given this way is not in any allowedZones list,
	// and an empty time is not a time, so the check refuses them, as Python
	// does for zone="" and time_hm="".
	ZoneGiven   bool
	TimeHmGiven bool
	// NoHumansNear says no person is near. See the type comment.
	NoHumansNear bool
}

// CheckResult is the outcome of CheckPhysicalAction.
type CheckResult struct {
	OK      bool
	Reasons []string
}

// ShiftWindow is an allowed time-of-day window, "HH:MM" start and end.
type ShiftWindow struct {
	Start string
	End   string
}

// BuildPhysicalScopeOptions configures BuildPhysicalScopeCredential. Pointer
// numerics omit the field when nil.
type BuildPhysicalScopeOptions struct {
	SubjectDID            string
	MaxForceN             *float64
	MaxSpeedMps           *float64
	MaxSpeedNearHumansMps *float64
	AllowedZones          []string      // nil omits the field
	ShiftWindows          []ShiftWindow // nil omits the field
	ValidSeconds          int           // 0 omits validUntil
	ValidFrom             time.Time     // zero uses now
	// PostQuantum says whether the credential carries the ML-DSA proof beside
	// the Ed25519 one. nil, the default, means yes, so the signer needs its
	// ML-DSA key. signer.Bool(false) signs with the Ed25519 key alone.
	PostQuantum *bool
}

// BuildPhysicalScopeCredential builds a signed PhysicalCapabilityScope credential.
func BuildPhysicalScopeCredential(s *signer.Signer, opts BuildPhysicalScopeOptions) (map[string]any, error) {
	p := map[string]any{"issuerDid": s.DID(), "subjectDid": opts.SubjectDID}
	if opts.MaxForceN != nil {
		p["maxForceN"] = *opts.MaxForceN
	}
	if opts.MaxSpeedMps != nil {
		p["maxSpeedMps"] = *opts.MaxSpeedMps
	}
	if opts.MaxSpeedNearHumansMps != nil {
		p["maxSpeedNearHumansMps"] = *opts.MaxSpeedNearHumansMps
	}
	if opts.AllowedZones != nil {
		p["allowedZones"] = strsToAny(opts.AllowedZones)
	}
	if opts.ShiftWindows != nil {
		ws := make([]any, len(opts.ShiftWindows))
		for i, w := range opts.ShiftWindows {
			ws[i] = map[string]any{"start": w.Start, "end": w.End}
		}
		p["shiftWindows"] = ws
	}
	if _, err := windowArgs(p, opts.ValidFrom, opts.ValidSeconds, "validFrom"); err != nil {
		return nil, err
	}
	return build(s, "build_physical_scope_credential", withParams(p), opts.PostQuantum)
}

// CapKeys are the numeric caps a physical scope may set.
var CapKeys = []string{"maxForceN", "maxSpeedMps", "maxSpeedNearHumansMps"}

// ScopeKeys are every dimension a physical scope may set.
var ScopeKeys = []string{"maxForceN", "maxSpeedMps", "maxSpeedNearHumansMps", "allowedZones", "shiftWindows"}

// ParseHM returns minutes since midnight for a strict "HH:MM" string
// (00:00-23:59), or false.
func ParseHM(value string) (int, bool) {
	v, err := rcallValue("parse_hm", withParams(map[string]any{"value": value}))
	n, ok := v.(int)
	return n, err == nil && ok
}

// ValidCap reports a usable physical cap: a finite, non-negative number
// (never a boolean).
func ValidCap(v any) bool {
	n, ok := FiniteNumber(v)
	return ok && n >= 0
}

// ScopeProblems lists why the scope itself cannot be read; empty when the
// scope sets at least one limit, has only the five scope members, and every
// set dimension is well-formed.
func ScopeProblems(scope map[string]any) []string {
	if scope == nil {
		return []string{"scope_malformed: not an object"}
	}
	v, err := rcallValue("scope_problems", withParams(map[string]any{"scope": scope}))
	if err != nil {
		return []string{"scope_malformed: " + err.Error()}
	}
	list, _ := v.([]any)
	var out []string
	for _, r := range list {
		if s, ok := r.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// VerifyPhysicalScopeCredential verifies a PhysicalCapabilityScope credential
// and returns its physicalScope: the proof bound to the issuer, the window at
// now (validFrom required; zero = host clock), a well-formed scope with no
// unknown dimension (a misspelt cap would otherwise limit nothing), and, when
// subjectDID is not "", that subject.
func VerifyPhysicalScopeCredential(cred map[string]any, keys Keys, subjectDID string, now time.Time) (bool, map[string]any) {
	req, ok := singleKey(cred, keys, "publicKey")
	if !ok || cred == nil {
		return false, nil
	}
	if subjectDID != "" {
		req["subjectDid"] = subjectDID
	}
	verified, err := rcallObject("verify_physical_scope_credential", with(req,
		"credential", cred, "now", nowArg(now)))
	if err != nil || verified == nil {
		return false, nil
	}
	// The core verified this credential's own scope; hand back the caller's map.
	subject, _ := cred["credentialSubject"].(map[string]any)
	if scope, ok := subject["physicalScope"].(map[string]any); ok {
		return true, scope
	}
	return true, verified
}

// CheckPhysicalAction checks a proposed physical action against a physical
// scope object, returning ok plus a reason for each violation. A scope the
// check cannot read in full (a member it does not know, no limit at all, or a
// dimension that is set but malformed) allows nothing, and so does an action
// value that is not a finite non-negative number or not a strict HH:MM. The
// action must give every value the scope limits (ForceN for maxForceN,
// SpeedMps for either speed cap, Zone for allowedZones, TimeHm for
// shiftWindows); a value left out is refused as field_missing. An action
// that sets neither NearHumans nor NoHumansNear is checked as if a person
// were near. An empty zone or shift-window list allows nothing. Near humans,
// the speed cap is the lower of maxSpeedMps and maxSpeedNearHumansMps.
func CheckPhysicalAction(scope map[string]any, action PhysicalAction) CheckResult {
	a, reasons := actionJSON(action)
	if len(reasons) > 0 {
		if p := ScopeProblems(scope); len(p) > 0 {
			return CheckResult{OK: false, Reasons: p}
		}
		return CheckResult{OK: false, Reasons: reasons}
	}
	res, err := rcallObject("check_physical_action_scope", map[string]any{"scope": scope, "action": a})
	if err != nil {
		return CheckResult{OK: false, Reasons: []string{"scope_malformed: " + err.Error()}}
	}
	out := CheckResult{OK: res["ok"] == true}
	for _, r := range toStrSlice(res["reasons"]) {
		out.Reasons = append(out.Reasons, r)
	}
	return out
}

// ReasonScopeNotVerified is the one reason when the scope credential is
// refused. These are the core's own words, so every Vouch Protocol SDK gives
// the same text.
const ReasonScopeNotVerified = "scope credential does not verify"

// reasonPinAlone follows ReasonScopeNotVerified when the caller gave
// PinnedDID and no key.
const reasonPinAlone = "PinnedDID names the issuer and holds no key, and a scope needs the issuer's key: " +
	"pass BareKey(key) or KeyFor(did, key)"

// CheckSignedPhysicalAction checks a proposed physical action against a
// signed scope credential.
//
// Use it at a border, where the scope comes from someone else. It checks the
// signature first. Only a scope whose credential verifies is used. It answers
// what VerifyPhysicalScopeCredential and then CheckPhysicalAction give
// together, with the credential read once.
//
// CheckPhysicalAction is different: it takes a plain scope and checks no
// signature. Every Vouch Protocol SDK has this function under the same name.
//
// keys is the key of the credential's issuer. When subjectDID is not "", the
// credential must be about that robot. now is the verifier's clock (zero =
// host clock). An action value that cannot be read gives the same reasons as
// CheckPhysicalAction. A credential that does not verify gives OK false and
// the one reason ReasonScopeNotVerified. PinnedDID alone is refused, as in
// every Vouch Protocol SDK, with a second reason that says what to pass.
func CheckSignedPhysicalAction(cred map[string]any, action PhysicalAction, keys Keys, subjectDID string, now time.Time) CheckResult {
	// The action's own values are judged before any scope: the plain check
	// runs against a stand-in scope and only its reasons about the action are
	// kept.
	var unreadable []string
	for _, r := range CheckPhysicalAction(map[string]any{"maxForceN": 0}, action).Reasons {
		if strings.HasPrefix(r, "action_malformed:") {
			unreadable = append(unreadable, r)
		}
	}
	if len(unreadable) > 0 {
		return CheckResult{OK: false, Reasons: unreadable}
	}
	refused := CheckResult{OK: false, Reasons: []string{ReasonScopeNotVerified}}
	if keys.Pinned != "" && NoKeySource(keys) {
		refused.Reasons = append(refused.Reasons, reasonPinAlone)
		return refused
	}
	a, problems := actionJSON(action)
	if len(problems) > 0 {
		return refused
	}
	req, ok := singleKey(cred, keys, "publicKey")
	if !ok || cred == nil {
		return refused
	}
	if subjectDID != "" {
		req["robotDid"] = subjectDID
	}
	res, err := rcallObject("check_physical_action", with(req,
		"scopeCredential", cred, "action", a, "now", nowArg(now)))
	if err != nil || res == nil {
		return refused
	}
	if _, isList := res["reasons"].([]any); !isList {
		return refused
	}
	if res["ok"] == true {
		return CheckResult{OK: true}
	}
	reasons := toStrSlice(res["reasons"])
	if len(reasons) == 0 {
		return refused
	}
	return CheckResult{OK: false, Reasons: reasons}
}

// actionJSON is action as the core reads it. A force or speed that is NaN or
// infinite has no JSON form, so it is reported here, with the core's words.
func actionJSON(action PhysicalAction) (map[string]any, []string) {
	a := map[string]any{}
	// Left out, nearHumans counts as true in the core.
	if action.NearHumans {
		a["nearHumans"] = true
	} else if action.NoHumansNear {
		a["nearHumans"] = false
	}
	var reasons []string
	for _, f := range []struct {
		name, key string
		v         *float64
	}{{"force_n", "forceN", action.ForceN}, {"speed_mps", "speedMps", action.SpeedMps}} {
		if f.v == nil {
			continue
		}
		if math.IsNaN(*f.v) || math.IsInf(*f.v, 0) {
			reasons = append(reasons, "action_malformed: "+f.name+" is not a finite non-negative number")
			continue
		}
		a[f.key] = *f.v
	}
	if action.Zone != "" || action.ZoneGiven {
		a["zone"] = action.Zone
	}
	if action.TimeHm != "" || action.TimeHmGiven {
		a["timeHm"] = action.TimeHm
	}
	return a, reasons
}

// Attenuates reports whether child is a valid attenuation of parent: never
// broader on any physical dimension. Both scopes must be well-formed; for
// every dimension the parent sets, the child must set it too and be no
// broader (a cap no higher, a NON-EMPTY subset of zones, a NON-EMPTY list of
// windows each inside some parent window). Leaving a dimension out, or an
// empty list, is never an attenuation of a parent that limits it.
func Attenuates(parent, child map[string]any) bool {
	if parent == nil || child == nil {
		return false
	}
	ok, err := rcallBool("attenuates", map[string]any{"parent": parent, "child": child})
	return err == nil && ok
}

// scopeNum reads a numeric scope field (never a boolean).
func scopeNum(scope map[string]any, key string) (float64, bool) {
	v, ok := scope[key]
	if !ok {
		return 0, false
	}
	return FiniteNumber(v)
}

func toStrSlice(v any) []string {
	switch s := v.(type) {
	case []string:
		return s
	case []any:
		out := make([]string, 0, len(s))
		for _, e := range s {
			if str, ok := e.(string); ok {
				out = append(out, str)
			}
		}
		return out
	}
	return nil
}
