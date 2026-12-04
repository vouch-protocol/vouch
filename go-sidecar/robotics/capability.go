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
	"fmt"
	"math"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// PhysicalScopeType is the credential type for a physical capability scope.
const PhysicalScopeType = "PhysicalCapabilityScope"

// PhysicalAction is a proposed actuation to check against a scope. Pointer
// numerics distinguish "not specified" from a meaningful zero (0 N is a real
// force bound).
type PhysicalAction struct {
	ForceN     *float64
	SpeedMps   *float64
	NearHumans bool
	Zone       string // "" = not specified
	TimeHm     string // "HH:MM" local; "" = not specified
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
}

// BuildPhysicalScopeCredential builds a signed PhysicalCapabilityScope credential.
func BuildPhysicalScopeCredential(s *signer.Signer, opts BuildPhysicalScopeOptions) (map[string]any, error) {
	scope := map[string]any{}
	if opts.MaxForceN != nil {
		scope["maxForceN"] = *opts.MaxForceN
	}
	if opts.MaxSpeedMps != nil {
		scope["maxSpeedMps"] = *opts.MaxSpeedMps
	}
	if opts.MaxSpeedNearHumansMps != nil {
		scope["maxSpeedNearHumansMps"] = *opts.MaxSpeedNearHumansMps
	}
	if opts.AllowedZones != nil {
		zones := make([]any, len(opts.AllowedZones))
		for i, z := range opts.AllowedZones {
			zones[i] = z
		}
		scope["allowedZones"] = zones
	}
	if opts.ShiftWindows != nil {
		ws := make([]any, len(opts.ShiftWindows))
		for i, w := range opts.ShiftWindows {
			ws[i] = map[string]any{"start": w.Start, "end": w.End}
		}
		scope["shiftWindows"] = ws
	}

	issued := opts.ValidFrom
	if issued.IsZero() {
		issued = time.Now().UTC()
	}
	cred := map[string]any{
		"@context":          []any{vcContextV2, vouchContextV1},
		"type":              []any{"VerifiableCredential", PhysicalScopeType},
		"issuer":            s.DID(),
		"validFrom":         iso(issued),
		"credentialSubject": map[string]any{"id": opts.SubjectDID, "physicalScope": scope},
	}
	if err := signer.CheckLifetime(opts.ValidSeconds); err != nil {
		return nil, err
	}
	if opts.ValidSeconds > 0 {
		cred["validUntil"] = iso(issued.Add(time.Duration(opts.ValidSeconds) * time.Second))
	}
	return s.AttachProof(cred)
}

// CapKeys are the numeric caps a physical scope may set.
var CapKeys = []string{"maxForceN", "maxSpeedMps", "maxSpeedNearHumansMps"}

// ScopeKeys are every dimension a physical scope may set.
var ScopeKeys = []string{"maxForceN", "maxSpeedMps", "maxSpeedNearHumansMps", "allowedZones", "shiftWindows"}

// ParseHM returns minutes since midnight for a strict "HH:MM" string
// (00:00-23:59), or false.
func ParseHM(value string) (int, bool) {
	if len(value) != 5 || value[2] != ':' {
		return 0, false
	}
	for i, c := range []byte(value) {
		if i != 2 && (c < '0' || c > '9') {
			return 0, false
		}
	}
	h := int(value[0]-'0')*10 + int(value[1]-'0')
	m := int(value[3]-'0')*10 + int(value[4]-'0')
	if h > 23 || m > 59 {
		return 0, false
	}
	return h*60 + m, true
}

// ValidCap reports a usable physical cap: a finite, non-negative number
// (never a boolean).
func ValidCap(v any) bool {
	n, ok := FiniteNumber(v)
	return ok && n >= 0
}

type minuteWindow struct{ start, end int }

// parseWindow reads a {"start", "end"} window with start <= end.
func parseWindow(w any) (minuteWindow, bool) {
	var start, end string
	switch x := w.(type) {
	case ShiftWindow:
		start, end = x.Start, x.End
	case map[string]any:
		var ok1, ok2 bool
		start, ok1 = x["start"].(string)
		end, ok2 = x["end"].(string)
		if !ok1 || !ok2 {
			return minuteWindow{}, false
		}
	default:
		return minuteWindow{}, false
	}
	s, ok1 := ParseHM(start)
	e, ok2 := ParseHM(end)
	if !ok1 || !ok2 || s > e {
		return minuteWindow{}, false
	}
	return minuteWindow{s, e}, true
}

// parseWindows reads every window of a list, or false if any is malformed.
func parseWindows(v any) ([]minuteWindow, bool) {
	var items []any
	switch x := v.(type) {
	case []ShiftWindow:
		for _, w := range x {
			items = append(items, w)
		}
	case []any:
		items = x
	default:
		return nil, false
	}
	out := make([]minuteWindow, 0, len(items))
	for _, it := range items {
		w, ok := parseWindow(it)
		if !ok {
			return nil, false
		}
		out = append(out, w)
	}
	return out, true
}

// ScopeProblems lists why the scope itself cannot be read; empty when every
// set dimension is well-formed.
func ScopeProblems(scope map[string]any) []string {
	if scope == nil {
		return []string{"scope_malformed: not an object"}
	}
	var problems []string
	for _, key := range CapKeys {
		if v, ok := scope[key]; ok && !ValidCap(v) {
			problems = append(problems, "scope_malformed: "+key+" is not a finite non-negative number")
		}
	}
	if v, ok := scope["allowedZones"]; ok {
		if _, valid := strictStrSlice(v); !valid {
			problems = append(problems, "scope_malformed: allowedZones is not a list of strings")
		}
	}
	if v, ok := scope["shiftWindows"]; ok {
		if _, valid := parseWindows(v); !valid {
			problems = append(problems, "scope_malformed: shiftWindows is not a list of HH:MM windows")
		}
	}
	return problems
}

// VerifyPhysicalScopeCredential verifies a PhysicalCapabilityScope credential
// and returns its physicalScope: the proof bound to the issuer, the window at
// now (validFrom required; zero = host clock), a well-formed scope with no
// unknown dimension (a misspelt cap would otherwise limit nothing), and, when
// subjectDID is not "", that subject.
func VerifyPhysicalScopeCredential(cred map[string]any, keys Keys, subjectDID string, now time.Time) (bool, map[string]any) {
	r := verifyBound(cred, keys, PhysicalScopeType, WindowFromRequired, now)
	if !r.OK {
		return false, nil
	}
	if subjectDID != "" && r.Subject["id"] != subjectDID {
		return false, nil
	}
	scope, ok := r.Subject["physicalScope"].(map[string]any)
	if !ok {
		return false, nil
	}
	for k := range scope {
		if !containsStr(ScopeKeys, k) {
			return false, nil
		}
	}
	if len(ScopeProblems(scope)) > 0 {
		return false, nil
	}
	return true, scope
}

// CheckPhysicalAction checks a proposed physical action against a physical
// scope object, returning ok plus a reason for each violation. A scope
// dimension that is set but malformed, and an action value that is not a
// finite non-negative number or not a strict HH:MM, are violations. An empty
// zone or shift-window list allows nothing. Near humans, the speed cap is the
// lower of maxSpeedMps and maxSpeedNearHumansMps.
func CheckPhysicalAction(scope map[string]any, action PhysicalAction) CheckResult {
	reasons := ScopeProblems(scope)
	if len(reasons) > 0 {
		return CheckResult{OK: false, Reasons: reasons}
	}
	for _, f := range []struct {
		name string
		v    *float64
	}{{"force_n", action.ForceN}, {"speed_mps", action.SpeedMps}} {
		if f.v != nil && (math.IsNaN(*f.v) || math.IsInf(*f.v, 0) || *f.v < 0) {
			reasons = append(reasons, "action_malformed: "+f.name+" is not a finite non-negative number")
		}
	}
	if len(reasons) > 0 {
		return CheckResult{OK: false, Reasons: reasons}
	}
	capOf := func(k string) (float64, bool) {
		if _, present := scope[k]; !present {
			return 0, false
		}
		return FiniteNumber(scope[k])
	}
	if action.ForceN != nil {
		if c, ok := capOf("maxForceN"); ok && *action.ForceN > c {
			reasons = append(reasons, fmt.Sprintf("force_exceeded: %vN > %vN", *action.ForceN, c))
		}
	}
	if action.SpeedMps != nil {
		c, has := capOf("maxSpeedMps")
		if action.NearHumans {
			if near, ok := capOf("maxSpeedNearHumansMps"); ok {
				if !has || near < c {
					c = near
				}
				has = true
			}
		}
		if has && *action.SpeedMps > c {
			label := ""
			if action.NearHumans {
				label = "near_humans "
			}
			reasons = append(reasons, fmt.Sprintf("%sspeed_exceeded: %v m/s > %v m/s", label, *action.SpeedMps, c))
		}
	}
	if action.Zone != "" {
		if z, present := scope["allowedZones"]; present {
			zones, _ := strictStrSlice(z)
			if !containsStr(zones, action.Zone) {
				reasons = append(reasons, "zone_not_allowed: "+action.Zone)
			}
		}
	}
	if action.TimeHm != "" {
		if ws, present := scope["shiftWindows"]; present {
			t, ok := ParseHM(action.TimeHm)
			if !ok {
				reasons = append(reasons, fmt.Sprintf("action_malformed: time_hm %q is not HH:MM", action.TimeHm))
			} else {
				windows, _ := parseWindows(ws)
				in := false
				for _, w := range windows {
					if w.start <= t && t <= w.end {
						in = true
						break
					}
				}
				if !in {
					reasons = append(reasons, "outside_shift_window: "+action.TimeHm)
				}
			}
		}
	}
	return CheckResult{OK: len(reasons) == 0, Reasons: reasons}
}

// Attenuates reports whether child is a valid attenuation of parent: never
// broader on any physical dimension. Both scopes must be well-formed; for
// every dimension the parent sets, the child must set it too and be no
// broader (a cap no higher, a NON-EMPTY subset of zones, a NON-EMPTY list of
// windows each inside some parent window). Leaving a dimension out, or an
// empty list, is never an attenuation of a parent that limits it.
func Attenuates(parent, child map[string]any) bool {
	if parent == nil || child == nil || len(ScopeProblems(parent)) > 0 || len(ScopeProblems(child)) > 0 {
		return false
	}
	for _, key := range CapKeys {
		if _, present := parent[key]; !present {
			continue
		}
		pv, _ := FiniteNumber(parent[key])
		if _, present := child[key]; !present {
			return false
		}
		cv, _ := FiniteNumber(child[key])
		if cv > pv {
			return false
		}
	}
	if pzRaw, present := parent["allowedZones"]; present {
		pz, _ := strictStrSlice(pzRaw)
		czRaw, present := child["allowedZones"]
		if !present {
			return false
		}
		cz, _ := strictStrSlice(czRaw)
		if len(cz) == 0 {
			return false
		}
		for _, z := range cz {
			if !containsStr(pz, z) {
				return false
			}
		}
	}
	if pwRaw, present := parent["shiftWindows"]; present {
		pw, _ := parseWindows(pwRaw)
		cwRaw, present := child["shiftWindows"]
		if !present {
			return false
		}
		cw, _ := parseWindows(cwRaw)
		if len(cw) == 0 {
			return false
		}
		for _, c := range cw {
			fits := false
			for _, p := range pw {
				if p.start <= c.start && c.end <= p.end {
					fits = true
					break
				}
			}
			if !fits {
				return false
			}
		}
	}
	return true
}

// strictStrSlice reads a list of strings; ok is false for anything else.
func strictStrSlice(v any) ([]string, bool) {
	switch s := v.(type) {
	case []string:
		return s, true
	case []any:
		out := make([]string, 0, len(s))
		for _, e := range s {
			str, ok := e.(string)
			if !ok {
				return nil, false
			}
			out = append(out, str)
		}
		return out, true
	}
	return nil, false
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

func containsStr(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
