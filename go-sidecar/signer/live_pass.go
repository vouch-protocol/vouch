package signer

import (
	"errors"
	"reflect"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/pqdefault"
)

// LivePassOptions are the settings of VerifyLivePass.
type LivePassOptions struct {
	// Threshold is how many of the vitals services must have signed (default 1).
	Threshold int
	// SubjectKey is the agent's own key (Multikey or did:key), the key its
	// credential verified under, so a live pass the agent issued to itself is
	// refused.
	SubjectKey string
	// Now is when to check (default now).
	Now time.Time
	// ClockSkewSeconds is the allowed clock drift, 0 to 120 (default 30).
	ClockSkewSeconds *int64
	// MLDSAKeys is {vitals DID: its ML-DSA key ("u..." Multikey)}, which
	// checks the second signature of its live passes. The service prints it
	// with `vouch whoami --mldsa-key` (new in 5.1.0).
	MLDSAKeys map[string]string
	// RequirePostQuantum nil, the default, means true: a live pass needs
	// both signatures. Bool(false) checks the Ed25519 signature alone, for a
	// vitals service on an older version (new in 5.1.0).
	RequirePostQuantum *bool
}

// LivePassVerdict is a live pass check's answer: OK with reason
// "live_pass_ok", or the refusal (live_pass_malformed:..., live_pass_unverified:...,
// live_pass_signature_invalid, live_pass_copies_differ, live_pass_self_issued,
// live_pass_quorum_not_met:..., live_pass_expired, live_pass_not_yet_valid,
// post_quantum_required when one signature came, mldsa_key_missing when no
// ML-DSA key was given to check the second one).
type LivePassVerdict struct {
	OK     bool   `json:"ok"`
	Reason string `json:"reason"`
}

// TrustEvaluation is a live pass's decayed trust at a moment, against a
// threshold.
type TrustEvaluation struct {
	Trust          float64 `json:"trust"`
	Threshold      float64 `json:"threshold"`
	Passed         bool    `json:"passed"`
	ElapsedSeconds float64 `json:"elapsedSeconds"`
	InitialTrust   float64 `json:"initialTrust"`
	DecayLambda    float64 `json:"decayLambda"`
}

// VerifyLivePass checks a LivePass (Specification 11.5) on the
// Rust core, the same rules as the Python and TypeScript SDKs: issued by
// vitals services this verifier trusts (one, or Threshold of them), inside its
// window, and not issued by the agent to itself.
//
// live pass is the live pass (a JSON object, or a list of copies each signed by
// one vitals service). vitals services maps each trusted vitals service's DID to its key (a
// Multikey, or "" for a did:key, whose key is read from the DID).
//
// The error is for a caller mistake (no vitals services, a bad key, a threshold
// out of range), never a verdict.
func VerifyLivePass(livePass any, vitalsServices map[string]string, opts LivePassOptions) (LivePassVerdict, error) {
	verdict, err := verifyLivePass(livePass, vitalsServices, opts)
	traceLivePass(livePass, verdict, err)
	return verdict, err
}

func verifyLivePass(livePass any, vitalsServices map[string]string, opts LivePassOptions) (LivePassVerdict, error) {
	if len(vitalsServices) == 0 {
		return LivePassVerdict{}, errors.New("VerifyLivePass needs at least one trusted vitals service")
	}
	keys := map[string]any{}
	for did, key := range vitalsServices {
		keys[did] = vitalsKeyOf(key, opts.MLDSAKeys[did])
	}
	threshold := opts.Threshold
	if threshold == 0 {
		threshold = 1
	}
	skew := int64(30)
	if opts.ClockSkewSeconds != nil {
		skew = *opts.ClockSkewSeconds
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	// A live pass with no exact JSON form (core.CheckExactJSON) goes over as none, so it
	// is refused as malformed.
	if core.CheckExactJSON(livePass) != nil {
		livePass = nil
	}
	request := map[string]any{
		"livePass":           livePass,
		"vitals":             keys,
		"threshold":          threshold,
		"now":                formatProtocolTime(now),
		"clockSkewSeconds":   skew,
		"requirePostQuantum": pqdefault.Resolve(opts.RequirePostQuantum),
	}
	if opts.SubjectKey != "" {
		request["subjectKey"] = opts.SubjectKey
	}
	verdict, err := askLivePass(request)
	if err != nil || verdict.OK || len(vitalsServices) != 1 || threshold != 1 || isList(livePass) {
		return verdict, err
	}
	// One vitals service and one live pass is the Python SDK's verify_live_pass:
	// a refusal gives its reason, not the count of a quorum. It stays a refusal.
	for did, key := range vitalsServices {
		if key == "" {
			key = did
		}
		request["vitals"] = key
		if second := opts.MLDSAKeys[did]; second != "" {
			request["vitals"] = map[string]any{"ed25519": key, "mldsa": second}
		}
	}
	delete(request, "threshold")
	one, err := askLivePass(request)
	if err != nil {
		return LivePassVerdict{}, err
	}
	if one.OK {
		// The key signed it, under a DID that is not the trusted vitals service's.
		return LivePassVerdict{Reason: "live_pass_signature_invalid"}, nil
	}
	return one, nil
}

// vitalsKeyOf is one vitals service's keys as the core reads them: its
// Ed25519 key (nil for a did:key, whose key is in the DID), or both keys.
func vitalsKeyOf(ed25519Key, mldsaKey string) any {
	var ed any
	if ed25519Key != "" {
		ed = ed25519Key
	}
	if mldsaKey == "" {
		return ed
	}
	return map[string]any{"ed25519": ed, "mldsa": mldsaKey}
}

func askLivePass(request map[string]any) (LivePassVerdict, error) {
	answer, err := core.VerifyLivePass(request)
	if err != nil {
		return LivePassVerdict{}, coreError(err)
	}
	var verdict LivePassVerdict
	if err := core.Into(answer, &verdict); err != nil {
		return LivePassVerdict{}, err
	}
	return verdict, nil
}

// isList reports whether livePass is a list of copies.
func isList(livePass any) bool {
	kind := reflect.ValueOf(livePass).Kind()
	return kind == reflect.Slice || kind == reflect.Array
}

// EvaluateTrust is a live pass's decayed trust at now: initialTrust *
// exp(-decayLambda * seconds since validFrom), and whether it reaches
// threshold. Run it only on a live pass that verified.
func EvaluateTrust(livePass any, threshold float64, now time.Time) (TrustEvaluation, error) {
	if now.IsZero() {
		now = time.Now()
	}
	if err := core.CheckExactJSON(livePass); err != nil {
		return TrustEvaluation{}, err
	}
	answer, err := core.EvaluateTrust(map[string]any{
		"livePass":  livePass,
		"threshold": threshold,
		"now":       formatProtocolTime(now),
	})
	if err != nil {
		return TrustEvaluation{}, coreError(err)
	}
	var out TrustEvaluation
	if err := core.Into(answer, &out); err != nil {
		return TrustEvaluation{}, err
	}
	return out, nil
}
