package signer

import (
	"errors"
	"reflect"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
)

// SessionVoucherOptions are the settings of VerifySessionVoucher.
type SessionVoucherOptions struct {
	// Threshold is how many of the validators must have signed (default 1).
	Threshold int
	// SubjectKey is the agent's own key (Multikey or did:key), the key its
	// credential verified under, so a voucher the agent issued to itself is
	// refused.
	SubjectKey string
	// Now is when to check (default now).
	Now time.Time
	// ClockSkewSeconds is the allowed clock drift, 0 to 120 (default 30).
	ClockSkewSeconds *int64
}

// SessionVoucherVerdict is a voucher check's answer: OK with reason
// "voucher_ok", or the refusal (voucher_malformed:..., voucher_unverified:...,
// voucher_signature_invalid, voucher_copies_differ, voucher_self_issued,
// voucher_quorum_not_met:..., voucher_expired, voucher_not_yet_valid).
type SessionVoucherVerdict struct {
	OK     bool   `json:"ok"`
	Reason string `json:"reason"`
}

// TrustEvaluation is a voucher's decayed trust at a moment, against a
// threshold.
type TrustEvaluation struct {
	Trust          float64 `json:"trust"`
	Threshold      float64 `json:"threshold"`
	Passed         bool    `json:"passed"`
	ElapsedSeconds float64 `json:"elapsedSeconds"`
	InitialTrust   float64 `json:"initialTrust"`
	DecayLambda    float64 `json:"decayLambda"`
}

// VerifySessionVoucher checks a SessionVoucher (Specification 11.5) on the
// Rust core, the same rules as the Python and TypeScript SDKs: issued by
// validators this verifier trusts (one, or Threshold of them), inside its
// window, and not issued by the agent to itself.
//
// voucher is the voucher (a JSON object, or a list of copies each signed by
// one validator). validators maps each trusted validator's DID to its key (a
// Multikey, or "" for a did:key, whose key is read from the DID).
//
// The error is for a caller mistake (no validators, a bad key, a threshold
// out of range), never a verdict.
func VerifySessionVoucher(voucher any, validators map[string]string, opts SessionVoucherOptions) (SessionVoucherVerdict, error) {
	verdict, err := verifySessionVoucher(voucher, validators, opts)
	traceVoucher(voucher, verdict, err)
	return verdict, err
}

func verifySessionVoucher(voucher any, validators map[string]string, opts SessionVoucherOptions) (SessionVoucherVerdict, error) {
	if len(validators) == 0 {
		return SessionVoucherVerdict{}, errors.New("VerifySessionVoucher needs at least one trusted validator")
	}
	keys := map[string]any{}
	for did, key := range validators {
		if key == "" {
			keys[did] = nil
		} else {
			keys[did] = key
		}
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
	// A voucher with no exact JSON form (core.CheckExactJSON) goes over as none, so it
	// is refused as malformed.
	if core.CheckExactJSON(voucher) != nil {
		voucher = nil
	}
	request := map[string]any{
		"voucher":          voucher,
		"validators":       keys,
		"threshold":        threshold,
		"now":              formatProtocolTime(now),
		"clockSkewSeconds": skew,
	}
	if opts.SubjectKey != "" {
		request["subjectKey"] = opts.SubjectKey
	}
	verdict, err := askSessionVoucher(request)
	if err != nil || verdict.OK || len(validators) != 1 || threshold != 1 || isList(voucher) {
		return verdict, err
	}
	// One validator and one voucher is the Python SDK's verify_session_voucher:
	// a refusal gives its reason, not the count of a quorum. It stays a refusal.
	for did, key := range validators {
		if key == "" {
			key = did
		}
		request["validators"] = key
	}
	delete(request, "threshold")
	one, err := askSessionVoucher(request)
	if err != nil {
		return SessionVoucherVerdict{}, err
	}
	if one.OK {
		// The key signed it, under a DID that is not the trusted validator's.
		return SessionVoucherVerdict{Reason: "voucher_signature_invalid"}, nil
	}
	return one, nil
}

func askSessionVoucher(request map[string]any) (SessionVoucherVerdict, error) {
	answer, err := core.VerifySessionVoucher(request)
	if err != nil {
		return SessionVoucherVerdict{}, coreError(err)
	}
	var verdict SessionVoucherVerdict
	if err := core.Into(answer, &verdict); err != nil {
		return SessionVoucherVerdict{}, err
	}
	return verdict, nil
}

// isList reports whether voucher is a list of copies.
func isList(voucher any) bool {
	kind := reflect.ValueOf(voucher).Kind()
	return kind == reflect.Slice || kind == reflect.Array
}

// EvaluateTrust is a voucher's decayed trust at now: initialTrust *
// exp(-decayLambda * seconds since validFrom), and whether it reaches
// threshold. Run it only on a voucher that verified.
func EvaluateTrust(voucher any, threshold float64, now time.Time) (TrustEvaluation, error) {
	if now.IsZero() {
		now = time.Now()
	}
	if err := core.CheckExactJSON(voucher); err != nil {
		return TrustEvaluation{}, err
	}
	answer, err := core.EvaluateTrust(map[string]any{
		"voucher":   voucher,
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
