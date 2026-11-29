// Event-triggered intent recheck: bind seal freshness to the action.
//
// A pure-Go port of the intent-recheck logic in core/vouch-core/src/reasoning.rs
// (and vouch/intent_recheck.py). The Heartbeat Protocol proves an agent is alive
// across an interval. It does not prove the agent's intent is current at the
// moment of a sensitive action. A justification sealed early in an interval still
// passes for an action executed much later in the same interval, so a
// sophisticated actor who knows the pulse interval can time a sensitive action to
// land after a pulse boundary while reusing an intent sealed before it. This binds
// seal freshness to the action: for a sensitive consequence tier the seal must
// post-date the last pulse boundary and be within a configurable max age. The
// stable reason strings, tier policy, and pulse arithmetic match the core byte for
// byte. It reuses the justification primitives and adds no new cryptography.
package signer

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"math"
	"time"
)

// Intent-recheck reasons (stable prefixes; carry a structured suffix).
const (
	ReasonIntentSealStale           = "intent_seal_stale"
	ReasonIntentSealExpired         = "intent_seal_expired"
	ReasonIntentSealMissing         = "intent_seal_missing"
	ReasonIntentSealFuture          = "intent_seal_future"
	ReasonIntentExecutionNotCurrent = "intent_execution_not_current"
)

// Consequence tiers, aligned with the PAD-017 commitment levels (0..4) and the
// trust-entropy stakes bands. Higher tiers demand a fresher seal.
const (
	TierRoutine  = 0
	TierLow      = 1
	TierMedium   = 2
	TierHigh     = 3
	TierCritical = 4
)

// PulseWindow reports where an execution time falls relative to the current pulse
// window [lastPulse, lastPulse + interval).
type PulseWindow struct {
	InWindow          bool
	InGap             bool
	SecondsIntoWindow int64
}

// PulseWindowOf classifies an action's execution time against the pulse schedule.
// lastPulse is the issue time of the most recent heartbeat; intervalSeconds is the
// heartbeat period. Both timestamps are ISO-8601 "YYYY-MM-DDTHH:MM:SSZ".
func PulseWindowOf(lastPulse string, intervalSeconds int64, execTime string) (PulseWindow, error) {
	pulse, err := isoEpoch(lastPulse)
	if err != nil {
		return PulseWindow{}, err
	}
	exec, err := isoEpoch(execTime)
	if err != nil {
		return PulseWindow{}, err
	}
	delta := exec - pulse
	return PulseWindow{
		InWindow:          delta >= 0 && delta < intervalSeconds,
		InGap:             delta >= intervalSeconds,
		SecondsIntoWindow: delta,
	}, nil
}

// FreshnessRequirement is the freshness a consequence tier imposes on a seal.
// MaxAgeSeconds == math.MaxInt64 means no age bound.
type FreshnessRequirement struct {
	RequireFreshSeal bool
	MaxAgeSeconds    int64
}

// RequirementNone imposes no freshness requirement.
var RequirementNone = FreshnessRequirement{RequireFreshSeal: false, MaxAgeSeconds: math.MaxInt64}

// DefaultRequirement is the reference intent-freshness policy: routine, low, and
// medium tiers inherit the last pulse's assurance; high and critical tiers require
// a seal made after the last pulse boundary, within a tightening max age.
// Deployments substitute their own thresholds; these match the Rust core.
func DefaultRequirement(tier int) FreshnessRequirement {
	switch {
	case tier >= TierCritical:
		return FreshnessRequirement{RequireFreshSeal: true, MaxAgeSeconds: 60}
	case tier == TierHigh:
		return FreshnessRequirement{RequireFreshSeal: true, MaxAgeSeconds: 300}
	default:
		return RequirementNone
	}
}

// SealTimestamp reads the seal timestamp from a reasoned-action credential:
// the attached escrow receipt's depositedAt (a time a party other than the
// agent witnessed) when there is a receipt, else the agent's own sealedAt.
// Returns "" when there is none. This only reads the field;
// VerifyIntentFreshness verifies the receipt before relying on depositedAt.
func SealTimestamp(credential map[string]any) string {
	jblock := justificationBlock(credential)
	if receipt, ok := jblock["escrowReceipt"].(map[string]any); ok {
		subject, _ := receipt["credentialSubject"].(map[string]any)
		return str(subject["depositedAt"])
	}
	return str(jblock["sealedAt"])
}

// CheckSealFreshness is the core intent-recheck rule. It returns "" when the seal
// is fresh enough for the requirement, else a stable reason string:
//
//   - intent_seal_stale:sealed_at=<t>,last_pulse=<t> when a pulse boundary elapsed
//     between sealing and execution (the timing-the-gap case).
//   - intent_seal_expired:sealed_at=<t>,max_age=<n>s when the seal is within the
//     current window but older than the tier's max age.
//
// Times are compared at full precision.
func CheckSealFreshness(sealedAt, execTime, lastPulse string, req FreshnessRequirement) (string, error) {
	if !req.RequireFreshSeal {
		return "", nil
	}
	sealed, err := parseISO(sealedAt)
	if err != nil {
		return "", err
	}
	exec, err := parseISO(execTime)
	if err != nil {
		return "", err
	}
	pulse, err := parseISO(lastPulse)
	if err != nil {
		return "", err
	}
	if sealed.Before(pulse) {
		return fmt.Sprintf("%s:sealed_at=%s,last_pulse=%s", ReasonIntentSealStale, sealedAt, lastPulse), nil
	}
	if req.MaxAgeSeconds != math.MaxInt64 && req.MaxAgeSeconds < math.MaxInt64/int64(time.Second) &&
		exec.Sub(sealed) > time.Duration(req.MaxAgeSeconds)*time.Second {
		return fmt.Sprintf("%s:sealed_at=%s,max_age=%ds", ReasonIntentSealExpired, sealedAt, req.MaxAgeSeconds), nil
	}
	return "", nil
}

// VerifyIntentFreshness verifies intent freshness for a reasoned-action
// credential at a consequence tier. Returns "" when the tier does not require
// a fresh seal or the seal is fresh; else a stable reason string.
//
// A tier that requires a fresh seal (high and critical by default) requires
// an escrow receipt, because the agent's own sealedAt is only its word. The
// seal time is the receipt's verified depositedAt. The checks run in this
// order, and the first failure is returned:
//
//  1. No escrow receipt -> intent_seal_missing:tier=<n>.
//  2. The receipt does not verify under escrowPublicKey ->
//     escrow_receipt_invalid; it names another agent than the credential's
//     issuer -> escrow_agent_mismatch; it commits to another digest ->
//     escrow_digest_mismatch.
//  3. validFrom or sealedAt is malformed -> malformed_time.
//  4. sealedAt is later than depositedAt -> seal_after_deposit; depositedAt
//     is later than validFrom -> escrow_after_execution.
//  5. depositedAt is later than now + skew ->
//     intent_seal_future:sealed_at=<depositedAt>.
//  6. validFrom (the execution time) is not within now +/- skew ->
//     intent_execution_not_current:valid_from=<validFrom>.
//  7. CheckSealFreshness with depositedAt as the seal time.
//
// nowISO is the verifier's time ("" for the current time) and
// clockSkewSeconds 0..120; a bad value, or a malformed lastPulse, is an error.
// This checks the receipt's signature but not the agent's own proof; run
// CheckReasonedActionAt for that.
func VerifyIntentFreshness(
	credential map[string]any,
	tier int,
	lastPulse string,
	req FreshnessRequirement,
	escrowPublicKey ed25519.PublicKey,
	nowISO string,
	clockSkewSeconds int64,
) (string, error) {
	if !req.RequireFreshSeal {
		return "", nil
	}
	now, skew, err := reasoningClock(nowISO, clockSkewSeconds)
	if err != nil {
		return "", err
	}
	if _, err := parseISO(lastPulse); err != nil {
		return "", err
	}
	jblock := justificationBlock(credential)
	rawReceipt, present := jblock["escrowReceipt"]
	if !present {
		return fmt.Sprintf("%s:tier=%d", ReasonIntentSealMissing, tier), nil
	}
	// A present escrowReceipt, null included, must be a valid receipt (D29).
	receipt, _ := rawReceipt.(map[string]any)
	ok, rsubject := VerifyEscrowReceipt(receipt, escrowPublicKey)
	if !ok {
		return ReasonEscrowInvalid, nil
	}
	issuer := reasoningIssuer(credential["issuer"])
	if issuer == "" || str(rsubject["agent"]) != issuer {
		return ReasonEscrowAgentMismatch, nil
	}
	commitment, _ := jblock["commitment"].(map[string]any)
	digest := str(commitment["digest"])
	if digest == "" || str(rsubject["committedDigest"]) != digest {
		return ReasonEscrowDigestMismatch, nil
	}

	execTime := str(credential["validFrom"])
	depositedAt := str(rsubject["depositedAt"])
	executed, err1 := parseISO8601Any(credential["validFrom"])
	deposited, err2 := parseISO8601(depositedAt)
	sealed, hasSeal, err3 := optionalSealedAt(jblock)
	if err1 != nil || err2 != nil || err3 != nil {
		return ReasonMalformedTime, nil
	}
	if hasSeal && sealed.After(deposited) {
		return ReasonSealAfterDeposit, nil
	}
	if deposited.After(executed) {
		return ReasonEscrowAfterExecution, nil
	}
	if deposited.After(now.Add(skew)) {
		return fmt.Sprintf("%s:sealed_at=%s", ReasonIntentSealFuture, depositedAt), nil
	}
	if d := executed.Sub(now); d > skew || d < -skew {
		return fmt.Sprintf("%s:valid_from=%s", ReasonIntentExecutionNotCurrent, execTime), nil
	}
	return CheckSealFreshness(depositedAt, execTime, lastPulse, req)
}

// EscrowDepositor deposits a justification digest with an escrow and returns
// the signed JustificationEscrowReceipt (BuildEscrowReceipt is the local
// reference).
type EscrowDepositor func(agentDID, committedDigest, depositedAt string) (map[string]any, error)

// ResealIntentWithEscrow is ResealIntent with the digest deposited at now and
// the escrow's receipt attached, which high and critical tiers require.
func ResealIntentWithEscrow(key ed25519.PrivateKey, issuerDID, verificationMethod string, intent map[string]any, anchors []map[string]any, commitmentLevel *int, now, credentialID string, includeReasoning bool, escrow EscrowDepositor) (map[string]any, error) {
	if escrow == nil {
		return nil, errors.New("an escrow is required")
	}
	justification, err := BuildJustification(intent, anchors, commitmentLevel)
	if err != nil {
		return nil, err
	}
	digest, err := JustificationDigest(justification)
	if err != nil {
		return nil, err
	}
	receipt, err := escrow(issuerDID, digest, now)
	if err != nil {
		return nil, err
	}
	return SignReasonedAction(key, issuerDID, verificationMethod, intent, justification, now, credentialID, SignReasonedActionOptions{
		IncludeReasoning: includeReasoning,
		SealedAt:         now,
		EscrowReceipt:    receipt,
	})
}

// ResealIntent is the execution-time reseal helper: seal the intent at now and
// issue a fresh ReasonedActionCredential whose sealedAt and validFrom are both now,
// so a sensitive action carries a seal made in the current pulse window. Reuses
// BuildJustification and SignReasonedAction; no new cryptography.
func ResealIntent(key ed25519.PrivateKey, issuerDID, verificationMethod string, intent map[string]any, anchors []map[string]any, commitmentLevel *int, now, credentialID string, includeReasoning bool) (map[string]any, error) {
	justification, err := BuildJustification(intent, anchors, commitmentLevel)
	if err != nil {
		return nil, err
	}
	return SignReasonedAction(key, issuerDID, verificationMethod, intent, justification, now, credentialID, SignReasonedActionOptions{
		IncludeReasoning: includeReasoning,
		SealedAt:         now,
	})
}
