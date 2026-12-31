// Event-triggered intent recheck: bind seal freshness to the action.
//
// The rules run in the Rust core (vouch_reasoning_rules: the pulse window,
// the tier policy and the recheck). The Heartbeat Protocol proves an agent is alive
// across an interval. It does not prove the agent's intent is current at the
// moment of a sensitive action. A justification sealed early in an interval still
// passes for an action executed much later in the same interval, so a
// sophisticated actor who knows the pulse interval can time a sensitive action to
// land after a pulse boundary while reusing an intent sealed before it. This binds
// seal freshness to the action: for a sensitive consequence tier the seal must
// post-date the last pulse boundary and be within a configurable max age. It
// reuses the justification primitives and adds no new cryptography.
package signer

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"math"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/pqdefault"
)

const (
	ReasonIntentSealStale           = "intent_seal_stale"
	ReasonIntentSealExpired         = "intent_seal_expired"
	ReasonIntentSealMissing         = "intent_seal_missing"
	ReasonIntentSealFuture          = "intent_seal_future"
	ReasonIntentExecutionNotCurrent = "intent_execution_not_current"
)

const (
	TierRoutine  = 0
	TierLow      = 1
	TierMedium   = 2
	TierHigh     = 3
	TierCritical = 4
)

type PulseWindow struct {
	InWindow          bool
	InGap             bool
	SecondsIntoWindow int64
}

func PulseWindowOf(lastPulse string, intervalSeconds int64, execTime string) (PulseWindow, error) {
	answer, err := reasoningObject(map[string]any{
		"fn": "pulseWindow", "lastPulse": lastPulse, "intervalSeconds": intervalSeconds, "execTime": execTime,
	}, nil)
	if err != nil {
		return PulseWindow{}, err
	}
	into, _ := answer["secondsIntoWindow"].(json.Number).Int64()
	return PulseWindow{
		InWindow:          answer["inWindow"] == true,
		InGap:             answer["inGap"] == true,
		SecondsIntoWindow: into,
	}, nil
}

type FreshnessRequirement struct {
	RequireFreshSeal bool
	MaxAgeSeconds    int64
}

var RequirementNone = FreshnessRequirement{RequireFreshSeal: false, MaxAgeSeconds: math.MaxInt64}

// DefaultRequirement is the policy a verifier applies when its deployment
// sets none: the high and critical tiers need a seal made after the last
// pulse boundary, with no max age (MaxAgeSeconds is math.MaxInt64). A max age
// is opt-in; ReferenceRequirement gives the reference values.
func DefaultRequirement(tier int) FreshnessRequirement {
	return requirementFromCore("defaultRequirement", tier)
}

// ReferenceRequirement is the reference max ages a deployment may choose
// explicitly, the values every SDK gives: 300 seconds for the high tier and
// 60 seconds for the critical tier, each with a seal made after the last
// pulse boundary. Lower tiers need nothing.
func ReferenceRequirement(tier int) FreshnessRequirement {
	return requirementFromCore("referenceRequirement", tier)
}

func requirementFromCore(fn string, tier int) FreshnessRequirement {
	answer, err := reasoningObject(map[string]any{"fn": fn, "tier": tier}, nil)
	if err != nil {
		return RequirementNone
	}
	age, err := answer["maxAgeSeconds"].(json.Number).Int64()
	if err != nil {
		age = math.MaxInt64
	}
	return FreshnessRequirement{RequireFreshSeal: answer["requireFreshSeal"] == true, MaxAgeSeconds: age}
}

func SealTimestamp(credential map[string]any) string {
	if credential == nil {
		credential = map[string]any{}
	}
	answer, err := reasoningObject(map[string]any{"fn": "sealTimestamp", "credential": credential}, nil)
	if err != nil {
		return ""
	}
	return str(answer["sealedAt"])
}

func CheckSealFreshness(sealedAt, execTime, lastPulse string, req FreshnessRequirement) (string, error) {
	answer, err := reasoningObject(map[string]any{
		"fn": "checkSealFreshness", "sealedAt": sealedAt, "execTime": execTime,
		"lastPulse": lastPulse, "requirement": requirementJSON(req),
	}, nil)
	if err != nil {
		return "", err
	}
	return str(answer["reason"]), nil
}

// requirementJSON is a freshness requirement as the core reads it (no age
// limit is a null maxAgeSeconds).
func requirementJSON(req FreshnessRequirement) map[string]any {
	out := map[string]any{"requireFreshSeal": req.RequireFreshSeal, "maxAgeSeconds": nil}
	if req.MaxAgeSeconds != math.MaxInt64 {
		out["maxAgeSeconds"] = req.MaxAgeSeconds
	}
	return out
}

// VerifyIntentFreshness is "" when the credential's seal is fresh enough for
// the tier, else the reason. The escrow's receipt needs both proofs unless
// opts says otherwise (only EscrowMLDSAKey and RequirePostQuantum apply).
func VerifyIntentFreshness(
	credential map[string]any,
	tier int,
	lastPulse string,
	req FreshnessRequirement,
	escrowPublicKey ed25519.PublicKey,
	nowISO string,
	clockSkewSeconds int64,
	opts RecordCheckOptions,
) (string, error) {
	if nowISO == "" {
		nowISO = formatProtocolTime(time.Now())
	}
	request := map[string]any{
		"fn": "recheckIntentFreshness", "credential": credential, "tier": tier,
		"lastPulse": lastPulse, "now": nowISO, "clockSkewSeconds": clockSkewSeconds,
		"requirement":        requirementJSON(req),
		"requirePostQuantum": pqdefault.Resolve(opts.RequirePostQuantum),
	}
	addKey(request, "escrowMldsaPublicKey", opts.EscrowMLDSAKey)
	if credential == nil {
		request["credential"] = map[string]any{}
	}
	if escrowPublicKey != nil {
		request["escrowPublicKey"] = b64std(escrowPublicKey)
	}
	answer, err := reasoningObject(request, nil)
	if err != nil {
		return "", err
	}
	return str(answer["reason"]), nil
}

type EscrowDepositor func(agentDID, committedDigest, depositedAt string) (map[string]any, error)

func ResealIntentWithEscrow(key ed25519.PrivateKey, issuerDID, verificationMethod string, intent map[string]any, anchors []map[string]any, commitmentLevel *int, now, credentialID string, includeReasoning bool, escrow EscrowDepositor, opts RecordSignOptions) (map[string]any, error) {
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
		MLDSAKey:         opts.MLDSAKey,
		PostQuantum:      opts.PostQuantum,
	})
}

func ResealIntent(key ed25519.PrivateKey, issuerDID, verificationMethod string, intent map[string]any, anchors []map[string]any, commitmentLevel *int, now, credentialID string, includeReasoning bool, opts RecordSignOptions) (map[string]any, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("the key is not an Ed25519 private key")
	}
	request := map[string]any{
		"fn": "resealIntent", "issuerDid": issuerDID, "verificationMethod": verificationMethod,
		"intent": intent, "anchors": anchors, "now": now, "credentialId": credentialID,
		"includeReasoning": includeReasoning,
	}
	if anchors == nil {
		request["anchors"] = []any{}
	}
	if commitmentLevel != nil {
		request["commitmentLevel"] = *commitmentLevel
	}
	secrets := map[string][]byte{"seed": key.Seed()}
	if err := addSigner(request, secrets, opts); err != nil {
		return nil, err
	}
	defer clear(secrets["mldsaSecretKey"])
	return reasoningObject(request, secrets)
}

// isoEpoch is a protocol time as whole epoch seconds.
func isoEpoch(s string) (int64, error) {
	t, err := parseISO8601(s)
	if err != nil {
		return 0, err
	}
	return t.Unix(), nil
}
