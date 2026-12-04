// Authority Freshness: authority state as a first-class input to trust freshness.
//
// Mirrors vouch/authority_state.py and core/vouch-core/src/authority_state.rs.
// A signed AuthorityState credential carries a monotonic authorityEpoch and a
// status. The collapse rule (EvaluateAuthorityFreshness) rejects a voucher
// minted under a stale epoch for a state-freshness action, even when its
// time-decay trust still passes. The credential is a plain VC Data Model 2.0
// object signed with the shared eddsa-jcs-2022 path, so it canonicalizes
// byte-identically across every language binding and shares the interop vector
// in test-vectors/authority-state/.

package signer

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/timefmt"
)

const (
	AuthorityStateType = "AuthorityState"

	StatusActive           = "active"
	StatusSuspended        = "suspended"
	StatusIncident         = "incident"
	StatusExposureBreached = "exposure_breached"
	StatusRevoked          = "revoked"

	// Consequence tiers, ordered by how much a stale authority view is
	// tolerated. Shared vocabulary with bounded-staleness revocation.
	ConsequenceRoutine   = "routine"
	ConsequenceSensitive = "sensitive"
	ConsequenceCritical  = "critical"
)

// epochStr renders an epoch for a reason code; "?" when absent, so the string
// is identical across every language binding.
func epochStr(epoch *int64) string {
	if epoch == nil {
		return "?"
	}
	return strconv.FormatInt(*epoch, 10)
}

func validAuthorityStatus(status string) bool {
	switch status {
	case StatusActive, StatusSuspended, StatusIncident, StatusExposureBreached, StatusRevoked:
		return true
	default:
		return false
	}
}

// BuildAuthorityStateOptions configures BuildAuthorityState. Deterministic and
// clock-free: the caller supplies the id and validity window.
type BuildAuthorityStateOptions struct {
	IssuerDID      string
	AuthorityEpoch int64
	Status         string // defaults to "active"
	ValidSeconds   int
	ValidFrom      time.Time
	CredentialID   string
	SubjectDID     string // defaults to IssuerDID
}

// BuildAuthorityState constructs an unsigned AuthorityState credential. The
// caller attaches a Data Integrity proof via BuildDataIntegrityProof.
func BuildAuthorityState(opts BuildAuthorityStateOptions) (map[string]any, error) {
	if opts.AuthorityEpoch < 0 || opts.AuthorityEpoch > MaxAuthorityEpoch {
		return nil, errors.New("authorityEpoch must be a whole number from 0 to 2^53-1")
	}
	status := opts.Status
	if status == "" {
		status = StatusActive
	}
	if !validAuthorityStatus(status) {
		return nil, fmt.Errorf("invalid status: %q", status)
	}
	if opts.IssuerDID == "" {
		return nil, errors.New("issuer_did is required")
	}

	issuedAt := opts.ValidFrom
	if issuedAt.IsZero() {
		issuedAt = time.Now().UTC()
	} else {
		issuedAt = issuedAt.UTC()
	}
	validSeconds, err := lifetimeOrDefault(opts.ValidSeconds, 300)
	if err != nil {
		return nil, err
	}
	expiresAt := issuedAt.Add(time.Duration(validSeconds) * time.Second)

	subjectDID := opts.SubjectDID
	if subjectDID == "" {
		subjectDID = opts.IssuerDID
	}

	credID := opts.CredentialID
	if credID == "" {
		uuid, err := newUUIDURN()
		if err != nil {
			return nil, err
		}
		credID = uuid
	}

	subject := map[string]any{
		"id":             subjectDID,
		"authorityEpoch": opts.AuthorityEpoch,
		"status":         status,
	}

	vc := map[string]any{
		"@context":          []any{VCContextV2, VouchContextV1},
		"id":                credID,
		"type":              []any{VCType, AuthorityStateType},
		"issuer":            opts.IssuerDID,
		"validFrom":         formatISO8601(issuedAt),
		"validUntil":        formatISO8601(expiresAt),
		"credentialSubject": subject,
	}
	return vc, nil
}

// AuthorityVerifyResult reports the proof and temporal checks separately so a
// caller can distinguish "bad signature" from "expired".
type AuthorityVerifyResult struct {
	ProofValid bool
	TimeValid  bool
}

func (r AuthorityVerifyResult) IsValid() bool {
	return r.ProofValid && r.TimeValid
}

// MaxAuthorityEpoch is the largest epoch every language binding holds exactly
// (2^53 - 1).
const MaxAuthorityEpoch int64 = 1<<53 - 1

// ParseAuthorityState decodes AuthorityState JSON text so that the epoch keeps
// its literal form. Use it, not json.Unmarshal into a map, when the text comes
// from outside: a plain decode turns 5.0 and 1e2 into the float64 5 and 100,
// which a verifier then cannot tell from the integers 5 and 100, while the
// reference refuses an epoch written as a float. Numbers decode to json.Number.
//
// A key named twice in one object is refused (JSON readers resolve that
// differently), as the reference refuses it, so every reader sees the same
// credential.
func ParseAuthorityState(text []byte) (map[string]any, error) {
	if err := CheckNoDuplicateKeys(text); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(text))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("unexpected data after the credential")
	}
	if m == nil {
		return nil, errors.New("credential must be a JSON object")
	}
	return m, nil
}

// authorityEpochOf reads an epoch value as the reference does: a whole number
// from 0 to 2^53-1. A json.Number is read from its literal, so 5.0, 1e2 and 5.5
// are refused and -0 reads as 0. A float64 (the value of a plain decode) is
// accepted only when it is whole and in range, since the literal is gone.
func authorityEpochOf(v any) (int64, bool) {
	switch e := v.(type) {
	case json.Number:
		lit := e.String()
		digits := strings.TrimPrefix(lit, "-")
		if digits == "" || (len(digits) > 1 && digits[0] == '0') {
			return 0, false
		}
		for _, c := range digits {
			if c < '0' || c > '9' {
				return 0, false
			}
		}
		n, err := strconv.ParseInt(lit, 10, 64)
		if err != nil || n < 0 || n > MaxAuthorityEpoch {
			return 0, false
		}
		return n, true
	case float64:
		if math.IsNaN(e) || math.IsInf(e, 0) || e != math.Trunc(e) || e < 0 || e > float64(MaxAuthorityEpoch) {
			return 0, false
		}
		return int64(e), true
	case int64:
		return e, e >= 0 && e <= MaxAuthorityEpoch
	case int:
		return int64(e), e >= 0 && int64(e) <= MaxAuthorityEpoch
	default:
		return 0, false
	}
}

// strictIssuerOf is the issuer DID as the reference reads it for an
// AuthorityState and the identity chain: a non-empty string, or the first entry of a non-empty list
// when that is one. An issuer object is refused.
func strictIssuerOf(credential map[string]any) string {
	switch v := credential["issuer"].(type) {
	case string:
		return v
	case []any:
		if len(v) > 0 {
			return asString(v[0])
		}
	}
	return ""
}

// VerifyAuthorityState verifies an AuthorityState credential's Data Integrity
// proof and validity window against nowISO.
//
// ProofValid also requires the proof to be bound to the issuer: a single proof
// object with proofPurpose assertionMethod and a verificationMethod of the
// issuer's DID, the issuer being a non-empty string. A credential whose
// validFrom or validUntil is not a string, whose subject is not an object, or
// whose epoch or status is malformed is refused with an error. The type may be
// the string "AuthorityState" or a list that holds it.
func VerifyAuthorityState(
	credential map[string]any,
	publicKey ed25519.PublicKey,
	nowISO string,
	clockSkewSeconds int64,
) (AuthorityVerifyResult, error) {
	isAuthorityState := false
	switch types := credential["type"].(type) {
	case string:
		isAuthorityState = types == AuthorityStateType
	case []any:
		for _, t := range types {
			s, ok := t.(string)
			if !ok {
				return AuthorityVerifyResult{}, errors.New("credential type entries must be strings")
			}
			if s == AuthorityStateType {
				isAuthorityState = true
			}
		}
	}
	if !isAuthorityState {
		return AuthorityVerifyResult{}, errors.New("credential is not an AuthorityState")
	}

	signatureValid, err := VerifyDataIntegrityProof(credential, publicKey)
	if err != nil {
		return AuthorityVerifyResult{}, err
	}
	proofValid := signatureValid && authorityProofBound(credential)
	// A did:key names its own key: nothing else can sign for it, whatever key
	// the caller passed.
	if issuer := strictIssuerOf(credential); strings.HasPrefix(issuer, "did:key:") {
		own, err := Ed25519FromDIDKey(issuer)
		if err != nil || !bytes.Equal(own, publicKey) {
			proofValid = false
		}
	}

	// The shape the reference enforces at verify time.
	if _, err := ReadAuthorityEpoch(credential); err != nil {
		return AuthorityVerifyResult{}, err
	}
	if _, err := ReadAuthorityStatus(credential); err != nil {
		return AuthorityVerifyResult{}, err
	}
	timeValid, err := verifyAuthorityTemporal(credential, nowISO, clockSkewSeconds)
	if err != nil {
		return AuthorityVerifyResult{}, err
	}
	return AuthorityVerifyResult{ProofValid: proofValid, TimeValid: timeValid}, nil
}

// authorityProofBound reports whether the credential's proof is one object made
// for assertionMethod with a verification method of the issuer's DID.
func authorityProofBound(credential map[string]any) bool {
	proof, ok := credential["proof"].(map[string]any)
	if !ok {
		return false
	}
	issuer := strictIssuerOf(credential)
	if issuer == "" || proof["proofPurpose"] != "assertionMethod" {
		return false
	}
	vm, _ := proof["verificationMethod"].(string)
	return vm != "" && strings.SplitN(vm, "#", 2)[0] == issuer
}

func verifyAuthorityTemporal(credential map[string]any, nowISO string, clockSkewSeconds int64) (bool, error) {
	vf, okFrom := credential["validFrom"].(string)
	vu, okUntil := credential["validUntil"].(string)
	if !okFrom || !okUntil || vf == "" || vu == "" {
		return false, errors.New("credential validFrom and validUntil must be strings")
	}
	if err := CheckClockSkew(clockSkewSeconds); err != nil {
		return false, err
	}
	now, err := parseISO8601(nowISO)
	if err != nil {
		return false, fmt.Errorf("parse nowISO: %w", err)
	}
	from, err := parseISO8601(vf)
	if err != nil {
		return false, fmt.Errorf("parse validFrom: %w", err)
	}
	until, err := parseISO8601(vu)
	if err != nil {
		return false, fmt.Errorf("parse validUntil: %w", err)
	}
	return timefmt.WindowState(now, &from, &until, clockSkewSeconds) == timefmt.WindowOK, nil
}

// ReadAuthorityEpoch reads credentialSubject.authorityEpoch without verifying
// the proof. For deciding which of two credentials is newer. The epoch is a
// whole number from 0 to 2^53-1; see ParseAuthorityState for how a literal like
// 5.0 is told from 5.
func ReadAuthorityEpoch(credential map[string]any) (int64, error) {
	subject, ok := credential["credentialSubject"].(map[string]any)
	if !ok {
		return 0, errors.New("missing credentialSubject")
	}
	epoch, ok := authorityEpochOf(subject["authorityEpoch"])
	if !ok {
		return 0, errors.New("missing or invalid authorityEpoch")
	}
	return epoch, nil
}

// ReadAuthorityStatus reads credentialSubject.status without verifying the proof.
func ReadAuthorityStatus(credential map[string]any) (string, error) {
	subject, ok := credential["credentialSubject"].(map[string]any)
	if !ok {
		return "", errors.New("missing credentialSubject")
	}
	status, _ := subject["status"].(string)
	if !validAuthorityStatus(status) {
		return "", errors.New("missing or invalid status")
	}
	return status, nil
}

// FreshnessRule is how a consequence tier treats authority state.
type FreshnessRule struct {
	EnforceEpoch      bool
	RequireLiveCosign bool
}

// FreshnessRuleFor returns the policy for a tier. Unknown tiers coerce to the
// strictest rule.
func FreshnessRuleFor(tier string) FreshnessRule {
	switch tier {
	case ConsequenceRoutine:
		return FreshnessRule{EnforceEpoch: false, RequireLiveCosign: false}
	case ConsequenceSensitive:
		return FreshnessRule{EnforceEpoch: true, RequireLiveCosign: false}
	default:
		return FreshnessRule{EnforceEpoch: true, RequireLiveCosign: true}
	}
}

// AuthorityFreshnessVerdict is the outcome of an Authority Freshness evaluation.
type AuthorityFreshnessVerdict struct {
	Allow  bool
	Tier   string
	Reason string
}

// EvaluateAuthorityFreshness decides whether an action passes the Authority
// Freshness gate. voucherEpoch and lastSeenEpoch are nil when unknown;
// currentStatus is nil when the verifier holds no current AuthorityState (a
// pointer to "" is a status that is not active, and denies); liveCosignOK is
// nil unless a live co-sign was evaluated. An epoch below 0 or above 2^53-1 is
// refused with an error, as the reference refuses it.
func EvaluateAuthorityFreshness(
	tier string,
	voucherEpoch *int64,
	lastSeenEpoch *int64,
	currentStatus *string,
	liveCosignOK *bool,
) (AuthorityFreshnessVerdict, error) {
	for name, e := range map[string]*int64{"voucherEpoch": voucherEpoch, "lastSeenEpoch": lastSeenEpoch} {
		if e != nil && (*e < 0 || *e > MaxAuthorityEpoch) {
			return AuthorityFreshnessVerdict{}, fmt.Errorf("%s must be a whole number from 0 to 2^53 - 1", name)
		}
	}
	canonicalTier := tier
	switch tier {
	case ConsequenceRoutine, ConsequenceSensitive, ConsequenceCritical:
	default:
		canonicalTier = ConsequenceCritical
	}
	rule := FreshnessRuleFor(canonicalTier)
	mk := func(allow bool, reason string) (AuthorityFreshnessVerdict, error) {
		return AuthorityFreshnessVerdict{Allow: allow, Tier: canonicalTier, Reason: reason}, nil
	}

	if !rule.EnforceEpoch && !rule.RequireLiveCosign {
		return mk(true, "routine tier: time-decay only")
	}

	if currentStatus != nil && *currentStatus != StatusActive {
		return mk(false, fmt.Sprintf("authority_status_not_active:status=%s", *currentStatus))
	}

	if rule.RequireLiveCosign && (liveCosignOK == nil || !*liveCosignOK) {
		return mk(false, fmt.Sprintf("live_cosign_required:tier=%s", canonicalTier))
	}

	if rule.EnforceEpoch {
		if voucherEpoch == nil || lastSeenEpoch == nil {
			// An absent epoch renders as "?" so the reason code is identical in
			// every language binding. Pinned by the interop vector.
			return mk(false, fmt.Sprintf(
				"authority_epoch_unknown:voucher=%s,seen=%s",
				epochStr(voucherEpoch), epochStr(lastSeenEpoch),
			))
		}
		if *voucherEpoch < *lastSeenEpoch {
			return mk(false, fmt.Sprintf("authority_epoch_stale:seen=%d,voucher=%d", *lastSeenEpoch, *voucherEpoch))
		}
	}

	return mk(true, fmt.Sprintf("%s tier: authority state fresh", canonicalTier))
}
