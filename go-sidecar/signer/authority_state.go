// Authority Freshness: authority state as a first-class input to trust
// freshness, and authority state by reference (issuer binding, content
// digest, and the live pass authority fields).
//
// The rules run in the Rust core (vouch_core::authority_state, through
// internal/core), the same code every SDK calls. A signed AuthorityState
// credential carries a monotonic authorityEpoch and a status. The collapse
// rule (EvaluateAuthorityFreshness) rejects a live pass minted under a stale
// epoch for a state-freshness action, even when its time-decay trust still
// passes. A state verifies only under its own issuer's key; its content
// digest is what a heartbeat signs and a LivePass records; a verifier
// checks the state attached to a call itself and never learns an epoch from
// a live pass. Shared vector: test-vectors/authority-state/.

package signer

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/cloudflare/circl/sign"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/pqdefault"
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

	// Refusal reasons of the authority-state-by-reference rules, the same
	// text in every language binding.
	AuthorityStateMissing        = "authority_state_missing"
	AuthorityStateDigestMismatch = "authority_state_digest_mismatch"
	AuthorityIssuerUntrusted     = "authority_issuer_untrusted"

	// MaxAuthorityStateBytes is the most bytes an attached AuthorityState may
	// hold.
	MaxAuthorityStateBytes = 8192
)

// MaxAuthorityEpoch is the largest epoch every language binding holds exactly
// (2^53 - 1).
const MaxAuthorityEpoch int64 = 1<<53 - 1

// LivePassAuthorityFields are the fields a LivePass records from a
// verified AuthorityState: all four or none. A lone authorityEpoch (written by
// vitals services before authority state by reference) is an agent's own claim: it
// is ignored, never trusted.
var LivePassAuthorityFields = [4]string{
	"authorityStateDigest",
	"authorityEpoch",
	"authorityStatus",
	"authorityIssuer",
}

// ErrEmptyTrustedAuthorities is returned for an empty trusted-authority map or
// list: it would refuse every state, so it is a configuration error.
var ErrEmptyTrustedAuthorities = errors.New("the trusted-authority list is empty: name at least one authority, or leave trusted_authorities out")

// authorityRule runs one AuthorityState rule in the core.
func authorityRule(request map[string]any, out any) error {
	answer, err := core.AuthorityStateRules(request)
	if err != nil {
		return coreError(err)
	}
	return core.IntoNumbers(answer, out)
}

// stateText is the JSON text of a decoded AuthorityState (numbers decoded as
// json.Number keep their literal form).
func stateText(credential map[string]any) ([]byte, error) {
	if credential == nil {
		return nil, errors.New("an AuthorityState must be a JSON object")
	}
	if err := core.CheckExactJSON(credential); err != nil {
		return nil, err
	}
	return core.Marshal(credential)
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
	status := opts.Status
	if status == "" {
		status = StatusActive
	}
	issuedAt := opts.ValidFrom
	if issuedAt.IsZero() {
		issuedAt = time.Now()
	}
	validSeconds, err := lifetimeOrDefault(opts.ValidSeconds, 300)
	if err != nil {
		return nil, err
	}
	credID := opts.CredentialID
	if credID == "" {
		if credID, err = newUUIDURN(); err != nil {
			return nil, err
		}
	}
	var vc map[string]any
	err = authorityRule(map[string]any{
		"fn":             "build",
		"issuerDid":      opts.IssuerDID,
		"credentialId":   credID,
		"authorityEpoch": opts.AuthorityEpoch,
		"status":         status,
		"validFrom":      formatISO8601(issuedAt),
		"validUntil":     formatISO8601(issuedAt.Add(time.Duration(validSeconds) * time.Second)),
		"subjectDid":     opts.SubjectDID,
	}, &vc)
	if err != nil {
		return nil, err
	}
	// The epoch is a whole number in Go, as it is in the credential.
	if subject, ok := vc["credentialSubject"].(map[string]any); ok {
		subject["authorityEpoch"] = opts.AuthorityEpoch
	}
	return vc, nil
}

// AuthorityVerifyResult reports the proof and temporal checks separately so a
// caller can distinguish "bad signature" from "expired".
type AuthorityVerifyResult struct {
	ProofValid bool
	TimeValid  bool
}

// IsValid reports whether both the proof and the validity window hold.
func (r AuthorityVerifyResult) IsValid() bool {
	return r.ProofValid && r.TimeValid
}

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

// VerifyAuthorityState verifies an AuthorityState credential's Data Integrity
// proof (bound to its issuer, made for assertionMethod) and its validity
// window. A malformed type, epoch, status or window is an error.
func VerifyAuthorityState(
	credential map[string]any,
	publicKey ed25519.PublicKey,
	nowISO string,
	clockSkewSeconds int64,
	options ...RecordChecking,
) (AuthorityVerifyResult, error) {
	text, err := stateText(credential)
	if err != nil {
		return AuthorityVerifyResult{}, err
	}
	var out struct {
		ProofValid bool `json:"proofValid"`
		TimeValid  bool `json:"timeValid"`
	}
	request := map[string]any{
		"fn":               "verify",
		"credential":       string(text),
		"publicKey":        base64.StdEncoding.EncodeToString(publicKey),
		"now":              nowISO,
		"clockSkewSeconds": clockSkewSeconds,
	}
	given(options).members(request)
	if err := authorityRule(request, &out); err != nil {
		return AuthorityVerifyResult{}, err
	}
	return AuthorityVerifyResult{ProofValid: out.ProofValid, TimeValid: out.TimeValid}, nil
}

// ReadAuthorityEpoch reads credentialSubject.authorityEpoch without verifying
// the proof.
func ReadAuthorityEpoch(credential map[string]any) (int64, error) {
	text, err := stateText(credential)
	if err != nil {
		return 0, err
	}
	var epoch json.Number
	if err := authorityRule(map[string]any{"fn": "readEpoch", "credential": string(text)}, &epoch); err != nil {
		return 0, err
	}
	return epoch.Int64()
}

// ReadAuthorityStatus reads credentialSubject.status without verifying the
// proof.
func ReadAuthorityStatus(credential map[string]any) (string, error) {
	text, err := stateText(credential)
	if err != nil {
		return "", err
	}
	var status string
	err = authorityRule(map[string]any{"fn": "readStatus", "credential": string(text)}, &status)
	return status, err
}

// FreshnessRule is what one consequence tier requires.
type FreshnessRule struct {
	EnforceEpoch      bool
	RequireLiveCosign bool
}

// FreshnessRuleFor returns the rule for a consequence tier (an unknown tier
// takes the critical rule).
func FreshnessRuleFor(tier string) FreshnessRule {
	var out struct {
		EnforceEpoch      bool `json:"enforceEpoch"`
		RequireLiveCosign bool `json:"requireLiveCosign"`
	}
	if err := authorityRule(map[string]any{"fn": "freshnessRule", "tier": tier}, &out); err != nil {
		return FreshnessRule{EnforceEpoch: true, RequireLiveCosign: true}
	}
	return FreshnessRule{EnforceEpoch: out.EnforceEpoch, RequireLiveCosign: out.RequireLiveCosign}
}

// AuthorityFreshnessVerdict is the Authority Freshness gate's answer.
type AuthorityFreshnessVerdict struct {
	Allow  bool
	Tier   string
	Reason string
}

// EvaluateAuthorityFreshness decides whether an action passes the Authority
// Freshness gate. nil means unknown (an epoch, the current status) or not
// evaluated (the live co-sign). The reason is the shared cross-language code.
func EvaluateAuthorityFreshness(
	tier string,
	livePassEpoch *int64,
	lastSeenEpoch *int64,
	currentStatus *string,
	liveCosignOK *bool,
) (AuthorityFreshnessVerdict, error) {
	for name, e := range map[string]*int64{"livePassEpoch": livePassEpoch, "lastSeenEpoch": lastSeenEpoch} {
		if e != nil && (*e < 0 || *e > MaxAuthorityEpoch) {
			return AuthorityFreshnessVerdict{}, fmt.Errorf("%s must be a whole number from 0 to 2^53 - 1", name)
		}
	}
	answer, err := core.EvaluateAuthorityFreshness(map[string]any{
		"tier":          tier,
		"livePassEpoch": livePassEpoch,
		"lastSeenEpoch": lastSeenEpoch,
		"currentStatus": currentStatus,
		"liveCosignOk":  liveCosignOK,
	})
	if err != nil {
		return AuthorityFreshnessVerdict{}, coreError(err)
	}
	var out struct {
		Allow  bool   `json:"allow"`
		Tier   string `json:"tier"`
		Reason string `json:"reason"`
	}
	if err := core.Into(answer, &out); err != nil {
		return AuthorityFreshnessVerdict{}, err
	}
	return AuthorityFreshnessVerdict{Allow: out.Allow, Tier: out.Tier, Reason: out.Reason}, nil
}

// CheckNoDuplicateKeys refuses JSON text in which one object names a key
// twice (compared after unescaping, as the reference compares them). It also
// refuses text that is not one JSON value.
func CheckNoDuplicateKeys(text []byte) error {
	if err := core.CheckJSONNoDuplicates(text); err != nil {
		return coreError(err)
	}
	return nil
}

// AuthorityStateDigest is the content digest of an AuthorityState: what a
// heartbeat signs as authorityStateDigest and a LivePass records,
// "u" + base64url_nopad(0x12 0x20 || SHA-256(JCS(credential without proof))).
func AuthorityStateDigest(credential map[string]any) (string, error) {
	text, err := stateText(credential)
	if err != nil {
		return "", err
	}
	return AuthorityStateDigestText(text)
}

// AuthorityStateDigestText is AuthorityStateDigest of JSON text (a key named
// twice is refused).
func AuthorityStateDigestText(text []byte) (string, error) {
	out, err := core.AuthorityStateDigest(text)
	if err != nil {
		return "", coreError(err)
	}
	return string(out), nil
}

// TrustedAuthorityKeys normalises trusted authorities to {authority DID:
// Ed25519 key}. A nil key for a did:key DID takes the key its DID names; a
// key given for a did:key must be that key; a DID with no usable key is an
// error, as is an empty configuration.
func TrustedAuthorityKeys(keys map[string]ed25519.PublicKey, dids []string) (map[string]ed25519.PublicKey, error) {
	if len(keys) == 0 && len(dids) == 0 {
		return nil, ErrEmptyTrustedAuthorities
	}
	out := map[string]ed25519.PublicKey{}
	add := func(did string, key ed25519.PublicKey) error {
		if !strings.HasPrefix(did, "did:") {
			return fmt.Errorf("trusted authority %q is not a DID", did)
		}
		var own ed25519.PublicKey
		if IsDIDKey(did) {
			own, _ = Ed25519FromDIDKey(did)
		}
		resolved := key
		if resolved == nil {
			resolved = own
		} else if CheckEd25519PublicKey(resolved) != nil {
			resolved = nil
		}
		if resolved == nil {
			return fmt.Errorf("trusted authority %s: no usable Ed25519 key", did)
		}
		if own != nil && !bytes.Equal(own, resolved) {
			return fmt.Errorf("trusted authority %s: the key is not the one its DID names", did)
		}
		out[did] = resolved
		return nil
	}
	for did, key := range keys {
		if err := add(did, key); err != nil {
			return nil, err
		}
	}
	for _, did := range dids {
		if err := add(did, nil); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// AuthorityStatePassport is the verified content of an AuthorityState.
type AuthorityStatePassport struct {
	IssuerDID      string
	SubjectDID     string
	AuthorityEpoch int64
	Status         string
	ValidFrom      string
	ValidUntil     string
}

// IsActive reports whether the authority's status is active.
func (p AuthorityStatePassport) IsActive() bool { return p.Status == StatusActive }

// AuthorityBinding says whose key a state must verify under: Trusted (the
// key trusted for the DID the state names as its issuer), else PublicKey
// (with IssuerDID, the issuer the state must name), else only a did:key
// issuer, under its own key.
//
// A did:key issuer's state verifies only under its own key, whatever key is
// passed.
type AuthorityBinding struct {
	Trusted   map[string]ed25519.PublicKey
	PublicKey ed25519.PublicKey
	IssuerDID string
	// AuthorityChecking names the ML-DSA keys of the Trusted authorities: a
	// state carries both signatures (new in 5.1.0).
	AuthorityChecking
	// MLDSAPublicKey is the ML-DSA key that goes with PublicKey, or with a
	// did:key issuer (new in 5.1.0).
	MLDSAPublicKey sign.PublicKey
}

type passportJSON struct {
	IssuerDID      string `json:"issuerDid"`
	SubjectDID     string `json:"subjectDid"`
	AuthorityEpoch int64  `json:"authorityEpoch"`
	Status         string `json:"status"`
	ValidFrom      string `json:"validFrom"`
	ValidUntil     string `json:"validUntil"`
}

func (p *passportJSON) passport() *AuthorityStatePassport {
	if p == nil {
		return nil
	}
	return &AuthorityStatePassport{
		IssuerDID:      p.IssuerDID,
		SubjectDID:     p.SubjectDID,
		AuthorityEpoch: p.AuthorityEpoch,
		Status:         p.Status,
		ValidFrom:      p.ValidFrom,
		ValidUntil:     p.ValidUntil,
	}
}

// VerifyAuthorityStateBound verifies an AuthorityState under its own issuer's
// key (see AuthorityBinding). It returns the passport, or nil for any refusal
// (however malformed the credential). It errors when clockSkewSeconds is not
// 0 to 120, and for an empty Trusted map.
func VerifyAuthorityStateBound(credential map[string]any, binding AuthorityBinding, nowISO string, clockSkewSeconds int64) (*AuthorityStatePassport, error) {
	if err := CheckClockSkew(clockSkewSeconds); err != nil {
		return nil, err
	}
	if binding.Trusted != nil && len(binding.Trusted) == 0 {
		return nil, ErrEmptyTrustedAuthorities
	}
	if credential == nil || core.CheckExactJSON(credential) != nil {
		return nil, nil
	}
	text, err := core.Marshal(credential)
	if err != nil {
		return nil, nil //nolint:nilerr // a state with no JSON form is refused
	}
	return VerifyAuthorityStateBoundText(text, binding, nowISO, clockSkewSeconds)
}

// VerifyAuthorityStateBoundText is VerifyAuthorityStateBound on JSON text: a
// key named twice, or an epoch written as a float, is refused.
func VerifyAuthorityStateBoundText(text []byte, binding AuthorityBinding, nowISO string, clockSkewSeconds int64) (*AuthorityStatePassport, error) {
	if err := CheckClockSkew(clockSkewSeconds); err != nil {
		return nil, err
	}
	if binding.Trusted != nil && len(binding.Trusted) == 0 {
		return nil, ErrEmptyTrustedAuthorities
	}
	request := map[string]any{"nowIso": nowISO, "clockSkewSeconds": clockSkewSeconds}
	switch {
	case binding.Trusted != nil:
		request["trustedAuthorities"] = trustedJSON(binding.Trusted, binding.MLDSAKeys)
	case binding.PublicKey != nil:
		request["publicKeyB64"] = base64.StdEncoding.EncodeToString(binding.PublicKey)
	}
	if binding.IssuerDID != "" {
		request["issuerDid"] = binding.IssuerDID
	}
	RecordChecking{binding.MLDSAPublicKey, binding.RequirePostQuantum}.members(request)
	answer, err := core.VerifyAuthorityStateBound(text, request)
	if err != nil {
		var ce *core.Error
		if errors.As(err, &ce) && strings.Contains(ce.Msg, "trusted authority") {
			return nil, coreError(err)
		}
		return nil, nil //nolint:nilerr // a malformed state is refused, not an error
	}
	var out struct {
		Passport *passportJSON `json:"passport"`
	}
	if err := core.Into(answer, &out); err != nil {
		return nil, err
	}
	return out.Passport.passport(), nil
}

// livePassAuthority is the core's reading of a live pass's authority fields.
type livePassAuthority struct {
	Authority *struct {
		Digest string `json:"digest"`
		Epoch  int64  `json:"epoch"`
		Status string `json:"status"`
		Issuer string `json:"issuer"`
	} `json:"authority"`
	Problem *string `json:"problem"`
}

// readLivePassAuthority asks the core to read a live pass's authority fields,
// after check (core.CheckExactJSON, or core.CheckUTF8Only for an answer that only
// names a problem with the fields) passes.
func readLivePassAuthority(livePass any, check func(any) error) livePassAuthority {
	var out livePassAuthority
	if check(livePass) != nil {
		return out
	}
	text, err := core.Marshal(livePass)
	if err != nil {
		return out
	}
	answer, err := core.LivePassAuthority(text)
	if err == nil {
		_ = core.Into(answer, &out)
	}
	return out
}

// LivePassAuthorityProblem says why a live pass's authority fields (in its
// credentialSubject) are not well formed: all four or none, the strings
// non-empty, the epoch a whole number from 0 to 2^53-1. "" when they are (or
// the live pass carries none, or only a lone authorityEpoch).
func LivePassAuthorityProblem(subject any) string {
	if _, ok := subject.(map[string]any); !ok {
		return ""
	}
	// Only the four fields are read and no signature is checked, so a wide
	// float elsewhere in the subject does not hide their problem.
	out := readLivePassAuthority(map[string]any{"credentialSubject": subject}, core.CheckUTF8Only)
	if out.Problem == nil {
		return ""
	}
	return *out.Problem
}

// LivePassAuthority is the authority record of a LivePass.
type LivePassAuthority struct {
	Digest string
	Epoch  int64
	Status string
	Issuer string
}

// LivePassAuthorityOf returns a live pass's authority record, or nil when it
// carries none (a lone authorityEpoch counts as none) or the fields are
// malformed.
func LivePassAuthorityOf(livePass map[string]any) *LivePassAuthority {
	if livePass == nil {
		return nil
	}
	a := readLivePassAuthority(livePass, core.CheckExactJSON).Authority
	if a == nil {
		return nil
	}
	return &LivePassAuthority{Digest: a.Digest, Epoch: a.Epoch, Status: a.Status, Issuer: a.Issuer}
}

// LivePassAuthorityEpoch is the epoch a verifier may take from a live pass for
// Authority Freshness: the recorded one, or nil for a live pass without the four
// authority fields.
func LivePassAuthorityEpoch(livePass map[string]any) *int64 {
	if a := LivePassAuthorityOf(livePass); a != nil {
		e := a.Epoch
		return &e
	}
	return nil
}

// CheckAttachedAuthorityState checks the AuthorityState attached to a call
// (nil when none) against the trusted authorities and the call's live pass: the
// state must verify under a trusted issuer's key, be about the caller, and
// be the one the live pass recorded (its digest and issuer). It returns the
// passport, or the refusal reason (AuthorityStateMissing,
// AuthorityIssuerUntrusted, AuthorityStateDigestMismatch). options names the
// authorities' ML-DSA keys: a state carries both signatures.
//
// On success the passport's epoch and status are what Authority Freshness
// reads; a live pass's own epoch is never used.
func CheckAttachedAuthorityState(state map[string]any, trusted map[string]ed25519.PublicKey, livePass map[string]any, caller string, nowISO string, clockSkewSeconds int64, options ...AuthorityChecking) (*AuthorityStatePassport, string, error) {
	var text []byte
	if state != nil {
		var err error
		if core.CheckExactJSON(state) != nil {
			return nil, AuthorityStateMissing, nil
		}
		if text, err = core.Marshal(state); err != nil {
			return nil, AuthorityStateMissing, nil
		}
	}
	return CheckAttachedAuthorityStateText(text, trusted, livePass, caller, nowISO, clockSkewSeconds, options...)
}

// CheckAttachedAuthorityStateText is CheckAttachedAuthorityState with the
// state as JSON text (nil when none): a key named twice, or an epoch written
// as a float, is refused as a missing state.
func CheckAttachedAuthorityStateText(stateText []byte, trusted map[string]ed25519.PublicKey, livePass map[string]any, caller string, nowISO string, clockSkewSeconds int64, options ...AuthorityChecking) (*AuthorityStatePassport, string, error) {
	if err := CheckClockSkew(clockSkewSeconds); err != nil {
		return nil, "", err
	}
	if len(trusted) == 0 {
		return nil, "", ErrEmptyTrustedAuthorities
	}
	request := map[string]any{
		"trustedAuthorities": trustedJSON(trusted, given(options).MLDSAKeys),
		"requirePostQuantum": pqdefault.Resolve(given(options).RequirePostQuantum),
		"nowIso":             nowISO,
		"clockSkewSeconds":   clockSkewSeconds,
	}
	// A live pass with no exact JSON form counts as none, as in TypeScript.
	if livePass != nil && core.CheckExactJSON(livePass) == nil {
		request["livePass"] = livePass
	}
	if caller != "" {
		request["caller"] = caller
	}
	answer, err := core.CheckAttachedAuthorityState(stateText, request)
	if err != nil {
		var ce *core.Error
		if errors.As(err, &ce) && strings.Contains(ce.Msg, "trusted authorit") {
			return nil, "", coreError(err)
		}
		return nil, AuthorityStateMissing, nil
	}
	var out struct {
		OK       bool          `json:"ok"`
		Reason   string        `json:"reason"`
		Passport *passportJSON `json:"passport"`
	}
	if err := core.Into(answer, &out); err != nil {
		return nil, "", err
	}
	if !out.OK {
		return nil, out.Reason, nil
	}
	return out.Passport.passport(), "", nil
}
