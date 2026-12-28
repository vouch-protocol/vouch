// The full credential status check (verifier side), a port of
// vouch.status_list.check_credential_status.
//
// VerifyStatus only reads a bit. A verifier built on this package must call
// CheckCredentialStatus (or pass WithStatusFetcher to VerifyWith) for any
// credential that carries credentialStatus: it fetches each list, checks that
// the list was signed by the credential's issuer for assertionMethod, that
// the list's issuer is the credential's issuer and that it is inside its
// validity window, then applies the strict profile and reads the bit. Every
// failure fails closed ("status_unavailable").
//
// test-vectors/bitstring-status-list/strict-profile.json is the shared
// contract.

package signer

import (
	"crypto/ed25519"
	"encoding/base64"
	"time"

	"github.com/cloudflare/circl/sign"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/pqdefault"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/timefmt"
)

// Status check reasons.
const (
	StatusCheckOK          = "status_ok"
	StatusCheckNone        = "no_status"
	StatusCheckRevoked     = "revoked"
	StatusCheckSuspended   = "suspended"
	StatusCheckUnavailable = "status_unavailable"
)

// MaxStatusEntries is the most credentialStatus entries checked; a credential
// with more is refused rather than fetched.
const MaxStatusEntries = 8

// StatusCheckResult is the outcome of CheckCredentialStatus. OK is true when
// the credential may be accepted on status grounds. Detail is a short fixed
// explanation; it never carries a fetched body or a fetch error.
type StatusCheckResult struct {
	OK     bool
	Reason string
	Detail string
}

// StatusListFetcher returns the status list credential published at url, or
// an error when it cannot be fetched.
type StatusListFetcher func(url string) (map[string]any, error)

// StatusCheckOptions configures CheckCredentialStatus.
type StatusCheckOptions struct {
	// Fetch returns each status list credential. Required.
	Fetch StatusListFetcher
	// IssuerKey is the credential issuer's Ed25519 key that signed the list.
	// nil reads it from a did:key issuer; any other issuer then fails. To read
	// every key from the issuer's DID document, use VerifyWith with
	// WithDIDDocumentFetcher and WithStatusFetcher.
	IssuerKey ed25519.PublicKey
	// IssuerMLDSAKey is the issuer's ML-DSA key, of any level. When set, a
	// list's ML-DSA proof of that level is checked with it.
	IssuerMLDSAKey sign.PublicKey
	// IssuerSLHDSA128Key is the issuer's SLH-DSA-SHA2-128s key (32 bytes).
	// When set, a list's slhdsa128-jcs-2024 proof is checked with it. A key
	// of any other length refuses every list.
	IssuerSLHDSA128Key []byte
	// RequirePostQuantum: nil, the default, refuses a list that carries no
	// verified post-quantum proof; Bool(false) accepts an Ed25519-only list
	// (a post-quantum key given still requires its proof).
	RequirePostQuantum *bool
	// RequireSuites names cryptosuites every list must carry and verify,
	// as the verifier's own requireSuites does for credentials.
	RequireSuites []string
	// Now is the verifier's time as a protocol time; "" means the current time.
	Now string
	// ClockSkewSeconds is the tolerance on the list's validity window, 0..120.
	ClockSkewSeconds int64
}

func statusUnavailable(detail string) StatusCheckResult {
	return StatusCheckResult{OK: false, Reason: StatusCheckUnavailable, Detail: detail}
}

// CheckCredentialStatus checks every status entry a credential carries,
// failing closed. For each credentialStatus entry (one object, or an array):
//
//  1. The entry must be a BitstringStatusListEntry.
//  2. Its list is fetched (once per URL).
//  3. The list's issuer must equal the credential's issuer, now must fall in
//     the list's validity window, and every proof on the list must be made
//     for assertionMethod by a verification method of the issuer and verify
//     with the issuer's key (one eddsa-jcs-2022 proof, or a proof set of one
//     Ed25519 proof and its post-quantum proofs, each checked with the
//     issuer's key for that suite). RequirePostQuantum and RequireSuites
//     refuse a list without the proofs they name.
//  4. The strict profile of VerifyStatus is applied and the bit read. A set
//     revocation bit gives "revoked", a set suspension bit "suspended"; a
//     message bit does not refuse.
//
// A bad Now or ClockSkewSeconds is a caller error and also returns
// status_unavailable.
func CheckCredentialStatus(credential map[string]any, opts StatusCheckOptions) StatusCheckResult {
	now := time.Now().UTC()
	if opts.Now != "" {
		parsed, err := parseISO8601(opts.Now)
		if err != nil {
			return statusUnavailable("now is not a protocol time")
		}
		now = parsed
	}
	return checkCredentialStatusAt(credential, opts, now)
}

func checkCredentialStatusAt(credential map[string]any, opts StatusCheckOptions, now time.Time) StatusCheckResult {
	if timefmt.CheckSkew(opts.ClockSkewSeconds) != nil {
		return statusUnavailable("clock skew must be between 0 and 120 seconds")
	}
	if credential == nil {
		return statusUnavailable("credential is not an object")
	}
	raw, present := credential["credentialStatus"]
	if !present {
		return StatusCheckResult{OK: true, Reason: StatusCheckNone, Detail: "credential carries no status entry"}
	}
	var entries []any
	switch v := raw.(type) {
	case map[string]any:
		entries = []any{v}
	case []any:
		entries = v
	case []map[string]any:
		for _, m := range v {
			entries = append(entries, m)
		}
	}
	if len(entries) == 0 {
		return statusUnavailable("credentialStatus is malformed")
	}
	if len(entries) > MaxStatusEntries {
		return statusUnavailable("too many credentialStatus entries")
	}
	issuer := issuerOf(credential)
	if issuer == "" {
		return statusUnavailable("credential has no issuer")
	}
	if opts.Fetch == nil {
		return statusUnavailable("status list could not be fetched")
	}
	key := opts.IssuerKey
	if IsDIDKey(issuer) {
		// A did:key issuer's key is the one the DID encodes; a supplied key
		// must be that key, and a did:key that does not decode has none.
		resolved, err := Ed25519FromDIDKey(issuer)
		if err != nil || (key != nil && !key.Equal(resolved)) {
			return statusUnavailable("no key to check the status list signature with")
		}
		key = resolved
	}

	lists := map[string]map[string]any{}
	for _, item := range entries {
		entry, ok := item.(map[string]any)
		if !ok {
			return statusUnavailable("credentialStatus entry type is not supported")
		}
		if t, _ := entry["type"].(string); t != BitstringStatusListEntryType {
			return statusUnavailable("credentialStatus entry type is not supported")
		}
		url, _ := entry["statusListCredential"].(string)
		if url == "" {
			return statusUnavailable("credentialStatus is malformed")
		}
		lst, seen := lists[url]
		if !seen {
			fetched, err := opts.Fetch(url)
			if err != nil || fetched == nil {
				return statusUnavailable("status list could not be fetched")
			}
			if detail := checkStatusList(fetched, issuer, key, opts, now); detail != "" {
				return statusUnavailable(detail)
			}
			lists[url] = fetched
			lst = fetched
		}
		set, err := VerifyStatus(entry, lst)
		if err != nil {
			return statusUnavailable("status list does not match the strict profile")
		}
		if set {
			switch entry["statusPurpose"] {
			case StatusPurposeRevocation:
				return StatusCheckResult{OK: false, Reason: StatusCheckRevoked, Detail: "credential is revoked"}
			case StatusPurposeSuspension:
				return StatusCheckResult{OK: false, Reason: StatusCheckSuspended, Detail: "credential is suspended"}
			}
		}
	}
	return StatusCheckResult{OK: true, Reason: StatusCheckOK, Detail: "every status entry checked"}
}

// CheckCredentialStatusList is CheckCredentialStatus for a caller holding one
// status list credential already: every entry must reference that list.
func CheckCredentialStatusList(
	credential, statusListCredential map[string]any,
	issuerKey ed25519.PublicKey,
	nowISO string,
	clockSkewSeconds int64,
) StatusCheckResult {
	id, _ := statusListCredential["id"].(string)
	return CheckCredentialStatus(credential, StatusCheckOptions{
		Fetch: func(url string) (map[string]any, error) {
			if id == "" || url != id {
				return nil, errStatusListNotHeld
			}
			return statusListCredential, nil
		},
		IssuerKey:        issuerKey,
		Now:              nowISO,
		ClockSkewSeconds: clockSkewSeconds,
	})
}

type statusError string

func (e statusError) Error() string { return string(e) }

const errStatusListNotHeld = statusError("status list is not the one supplied")

// checkStatusList returns "" when the list is usable for issuer at now (the
// core's check: issuer, window, proofs and signature, and a list shape whose
// bits can be read), else the core's reason.
func checkStatusList(
	lst map[string]any,
	issuer string,
	key ed25519.PublicKey,
	opts StatusCheckOptions,
	now time.Time,
) string {
	if err := core.CheckExactJSON(lst); err != nil {
		return "status list is malformed"
	}
	req := map[string]any{
		"op": "validate", "list": lst, "issuer": issuer, "now": formatProtocolTime(now),
		"clockSkewSeconds": opts.ClockSkewSeconds, "requirePostQuantum": pqdefault.Resolve(opts.RequirePostQuantum),
	}
	if key != nil {
		req["ed25519Key"] = base64.StdEncoding.EncodeToString(key)
	}
	if !isNilValue(opts.IssuerMLDSAKey) {
		raw := mldsaPublicBytes(opts.IssuerMLDSAKey)
		if raw == nil {
			return "no key to check the status list signature with"
		}
		req["mldsaKey"] = base64.StdEncoding.EncodeToString(raw)
	}
	if opts.IssuerSLHDSA128Key != nil {
		if len(opts.IssuerSLHDSA128Key) != 32 {
			return "no key to check the status list signature with"
		}
		req["slhdsa128Key"] = base64.StdEncoding.EncodeToString(opts.IssuerSLHDSA128Key)
	}
	if len(opts.RequireSuites) > 0 {
		req["requireSuites"] = append([]string(nil), opts.RequireSuites...)
	}
	out, err := core.StatusListRules(req)
	if err != nil {
		return coreText(err.Error())
	}
	var answer struct {
		OK     bool   `json:"ok"`
		Reason string `json:"reason"`
	}
	if err := core.Into(out, &answer); err != nil || (!answer.OK && answer.Reason == "") {
		return "status list is malformed"
	}
	if answer.OK {
		return ""
	}
	return answer.Reason
}
