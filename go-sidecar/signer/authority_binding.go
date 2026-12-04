// Authority state by reference: issuer binding, content digest, and the
// voucher authority fields.
//
// Mirrors vouch/authority_state.py, vouch/trust_entropy.py and
// vouch/trust_check.py (the reference) and core/vouch-core/src/authority_state.rs.
// A state verifies only under its own issuer's key; its content digest is
// what a heartbeat signs and a SessionVoucher records; a verifier checks the
// state attached to a call itself and never learns an epoch from a voucher.
// Shared vector: test-vectors/authority-state/ (issuer_binding_cases,
// digest_cases).

package signer

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Refusal reasons of the authority-state-by-reference rules, the same text in
// every language binding.
const (
	AuthorityStateMissing        = "authority_state_missing"
	AuthorityStateDigestMismatch = "authority_state_digest_mismatch"
	AuthorityIssuerUntrusted     = "authority_issuer_untrusted"
	// MaxAuthorityStateBytes is the largest AuthorityState a heartbeat carries
	// or a validator takes (JCS bytes).
	MaxAuthorityStateBytes = 8192
)

// VoucherAuthorityFields are the fields a SessionVoucher records from a
// verified AuthorityState: all four or none. A lone authorityEpoch (written by
// validators before authority state by reference) is an agent's own claim: it
// is ignored, never trusted.
var VoucherAuthorityFields = [4]string{
	"authorityStateDigest",
	"authorityEpoch",
	"authorityStatus",
	"authorityIssuer",
}

// CheckNoDuplicateKeys refuses JSON text in which one object names a key
// twice (compared after unescaping, as the reference compares them). It also
// refuses text that is not one JSON value.
func CheckNoDuplicateKeys(text []byte) error {
	dec := json.NewDecoder(bytes.NewReader(text))
	dec.UseNumber()
	if err := walkNoDuplicates(dec); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("unexpected data after the JSON value")
	}
	return nil
}

func walkNoDuplicates(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, _ := keyTok.(string)
			if seen[key] {
				return fmt.Errorf("duplicate key %q", key)
			}
			seen[key] = true
			if err := walkNoDuplicates(dec); err != nil {
				return err
			}
		}
	case '[':
		for dec.More() {
			if err := walkNoDuplicates(dec); err != nil {
				return err
			}
		}
	}
	_, err = dec.Token() // the closing delimiter
	return err
}

// AuthorityStateDigest is the content digest of an AuthorityState: what a
// heartbeat signs as authorityStateDigest and a SessionVoucher records.
// "u" + base64url_nopad(0x12 0x20 || SHA-256(JCS(credential))) over the
// credential without its proof, the same encoding as GrantDigest.
func AuthorityStateDigest(credential map[string]any) (string, error) {
	if credential == nil {
		return "", errors.New("an AuthorityState must be a JSON object")
	}
	body := make(map[string]any, len(credential))
	for k, v := range credential {
		if k != "proof" {
			body[k] = v
		}
	}
	canonical, err := Canonicalize(body)
	if err != nil {
		return "", fmt.Errorf("the AuthorityState has no JCS form: %w", err)
	}
	sum := sha256.Sum256(canonical)
	multihash := append(append([]byte{}, multihashSHA256...), sum[:]...)
	return "u" + base64.RawURLEncoding.EncodeToString(multihash), nil
}

// AuthorityStateDigestText is AuthorityStateDigest of JSON text, parsed with
// a key named twice refused.
func AuthorityStateDigestText(text []byte) (string, error) {
	if err := CheckNoDuplicateKeys(text); err != nil {
		return "", err
	}
	dec := json.NewDecoder(bytes.NewReader(text))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return "", err
	}
	if m == nil {
		return "", errors.New("an AuthorityState must be a JSON object")
	}
	return AuthorityStateDigest(m)
}

// ErrEmptyTrustedAuthorities is returned for an empty trusted-authority map or
// list: a configuration error in every language (it would trust no one while
// looking set up).
var ErrEmptyTrustedAuthorities = errors.New("the trusted-authority list is empty: name at least one authority, or leave trusted_authorities out")

// TrustedAuthorityKeys normalises trusted authorities to {authority DID:
// Ed25519 key}. A nil key for a did:key DID takes the key its DID names; a
// did:key given another key is refused. dids lists more did:key DIDs, each
// read from its DID. An authority is always a DID bound to one key. No
// authorities at all is an error (ErrEmptyTrustedAuthorities).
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

// AuthorityBinding says whose key a state must verify under.
//
//   - Trusted ({DID: key}, see TrustedAuthorityKeys): the key trusted for the
//     DID the state names as its issuer; a state from any other issuer is
//     refused. PublicKey is then not used.
//   - PublicKey with IssuerDID: the state must name that issuer. PublicKey
//     alone is taken as the issuer's key on the caller's word (the old form).
//   - Neither: only a did:key issuer verifies, under the key its DID names.
//
// A did:key issuer's state verifies only under its own key, whatever key is
// passed.
type AuthorityBinding struct {
	Trusted   map[string]ed25519.PublicKey
	PublicKey ed25519.PublicKey
	IssuerDID string
}

// VerifyAuthorityStateBound verifies an AuthorityState under its own issuer's
// key. It returns the passport, or nil for any refusal however malformed the
// credential; the error is a clock skew outside 0 to 120, or a Trusted map
// that is empty but not nil (ErrEmptyTrustedAuthorities).
func VerifyAuthorityStateBound(credential map[string]any, binding AuthorityBinding, nowISO string, clockSkewSeconds int64) (*AuthorityStatePassport, error) {
	if err := CheckClockSkew(clockSkewSeconds); err != nil {
		return nil, err
	}
	if binding.Trusted != nil && len(binding.Trusted) == 0 {
		return nil, ErrEmptyTrustedAuthorities
	}
	if credential == nil {
		return nil, nil
	}
	claimed := strictIssuerOf(credential)
	if claimed == "" {
		return nil, nil
	}
	if binding.IssuerDID != "" && binding.IssuerDID != claimed {
		return nil, nil
	}
	var key ed25519.PublicKey
	switch {
	case binding.Trusted != nil:
		key = binding.Trusted[claimed]
	case binding.PublicKey != nil:
		key = binding.PublicKey
	default:
		key, _ = Ed25519FromDIDKey(claimed)
	}
	if key == nil {
		return nil, nil
	}
	result, err := VerifyAuthorityState(credential, key, nowISO, clockSkewSeconds)
	if err != nil || !result.IsValid() {
		return nil, nil
	}
	epoch, err := ReadAuthorityEpoch(credential)
	if err != nil {
		return nil, nil
	}
	status, err := ReadAuthorityStatus(credential)
	if err != nil {
		return nil, nil
	}
	subject, _ := credential["credentialSubject"].(map[string]any)
	subjectDID, _ := subject["id"].(string)
	if subjectDID == "" {
		subjectDID = claimed
	}
	return &AuthorityStatePassport{
		IssuerDID:      claimed,
		SubjectDID:     subjectDID,
		AuthorityEpoch: epoch,
		Status:         status,
		ValidFrom:      asString(credential["validFrom"]),
		ValidUntil:     asString(credential["validUntil"]),
	}, nil
}

// VerifyAuthorityStateBoundText is VerifyAuthorityStateBound on JSON text:
// text with a key named twice, or an epoch written as a float literal, is
// refused (nil).
func VerifyAuthorityStateBoundText(text []byte, binding AuthorityBinding, nowISO string, clockSkewSeconds int64) (*AuthorityStatePassport, error) {
	if err := CheckClockSkew(clockSkewSeconds); err != nil {
		return nil, err
	}
	if binding.Trusted != nil && len(binding.Trusted) == 0 {
		return nil, ErrEmptyTrustedAuthorities
	}
	credential, err := ParseAuthorityState(text)
	if err != nil {
		return nil, nil
	}
	return VerifyAuthorityStateBound(credential, binding, nowISO, clockSkewSeconds)
}

// VoucherAuthorityProblem says why a voucher's authority fields (in its
// credentialSubject) are not well formed, or "" when they are. A voucher
// verifier refuses such a voucher as "voucher_malformed:<problem>". The
// epoch's own range is checked apart, as for any voucher epoch.
func VoucherAuthorityProblem(subject any) string {
	obj, ok := subject.(map[string]any)
	if !ok {
		return ""
	}
	var present []string
	for _, name := range VoucherAuthorityFields {
		if _, has := obj[name]; has {
			present = append(present, name)
		}
	}
	if len(present) == 0 || (len(present) == 1 && present[0] == "authorityEpoch") {
		return ""
	}
	if len(present) != len(VoucherAuthorityFields) {
		return "the authority fields must be all present or all absent"
	}
	for _, name := range []string{"authorityStateDigest", "authorityStatus", "authorityIssuer"} {
		if s, ok := obj[name].(string); !ok || s == "" {
			return name + " must be a non-empty string"
		}
	}
	return ""
}

// VoucherAuthority is the authority record of a SessionVoucher.
type VoucherAuthority struct {
	Digest string
	Epoch  int64
	Status string
	Issuer string
}

// VoucherAuthorityOf returns a voucher's authority record, or nil when it
// carries none. A lone authorityEpoch counts as none: a voucher's epoch counts
// only with its authorityStateDigest (a state the validator verified). Read
// only after the voucher verified.
func VoucherAuthorityOf(voucher map[string]any) *VoucherAuthority {
	subject, ok := voucher["credentialSubject"].(map[string]any)
	if !ok || VoucherAuthorityProblem(subject) != "" {
		return nil
	}
	if _, has := subject["authorityStateDigest"]; !has {
		return nil
	}
	epoch, ok := authorityEpochOf(subject["authorityEpoch"])
	if !ok {
		return nil
	}
	return &VoucherAuthority{
		Digest: asString(subject["authorityStateDigest"]),
		Epoch:  epoch,
		Status: asString(subject["authorityStatus"]),
		Issuer: asString(subject["authorityIssuer"]),
	}
}

// VoucherAuthorityEpoch is the epoch a verifier may take from a voucher for
// Authority Freshness: the recorded one, or nil for a voucher without the four
// authority fields.
func VoucherAuthorityEpoch(voucher map[string]any) *int64 {
	if a := VoucherAuthorityOf(voucher); a != nil {
		e := a.Epoch
		return &e
	}
	return nil
}

// CheckAttachedAuthorityState checks the AuthorityState attached to a call
// against the trusted authorities and the call's voucher, as a verifier does
// before Authority Freshness. It returns the passport, or "" and a reason:
//
//   - no state: authority_state_missing;
//   - its issuer is not a trusted authority: authority_issuer_untrusted;
//   - it does not verify under that issuer's key, or its subject is not the
//     caller: authority_state_missing;
//   - the voucher records no authority, another digest or another issuer:
//     authority_state_digest_mismatch.
//
// On success the passport's epoch and status are what Authority Freshness
// compares; an epoch is never learned from a voucher. The error is a clock
// skew outside 0 to 120.
func CheckAttachedAuthorityState(state map[string]any, trusted map[string]ed25519.PublicKey, voucher map[string]any, caller string, nowISO string, clockSkewSeconds int64) (*AuthorityStatePassport, string, error) {
	if err := CheckClockSkew(clockSkewSeconds); err != nil {
		return nil, "", err
	}
	if len(trusted) == 0 {
		return nil, "", ErrEmptyTrustedAuthorities
	}
	if state == nil {
		return nil, AuthorityStateMissing, nil
	}
	issuer := strictIssuerOf(state)
	if _, ok := trusted[issuer]; !ok || issuer == "" {
		return nil, AuthorityIssuerUntrusted, nil
	}
	passport, err := VerifyAuthorityStateBound(state, AuthorityBinding{Trusted: trusted}, nowISO, clockSkewSeconds)
	if err != nil {
		return nil, "", err
	}
	if passport == nil || caller == "" || passport.SubjectDID != caller {
		return nil, AuthorityStateMissing, nil
	}
	digest, err := AuthorityStateDigest(state)
	if err != nil {
		return nil, AuthorityStateMissing, nil
	}
	var recorded *VoucherAuthority
	if voucher != nil {
		recorded = VoucherAuthorityOf(voucher)
	}
	if recorded == nil || recorded.Digest != digest || recorded.Issuer != issuer {
		return nil, AuthorityStateDigestMismatch, nil
	}
	return passport, "", nil
}

// CheckAttachedAuthorityStateText is CheckAttachedAuthorityState with the
// state as JSON text (nil for none): text that does not parse, a key named
// twice included, is authority_state_missing.
func CheckAttachedAuthorityStateText(stateText []byte, trusted map[string]ed25519.PublicKey, voucher map[string]any, caller string, nowISO string, clockSkewSeconds int64) (*AuthorityStatePassport, string, error) {
	if err := CheckClockSkew(clockSkewSeconds); err != nil {
		return nil, "", err
	}
	if len(trusted) == 0 {
		return nil, "", ErrEmptyTrustedAuthorities
	}
	var state map[string]any
	if stateText != nil {
		parsed, err := ParseAuthorityState(stateText)
		if err != nil {
			return nil, AuthorityStateMissing, nil
		}
		state = parsed
	}
	return CheckAttachedAuthorityState(state, trusted, voucher, caller, nowISO, clockSkewSeconds)
}
