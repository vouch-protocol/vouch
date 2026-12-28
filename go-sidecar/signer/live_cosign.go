package signer

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
)

// LiveCosignType is the type a live authority co-sign carries.
const LiveCosignType = "AuthorityStateCosign"

// DefaultCosignMaxAge is how old a live co-sign may be when nothing else is
// said: 30 seconds.
const DefaultCosignMaxAge = 30 * time.Second

// LiveCosignOptions says what an authority co-signs for one action.
type LiveCosignOptions struct {
	// AuthorityDID is the authority whose state is co-signed.
	AuthorityDID string
	// AuthorityEpoch is its current epoch, from 0 to 2^53 - 1.
	AuthorityEpoch int64
	// Status is its current status; "active" when empty.
	Status string
	// Nonce ties the co-sign to one action: the verifier gives the nonce it
	// asked with. A fresh one is made when empty.
	Nonce string
	// Created is the time now (the current time when zero), written in whole
	// seconds.
	Created time.Time
}

// BuildLiveAuthorityCosign makes a live authority co-sign: the authority's
// quorum signs its current state at the moment of one action, for the
// critical tier. It is the Go form of Python's
// vouch.status.authority.build_live_authority_cosign.
//
// sign gets the bytes to sign and gives back a 64-byte Ed25519 signature.
// Wire a FROST group's signer here, so the quorum must be reachable and
// willing at this moment. Its aggregate is a standard Ed25519 signature, so
// VerifyLiveAuthorityCosign needs no FROST code. A sign function that fails,
// or gives back anything but 64 bytes, is refused.
func BuildLiveAuthorityCosign(opts LiveCosignOptions, sign func([]byte) ([]byte, error)) (map[string]any, error) {
	if sign == nil {
		return nil, errors.New("a live co-sign needs a sign function")
	}
	status := opts.Status
	if status == "" {
		status = StatusActive
	}
	created := opts.Created
	if created.IsZero() {
		created = time.Now()
	}
	request := map[string]any{
		"fn":             "liveCosignPrepare",
		"authority":      opts.AuthorityDID,
		"authorityEpoch": opts.AuthorityEpoch,
		"status":         status,
		"created":        formatProtocolTime(created),
	}
	if opts.Nonce != "" {
		request["nonce"] = opts.Nonce
	}
	var prepared struct {
		Cosign       json.RawMessage `json:"cosign"`
		SigningInput []byte          `json:"signingInput"`
	}
	answer, err := core.AuthorityStateRules(request)
	if err != nil {
		return nil, coreError(err)
	}
	if err := json.Unmarshal(answer, &prepared); err != nil {
		return nil, err
	}
	signature, err := signSafely(sign, prepared.SigningInput)
	if err != nil {
		return nil, err
	}
	if len(signature) != ed25519.SignatureSize {
		return nil, errors.New("the signing function gave no Ed25519 signature")
	}
	answer, err = core.AuthorityStateRules(map[string]any{
		"fn":        "liveCosignAttach",
		"cosign":    prepared.Cosign,
		"signature": base64.StdEncoding.EncodeToString(signature),
	})
	if err != nil {
		return nil, coreError(err)
	}
	var out struct {
		Cosign map[string]any `json:"cosign"`
	}
	if err := core.IntoNumbers(answer, &out); err != nil {
		return nil, err
	}
	return out.Cosign, nil
}

// signSafely runs the caller's sign function. A panic in it is a refusal,
// never a co-sign.
func signSafely(sign func([]byte) ([]byte, error), input []byte) (signature []byte, err error) {
	defer func() {
		if r := recover(); r != nil {
			signature, err = nil, errors.New("the signing function did not sign")
		}
	}()
	signature, err = sign(input)
	if err != nil {
		return nil, fmt.Errorf("the signing function did not sign: %w", err)
	}
	return signature, nil
}

// LiveCosignResult is what VerifyLiveAuthorityCosign found.
type LiveCosignResult struct {
	// OK is true only for a fresh co-sign, signed by the group key, whose
	// status is active.
	OK bool
	// Reason is "live co-sign fresh and valid", or why not, such as
	// cosign_nonce_mismatch, cosign_stale:age=31s>30s or
	// cosign_signature_invalid.
	Reason string
	// AuthorityEpoch and Status are what the co-sign states, once its
	// signature verified; nil before that.
	AuthorityEpoch *int64
	Status         *string
}

// VerifyLiveAuthorityCosign checks a live co-sign for the critical tier. It
// is the Go form of Python's verify_live_authority_cosign. The checks, in
// order: the shape, the nonce the verifier asked with (so an old co-sign
// cannot be used again), the age (at most maxAge old, and not from the
// future; maxAge 0 means DefaultCosignMaxAge), the signature under the
// group key, and an active status. Anything malformed is a no, never an
// error. Feed OK to EvaluateAuthorityFreshness as liveCosignOK.
//
// cosign is the co-sign as a map or as its JSON text.
func VerifyLiveAuthorityCosign(cosign any, groupPublicKey ed25519.PublicKey, expectedNonce string, maxAge time.Duration, now time.Time) LiveCosignResult {
	no := LiveCosignResult{Reason: "cosign_malformed"}
	if text, ok := cosign.([]byte); ok {
		cosign = json.RawMessage(text)
	} else if text, ok := cosign.(string); ok {
		cosign = json.RawMessage(text)
	}
	if raw, ok := cosign.(json.RawMessage); ok && !json.Valid(raw) {
		return no
	}
	if maxAge == 0 {
		maxAge = DefaultCosignMaxAge
	}
	if now.IsZero() {
		now = time.Now()
	}
	var limit any = int64(maxAge / time.Second)
	if maxAge%time.Second != 0 {
		limit = maxAge.Seconds()
	}
	answer, err := core.AuthorityStateRules(map[string]any{
		"fn":             "verifyLiveCosign",
		"cosign":         cosign,
		"groupPublicKey": base64.StdEncoding.EncodeToString(groupPublicKey),
		"expectedNonce":  expectedNonce,
		"maxAgeSeconds":  limit,
		"now":            formatProtocolTime(now),
	})
	if err != nil {
		return no
	}
	var out struct {
		OK             bool    `json:"ok"`
		Reason         string  `json:"reason"`
		AuthorityEpoch *int64  `json:"authorityEpoch"`
		Status         *string `json:"status"`
	}
	if err := json.Unmarshal(answer, &out); err != nil || out.Reason == "" {
		return no
	}
	return LiveCosignResult{OK: out.OK, Reason: out.Reason, AuthorityEpoch: out.AuthorityEpoch, Status: out.Status}
}
