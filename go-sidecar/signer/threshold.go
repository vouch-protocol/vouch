// FROST(Ed25519, SHA-512) threshold signing (RFC 9591).
//
// A key is split among max_signers participants so that any min_signers of
// them can produce a signature together, WITHOUT the full private key ever
// being reconstructed at any point, not even during signing. This is
// distinct from recovery.go (Shamir secret sharing), where the secret IS
// reconstructed at recovery time; FROST is for live, repeated signing across
// a threshold of custodians, and the key never exists whole anywhere.
//
// The aggregated signature is a STANDARD Ed25519 signature, so it verifies
// with the existing VerifyDataIntegrityProof and needs no new proof type.
// Combine it with NewBackend to get a Signer whose sign callback runs a
// threshold-signing ceremony instead of holding a raw key.
//
// The ceremony runs in the Rust core (frost-ed25519, the Zcash Foundation
// crate, RFC 9591) through internal/core, the same code behind every other
// SDK, so every language produces byte-identical results from one
// implementation.
//
// There is deliberately no "reconstruct" function here. Nothing in this
// file takes key shares and returns a seed or a private scalar.
package signer

import (
	"encoding/base64"
	"encoding/json"
	"fmt"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
)

// ThresholdError is returned when the native FROST core reports an error.
type ThresholdError struct{ msg string }

func (e *ThresholdError) Error() string { return e.msg }

// KeyShare is one participant's share of a threshold key. KeyPackage is
// secret key material and must be kept only by the participant it was
// issued to.
type KeyShare struct {
	Identifier string `json:"identifier"`  // base64
	KeyPackage string `json:"key_package"` // base64, SECRET
}

// GroupPublicKey is the threshold group's public identity. VerifyingKey is
// a standard 32-byte Ed25519 public key (base64): publish it as the DID's
// verification method key, exactly like any other Vouch identity's key.
type GroupPublicKey struct {
	VerifyingKey     string `json:"verifying_key"`      // base64, 32 bytes
	PublicKeyPackage string `json:"public_key_package"` // base64, needed to aggregate
}

// GenerateKeyResult is the output of ThresholdGenerateKey.
type GenerateKeyResult struct {
	Shares         []KeyShare     `json:"shares"`
	GroupPublicKey GroupPublicKey `json:"group_public_key"`
}

// Round1 is one signer's round-1 output: secret nonces and a public commitment.
type Round1 struct {
	Nonces      string `json:"nonces"`      // base64, SECRET, single-use
	Commitments string `json:"commitments"` // base64, public
}

// thresholdErr turns a core error into a ThresholdError.
func thresholdErr(err error) error {
	return &ThresholdError{err.Error()}
}

// ThresholdGenerateKey mints a fresh threshold-native Ed25519 identity:
// maxSigners key shares, any minSigners of which can sign together, and a
// group public key. This mints a NEW identity; it does not convert an
// existing single-key Ed25519 identity.
func ThresholdGenerateKey(minSigners, maxSigners uint16) (*GenerateKeyResult, error) {
	raw, err := core.ThresholdGenerateKey(minSigners, maxSigners)
	if err != nil {
		return nil, thresholdErr(err)
	}
	var result GenerateKeyResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, &ThresholdError{fmt.Sprintf("invalid JSON from core: %v", err)}
	}
	return &result, nil
}

// ThresholdCommit runs round 1 for one signer: it generates single-use
// signing nonces and a public commitment. Nonces MUST be used for exactly
// one ThresholdSignShare call and then discarded; reusing them leaks the
// signer's key share.
func ThresholdCommit(keyShare KeyShare) (*Round1, error) {
	keyShareJSON, err := json.Marshal(keyShare)
	if err != nil {
		return nil, &ThresholdError{fmt.Sprintf("marshal key share: %v", err)}
	}
	defer clear(keyShareJSON)
	raw, err := core.ThresholdCommit(keyShareJSON)
	if err != nil {
		return nil, thresholdErr(err)
	}
	var round1 Round1
	if err := json.Unmarshal(raw, &round1); err != nil {
		return nil, &ThresholdError{fmt.Sprintf("invalid JSON from core: %v", err)}
	}
	return &round1, nil
}

// ThresholdSignShare runs round 2 for one signer: given the message and
// every participating signer's commitment, it produces a signature share
// using this signer's own key share and its own (single-use) nonces from
// ThresholdCommit. commitmentsByParticipant maps each participant's base64
// identifier to its base64 commitment, including this signer's own. Returns
// the base64-encoded signature share.
func ThresholdSignShare(
	message []byte, keyShare KeyShare, nonces string, commitmentsByParticipant map[string]string,
) (string, error) {
	keyShareJSON, err := json.Marshal(keyShare)
	if err != nil {
		return "", &ThresholdError{fmt.Sprintf("marshal key share: %v", err)}
	}
	defer clear(keyShareJSON)
	commitmentsJSON, err := json.Marshal(commitmentsByParticipant)
	if err != nil {
		return "", &ThresholdError{fmt.Sprintf("marshal commitments: %v", err)}
	}
	raw, err := core.ThresholdSignShare(
		[]byte(base64.StdEncoding.EncodeToString(message)), keyShareJSON, []byte(nonces), commitmentsJSON,
	)
	if err != nil {
		return "", thresholdErr(err)
	}
	return string(raw), nil
}

// ThresholdAggregate combines minSigners (or more) signature shares into the
// final, standard Ed25519 signature. Verify the result with
// VerifyDataIntegrityProof against groupPublicKey.VerifyingKey, exactly like
// any other Vouch credential.
func ThresholdAggregate(
	message []byte,
	commitmentsByParticipant map[string]string,
	sharesByParticipant map[string]string,
	groupPublicKey GroupPublicKey,
) ([]byte, error) {
	commitmentsJSON, err := json.Marshal(commitmentsByParticipant)
	if err != nil {
		return nil, &ThresholdError{fmt.Sprintf("marshal commitments: %v", err)}
	}
	sharesJSON, err := json.Marshal(sharesByParticipant)
	if err != nil {
		return nil, &ThresholdError{fmt.Sprintf("marshal shares: %v", err)}
	}
	groupPublicKeyJSON, err := json.Marshal(groupPublicKey)
	if err != nil {
		return nil, &ThresholdError{fmt.Sprintf("marshal group public key: %v", err)}
	}
	sigB64, err := core.ThresholdAggregate(
		[]byte(base64.StdEncoding.EncodeToString(message)), commitmentsJSON, sharesJSON, groupPublicKeyJSON,
	)
	if err != nil {
		return nil, thresholdErr(err)
	}
	sig, err := base64.StdEncoding.DecodeString(string(sigB64))
	if err != nil {
		return nil, &ThresholdError{fmt.Sprintf("invalid base64 signature from core: %v", err)}
	}
	return sig, nil
}

// ThresholdSigner runs a full commit/sign-share/aggregate ceremony in one
// call. It holds minSigners (or more) key shares locally and produces a
// signature over any message with a single Sign call, running round 1,
// round 2, and aggregation across the shares it holds. This fits a
// coordinator process with access to enough shares to sign (for example, a
// service with several custodian shares mounted, or a test harness); a true
// multi-device ceremony instead calls ThresholdCommit / ThresholdSignShare /
// ThresholdAggregate directly across devices, passing commitments and
// shares over the network.
//
// Pass Sign to NewBackend to get a Signer backed by threshold signing.
type ThresholdSigner struct {
	shares         []KeyShare
	groupPublicKey GroupPublicKey
}

// NewThresholdSigner creates a ThresholdSigner over the given key shares.
func NewThresholdSigner(shares []KeyShare, groupPublicKey GroupPublicKey) (*ThresholdSigner, error) {
	if len(shares) < 2 {
		return nil, &ThresholdError{"ThresholdSigner needs at least 2 key shares"}
	}
	return &ThresholdSigner{shares: shares, groupPublicKey: groupPublicKey}, nil
}

// Sign signs digest via a full commit/sign-share/aggregate ceremony across
// the held shares. Matches the func(digest []byte) []byte shape NewBackend
// expects; panics if the ceremony fails (a healthy set of shares should
// never fail this call), since that callback type has no error return.
func (t *ThresholdSigner) Sign(digest []byte) []byte {
	noncesByID := make(map[string]string, len(t.shares))
	commitments := make(map[string]string, len(t.shares))
	for _, share := range t.shares {
		round1, err := ThresholdCommit(share)
		if err != nil {
			panic(fmt.Sprintf("vouch: ThresholdSigner.Sign: commit: %v", err))
		}
		commitments[share.Identifier] = round1.Commitments
		noncesByID[share.Identifier] = round1.Nonces
	}

	sharesOut := make(map[string]string, len(t.shares))
	for _, share := range t.shares {
		sigShare, err := ThresholdSignShare(digest, share, noncesByID[share.Identifier], commitments)
		if err != nil {
			panic(fmt.Sprintf("vouch: ThresholdSigner.Sign: sign_share: %v", err))
		}
		sharesOut[share.Identifier] = sigShare
	}

	sig, err := ThresholdAggregate(digest, commitments, sharesOut, t.groupPublicKey)
	if err != nil {
		panic(fmt.Sprintf("vouch: ThresholdSigner.Sign: aggregate: %v", err))
	}
	return sig
}
