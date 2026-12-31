package signer

import (
	"time"

	"github.com/cloudflare/circl/sign"
)

// Comparing measurements without either side seeing the other first (new in
// sidecar 1.0.0), as vouch.profiles.pacing.disclosure does it in Python.
// The rules, and every reason, are the Rust core's. Records are JSON
// objects. An error is a refusal.

// OpenDisclosureRoundOptions are the members of OpenDisclosureRound.
type OpenDisclosureRoundOptions struct {
	RoundID        string   `json:"roundId"`
	Participants   []string `json:"participants"`
	Schema         any      `json:"schema"`
	ClosingIndex   int64    `json:"closingIndex"`
	RevealIndex    int64    `json:"revealIndex"`
	Predicate      string   `json:"predicate"`
	Mode           string   `json:"mode,omitempty"`
	ReferenceValue *float64 `json:"referenceValue,omitempty"`
	ID             string   `json:"id,omitempty"`
	// Now when zero.
	ValidFrom time.Time `json:"validFrom,omitempty"`
	// PostQuantum: Bool(true) adds the signer's ML-DSA proof beside the Ed25519
	// one. nil means false. New in 1.1.0.
	PostQuantum *bool `json:"postQuantum,omitempty"`
}

// OpenDisclosureRound: the convenor's signed round descriptor, fixing every
// term before any commitment.
func OpenDisclosureRound(signer *Signer, opts OpenDisclosureRoundOptions) (map[string]any, error) {
	return pacedSigned(signer, "disclosure.openRound", "convenor", true, pacedRequest(opts))
}

// DescriptorDigest: the digest commitments bind to: the descriptor without
// its proof.
func DescriptorDigest(descriptor any) (string, error) {
	return pacedAsk[string]("disclosure.descriptorDigest", map[string]any{"descriptor": descriptor}, "digest")
}

// MeasurementCommitmentPayloadOptions are the members of
// MeasurementCommitmentPayload.
type MeasurementCommitmentPayloadOptions struct {
	Round       string `json:"round"`
	Participant string `json:"participant"`
	Descriptor  string `json:"descriptor"`
	Value       any    `json:"value"`
}

// MeasurementCommitmentPayload: what a blinded commitment to a measurement
// covers.
func MeasurementCommitmentPayload(opts MeasurementCommitmentPayloadOptions) (map[string]any, error) {
	return pacedAsk[map[string]any]("disclosure.commitmentPayload", pacedRequest(opts), "payload")
}

// CommitMeasurementOptions are the members of CommitMeasurement.
type CommitMeasurementOptions struct {
	Descriptor map[string]any `json:"descriptor"`
	Value      float64        `json:"value"`
	Blinding   string         `json:"blinding"`
	LogIndex   *int64         `json:"logIndex,omitempty"`
	ID         string         `json:"id,omitempty"`
	// Now when zero.
	ValidFrom time.Time `json:"validFrom,omitempty"`
	// PostQuantum: Bool(true) adds the signer's ML-DSA proof beside the Ed25519
	// one. nil means false. New in 1.1.0.
	PostQuantum *bool `json:"postQuantum,omitempty"`
}

// CommitMeasurement: a participant's signed, blinded commitment to a
// measurement.
func CommitMeasurement(signer *Signer, opts CommitMeasurementOptions) (map[string]any, error) {
	return pacedSigned(signer, "disclosure.commitMeasurement", "participant", true, pacedRequest(opts))
}

// RevealMeasurementOptions are the members of RevealMeasurement.
type RevealMeasurementOptions struct {
	Descriptor map[string]any `json:"descriptor"`
	Value      float64        `json:"value"`
	Blinding   string         `json:"blinding"`
	LogIndex   *int64         `json:"logIndex,omitempty"`
	ID         string         `json:"id,omitempty"`
	// Now when zero.
	ValidFrom time.Time `json:"validFrom,omitempty"`
	// PostQuantum: Bool(true) adds the signer's ML-DSA proof beside the Ed25519
	// one. nil means false. New in 1.1.0.
	PostQuantum *bool `json:"postQuantum,omitempty"`
}

// RevealMeasurement: a participant's signed reveal of the value behind a
// commitment.
func RevealMeasurement(signer *Signer, opts RevealMeasurementOptions) (map[string]any, error) {
	return pacedSigned(signer, "disclosure.revealMeasurement", "participant", true, pacedRequest(opts))
}

// DisclosureRoundClosedOptions are the members of DisclosureRoundClosed.
type DisclosureRoundClosedOptions struct {
	Descriptor map[string]any `json:"descriptor"`
	LogSize    int64          `json:"logSize"`
}

// DisclosureRoundClosed: true once the log has passed the round's closing
// index.
func DisclosureRoundClosed(opts DisclosureRoundClosedOptions) (bool, error) {
	return pacedAsk[bool]("disclosure.isClosed", pacedRequest(opts), "closed")
}

// CollectDisclosureRoundOptions are the members of CollectDisclosureRound.
type CollectDisclosureRoundOptions struct {
	Descriptor            map[string]any `json:"descriptor"`
	Commitments           []any          `json:"commitments"`
	Reveals               []any          `json:"reveals"`
	ParticipantPublicKeys map[string]any `json:"participantPublicKeys" key:"true"`
	ConvenorPublicKey     any            `json:"convenorPublicKey" key:"true"`
	LogSize               *int64         `json:"logSize,omitempty"`
	Log                   map[string]any `json:"log,omitempty"`
	Evidence              map[string]any `json:"evidence,omitempty"`
	AllowAssertedOrdering *bool          `json:"allowAssertedOrdering,omitempty"`
	// MLDSAKeys are the ML-DSA public keys you know, by DID. A record from one
	// of these DIDs always needs both proofs. New in 1.1.0.
	MLDSAKeys map[string]sign.PublicKey `json:"mldsaKeys,omitempty"`
	// RequirePostQuantum: Bool(true) needs both proofs on every record. Bool(false)
	// lets the Ed25519 proof decide for a signer whose ML-DSA key is not known. nil
	// does too for a record with one proof, and logs it, and refuses a record with
	// two proofs whose second one cannot be checked. New in 1.1.0.
	RequirePostQuantum *bool `json:"requirePostQuantum,omitempty"`
}

// CollectDisclosureRound: the round's state, built from the published
// commitments and reveals.
func CollectDisclosureRound(opts CollectDisclosureRoundOptions) (map[string]any, error) {
	return pacedObject("disclosure.collectRound", pacedRequest(opts), "roundId", "committed", "revealed", "states", "reasons", "ordering?", "nonCommitters", "unrevealed", "disqualified")
}

// DisclosureClosureRecordOptions are the members of DisclosureClosureRecord.
type DisclosureClosureRecordOptions struct {
	Descriptor map[string]any `json:"descriptor"`
	State      map[string]any `json:"state"`
	LogSize    int64          `json:"logSize"`
	ID         string         `json:"id,omitempty"`
	// Now when zero.
	ValidFrom time.Time `json:"validFrom,omitempty"`
	// PostQuantum: Bool(true) adds the signer's ML-DSA proof beside the Ed25519
	// one. nil means false. New in 1.1.0.
	PostQuantum *bool `json:"postQuantum,omitempty"`
}

// DisclosureClosureRecord: the signed closure of a round, naming who did not
// commit.
func DisclosureClosureRecord(signer *Signer, opts DisclosureClosureRecordOptions) (map[string]any, error) {
	return pacedSigned(signer, "disclosure.closureRecord", "signer", true, pacedRequest(opts))
}

// EvaluateDisclosurePredicateOptions are the members of
// EvaluateDisclosurePredicate.
type EvaluateDisclosurePredicateOptions struct {
	Descriptor map[string]any `json:"descriptor"`
	State      map[string]any `json:"state"`
	Threshold  *float64       `json:"threshold,omitempty"`
}

// EvaluateDisclosurePredicate: the comparison the descriptor fixed, over the
// revealed values.
func EvaluateDisclosurePredicate(opts EvaluateDisclosurePredicateOptions) (map[string]any, error) {
	return pacedAsk[map[string]any]("disclosure.evaluatePredicate", pacedRequest(opts), "evaluation")
}

// AbsoluteFromOrdinalOptions are the members of AbsoluteFromOrdinal.
type AbsoluteFromOrdinalOptions struct {
	Descriptor map[string]any `json:"descriptor"`
	Difference float64        `json:"difference"`
}

// AbsoluteFromOrdinal: an absolute value recovered from a difference to the
// reference value.
func AbsoluteFromOrdinal(opts AbsoluteFromOrdinalOptions) (float64, error) {
	return pacedAsk[float64]("disclosure.absoluteFromOrdinal", pacedRequest(opts), "value")
}
