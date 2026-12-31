package signer

import (
	"time"

	"github.com/cloudflare/circl/sign"
)

// Proof that no workload went past a ceiling (new in sidecar 1.0.0), as
// vouch.profiles.pacing.restraint does it in Python. The rules, and every
// reason, are the Rust core's. Records are JSON objects. An error is a
// refusal.

// WorkloadCommitmentOptions are the members of WorkloadCommitment.
type WorkloadCommitmentOptions struct {
	WorkloadID string `json:"workloadId"`
	Salt       string `json:"salt"`
}

// WorkloadCommitment: a blinded, stable handle for a workload. `salt` is at
// least 16 bytes, multibase base64url.
func WorkloadCommitment(opts WorkloadCommitmentOptions) (string, error) {
	return pacedAsk[string]("restraint.workloadCommitment", pacedRequest(opts), "workload")
}

// WorkRecordOptions are the members of WorkRecord.
type WorkRecordOptions struct {
	CensusCommitment string `json:"censusCommitment"`
	Period           string `json:"period"`
	Workload         string `json:"workload"`
	Magnitude        int64  `json:"magnitude"`
	Blinding         string `json:"blinding,omitempty"`
	ChainCommitment  string `json:"chainCommitment,omitempty"`
	ChainReveal      string `json:"chainReveal,omitempty"`
	ID               string `json:"id,omitempty"`
	// Now when zero.
	ValidFrom time.Time `json:"validFrom,omitempty"`
	// PostQuantum: Bool(true) adds the signer's ML-DSA proof beside the Ed25519
	// one. nil means false. New in 1.1.0.
	PostQuantum *bool `json:"postQuantum,omitempty"`
}

// WorkRecord: one device's signed work record, and the blinding the operator
// keeps secret.
func WorkRecord(signer *Signer, opts WorkRecordOptions) (map[string]any, error) {
	return pacedSignedAnswer(signer, "restraint.workRecord", "device", true, pacedRequest(opts), "credential", "credential", "blinding")
}

// PeriodAccountingOptions are the members of PeriodAccounting.
type PeriodAccountingOptions struct {
	Census            map[string]any   `json:"census"`
	Period            string           `json:"period"`
	Records           []map[string]any `json:"records,omitempty"`
	Absences          []map[string]any `json:"absences,omitempty"`
	PriorCommitments  map[string]any   `json:"priorCommitments,omitempty"`
	Log               map[string]any   `json:"log,omitempty"`
	LogEntries        []any            `json:"logEntries,omitempty"`
	DigestEntries     []int64          `json:"digestEntries,omitempty"`
	DevicePublicKeys  map[string]any   `json:"devicePublicKeys,omitempty" key:"true"`
	OperatorPublicKey any              `json:"operatorPublicKey,omitempty" key:"true"`
	// MLDSAKeys are the ML-DSA public keys you know, by DID. A record from one
	// of these DIDs always needs both proofs. New in 1.1.0.
	MLDSAKeys map[string]sign.PublicKey `json:"mldsaKeys,omitempty"`
	// RequirePostQuantum: Bool(true) needs both proofs on every record. Bool(false)
	// lets the Ed25519 proof decide for a signer whose ML-DSA key is not known. nil
	// does too for a record with one proof, and logs it, and refuses a record with
	// two proofs whose second one cannot be checked. New in 1.1.0.
	RequirePostQuantum *bool `json:"requirePostQuantum,omitempty"`
}

// PeriodAccounting: the verified records and absences of one period, and
// everything worked out from them.
func PeriodAccounting(opts PeriodAccountingOptions) (map[string]any, error) {
	return pacedObject("restraint.periodAccounting", pacedRequest(opts), "admitted", "records", "absences", "reasons", "completenessReasons", "brokenContinuity", "periodRoot", "workloadAggregates", "workloadRecordCounts", "totalCommitment", "totalRecordCount", "firstRecordIndex?", "lastRecordIndex?")
}

// NewSampleSeed: a fresh one-time seed for the verifier to sample with.
func NewSampleSeed() (string, error) {
	return pacedAsk[string]("restraint.newSampleSeed", map[string]any{}, "seed")
}

// SampleSeedDigest: the public hash of a verifier's seed.
func SampleSeedDigest(seed string) (string, error) {
	return pacedAsk[string]("restraint.seedDigest", map[string]any{"seed": seed}, "seedDigest")
}

// SampleSeedCommitmentOptions are the members of SampleSeedCommitment.
type SampleSeedCommitmentOptions struct {
	Seed   string `json:"seed"`
	Period string `json:"period"`
}

// SampleSeedCommitment: the log entry that commits a verifier to its seed.
func SampleSeedCommitment(opts SampleSeedCommitmentOptions) (map[string]any, error) {
	return pacedAsk[map[string]any]("restraint.seedCommitment", pacedRequest(opts), "entry")
}

// SampleSeedRevealOptions are the members of SampleSeedReveal.
type SampleSeedRevealOptions struct {
	Seed       string         `json:"seed"`
	Period     string         `json:"period"`
	Accounting map[string]any `json:"accounting,omitempty"`
	// MLDSAKeys are the ML-DSA public keys you know, by DID. A record from one
	// of these DIDs always needs both proofs. New in 1.1.0.
	MLDSAKeys map[string]sign.PublicKey `json:"mldsaKeys,omitempty"`
	// RequirePostQuantum: Bool(true) needs both proofs on every record. Bool(false)
	// lets the Ed25519 proof decide for a signer whose ML-DSA key is not known. nil
	// does too for a record with one proof, and logs it, and refuses a record with
	// two proofs whose second one cannot be checked. New in 1.1.0.
	RequirePostQuantum *bool `json:"requirePostQuantum,omitempty"`
}

// SampleSeedReveal: the log entry that reveals a verifier's seed.
func SampleSeedReveal(opts SampleSeedRevealOptions) (map[string]any, error) {
	return pacedAsk[map[string]any]("restraint.seedReveal", pacedRequest(opts), "entry")
}

// SampleSeedForOptions are the members of SampleSeedFor.
type SampleSeedForOptions struct {
	VerifierSeed string `json:"verifierSeed"`
	Period       string `json:"period"`
	PeriodRoot   string `json:"periodRoot"`
}

// SampleSeedFor: the seed a sample is drawn from.
func SampleSeedFor(opts SampleSeedForOptions) (string, error) {
	return pacedAsk[string]("restraint.sampleSeedFor", pacedRequest(opts), "seedRoot")
}

// SampleWorkloadsOptions are the members of SampleWorkloads.
type SampleWorkloadsOptions struct {
	SeedRoot   string   `json:"seedRoot"`
	Handles    []string `json:"handles"`
	SampleSize int64    `json:"sampleSize"`
}

// SampleWorkloads: which workloads must be opened, chosen from the seed.
func SampleWorkloads(opts SampleWorkloadsOptions) ([]string, error) {
	return pacedAsk[[]string]("restraint.sampleWorkloads", pacedRequest(opts), "selected")
}

// RequiredSampleSizeOptions are the members of RequiredSampleSize.
type RequiredSampleSizeOptions struct {
	WorkloadCount int64          `json:"workloadCount"`
	Policy        map[string]any `json:"policy,omitempty"`
}

// RequiredSampleSize: the smallest sample a verifier's policy accepts.
func RequiredSampleSize(opts RequiredSampleSizeOptions) (int64, error) {
	return pacedAsk[int64]("restraint.requiredSampleSize", pacedRequest(opts), "sampleSize")
}

// BuildRestraintOpeningsOptions are the members of BuildRestraintOpenings.
type BuildRestraintOpeningsOptions struct {
	Accounting map[string]any `json:"accounting"`
	PerRecord  map[string]any `json:"perRecord"`
	// MLDSAKeys are the ML-DSA public keys you know, by DID. A record from one
	// of these DIDs always needs both proofs. New in 1.1.0.
	MLDSAKeys map[string]sign.PublicKey `json:"mldsaKeys,omitempty"`
	// RequirePostQuantum: Bool(true) needs both proofs on every record. Bool(false)
	// lets the Ed25519 proof decide for a signer whose ML-DSA key is not known. nil
	// does too for a record with one proof, and logs it, and refuses a record with
	// two proofs whose second one cannot be checked. New in 1.1.0.
	RequirePostQuantum *bool `json:"requirePostQuantum,omitempty"`
}

// BuildRestraintOpenings: one opening per workload, added up from the
// amounts and blindings you kept.
func BuildRestraintOpenings(opts BuildRestraintOpeningsOptions) ([]any, error) {
	return pacedAsk[[]any]("restraint.buildOpenings", pacedRequest(opts), "openings")
}

// AttestRestraintOptions are the members of AttestRestraint.
type AttestRestraintOptions struct {
	Accounting    map[string]any   `json:"accounting"`
	Ceiling       int64            `json:"ceiling"`
	Quota         int64            `json:"quota"`
	Mode          string           `json:"mode,omitempty"`
	Openings      []map[string]any `json:"openings,omitempty"`
	SeedRoot      string           `json:"seedRoot,omitempty"`
	SampleSize    *int64           `json:"sampleSize,omitempty"`
	ExternalProof map[string]any   `json:"externalProof,omitempty"`
	TotalOpening  map[string]any   `json:"totalOpening,omitempty"`
	ID            string           `json:"id,omitempty"`
	// Now when zero.
	ValidFrom time.Time `json:"validFrom,omitempty"`
	// MLDSAKeys are the ML-DSA public keys you know, by DID. A record from one
	// of these DIDs always needs both proofs. New in 1.1.0.
	MLDSAKeys map[string]sign.PublicKey `json:"mldsaKeys,omitempty"`
	// RequirePostQuantum: Bool(true) needs both proofs on every record. Bool(false)
	// lets the Ed25519 proof decide for a signer whose ML-DSA key is not known. nil
	// does too for a record with one proof, and logs it, and refuses a record with
	// two proofs whose second one cannot be checked. New in 1.1.0.
	RequirePostQuantum *bool `json:"requirePostQuantum,omitempty"`
	// PostQuantum: Bool(true) adds the signer's ML-DSA proof beside the Ed25519
	// one. nil means false. New in 1.1.0.
	PostQuantum *bool `json:"postQuantum,omitempty"`
}

// AttestRestraint: the operator's signed statement that the period kept its
// ceiling and quota.
func AttestRestraint(signer *Signer, opts AttestRestraintOptions) (map[string]any, error) {
	return pacedSigned(signer, "restraint.attestRestraint", "operator", true, pacedRequest(opts))
}

// VerifyRestraintOptions are the members of VerifyRestraint.
type VerifyRestraintOptions struct {
	Attestation       map[string]any `json:"attestation"`
	OperatorPublicKey any            `json:"operatorPublicKey" key:"true"`
	Accounting        map[string]any `json:"accounting"`
	Policy            map[string]any `json:"policy,omitempty"`
	SampleSeed        string         `json:"sampleSeed,omitempty"`
	Log               map[string]any `json:"log,omitempty"`
	LogEntries        []any          `json:"logEntries,omitempty"`
	DigestEntries     []int64        `json:"digestEntries,omitempty"`
	DevicePublicKeys  map[string]any `json:"devicePublicKeys,omitempty" key:"true"`
	ProofResults      map[string]any `json:"proofResults,omitempty"`
	// MLDSAKeys are the ML-DSA public keys you know, by DID. A record from one
	// of these DIDs always needs both proofs. New in 1.1.0.
	MLDSAKeys map[string]sign.PublicKey `json:"mldsaKeys,omitempty"`
	// RequirePostQuantum: Bool(true) needs both proofs on every record. Bool(false)
	// lets the Ed25519 proof decide for a signer whose ML-DSA key is not known. nil
	// does too for a record with one proof, and logs it, and refuses a record with
	// two proofs whose second one cannot be checked. New in 1.1.0.
	RequirePostQuantum *bool `json:"requirePostQuantum,omitempty"`
}

// VerifyRestraint: check an attestation against your own view of the period.
// In external-proof mode the answer's proofCheck holds backend, proof, params
// and key: run the backend on proof and params, then call again with
// ProofResults mapping key to what it answered. An answer under any other key
// is not counted.
func VerifyRestraint(opts VerifyRestraintOptions) (map[string]any, error) {
	return pacedObject("restraint.verifyRestraint", pacedRequest(opts), "reasons", "seedBasis?", "proofCheck?")
}
