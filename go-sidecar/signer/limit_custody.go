package signer

import (
	"time"

	"github.com/cloudflare/circl/sign"
)

// Compute counted in two books, the operator's and the provider's (new in
// sidecar 1.0.0), as vouch.profiles.pacing.custody does it in Python. The
// rules, and every reason, are the Rust core's. Records are JSON objects. An
// error is a refusal.

// ComputeMandateOptions are the members of ComputeMandate.
type ComputeMandateOptions struct {
	Operator           string         `json:"operator"`
	Period             string         `json:"period"`
	Envelope           int64          `json:"envelope"`
	PerWorkloadCeiling *int64         `json:"perWorkloadCeiling,omitempty"`
	ProviderEnvelopes  map[string]any `json:"providerEnvelopes,omitempty"`
	ID                 string         `json:"id,omitempty"`
	// Now when zero.
	ValidFrom time.Time `json:"validFrom,omitempty"`
	// PostQuantum: Bool(true) adds the signer's ML-DSA proof beside the Ed25519
	// one. nil means false. New in 1.1.0.
	PostQuantum *bool `json:"postQuantum,omitempty"`
}

// ComputeMandate: the signed authority under which workloads may be admitted
// for a period.
func ComputeMandate(signer *Signer, opts ComputeMandateOptions) (map[string]any, error) {
	return pacedSigned(signer, "custody.computeMandate", "issuer", true, pacedRequest(opts))
}

// MandateID: the identifier that binds receipts to a mandate.
func MandateID(mandate map[string]any) (string, error) {
	return pacedAsk[string]("custody.mandateId", map[string]any{"mandate": mandate}, "mandateId")
}

// AllocationReceiptOptions are the members of AllocationReceipt.
type AllocationReceiptOptions struct {
	Mandate             map[string]any `json:"mandate"`
	WorkloadID          string         `json:"workloadId"`
	Period              string         `json:"period"`
	Magnitude           int64          `json:"magnitude"`
	MagnitudeCommitment string         `json:"magnitudeCommitment,omitempty"`
	ID                  string         `json:"id,omitempty"`
	// Now when zero.
	ValidFrom time.Time `json:"validFrom,omitempty"`
	// PostQuantum: Bool(true) adds the signer's ML-DSA proof beside the Ed25519
	// one. nil means false. New in 1.1.0.
	PostQuantum *bool `json:"postQuantum,omitempty"`
}

// AllocationReceipt: a provider's signed receipt for an admitted workload.
func AllocationReceipt(signer *Signer, opts AllocationReceiptOptions) (map[string]any, error) {
	return pacedSigned(signer, "custody.allocationReceipt", "signerDid", true, pacedRequest(opts))
}

// AdmissionLimitOptions are the members of AdmissionLimit.
type AdmissionLimitOptions struct {
	Mandate          map[string]any `json:"mandate"`
	MandatePublicKey any            `json:"mandatePublicKey" key:"true"`
	ProviderDID      string         `json:"providerDid"`
	Tally            *int64         `json:"tally,omitempty"`
	Admitted         any            `json:"admitted,omitempty"`
	// MLDSAKeys are the ML-DSA public keys you know, by DID. A record from one
	// of these DIDs always needs both proofs. New in 1.1.0.
	MLDSAKeys map[string]sign.PublicKey `json:"mldsaKeys,omitempty"`
	// RequirePostQuantum: Bool(true) needs both proofs on every record. Bool(false)
	// lets the Ed25519 proof decide for a signer whose ML-DSA key is not known. nil
	// does too for a record with one proof, and logs it, and refuses a record with
	// two proofs whose second one cannot be checked. New in 1.1.0.
	RequirePostQuantum *bool `json:"requirePostQuantum,omitempty"`
}

// AdmissionLimit: a provider's limit under a mandate, or the reason it has
// none.
func AdmissionLimit(opts AdmissionLimitOptions) (map[string]any, error) {
	return pacedObject("custody.admissionLimit", pacedRequest(opts), "limit?", "reason?", "envelope", "ceiling?")
}

// AdmitWorkloadOptions are the members of AdmitWorkload.
type AdmitWorkloadOptions struct {
	Mandate          map[string]any `json:"mandate"`
	MandatePublicKey any            `json:"mandatePublicKey" key:"true"`
	ProviderDID      string         `json:"providerDid"`
	WorkloadID       string         `json:"workloadId"`
	Period           string         `json:"period"`
	Magnitude        int64          `json:"magnitude"`
	Tally            *int64         `json:"tally,omitempty"`
	Admitted         any            `json:"admitted,omitempty"`
	ID               string         `json:"id,omitempty"`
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

// AdmitWorkload: admit a workload and sign its receipt, or refuse with a
// reason. Keep the new `tally` and `admitted`.
func AdmitWorkload(signer *Signer, opts AdmitWorkloadOptions) (map[string]any, error) {
	return pacedSignedAnswer(signer, "custody.admit", "signerDid", true, pacedRequest(opts), "receipt", "receipt?", "reason?", "tally", "admitted?")
}

// DeclaredComputeLedgerOptions are the members of DeclaredComputeLedger.
type DeclaredComputeLedgerOptions struct {
	Period  string           `json:"period"`
	Entries []map[string]any `json:"entries"`
	Mandate map[string]any   `json:"mandate,omitempty"`
	ID      string           `json:"id,omitempty"`
	// Now when zero.
	ValidFrom time.Time `json:"validFrom,omitempty"`
	// PostQuantum: Bool(true) adds the signer's ML-DSA proof beside the Ed25519
	// one. nil means false. New in 1.1.0.
	PostQuantum *bool `json:"postQuantum,omitempty"`
}

// DeclaredComputeLedger: the operator's signed account of a period.
func DeclaredComputeLedger(signer *Signer, opts DeclaredComputeLedgerOptions) (map[string]any, error) {
	return pacedSigned(signer, "custody.declaredLedger", "operator", true, pacedRequest(opts))
}

// ReconcileComputeOptions are the members of ReconcileCompute.
type ReconcileComputeOptions struct {
	Ledger             any              `json:"ledger"`
	Receipts           []map[string]any `json:"receipts"`
	OperatorPublicKey  any              `json:"operatorPublicKey" key:"true"`
	ProviderPublicKeys map[string]any   `json:"providerPublicKeys" key:"true"`
	Mandate            map[string]any   `json:"mandate,omitempty"`
	MandatePublicKey   any              `json:"mandatePublicKey,omitempty" key:"true"`
	Tolerance          *int64           `json:"tolerance,omitempty"`
	// MLDSAKeys are the ML-DSA public keys you know, by DID. A record from one
	// of these DIDs always needs both proofs. New in 1.1.0.
	MLDSAKeys map[string]sign.PublicKey `json:"mldsaKeys,omitempty"`
	// RequirePostQuantum: Bool(true) needs both proofs on every record. Bool(false)
	// lets the Ed25519 proof decide for a signer whose ML-DSA key is not known. nil
	// does too for a record with one proof, and logs it, and refuses a record with
	// two proofs whose second one cannot be checked. New in 1.1.0.
	RequirePostQuantum *bool `json:"requirePostQuantum,omitempty"`
}

// ReconcileCompute: where the operator's ledger and the providers' receipts
// differ.
func ReconcileCompute(opts ReconcileComputeOptions) ([]any, error) {
	return pacedAsk[[]any]("custody.reconcile", pacedRequest(opts), "divergences")
}

// ProviderAggregateOptions are the members of ProviderAggregate.
type ProviderAggregateOptions struct {
	Counterparty   string `json:"counterparty"`
	Period         string `json:"period"`
	TotalMagnitude int64  `json:"totalMagnitude"`
	WorkloadCount  *int64 `json:"workloadCount,omitempty"`
	ID             string `json:"id,omitempty"`
	// Now when zero.
	ValidFrom time.Time `json:"validFrom,omitempty"`
	// PostQuantum: Bool(true) adds the signer's ML-DSA proof beside the Ed25519
	// one. nil means false. New in 1.1.0.
	PostQuantum *bool `json:"postQuantum,omitempty"`
}

// ProviderAggregate: a provider's signed total for a party that has not
// enrolled.
func ProviderAggregate(signer *Signer, opts ProviderAggregateOptions) (map[string]any, error) {
	return pacedSigned(signer, "custody.providerAggregate", "signerDid", true, pacedRequest(opts))
}
