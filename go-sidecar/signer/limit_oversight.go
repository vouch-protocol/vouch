package signer

import (
	"time"

	"github.com/cloudflare/circl/sign"
)

// Oversight work measured against the compute it watches (new in
// sidecar 1.0.0), as vouch.profiles.pacing.oversight does it in Python. The rules,
// and every reason, are the Rust core's. Records are JSON objects. An error
// is a refusal.

// OversightReceiptKeyOptions are the members of OversightReceiptKey.
type OversightReceiptKeyOptions struct {
	Performer string `json:"performer"`
	Nonce     string `json:"nonce"`
}

// OversightReceiptKey: the ledger key of one receipt: its performer and
// nonce together.
func OversightReceiptKey(opts OversightReceiptKeyOptions) (string, error) {
	return pacedAsk[string]("oversight.receiptKey", pacedRequest(opts), "key")
}

// OversightReceiptOptions are the members of OversightReceipt.
type OversightReceiptOptions struct {
	WorkClass       string   `json:"workClass"`
	Measure         float64  `json:"measure"`
	Period          string   `json:"period"`
	ArtifactDigests []string `json:"artifactDigests"`
	Nonce           string   `json:"nonce"`
	Independence    string   `json:"independence,omitempty"`
	Unit            string   `json:"unit,omitempty"`
	ID              string   `json:"id,omitempty"`
	// Now when zero.
	ValidFrom time.Time `json:"validFrom,omitempty"`
	// PostQuantum: Bool(true) adds the signer's ML-DSA proof beside the Ed25519
	// one. nil means false. New in 1.1.0.
	PostQuantum *bool `json:"postQuantum,omitempty"`
}

// OversightReceipt: a signed receipt for oversight work, bound to the
// artifacts it looked at.
func OversightReceipt(signer *Signer, opts OversightReceiptOptions) (map[string]any, error) {
	return pacedSigned(signer, "oversight.oversightReceipt", "performer", true, pacedRequest(opts))
}

// RegisterOversightMeasureOptions are the members of
// RegisterOversightMeasure.
type RegisterOversightMeasureOptions struct {
	Ledger  map[string]any `json:"ledger,omitempty"`
	Key     string         `json:"key"`
	Measure float64        `json:"measure"`
}

// RegisterOversightMeasure: make a receipt's measure available in the
// ledger.
func RegisterOversightMeasure(opts RegisterOversightMeasureOptions) (map[string]any, error) {
	return pacedAsk[map[string]any]("oversight.register", pacedRequest(opts), "ledger")
}

// AvailableOversightOptions are the members of AvailableOversight.
type AvailableOversightOptions struct {
	Ledger  map[string]any `json:"ledger,omitempty"`
	Key     string         `json:"key"`
	Measure float64        `json:"measure"`
}

// AvailableOversight: how much of a receipt's measure is still unspent.
func AvailableOversight(opts AvailableOversightOptions) (float64, error) {
	return pacedAsk[float64]("oversight.available", pacedRequest(opts), "available")
}

// SpendOversightOptions are the members of SpendOversight.
type SpendOversightOptions struct {
	Ledger map[string]any `json:"ledger,omitempty"`
	Key    string         `json:"key"`
	Amount float64        `json:"amount"`
}

// SpendOversight: spend part or all of a receipt's measure.
func SpendOversight(opts SpendOversightOptions) (map[string]any, error) {
	return pacedAsk[map[string]any]("oversight.spend", pacedRequest(opts), "ledger")
}

// AccumulateOversightOptions are the members of AccumulateOversight.
type AccumulateOversightOptions struct {
	Receipts            []map[string]any `json:"receipts"`
	StepArtifacts       []string         `json:"stepArtifacts"`
	Period              string           `json:"period"`
	PublicKeys          map[string]any   `json:"publicKeys" key:"true"`
	Ledger              map[string]any   `json:"ledger,omitempty"`
	ClassWeights        map[string]any   `json:"classWeights,omitempty"`
	IndependenceWeights map[string]any   `json:"independenceWeights,omitempty"`
	// MLDSAKeys are the ML-DSA public keys you know, by DID. A record from one
	// of these DIDs always needs both proofs. New in 1.1.0.
	MLDSAKeys map[string]sign.PublicKey `json:"mldsaKeys,omitempty"`
	// RequirePostQuantum: Bool(true) needs both proofs on every record. Bool(false)
	// lets the Ed25519 proof decide for a signer whose ML-DSA key is not known. nil
	// does too for a record with one proof, and logs it, and refuses a record with
	// two proofs whose second one cannot be checked. New in 1.1.0.
	RequirePostQuantum *bool `json:"requirePostQuantum,omitempty"`
}

// AccumulateOversight: the weighted oversight bound to a step's own
// artifacts.
func AccumulateOversight(opts AccumulateOversightOptions) (map[string]any, error) {
	return pacedObject("oversight.accumulate", pacedRequest(opts), "accumulation", "ledger")
}

// CheckOversightRatioOptions are the members of CheckOversightRatio.
type CheckOversightRatioOptions struct {
	ComputeMeasure float64        `json:"computeMeasure"`
	Accumulation   map[string]any `json:"accumulation"`
	Ratio          float64        `json:"ratio"`
	ClassFloors    map[string]any `json:"classFloors,omitempty"`
}

// CheckOversightRatio: the reasons the oversight is too little for this
// compute. None means it is enough.
func CheckOversightRatio(opts CheckOversightRatioOptions) ([]string, error) {
	return pacedAsk[[]string]("oversight.checkRatio", pacedRequest(opts), "reasons")
}

// AuthorizeOversightStepOptions are the members of AuthorizeOversightStep.
type AuthorizeOversightStepOptions struct {
	StepID          string         `json:"stepId"`
	ComputeMeasure  float64        `json:"computeMeasure"`
	Accumulation    map[string]any `json:"accumulation"`
	Ratio           float64        `json:"ratio"`
	Ledger          map[string]any `json:"ledger"`
	PolicyReference string         `json:"policyReference,omitempty"`
	ClassFloors     map[string]any `json:"classFloors,omitempty"`
	ID              string         `json:"id,omitempty"`
	// Now when zero.
	ValidFrom time.Time `json:"validFrom,omitempty"`
	// PostQuantum: Bool(true) adds the signer's ML-DSA proof beside the Ed25519
	// one. nil means false. New in 1.1.0.
	PostQuantum *bool `json:"postQuantum,omitempty"`
}

// AuthorizeOversightStep: the operator's signed authorization of a step, and
// the ledger with the receipts spent. Keep the new ledger.
func AuthorizeOversightStep(signer *Signer, opts AuthorizeOversightStepOptions) (map[string]any, error) {
	return pacedSignedAnswer(signer, "oversight.authorizeStep", "operator", true, pacedRequest(opts), "credential", "credential", "ledger")
}

// VerifyOversightAuthorizationOptions are the members of
// VerifyOversightAuthorization.
type VerifyOversightAuthorizationOptions struct {
	Authorization any      `json:"authorization"`
	PublicKey     any      `json:"publicKey" key:"true"`
	ExpectedRatio *float64 `json:"expectedRatio,omitempty"`
	// ExpectedStep refuses an authorization for any other step. New in 1.1.0.
	ExpectedStep string `json:"expectedStep,omitempty"`
	// MLDSAKeys are the ML-DSA public keys you know, by DID. A record from one
	// of these DIDs always needs both proofs. New in 1.1.0.
	MLDSAKeys map[string]sign.PublicKey `json:"mldsaKeys,omitempty"`
	// RequirePostQuantum: Bool(true) needs both proofs on every record. Bool(false)
	// lets the Ed25519 proof decide for a signer whose ML-DSA key is not known. nil
	// does too for a record with one proof, and logs it, and refuses a record with
	// two proofs whose second one cannot be checked. New in 1.1.0.
	RequirePostQuantum *bool `json:"requirePostQuantum,omitempty"`
}

// VerifyOversightAuthorization: the reasons a published authorization does
// not hold. None means it does.
func VerifyOversightAuthorization(opts VerifyOversightAuthorizationOptions) ([]string, error) {
	return pacedAsk[[]string]("oversight.verifyAuthorization", pacedRequest(opts), "reasons")
}

// ReceiptNonces: the nonces a set of receipts carries, in order.
func ReceiptNonces(receipts []map[string]any) ([]any, error) {
	return pacedAsk[[]any]("oversight.receiptNonces", map[string]any{"receipts": listOf(receipts)}, "nonces")
}
