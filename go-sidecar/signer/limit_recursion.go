package signer

import (
	"time"

	"github.com/cloudflare/circl/sign"
)

// How far a piece of work is from the last person who looked at it (new in
// sidecar 1.0.0), as vouch.profiles.pacing.recursion does it in Python.
// The rules, and every reason, are the Rust core's. Records are JSON
// objects. An error is a refusal.

// AuthorshipCredentialOptions are the members of AuthorshipCredential.
type AuthorshipCredentialOptions struct {
	ArtifactDigest any    `json:"artifactDigest"`
	AuthorClass    string `json:"authorClass"`
	CustodyClass   string `json:"custodyClass,omitempty"`
	AuthorizedBy   string `json:"authorizedBy,omitempty"`
	DerivedFrom    any    `json:"derivedFrom,omitempty"`
	ArtifactClass  string `json:"artifactClass,omitempty"`
	ID             string `json:"id,omitempty"`
	// Now when zero.
	ValidFrom time.Time `json:"validFrom,omitempty"`
	// PostQuantum: Bool(true) adds the signer's ML-DSA proof beside the Ed25519
	// one. nil means false. New in 1.1.0.
	PostQuantum *bool `json:"postQuantum,omitempty"`
}

// AuthorshipCredential: the author's signed record of who made an artifact.
// `authorClass` is `"human"` or `"autonomous"`.
func AuthorshipCredential(signer *Signer, opts AuthorshipCredentialOptions) (map[string]any, error) {
	return pacedSigned(signer, "recursion.authorshipCredential", "author", true, pacedRequest(opts))
}

// HumanReviewOptions are the members of HumanReview.
type HumanReviewOptions struct {
	ArtifactDigest string `json:"artifactDigest"`
	CustodyClass   string `json:"custodyClass,omitempty"`
	Statement      string `json:"statement,omitempty"`
	ID             string `json:"id,omitempty"`
	// Now when zero.
	ValidFrom time.Time `json:"validFrom,omitempty"`
	// PostQuantum: Bool(true) adds the signer's ML-DSA proof beside the Ed25519
	// one. nil means false. New in 1.1.0.
	PostQuantum *bool `json:"postQuantum,omitempty"`
}

// HumanReview: a person's signed review of one artifact's exact digest.
func HumanReview(signer *Signer, opts HumanReviewOptions) (map[string]any, error) {
	return pacedSigned(signer, "recursion.humanReview", "reviewer", true, pacedRequest(opts))
}

// HumanDistancesOptions are the members of HumanDistances.
type HumanDistancesOptions struct {
	Graph     []map[string]any `json:"graph"`
	Artifacts []string         `json:"artifacts"`
	// MLDSAKeys are the ML-DSA public keys you know, by DID. A record from one
	// of these DIDs always needs both proofs. New in 1.1.0.
	MLDSAKeys map[string]sign.PublicKey `json:"mldsaKeys,omitempty"`
	// RequirePostQuantum: Bool(true) needs both proofs on every record. Bool(false)
	// lets the Ed25519 proof decide for a signer whose ML-DSA key is not known. nil
	// does too for a record with one proof, and logs it, and refuses a record with
	// two proofs whose second one cannot be checked. New in 1.1.0.
	RequirePostQuantum *bool `json:"requirePostQuantum,omitempty"`
}

// HumanDistances: each artifact's distance to a person, over the records in
// `graph` as `{add, credential, publicKey}`.
func HumanDistances(opts HumanDistancesOptions) (map[string]any, error) {
	return pacedObject("recursion.distances", pacedRequest(opts), "admitted", "distances", "reviewed", "reasons", "maxHumanDistance?")
}

// PipelineStepCredentialOptions are the members of PipelineStepCredential.
type PipelineStepCredentialOptions struct {
	StepID          string           `json:"stepId"`
	Inputs          []string         `json:"inputs"`
	Graph           []map[string]any `json:"graph"`
	Bound           int64            `json:"bound"`
	ClassBounds     map[string]any   `json:"classBounds,omitempty"`
	PolicyReference string           `json:"policyReference,omitempty"`
	ID              string           `json:"id,omitempty"`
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

// PipelineStepCredential: the operator's signed pipeline step, holding the
// distances measured from the graph.
func PipelineStepCredential(signer *Signer, opts PipelineStepCredentialOptions) (map[string]any, error) {
	return pacedSigned(signer, "recursion.stepCredential", "operator", true, pacedRequest(opts))
}

// CheckPipelineStepOptions are the members of CheckPipelineStep.
type CheckPipelineStepOptions struct {
	Step              any              `json:"step"`
	OperatorPublicKey any              `json:"operatorPublicKey" key:"true"`
	Graph             []map[string]any `json:"graph"`
	Bound             *int64           `json:"bound,omitempty"`
	ClassBounds       map[string]any   `json:"classBounds,omitempty"`
	// MLDSAKeys are the ML-DSA public keys you know, by DID. A record from one
	// of these DIDs always needs both proofs. New in 1.1.0.
	MLDSAKeys map[string]sign.PublicKey `json:"mldsaKeys,omitempty"`
	// RequirePostQuantum: Bool(true) needs both proofs on every record. Bool(false)
	// lets the Ed25519 proof decide for a signer whose ML-DSA key is not known. nil
	// does too for a record with one proof, and logs it, and refuses a record with
	// two proofs whose second one cannot be checked. New in 1.1.0.
	RequirePostQuantum *bool `json:"requirePostQuantum,omitempty"`
}

// CheckPipelineStep: the reasons a pipeline step may not run. None means it
// may.
func CheckPipelineStep(opts CheckPipelineStepOptions) ([]string, error) {
	return pacedAsk[[]string]("recursion.checkStep", pacedRequest(opts), "reasons")
}
