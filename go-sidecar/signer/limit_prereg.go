package signer

import (
	"time"

	"github.com/cloudflare/circl/sign"
)

// Steps registered before they begin (new in sidecar 1.0.0), as
// vouch.profiles.pacing.prereg does it in Python. The rules, and every
// reason, are the Rust core's. Records are JSON objects. An error is a
// refusal.

// ConfigurationDigest: the digest that fixes a step's configuration.
func ConfigurationDigest(configuration any) (string, error) {
	return pacedAsk[string]("prereg.configurationDigest", map[string]any{"configuration": configuration}, "digest")
}

// EvaluationPlanDigest: the digest that fixes a step's evaluation plan.
func EvaluationPlanDigest(evaluationPlan any) (string, error) {
	return pacedAsk[string]("prereg.evaluationPlanDigest", map[string]any{"evaluationPlan": evaluationPlan}, "digest")
}

// StepRegistrationDigest: the digest that execution, objection and results
// records bind to.
func StepRegistrationDigest(registration any) (string, error) {
	return pacedAsk[string]("prereg.registrationDigest", map[string]any{"registration": registration}, "digest")
}

// RegisterStepOptions are the members of RegisterStep.
type RegisterStepOptions struct {
	StepID               string         `json:"stepId"`
	Configuration        map[string]any `json:"configuration"`
	EvaluationPlan       map[string]any `json:"evaluationPlan"`
	MinSeconds           float64        `json:"minSeconds"`
	ObjectionAuthorities []string       `json:"objectionAuthorities"`
	OpensAt              time.Time      `json:"opensAt,now"`
	Supersedes           string         `json:"supersedes,omitempty"`
	LogReference         map[string]any `json:"logReference,omitempty"`
	ID                   string         `json:"id,omitempty"`
	// PostQuantum: Bool(true) adds the signer's ML-DSA proof beside the Ed25519
	// one. nil means false. New in 1.1.0.
	PostQuantum *bool `json:"postQuantum,omitempty"`
}

// RegisterStep: the operator's signed registration of a step before it
// begins.
func RegisterStep(signer *Signer, opts RegisterStepOptions) (map[string]any, error) {
	return pacedSigned(signer, "prereg.registerStep", "operator", false, pacedRequest(opts))
}

// ObjectToStepOptions are the members of ObjectToStep.
type ObjectToStepOptions struct {
	Registration map[string]any `json:"registration"`
	ReasonCode   string         `json:"reasonCode"`
	Statement    string         `json:"statement,omitempty"`
	ID           string         `json:"id,omitempty"`
	// Now when zero.
	ValidFrom time.Time `json:"validFrom,omitempty"`
	// PostQuantum: Bool(true) adds the signer's ML-DSA proof beside the Ed25519
	// one. nil means false. New in 1.1.0.
	PostQuantum *bool `json:"postQuantum,omitempty"`
}

// ObjectToStep: an authority's signed objection to a registered step.
func ObjectToStep(signer *Signer, opts ObjectToStepOptions) (map[string]any, error) {
	return pacedSigned(signer, "prereg.objectToStep", "objector", true, pacedRequest(opts))
}

// IssueExecutionOptions are the members of IssueExecution.
type IssueExecutionOptions struct {
	Registration   map[string]any `json:"registration"`
	LogIndex       *int64         `json:"logIndex,omitempty"`
	LogTreeSize    *int64         `json:"logTreeSize,omitempty"`
	InclusionProof []string       `json:"inclusionProof,omitempty"`
	ID             string         `json:"id,omitempty"`
	// Now when zero.
	ValidFrom time.Time `json:"validFrom,omitempty"`
	// PostQuantum: Bool(true) adds the signer's ML-DSA proof beside the Ed25519
	// one. nil means false. New in 1.1.0.
	PostQuantum *bool `json:"postQuantum,omitempty"`
}

// IssueExecution: the operator's signed execution record, for after the
// objection window.
func IssueExecution(signer *Signer, opts IssueExecutionOptions) (map[string]any, error) {
	return pacedSigned(signer, "prereg.issueExecution", "operator", true, pacedRequest(opts))
}

// ObjectionWindowClosesAt: When the objection window closes, by the
// registration's own dates.
func ObjectionWindowClosesAt(registration map[string]any) (*string, error) {
	return pacedAskOrNil[*string]("prereg.windowClosesAt", map[string]any{"registration": registration}, "closesAt")
}

// DecideStepAdmissionOptions are the members of DecideStepAdmission.
type DecideStepAdmissionOptions struct {
	Execution              map[string]any `json:"execution"`
	Registration           any            `json:"registration"`
	SubmittedConfiguration map[string]any `json:"submittedConfiguration"`
	OperatorPublicKey      any            `json:"operatorPublicKey" key:"true"`
	// Now when zero.
	Now                   time.Time        `json:"now,now"`
	Objections            []map[string]any `json:"objections,omitempty"`
	ObjectionPublicKeys   map[string]any   `json:"objectionPublicKeys,omitempty" key:"true"`
	SupersededBy          string           `json:"supersededBy,omitempty"`
	Log                   map[string]any   `json:"log,omitempty"`
	RegistrationEvidence  map[string]any   `json:"registrationEvidence,omitempty"`
	FirstSeen             string           `json:"firstSeen,omitempty"`
	MinWindowSeconds      *float64         `json:"minWindowSeconds,omitempty"`
	AllowAssertedOrdering *bool            `json:"allowAssertedOrdering,omitempty"`
	// MLDSAKeys are the ML-DSA public keys you know, by DID. A record from one
	// of these DIDs always needs both proofs. New in 1.1.0.
	MLDSAKeys map[string]sign.PublicKey `json:"mldsaKeys,omitempty"`
	// RequirePostQuantum: Bool(true) needs both proofs on every record. Bool(false)
	// lets the Ed25519 proof decide for a signer whose ML-DSA key is not known. nil
	// does too for a record with one proof, and logs it, and refuses a record with
	// two proofs whose second one cannot be checked. New in 1.1.0.
	RequirePostQuantum *bool `json:"requirePostQuantum,omitempty"`
}

// DecideStepAdmission: the scheduler's decision on a registered step, with
// the basis it rests on.
func DecideStepAdmission(opts DecideStepAdmissionOptions) (map[string]any, error) {
	return pacedObject("prereg.decideAdmission", pacedRequest(opts), "admitted", "reason?", "ordering?", "windowOpensAt?", "windowClosesAt?")
}

// PublishStepResultsOptions are the members of PublishStepResults.
type PublishStepResultsOptions struct {
	Registration map[string]any `json:"registration"`
	Results      any            `json:"results"`
	ID           string         `json:"id,omitempty"`
	// Now when zero.
	ValidFrom time.Time `json:"validFrom,omitempty"`
	// PostQuantum: Bool(true) adds the signer's ML-DSA proof beside the Ed25519
	// one. nil means false. New in 1.1.0.
	PostQuantum *bool `json:"postQuantum,omitempty"`
}

// PublishStepResults: the operator's signed results, bound to the committed
// evaluation plan.
func PublishStepResults(signer *Signer, opts PublishStepResultsOptions) (map[string]any, error) {
	return pacedSigned(signer, "prereg.publishResults", "operator", true, pacedRequest(opts))
}

// CheckStepResultsOptions are the members of CheckStepResults.
type CheckStepResultsOptions struct {
	Results           map[string]any `json:"results"`
	Registration      map[string]any `json:"registration"`
	OperatorPublicKey any            `json:"operatorPublicKey" key:"true"`
	// MLDSAKeys are the ML-DSA public keys you know, by DID. A record from one
	// of these DIDs always needs both proofs. New in 1.1.0.
	MLDSAKeys map[string]sign.PublicKey `json:"mldsaKeys,omitempty"`
	// RequirePostQuantum: Bool(true) needs both proofs on every record. Bool(false)
	// lets the Ed25519 proof decide for a signer whose ML-DSA key is not known. nil
	// does too for a record with one proof, and logs it, and refuses a record with
	// two proofs whose second one cannot be checked. New in 1.1.0.
	RequirePostQuantum *bool `json:"requirePostQuantum,omitempty"`
}

// CheckStepResults: how published results depart from the committed plan.
// None means they do not.
func CheckStepResults(opts CheckStepResultsOptions) ([]string, error) {
	return pacedAsk[[]string]("prereg.checkResults", pacedRequest(opts), "divergences")
}
