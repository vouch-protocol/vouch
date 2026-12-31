package signer

import (
	"time"

	"github.com/cloudflare/circl/sign"
)

// A delay that has to be worked through before a system grows (new in
// sidecar 1.0.0), as vouch.profiles.pacing.fuse does it in Python. The rules,
// and every reason, are the Rust core's. Records are JSON objects. An error
// is a refusal.

// RequiredDelayStepsOptions are the members of RequiredDelaySteps.
type RequiredDelayStepsOptions struct {
	Increment  float64        `json:"increment"`
	Parameters map[string]any `json:"parameters,omitempty"`
}

// RequiredDelaySteps: the sequential steps a capability increment needs.
func RequiredDelaySteps(opts RequiredDelayStepsOptions) (int64, error) {
	return pacedAsk[int64]("fuse.requiredSteps", pacedRequest(opts), "steps")
}

// DeriveDelaySeedOptions are the members of DeriveDelaySeed.
type DeriveDelaySeedOptions struct {
	LogRoot            string `json:"logRoot"`
	RegistrationDigest string `json:"registrationDigest"`
}

// DeriveDelaySeed: the seed a delay starts from: the log root and the step's
// own registration.
func DeriveDelaySeed(opts DeriveDelaySeedOptions) (string, error) {
	return pacedAsk[string]("fuse.deriveSeed", pacedRequest(opts), "seed")
}

// EvaluateDelayOptions are the members of EvaluateDelay.
type EvaluateDelayOptions struct {
	Seed               string `json:"seed"`
	Steps              int64  `json:"steps"`
	CheckpointInterval *int64 `json:"checkpointInterval,omitempty"`
}

// EvaluateDelay: run the delay and give its proof.
func EvaluateDelay(opts EvaluateDelayOptions) (map[string]any, error) {
	return pacedAsk[map[string]any]("fuse.evaluate", pacedRequest(opts), "proof")
}

// VerifyDelayOptions are the members of VerifyDelay.
type VerifyDelayOptions struct {
	Seed  string `json:"seed"`
	Steps int64  `json:"steps"`
	Proof any    `json:"proof"`
}

// VerifyDelay: true when the proof matches this seed and step count.
func VerifyDelay(opts VerifyDelayOptions) (bool, error) {
	return pacedAsk[bool]("fuse.verify", pacedRequest(opts), "valid")
}

// AdvancementCredentialOptions are the members of AdvancementCredential.
type AdvancementCredentialOptions struct {
	StepID             string         `json:"stepId"`
	Increment          float64        `json:"increment"`
	ReferencePoint     float64        `json:"referencePoint"`
	Measurement        float64        `json:"measurement"`
	LogRoot            string         `json:"logRoot"`
	RegistrationDigest string         `json:"registrationDigest"`
	Parameters         map[string]any `json:"parameters,omitempty"`
	CheckpointInterval *int64         `json:"checkpointInterval,omitempty"`
	DeploymentClass    string         `json:"deploymentClass,omitempty"`
	ID                 string         `json:"id,omitempty"`
	// Now when zero.
	ValidFrom time.Time `json:"validFrom,omitempty"`
	// PostQuantum: Bool(true) adds the signer's ML-DSA proof beside the Ed25519
	// one. nil means false. New in 1.1.0.
	PostQuantum *bool `json:"postQuantum,omitempty"`
}

// AdvancementCredential: run the required delay and sign the advancement
// record.
func AdvancementCredential(signer *Signer, opts AdvancementCredentialOptions) (map[string]any, error) {
	return pacedSigned(signer, "fuse.advancementCredential", "operator", true, pacedRequest(opts))
}

// CheckAdvancementOptions are the members of CheckAdvancement.
type CheckAdvancementOptions struct {
	Credential            any            `json:"credential"`
	OperatorPublicKey     any            `json:"operatorPublicKey" key:"true"`
	LogRoot               string         `json:"logRoot"`
	RegistrationDigest    string         `json:"registrationDigest"`
	Parameters            map[string]any `json:"parameters,omitempty"`
	ExpectedIncrement     *float64       `json:"expectedIncrement,omitempty"`
	MaxCheckpointInterval *int64         `json:"maxCheckpointInterval,omitempty"`
	// MLDSAKeys are the ML-DSA public keys you know, by DID. A record from one
	// of these DIDs always needs both proofs. New in 1.1.0.
	MLDSAKeys map[string]sign.PublicKey `json:"mldsaKeys,omitempty"`
	// RequirePostQuantum: Bool(true) needs both proofs on every record. Bool(false)
	// lets the Ed25519 proof decide for a signer whose ML-DSA key is not known. nil
	// does too for a record with one proof, and logs it, and refuses a record with
	// two proofs whose second one cannot be checked. New in 1.1.0.
	RequirePostQuantum *bool `json:"requirePostQuantum,omitempty"`
}

// CheckAdvancement: the reasons an advancement may not go ahead. None means
// it may.
func CheckAdvancement(opts CheckAdvancementOptions) ([]string, error) {
	return pacedAsk[[]string]("fuse.checkAdvancement", pacedRequest(opts), "reasons")
}

// StageUnlockOptions are the members of StageUnlock.
type StageUnlockOptions struct {
	CumulativeSteps int64 `json:"cumulativeSteps"`
	Stages          any   `json:"stages"`
}

// StageUnlock: the deployment classes the sequential evidence so far has
// unlocked.
func StageUnlock(opts StageUnlockOptions) ([]any, error) {
	return pacedAsk[[]any]("fuse.stageUnlock", pacedRequest(opts), "unlocked")
}
