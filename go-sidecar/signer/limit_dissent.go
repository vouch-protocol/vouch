package signer

import "time"

// Sealed concerns that can be released later (new in the next release), as
// vouch.profiles.pacing.dissent does it in Python. The rules, and every
// reason, are the Rust core's. Records are JSON objects. An error is a
// refusal.

// ConcernObjectOptions are the members of ConcernObject.
type ConcernObjectOptions struct {
	SubjectDescriptor      string `json:"subjectDescriptor"`
	Statement              string `json:"statement"`
	EvidenceAnchors        any    `json:"evidenceAnchors,omitempty"`
	ReleaseConditions      any    `json:"releaseConditions,omitempty"`
	TimeLock               string `json:"timeLock,omitempty"`
	CorroborationThreshold *int64 `json:"corroborationThreshold,omitempty"`
	MaxGapSeconds          *int64 `json:"maxGapSeconds,omitempty"`
}

// ConcernObject: the concern in its canonical form.
func ConcernObject(opts ConcernObjectOptions) (map[string]any, error) {
	return pacedAsk[map[string]any]("dissent.concernObject", pacedRequest(opts), "concern")
}

// SubjectTagOptions are the members of SubjectTag.
type SubjectTagOptions struct {
	SubjectDescriptor string `json:"subjectDescriptor"`
	RegistrySalt      string `json:"registrySalt"`
}

// SubjectTag: a blinded tag for a concern's subject.
func SubjectTag(opts SubjectTagOptions) (string, error) {
	return pacedAsk[string]("dissent.subjectTag", pacedRequest(opts), "subjectTag")
}

// SealConcernOptions are the members of SealConcern.
type SealConcernOptions struct {
	Concern         map[string]any `json:"concern"`
	EscrowPublicKey string         `json:"escrowPublicKey"`
}

// SealConcern: encrypt a concern to an escrow's X25519 public key.
func SealConcern(opts SealConcernOptions) (map[string]any, error) {
	return pacedAsk[map[string]any]("dissent.sealConcern", pacedRequest(opts), "sealed")
}

// UnsealConcernOptions are the members of UnsealConcern.
type UnsealConcernOptions struct {
	Sealed           any    `json:"sealed"`
	EscrowPrivateKey string `json:"escrowPrivateKey"`
}

// UnsealConcern: open a sealed concern with the escrow's private key.
func UnsealConcern(opts UnsealConcernOptions) (map[string]any, error) {
	return pacedAsk[map[string]any]("dissent.unsealConcern", pacedRequest(opts), "concern")
}

// EscrowKeypair: a new X25519 escrow key pair, as `{privateKey, publicKey}`.
// Keep the private key secret.
func EscrowKeypair() (map[string]any, error) {
	return pacedObject("dissent.escrowKeypair", map[string]any{}, "privateKey", "publicKey")
}

// RegisterConcernOptions are the members of RegisterConcern.
type RegisterConcernOptions struct {
	Concern         any    `json:"concern"`
	EscrowPublicKey string `json:"escrowPublicKey"`
	RegistrySalt    string `json:"registrySalt"`
	Blinding        string `json:"blinding,omitempty"`
}

// RegisterConcern: seal a concern and make its registry entry. Keep
// `blinding` secret: it opens the commitment.
func RegisterConcern(opts RegisterConcernOptions) (map[string]any, error) {
	return pacedObject("dissent.registerConcern", pacedRequest(opts), "commitment", "sealed?", "subjectTag", "blinding", "entryDigest")
}

// CorroborationCountOptions are the members of CorroborationCount.
type CorroborationCountOptions struct {
	Entries []any          `json:"entries"`
	Tag     string         `json:"tag"`
	Authors map[string]any `json:"authors,omitempty"`
}

// CorroborationCount: how many distinct registrations carry the same subject
// tag.
func CorroborationCount(opts CorroborationCountOptions) (int64, error) {
	return pacedAsk[int64]("dissent.corroborationCount", pacedRequest(opts), "count")
}

// LivenessChainOptions are the members of LivenessChain.
type LivenessChainOptions struct {
	Commitment any    `json:"commitment,omitempty"`
	LastSeen   string `json:"lastSeen,omitempty"`
	// Now when zero.
	Now time.Time `json:"now,now"`
}

// LivenessChain: a saved liveness chain checked, or a new one.
func LivenessChain(opts LivenessChainOptions) (map[string]any, error) {
	return pacedAsk[map[string]any]("dissent.livenessChain", pacedRequest(opts), "chain")
}

// PulseLivenessChainOptions are the members of PulseLivenessChain.
type PulseLivenessChainOptions struct {
	Chain      map[string]any `json:"chain"`
	Secret     string         `json:"secret"`
	NextSecret string         `json:"nextSecret"`
	AtTime     time.Time      `json:"atTime,omitempty"`
	// Now when zero.
	Now time.Time `json:"now,now"`
}

// PulseLivenessChain: reveal the previous secret and commit to the next.
// `ok` is false, and the chain unchanged, when the secret does not fit.
func PulseLivenessChain(opts PulseLivenessChainOptions) (map[string]any, error) {
	return pacedObject("dissent.pulse", pacedRequest(opts), "ok", "chain")
}

// LivenessLapsedOptions are the members of LivenessLapsed.
type LivenessLapsedOptions struct {
	Chain         map[string]any `json:"chain"`
	MaxGapSeconds int64          `json:"maxGapSeconds"`
	AtTime        time.Time      `json:"atTime,now"`
}

// LivenessLapsed: true when the chain has been quiet for longer than the
// declared gap.
func LivenessLapsed(opts LivenessLapsedOptions) (bool, error) {
	return pacedAsk[bool]("dissent.lapsed", pacedRequest(opts), "lapsed")
}

// EvaluateConcernReleaseOptions are the members of EvaluateConcernRelease.
type EvaluateConcernReleaseOptions struct {
	Concern              any            `json:"concern"`
	AuthorReleased       *bool          `json:"authorReleased,omitempty"`
	EscrowQuorumReleased *bool          `json:"escrowQuorumReleased,omitempty"`
	RegistryEntries      []any          `json:"registryEntries,omitempty"`
	Tag                  string         `json:"tag,omitempty"`
	Liveness             map[string]any `json:"liveness,omitempty"`
	MaxGapSeconds        *int64         `json:"maxGapSeconds,omitempty"`
	AtTime               time.Time      `json:"atTime,now"`
	RegistryAuthors      map[string]any `json:"registryAuthors,omitempty"`
}

// EvaluateConcernRelease: whether any declared release condition is met.
func EvaluateConcernRelease(opts EvaluateConcernReleaseOptions) (map[string]any, error) {
	return pacedObject("dissent.evaluateRelease", pacedRequest(opts), "released", "conditionsMet")
}

// VerifyConcernReleaseOptions are the members of VerifyConcernRelease.
type VerifyConcernReleaseOptions struct {
	RevealedConcern   map[string]any `json:"revealedConcern"`
	Blinding          string         `json:"blinding"`
	RegistrationEntry any            `json:"registrationEntry"`
}

// VerifyConcernRelease: the reasons a revealed concern is not the one
// registered. None means it is.
func VerifyConcernRelease(opts VerifyConcernReleaseOptions) ([]string, error) {
	return pacedAsk[[]string]("dissent.verifyRelease", pacedRequest(opts), "reasons")
}
