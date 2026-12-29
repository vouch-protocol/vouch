package signer

import "time"

// Red lines committed before anyone measures against them (new in the next
// release), as vouch.profiles.pacing.redline does it in Python. The rules,
// and every reason, are the Rust core's. Records are JSON objects. An error
// is a refusal.

// RedlineThreshold: one named red line, `{name, measurement, comparison,
// value, consequence}`, checked.
func RedlineThreshold(threshold map[string]any) (map[string]any, error) {
	return pacedAsk[map[string]any]("redline.threshold", map[string]any{"threshold": threshold}, "threshold")
}

// RedlineThresholdFromValue: rebuild a threshold from its canonical form.
func RedlineThresholdFromValue(value any) (map[string]any, error) {
	return pacedAsk[map[string]any]("redline.thresholdFromDict", map[string]any{"value": value}, "threshold")
}

// ThresholdCrossedOptions are the members of ThresholdCrossed.
type ThresholdCrossedOptions struct {
	Threshold map[string]any `json:"threshold"`
	Measured  any            `json:"measured"`
}

// ThresholdCrossed: true when a measurement crosses the red line.
func ThresholdCrossed(opts ThresholdCrossedOptions) (bool, error) {
	return pacedAsk[bool]("redline.crossed", pacedRequest(opts), "crossed")
}

// CommitRedlinePolicyOptions are the members of CommitRedlinePolicy.
type CommitRedlinePolicyOptions struct {
	Thresholds []map[string]any `json:"thresholds"`
	Blindings  map[string]any   `json:"blindings,omitempty"`
}

// CommitRedlinePolicy: a threshold set with a fresh blinding for each that
// has none. Keep it secret.
func CommitRedlinePolicy(opts CommitRedlinePolicyOptions) (map[string]any, error) {
	return pacedAsk[map[string]any]("redline.commitPolicy", pacedRequest(opts), "policy")
}

// RedlinePolicyRoot: the names, leaves, root and size of a committed policy.
func RedlinePolicyRoot(policy map[string]any) (map[string]any, error) {
	return pacedObject("redline.policyRoot", map[string]any{"policy": policy}, "names", "leaves", "root", "cardinality")
}

// OpenThresholdOptions are the members of OpenThreshold.
type OpenThresholdOptions struct {
	Policy map[string]any `json:"policy"`
	Name   string         `json:"name"`
}

// OpenThreshold: open one threshold and leave the rest closed.
func OpenThreshold(opts OpenThresholdOptions) (map[string]any, error) {
	return pacedAsk[map[string]any]("redline.openThreshold", pacedRequest(opts), "reveal")
}

// VerifyOpenedThresholdOptions are the members of VerifyOpenedThreshold.
type VerifyOpenedThresholdOptions struct {
	Reveal            any            `json:"reveal"`
	Policy            map[string]any `json:"policy"`
	OperatorPublicKey any            `json:"operatorPublicKey" key:"true"`
}

// VerifyOpenedThreshold: the reasons an opened threshold does not match the
// published policy. None means it does.
func VerifyOpenedThreshold(opts VerifyOpenedThresholdOptions) ([]string, error) {
	return pacedAsk[[]string]("redline.verifyOpen", pacedRequest(opts), "reasons")
}

// PublishRedlinePolicyOptions are the members of PublishRedlinePolicy.
type PublishRedlinePolicyOptions struct {
	Policy          map[string]any `json:"policy"`
	LogIndex        *int64         `json:"logIndex,omitempty"`
	Supersedes      string         `json:"supersedes,omitempty"`
	SupersedesIndex *int64         `json:"supersedesIndex,omitempty"`
	ID              string         `json:"id,omitempty"`
	// Now when zero.
	ValidFrom time.Time `json:"validFrom,omitempty"`
}

// PublishRedlinePolicy: the operator's signed policy commitment, which shows
// no threshold.
func PublishRedlinePolicy(signer *Signer, opts PublishRedlinePolicyOptions) (map[string]any, error) {
	return pacedSigned(signer, "redline.publishPolicy", "operator", true, pacedRequest(opts))
}

// MeasurementRecordOptions are the members of MeasurementRecord.
type MeasurementRecordOptions struct {
	Measurement          string  `json:"measurement"`
	Value                float64 `json:"value"`
	SubjectOfMeasurement string  `json:"subjectOfMeasurement"`
	LogIndex             *int64  `json:"logIndex,omitempty"`
	ID                   string  `json:"id,omitempty"`
	// Now when zero.
	ValidFrom time.Time `json:"validFrom,omitempty"`
}

// MeasurementRecord: an evaluator's signed measurement.
func MeasurementRecord(signer *Signer, opts MeasurementRecordOptions) (map[string]any, error) {
	return pacedSigned(signer, "redline.measurementRecord", "evaluator", true, pacedRequest(opts))
}

// CheckRedlineOrderingOptions are the members of CheckRedlineOrdering.
type CheckRedlineOrderingOptions struct {
	Policy                map[string]any `json:"policy"`
	Measurement           map[string]any `json:"measurement"`
	OperatorPublicKey     any            `json:"operatorPublicKey,omitempty" key:"true"`
	EvaluatorPublicKey    any            `json:"evaluatorPublicKey" key:"true"`
	OperatorPublicKeys    []any          `json:"operatorPublicKeys,omitempty" key:"true"`
	OperatorDID           string         `json:"operatorDid,omitempty"`
	Log                   map[string]any `json:"log,omitempty"`
	LogEntries            []any          `json:"logEntries,omitempty"`
	DigestEntries         []int64        `json:"digestEntries,omitempty"`
	PolicyHistory         any            `json:"policyHistory,omitempty"`
	AllowAssertedOrdering *bool          `json:"allowAssertedOrdering,omitempty"`
}

// CheckRedlineOrdering: whether the policy is the one that governed the
// measurement.
func CheckRedlineOrdering(opts CheckRedlineOrderingOptions) (map[string]any, error) {
	return pacedObject("redline.checkOrdering", pacedRequest(opts), "reasons", "ordering?")
}

// VerifyPolicyAmendmentsOptions are the members of VerifyPolicyAmendments.
type VerifyPolicyAmendmentsOptions struct {
	Credentials           []map[string]any `json:"credentials"`
	OperatorPublicKey     any              `json:"operatorPublicKey" key:"true"`
	Log                   map[string]any   `json:"log,omitempty"`
	Evidence              map[string]any   `json:"evidence,omitempty"`
	AllowAssertedOrdering *bool            `json:"allowAssertedOrdering,omitempty"`
}

// VerifyPolicyAmendments: check the versions of a policy, oldest first.
func VerifyPolicyAmendments(opts VerifyPolicyAmendmentsOptions) (map[string]any, error) {
	return pacedObject("redline.verifyAmendmentChain", pacedRequest(opts), "reasons", "ordering?")
}
