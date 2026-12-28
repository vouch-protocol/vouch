package signer

import "slices"

// The operator's device census and sealed amounts (new in the next release),
// as vouch.profiles.pacing.census and _pedersen do them in Python. The rules,
// and every reason, are the Rust core's.

// Census is an operator's enrolled devices for one period.
type Census struct {
	Operator         string   `json:"operator"`
	Root             string   `json:"root"`
	Cardinality      uint64   `json:"cardinality"`
	DeviceDIDs       []string `json:"deviceDids"`
	CommitmentDigest string   `json:"commitmentDigest"`
}

// CensusCommitment is what an operator publishes about a census.
type CensusCommitment struct {
	Operator    string `json:"operator"`
	Root        string `json:"root"`
	Cardinality uint64 `json:"cardinality"`
}

// Commitment is the operator, the root and the number of devices.
func (c Census) Commitment() CensusCommitment {
	return CensusCommitment{c.Operator, c.Root, c.Cardinality}
}

// Contains says whether the device is in this census.
func (c Census) Contains(deviceDID string) bool { return slices.Contains(c.DeviceDIDs, deviceDID) }

// EnrollCensusDeviceOptions are the members of an enrollment.
type EnrollCensusDeviceOptions struct {
	DeviceDID string
	DeviceID  string
	// HardwareAttestation is the device's evidence, carried as given.
	HardwareAttestation map[string]any
	// DeviceClass is "accelerator" when empty.
	DeviceClass string
}

// EnrollCensusDevice is the operator's signed record that a device joins its
// census.
func EnrollCensusDevice(operator *Signer, opts EnrollCensusDeviceOptions) (map[string]any, error) {
	request := map[string]any{
		"deviceDid": opts.DeviceDID, "deviceId": opts.DeviceID,
		"hardwareAttestation": opts.HardwareAttestation,
	}
	optional(request, "deviceClass", opts.DeviceClass)
	return pacingSigned(operator, "census.enrollDevice", "operator", request)
}

// DecommissionCensusDeviceOptions are the members of a decommission.
type DecommissionCensusDeviceOptions struct {
	DeviceDID string
	Period    string
	Reason    string
	// CensusCommitment is the digest of the census it takes the device from,
	// or empty.
	CensusCommitment string
}

// DecommissionCensusDevice is the operator's signed record of why a device
// does no work in a period.
func DecommissionCensusDevice(operator *Signer, opts DecommissionCensusDeviceOptions) (map[string]any, error) {
	request := map[string]any{
		"deviceDid": opts.DeviceDID, "period": opts.Period, "reason": opts.Reason,
	}
	optional(request, "censusCommitment", opts.CensusCommitment)
	return pacingSigned(operator, "census.decommissionDevice", "operator", request)
}

func censusAnswer(name string, request map[string]any) (*Census, []string, error) {
	request["fn"] = "pacing." + name
	var answer struct {
		Census  *Census  `json:"census"`
		Reasons []string `json:"reasons"`
	}
	if err := limitsCall(request, &answer); err != nil {
		return nil, nil, err
	}
	if answer.Reasons == nil || (answer.Census != nil) != (len(answer.Reasons) == 0) {
		return nil, nil, &LimitRefusedError{}
	}
	return answer.Census, answer.Reasons, nil
}

// BuildCensus is the census over enrollments the operator signed. publicKeys
// maps the operator's DID to its key. With any reason there is no census.
func BuildCensus(operator string, enrollments []map[string]any, publicKeys map[string]any) (*Census, []string, error) {
	return censusAnswer("census.buildCensus", map[string]any{
		"operator": operator, "enrollments": listOf(enrollments), "publicKeys": holderKeys(publicKeys),
	})
}

// ChainCensusOptions are the signed changes since the last census.
type ChainCensusOptions struct {
	Period        string
	Enrollments   []map[string]any
	Decommissions []map[string]any
	// PriorEnrollments are the records behind the last census.
	PriorEnrollments []map[string]any
	PublicKeys       map[string]any
}

// ChainCensus is the next period's census, from the last one and the signed
// changes.
func ChainCensus(prior Census, opts ChainCensusOptions) (*Census, []string, error) {
	prior.DeviceDIDs = listOf(prior.DeviceDIDs)
	return censusAnswer("census.chainCensus", map[string]any{
		"prior": prior, "period": opts.Period,
		"enrollments":      listOf(opts.Enrollments),
		"decommissions":    listOf(opts.Decommissions),
		"priorEnrollments": listOf(opts.PriorEnrollments),
		"publicKeys":       holderKeys(opts.PublicKeys),
	})
}

// CensusDeviceDIDs are the devices a set of enrollments names, in order.
func CensusDeviceDIDs(enrollments []map[string]any) ([]string, error) {
	var dids []string
	err := pacingAsk("census.censusDeviceDids", map[string]any{"enrollments": listOf(enrollments)}, "deviceDids", &dids)
	return dids, err
}

// MagnitudeCommitment is a sealed amount (a Pedersen commitment) and the secret
// that opens it.
type MagnitudeCommitment struct {
	Commitment string `json:"commitment"`
	Blinding   string `json:"blinding"`
}

// CommitMagnitude seals magnitude units, below 2^53. With an empty blinding a
// fresh one is drawn. Keep the blinding secret: it opens the commitment.
func CommitMagnitude(magnitude uint64, blinding string) (MagnitudeCommitment, error) {
	request := map[string]any{"fn": "pacing.commit.commit", "magnitude": magnitude}
	optional(request, "blinding", blinding)
	var sealed MagnitudeCommitment
	err := limitsCall(request, &sealed)
	return sealed, err
}

// AggregateCommitments is one commitment to the sum of the sealed amounts.
func AggregateCommitments(commitments []string) (string, error) {
	return pacingText("commit.aggregate", map[string]any{"commitments": listOf(commitments)}, "commitment")
}

// AggregateBlindings is the blinding that opens AggregateCommitments of the
// same records.
func AggregateBlindings(blindings []string) (string, error) {
	return pacingText("commit.aggregateBlindings", map[string]any{"blindings": listOf(blindings)}, "blinding")
}

// VerifyOpening says whether magnitude and blinding open commitment.
// recordCount is how many records were added up to make it, 1 for a single
// record.
func VerifyOpening(commitment string, magnitude uint64, blinding string, recordCount uint64) (bool, error) {
	var valid bool
	err := pacingAsk("commit.verifyOpening", map[string]any{
		"commitment": commitment, "magnitude": magnitude, "blinding": blinding,
		"recordCount": recordCount,
	}, "valid", &valid)
	return valid, err
}
