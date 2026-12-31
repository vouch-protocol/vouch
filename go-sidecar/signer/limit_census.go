package signer

import (
	"slices"

	"github.com/cloudflare/circl/sign"
)

// The operator's device census (new in sidecar 1.0.0), as
// vouch.profiles.pacing.census does it in Python. The rules, and every
// reason, are the Rust core's.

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
	// PostQuantum: Bool(true) adds the signer's ML-DSA proof beside the Ed25519
	// one. nil means false. New in 1.1.0.
	PostQuantum *bool
}

// EnrollCensusDevice is the operator's signed record that a device joins its
// census.
func EnrollCensusDevice(operator *Signer, opts EnrollCensusDeviceOptions) (map[string]any, error) {
	request := map[string]any{
		"deviceDid": opts.DeviceDID, "deviceId": opts.DeviceID,
		"hardwareAttestation": opts.HardwareAttestation,
	}
	optional(request, "deviceClass", opts.DeviceClass)
	return pacingSigned(operator, "census.enrollDevice", "operator",
		request, PacingSigning{PostQuantum: opts.PostQuantum})
}

// DecommissionCensusDeviceOptions are the members of a decommission.
type DecommissionCensusDeviceOptions struct {
	DeviceDID string
	Period    string
	Reason    string
	// CensusCommitment is the digest of the census it takes the device from,
	// or empty.
	CensusCommitment string
	// PostQuantum: Bool(true) adds the signer's ML-DSA proof beside the Ed25519
	// one. nil means false. New in 1.1.0.
	PostQuantum *bool
}

// DecommissionCensusDevice is the operator's signed record of why a device
// does no work in a period.
func DecommissionCensusDevice(operator *Signer, opts DecommissionCensusDeviceOptions) (map[string]any, error) {
	request := map[string]any{
		"deviceDid": opts.DeviceDID, "period": opts.Period, "reason": opts.Reason,
	}
	optional(request, "censusCommitment", opts.CensusCommitment)
	return pacingSigned(operator, "census.decommissionDevice", "operator",
		request, PacingSigning{PostQuantum: opts.PostQuantum})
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
	return BuildCensusWith(operator, enrollments, publicKeys, PacingProofs{})
}

// BuildCensusWith is BuildCensus, with the proofs read as how says. New in 1.1.0.
func BuildCensusWith(operator string, enrollments []map[string]any, publicKeys map[string]any, how PacingProofs) (*Census, []string, error) {
	return censusAnswer("census.buildCensus", how.members(map[string]any{
		"operator": operator, "enrollments": listOf(enrollments), "publicKeys": holderKeys(publicKeys),
	}))
}

// ChainCensusOptions are the signed changes since the last census.
type ChainCensusOptions struct {
	Period        string
	Enrollments   []map[string]any
	Decommissions []map[string]any
	// PriorEnrollments are the records behind the last census.
	PriorEnrollments []map[string]any
	PublicKeys       map[string]any
	// MLDSAKeys are the ML-DSA public keys you know, by DID. A record from one
	// of these DIDs always needs both proofs. New in 1.1.0.
	MLDSAKeys map[string]sign.PublicKey
	// RequirePostQuantum: Bool(true) needs both proofs on every record. Bool(false)
	// lets the Ed25519 proof decide for a signer whose ML-DSA key is not known. nil
	// does too for a record with one proof, and logs it, and refuses a record with
	// two proofs whose second one cannot be checked. New in 1.1.0.
	RequirePostQuantum *bool
}

// ChainCensus is the next period's census, from the last one and the signed
// changes.
func ChainCensus(prior Census, opts ChainCensusOptions) (*Census, []string, error) {
	prior.DeviceDIDs = listOf(prior.DeviceDIDs)
	return censusAnswer("census.chainCensus", PacingProofs{MLDSAKeys: opts.MLDSAKeys, RequirePostQuantum: opts.RequirePostQuantum}.members(map[string]any{
		"prior": prior, "period": opts.Period,
		"enrollments":      listOf(opts.Enrollments),
		"decommissions":    listOf(opts.Decommissions),
		"priorEnrollments": listOf(opts.PriorEnrollments),
		"publicKeys":       holderKeys(opts.PublicKeys),
	}))
}

// CensusDeviceDIDs are the devices a set of enrollments names, in order.
func CensusDeviceDIDs(enrollments []map[string]any) ([]string, error) {
	var dids []string
	err := pacingAsk("census.censusDeviceDids", map[string]any{"enrollments": listOf(enrollments)}, "deviceDids", &dids)
	return dids, err
}
