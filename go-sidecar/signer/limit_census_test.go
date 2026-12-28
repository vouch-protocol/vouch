package signer

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

type censusCase struct {
	Name             string           `json:"name"`
	Operator         string           `json:"operator"`
	Prior            *Census          `json:"prior"`
	Period           string           `json:"period"`
	Enrollments      []map[string]any `json:"enrollments"`
	Decommissions    []map[string]any `json:"decommissions"`
	PriorEnrollments []map[string]any `json:"priorEnrollments"`
	Census           *Census          `json:"census"`
	Reasons          []string         `json:"reasons"`
	DeviceDIDs       []string         `json:"deviceDids"`
}

type pacingVector struct {
	Census struct {
		PublicKeys   map[string]any `json:"publicKeys"`
		Build, Chain []censusCase
		Enrollment   struct {
			DeviceDID, DeviceID string
			HardwareAttestation map[string]any `json:"hardwareAttestation"`
			Subject             map[string]any `json:"subject"`
		} `json:"enrollment"`
		Decommission struct {
			DeviceDID, Period, Reason, CensusCommitment string
			Subject                                     map[string]any `json:"subject"`
		} `json:"decommission"`
	} `json:"census"`
	Commit struct {
		Commit []struct {
			Magnitude            uint64
			Blinding, Commitment string
		}
		Refused []struct {
			Name      string
			Magnitude uint64
			Blinding  string
		}
		Aggregate struct {
			Commitments, Blindings []string
			Commitment, Blinding   string
		}
		Openings []struct {
			Name                   string
			Commitment, Blinding   string
			Magnitude, RecordCount uint64
			Valid                  bool
		}
	} `json:"commit"`
}

func readPacingVector(t *testing.T) pacingVector {
	t.Helper()
	text, err := os.ReadFile("../../test-vectors/pacing/vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector pacingVector
	if err := json.Unmarshal(text, &vector); err != nil {
		t.Fatal(err)
	}
	return vector
}

func sameCensus(t *testing.T, one censusCase, census *Census, reasons []string, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", one.Name, err)
	}
	if !reflect.DeepEqual(census, one.Census) || !reflect.DeepEqual(reasons, one.Reasons) {
		t.Fatalf("%s: %+v %v, want %+v %v", one.Name, census, reasons, one.Census, one.Reasons)
	}
}

func TestCensusVectors(t *testing.T) {
	v := readPacingVector(t).Census
	for _, one := range v.Build {
		census, reasons, err := BuildCensus(one.Operator, one.Enrollments, v.PublicKeys)
		sameCensus(t, one, census, reasons, err)
	}
	for _, one := range v.Chain {
		census, reasons, err := ChainCensus(*one.Prior, ChainCensusOptions{
			Period: one.Period, Enrollments: one.Enrollments, Decommissions: one.Decommissions,
			PriorEnrollments: one.PriorEnrollments, PublicKeys: v.PublicKeys,
		})
		sameCensus(t, one, census, reasons, err)
		dids, err := CensusDeviceDIDs(one.Enrollments)
		if err != nil || !reflect.DeepEqual(listOf(dids), one.DeviceDIDs) {
			t.Fatalf("%s: devices %v %v", one.Name, dids, err)
		}
	}
}

func TestCensusSignedRecords(t *testing.T) {
	v := readPacingVector(t).Census
	operator := limitSigner(t)
	keys := map[string]any{operator.DID(): operator.PublicKeyEd25519()}

	record, err := EnrollCensusDevice(operator, EnrollCensusDeviceOptions{
		DeviceDID: v.Enrollment.DeviceDID, DeviceID: v.Enrollment.DeviceID,
		HardwareAttestation: v.Enrollment.HardwareAttestation,
	})
	if err != nil {
		t.Fatal(err)
	}
	v.Enrollment.Subject["operator"] = operator.DID()
	if !reflect.DeepEqual(record["credentialSubject"], v.Enrollment.Subject) {
		t.Fatalf("enrollment subject %v", record["credentialSubject"])
	}
	census, reasons, err := BuildCensus(operator.DID(), []map[string]any{record}, keys)
	if err != nil || census == nil || !census.Contains(v.Enrollment.DeviceDID) {
		t.Fatal(census, reasons, err)
	}
	gone, err := DecommissionCensusDevice(operator, DecommissionCensusDeviceOptions{
		DeviceDID: v.Decommission.DeviceDID, Period: v.Decommission.Period,
		Reason: v.Decommission.Reason, CensusCommitment: census.CommitmentDigest,
	})
	if err != nil {
		t.Fatal(err)
	}
	next, reasons, err := ChainCensus(*census, ChainCensusOptions{
		Period: v.Decommission.Period, Decommissions: []map[string]any{gone},
		PriorEnrollments: []map[string]any{record}, PublicKeys: keys,
	})
	if err != nil || next == nil || next.Cardinality != 0 {
		t.Fatal(next, reasons, err)
	}
}

func TestSealedAmountVectors(t *testing.T) {
	v := readPacingVector(t).Commit
	for _, one := range v.Commit {
		sealed, err := CommitMagnitude(one.Magnitude, one.Blinding)
		if err != nil || sealed.Commitment != one.Commitment || sealed.Blinding != one.Blinding {
			t.Fatal(one.Magnitude, sealed, err)
		}
	}
	for _, one := range v.Refused {
		if _, err := CommitMagnitude(one.Magnitude, one.Blinding); err == nil {
			t.Fatal("accepted", one.Name)
		}
	}
	sum, err := AggregateCommitments(v.Aggregate.Commitments)
	if err != nil || sum != v.Aggregate.Commitment {
		t.Fatal(sum, err)
	}
	blinding, err := AggregateBlindings(v.Aggregate.Blindings)
	if err != nil || blinding != v.Aggregate.Blinding {
		t.Fatal(blinding, err)
	}
	for _, one := range v.Openings {
		valid, err := VerifyOpening(one.Commitment, one.Magnitude, one.Blinding, one.RecordCount)
		if err != nil || valid != one.Valid {
			t.Fatal(one.Name, valid, err)
		}
	}
	fresh, err := CommitMagnitude(7, "")
	if err != nil {
		t.Fatal(err)
	}
	if valid, err := VerifyOpening(fresh.Commitment, 7, fresh.Blinding, 1); err != nil || !valid {
		t.Fatal(valid, err)
	}
}
