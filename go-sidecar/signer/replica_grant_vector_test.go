// Go side of the shared replica-grant vector
// (test-vectors/delegation-chain/replica.json): a chain that goes on past a
// replica grant is replica_chain_too_long, and a replica grant never signs
// another grant.

package signer

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type replicaVector struct {
	ReplicaOf    string `json:"replica_of"`
	BindingCases []struct {
		Name           string           `json:"name"`
		Chain          []map[string]any `json:"chain"`
		ExpectedReason *string          `json:"expected_reason"`
	} `json:"chain_binding_cases"`
	CheckCases []struct {
		Name            string           `json:"name"`
		Grants          []map[string]any `json:"grants"`
		Intent          map[string]any   `json:"intent"`
		ExpectedError   bool             `json:"expected_error"`
		ExpectedMessage *string          `json:"expected_message"`
	} `json:"check_cases"`
}

func TestReplicaGrantVector(t *testing.T) {
	wd, _ := os.Getwd()
	raw, err := os.ReadFile(filepath.Join(wd, "..", "..", "test-vectors", "delegation-chain", "replica.json"))
	if err != nil {
		t.Fatalf("read vector: %v", err)
	}
	var v replicaVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parse vector: %v", err)
	}
	if v.ReplicaOf != ReplicaOf || len(v.BindingCases) != 4 || len(v.CheckCases) != 4 {
		t.Fatalf("vector shape: %q %d %d", v.ReplicaOf, len(v.BindingCases), len(v.CheckCases))
	}
	for _, c := range v.BindingCases {
		want := ""
		if c.ExpectedReason != nil {
			want = *c.ExpectedReason
		}
		if got := chainBindingProblem(c.Chain); got != want {
			t.Fatalf("%s: got %q, want %q", c.Name, got, want)
		}
	}
	for _, c := range v.CheckCases {
		_, err := checkGrantChain(c.Grants, c.Intent)
		if (err != nil) != c.ExpectedError {
			t.Fatalf("%s: got %v, want error %v", c.Name, err, c.ExpectedError)
		}
		if err != nil && (c.ExpectedMessage == nil || err.Error() != *c.ExpectedMessage) {
			t.Fatalf("%s: message %q", c.Name, err.Error())
		}
	}
	if !IsReplicaGrant(v.CheckCases[0].Grants[0]) {
		t.Fatal("IsReplicaGrant")
	}
}
