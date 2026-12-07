package policy

import (
	"reflect"
	"testing"
)

// network.fetchHosts reaches the guard, lower case.
func TestGuardPolicyCarriesFetchHosts(t *testing.T) {
	p, err := Parse([]byte(`{"version": 1, "target": "files",
		"trust": {"issuers": ["did:web:trusted.example"]},
		"network": {"fetchHosts": ["Trusted.Example", "status.example:8443"]},
		"rules": [{"did": "*", "allow": [{"action": "*", "target": "*", "resource": "**"}]}]}`), "x", noEnv)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"trusted.example", "status.example:8443"}
	if got := p.GuardPolicy().FetchHosts; !reflect.DeepEqual(got, want) {
		t.Fatalf("FetchHosts = %v, want %v", got, want)
	}
	// The guard's copy is its own.
	gp := p.GuardPolicy()
	gp.FetchHosts[0] = "evil.example"
	if p.Network.FetchHosts[0] != "trusted.example" {
		t.Fatal("the guard policy shares the policy's host list")
	}
}
