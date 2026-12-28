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

// network.fetchBudget reaches the guard, in seconds, and is 20 when left out.
func TestGuardPolicyCarriesTheFetchBudget(t *testing.T) {
	for network, want := range map[string]int64{
		``:                                  20,
		`"network": {"fetchBudget": "5s"},`: 5,
		`"network": {"fetchBudget": "5m"},`: 300,
		`"network": {"fetchHosts": ["a.example"]},`: 20,
	} {
		p, err := Parse([]byte(`{"version": 1, "target": "files", `+network+`
			"trust": {"issuers": ["did:web:trusted.example"]},
			"rules": [{"did": "*", "allow": [{"action": "*", "target": "*", "resource": "**"}]}]}`), "x", noEnv)
		if err != nil {
			t.Fatal(err)
		}
		if p.Network.FetchBudget != want || p.GuardPolicy().FetchBudget != want {
			t.Errorf("%s: the policy has %d and the guard %d, want %d", network, p.Network.FetchBudget, p.GuardPolicy().FetchBudget, want)
		}
	}
	// Out of range is still refused when the file is read.
	if _, err := Parse([]byte(`{"version": 1, "target": "files", "network": {"fetchBudget": "10m"},
		"trust": {"issuers": ["did:web:trusted.example"]},
		"rules": [{"did": "*", "allow": [{"action": "*", "target": "*", "resource": "**"}]}]}`), "x", noEnv); err == nil {
		t.Error("a fetch budget of ten minutes was read")
	}
}
