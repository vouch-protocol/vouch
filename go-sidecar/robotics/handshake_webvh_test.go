package robotics

import (
	"strings"
	"testing"
)

// A did:webvh peer is trusted by the domain its DID names, parsed strictly; a
// did:webvh DID never takes the did:web path, and one that does not parse has
// no domain.
func TestTrustPolicyDIDWebVHDomain(t *testing.T) {
	scid := strings.Repeat("Q", 46)
	policy := NewTrustPolicy([]string{"robot-a.example.com"}, false)
	cases := []struct {
		did  string
		want bool
	}{
		{"did:webvh:" + scid + ":robot-a.example.com", true},
		{"did:webvh:" + scid + ":ROBOT-A.example.com", true},
		{"did:webvh:" + scid + ":robot-a.example.com%3A8443:dids:r1", true},
		{"did:webvh:" + scid + ":robot-b.example.com", false},
		{"did:webvh:short:robot-a.example.com", false},
		{"did:webvh:" + scid + ":robot-a.example.com#key-1", false},
		{"did:web:robot-a.example.com", true},
	}
	for _, c := range cases {
		if got := policy.IsTrusted(c.did); got != c.want {
			t.Errorf("IsTrusted(%q) = %v, want %v", c.did, got, c.want)
		}
	}
}
