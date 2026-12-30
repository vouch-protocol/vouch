package signer

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
)

// test-vectors/replica-identity: the parent signs a replica grant through the
// identity rules, the replica acts inside it, and asking for more, handing it
// on or signing as someone else is refused with the reference's words.
func TestReplicaIdentityVector(t *testing.T) {
	var v struct {
		ReplicaOf string `json:"replicaOf"`
		Parent    struct {
			DID       string `json:"did"`
			PublicKey string `json:"ed25519PublicKey"`
		} `json:"parent"`
		Issue []struct {
			Name    string         `json:"name"`
			Request map[string]any `json:"request"`
			Expect  map[string]any `json:"expect"`
		} `json:"issue"`
		Act []struct {
			Name    string         `json:"name"`
			Request map[string]any `json:"request"`
			Expect  map[string]any `json:"expect"`
		} `json:"act"`
	}
	if err := json.Unmarshal(readVector(t, "replica-identity", "vector.json"), &v); err != nil {
		t.Fatal(err)
	}
	if v.ReplicaOf != ReplicaOf {
		t.Fatalf("replicaOf is %q", v.ReplicaOf)
	}
	cases := append(v.Issue, v.Act...)
	if len(v.Issue) != 3 || len(v.Act) != 5 {
		t.Fatalf("%d issue and %d act cases", len(v.Issue), len(v.Act))
	}
	for _, c := range cases {
		answer, err := core.IdentityRules(c.Request)
		if text, refused := c.Expect["error"].(string); refused {
			if err == nil || coreError(err).Error() != text {
				t.Errorf("%s: want %q, got %v", c.Name, text, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.Name, err)
			continue
		}
		var got struct {
			Credential map[string]any `json:"credential"`
		}
		if err := json.Unmarshal(answer, &got); err != nil {
			t.Fatal(err)
		}
		keys := c.Request["keys"].(map[string]any)
		public, _ := base64.StdEncoding.DecodeString(keys["ed25519PublicKey"].(string))
		parentKey, _ := base64.StdEncoding.DecodeString(v.Parent.PublicKey)
		outcome, err := VerifyWithOutcome(got.Credential, WithPublicKey(public), WithNow("2026-05-01T12:00:01Z"),
			WithTrustedRootKeys(map[string]ed25519.PublicKey{v.Parent.DID: parentKey}))
		if err != nil || !outcome.Valid {
			t.Errorf("%s: does not verify: %v %+v", c.Name, err, outcome)
		}
		if !strings.HasPrefix(got.Credential["id"].(string), "urn:uuid:") {
			t.Errorf("%s: id %v", c.Name, got.Credential["id"])
		}
		got.Credential["id"] = nil
		got.Credential["proof"].(map[string]any)["proofValue"] = nil
		a, _ := json.Marshal(got.Credential)
		b, _ := json.Marshal(c.Expect["credential"])
		if string(a) != string(b) {
			t.Errorf("%s:\n got %s\nwant %s", c.Name, a, b)
		}
	}
}

func TestIssueReplicaActsInsideItsGrantAndNoFurther(t *testing.T) {
	t.Setenv("VOUCH_GRANT", "unset")
	os.Unsetenv("VOUCH_GRANT")
	parent, err := NewAgentIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	copyOf, chain, err := parent.IssueReplica("read", "crm", "customers", ReplicaOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// With no chain held, the chain is the replica grant alone.
	if len(chain) != 1 {
		t.Fatalf("chain of %d", len(chain))
	}
	grant := chain[0]
	if copyOf.DID() == parent.DID() {
		t.Fatal("the replica has the parent's DID")
	}
	subject := grant["credentialSubject"].(map[string]any)
	intent := subject["intent"].(map[string]any)
	if intent[ReplicaOf] != parent.DID() || intent["delegatee"] != copyOf.DID() {
		t.Fatalf("intent %v", intent)
	}
	if grant["validUntil"] == grant["validFrom"] {
		t.Fatal("no lifetime")
	}

	action, err := copyOf.Sign(SignOptions{Action: "read", Target: "crm", Resource: "customers/7", ParentCredential: grant})
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]ed25519.PublicKey{parent.DID(): parent.PublicKey()}
	outcome, err := VerifyWithOutcome(action, WithPublicKey(copyOf.PublicKey()), WithTrustedRootKeys(keys))
	if err != nil || !outcome.Valid {
		t.Fatalf("the replica's action: %v %+v", err, outcome)
	}

	// Wider than the grant.
	if _, err := copyOf.Sign(SignOptions{Action: "read", Target: "crm", Resource: "salaries/7", ParentCredential: grant}); err == nil {
		t.Error("a wider resource was signed")
	}
	if _, err := copyOf.Sign(SignOptions{Action: "delete", Target: "crm", Resource: "customers/7", ParentCredential: grant}); err == nil {
		t.Error("another action was signed")
	}
	// A replica cannot hand its grant on.
	other, _ := NewAgentIdentity("")
	_, err = copyOf.Delegate(DelegateOptions{To: other.DID(), Action: "read", Target: "crm", Resource: "customers",
		ParentChain: []map[string]any{grant}})
	if err == nil || !strings.Contains(err.Error(), "replica_chain_too_long") {
		t.Errorf("a replica handed its grant on: %v", err)
	}
	// Someone else cannot sign under it.
	if _, err := other.Sign(SignOptions{Action: "read", Target: "crm", Resource: "customers/7", ParentCredential: grant}); err == nil {
		t.Error("another identity signed under the replica grant")
	}
	// A changed grant, or the wrong key, does not verify.
	changed := cloneMap(t, grant)
	changed["credentialSubject"].(map[string]any)["intent"].(map[string]any)["resource"] = "salaries"
	if out, _ := VerifyWithOutcome(changed, WithPublicKey(parent.PublicKey())); out.Valid {
		t.Error("a changed grant verified")
	}
	if out, _ := VerifyWithOutcome(grant, WithPublicKey(copyOf.PublicKey())); out.Valid {
		t.Error("the grant verified under the replica's key")
	}
}

func TestIssueReplicaRefusesTheParentsOwnDID(t *testing.T) {
	parent, _ := NewAgentIdentity("")
	if _, _, err := parent.IssueReplica("read", "crm", "customers", ReplicaOptions{Replica: parent}); err == nil ||
		err.Error() != "a replica needs a DID of its own" {
		t.Fatalf("got %v", err)
	}
}

func TestIssueReplicaKeepsStatusAndLifetime(t *testing.T) {
	parent, _ := NewAgentIdentity("")
	status := map[string]any{
		"id": "https://s.example.com/l#1", "type": "BitstringStatusListEntry", "statusPurpose": "revocation",
		"statusListIndex": "1", "statusListCredential": "https://s.example.com/l",
	}
	_, chain, err := parent.IssueReplica("read", "crm", "customers", ReplicaOptions{ValidSeconds: 600, CredentialStatus: status})
	if err != nil {
		t.Fatal(err)
	}
	grant := chain[len(chain)-1]
	if grant["credentialStatus"].(map[string]any)["statusListIndex"] != "1" {
		t.Fatalf("status %v", grant["credentialStatus"])
	}
}

func cloneMap(t *testing.T, m map[string]any) map[string]any {
	t.Helper()
	b, _ := json.Marshal(m)
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}
