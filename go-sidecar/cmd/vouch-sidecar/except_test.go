package main

import (
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/policy"
)

// The sidecar holds the fences of every DID in the grant it signs under, as
// the guard that checks the credential will.

const exceptPolicyText = `{"version": 1, "rules": [
	{"did": "` + rootDID + `", "allow": [{"id": "root-fence", "action": "read", "target": "reports",
		"resource": "https://api.example.com/**", "except": ["https://api.example.com/reports/private/**"]}]},
	{"did": "` + testDID + `", "allow": [{"action": "read", "target": "reports", "resource": "**"}]}]}`

func exceptPolicy(t *testing.T) *policy.Policy {
	t.Helper()
	p, err := policy.Parse([]byte(exceptPolicyText), "p.json", func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestTheGrantChainNamesWhoGrantedToWhom(t *testing.T) {
	p := newGrantParties(t)
	g1 := readGrant(t, p.root, midDID, nil)
	g2 := readGrant(t, p.mid, testDID, []map[string]any{g1})
	if got := grantChainDIDs(g1); !reflect.DeepEqual(got, []string{rootDID, midDID}) {
		t.Errorf("one grant: %v", got)
	}
	if got := grantChainDIDs([]any{g1, g2}); !reflect.DeepEqual(got, []string{rootDID, midDID, midDID, testDID}) {
		t.Errorf("a chain: %v", got)
	}
	if got := grantChainDIDs(nil); got != nil {
		t.Errorf("no grant: %v", got)
	}
}

func TestTheSidecarHoldsTheFencesOfTheGrantItSignsUnder(t *testing.T) {
	p := exceptPolicy(t)
	fenced := grantRS + "/private/1"
	if got := policyRefusal(p, testDID, "read", "reports", fenced, false); got != "" {
		t.Fatalf("without the grant only its own rules count: %s", got)
	}
	if got := policyRefusal(p, testDID, "read", "reports", fenced, true, rootDID, testDID); !strings.Contains(got, "(resource outside scope)") {
		t.Fatalf("under the root's grant: %q", got)
	}
	if got := policyRefusal(p, testDID, "read", "reports", grantRS+"/public/1", true, rootDID, testDID); got != "" {
		t.Fatalf("beside the fence: %s", got)
	}
	// A grant it hands on covers everything under its resource.
	if got := handOnRefusal(p, testDID, "read", "reports", grantRS, true, rootDID, testDID); got == "" {
		t.Fatal("a grant reached into the root's fence")
	}
	if got := handOnRefusal(p, testDID, "read", "reports", grantRS+"/public", true, rootDID, testDID); got != "" {
		t.Fatalf("a grant beside the fence: %s", got)
	}
}

func TestTheSidecarRefusesToSignIntoAFenceUnderAGrant(t *testing.T) {
	parties := newGrantParties(t)
	grant := readGrant(t, parties.root, testDID, nil)
	h := localHandler(t, parties.agent, serverConfig{policy: exceptPolicy(t)})
	sign := func(resource string) int {
		raw, _ := json.Marshal(map[string]any{"intent": intentFor("read", resource), "parentCredential": grant})
		return do(t, h, http.MethodPost, "/sign", string(raw)).Code
	}
	if code := sign(grantRS + "/private/1"); code != http.StatusForbidden {
		t.Fatalf("into the fence: %d", code)
	}
	if code := sign(grantRS + "/public/1"); code != http.StatusOK {
		t.Fatalf("beside the fence: %d", code)
	}
}

// signing.allowAnyAction skips the rules, and still signs nothing an except
// leaves out.
func TestASidecarOfAnyActionStillHoldsEveryExcept(t *testing.T) {
	text := strings.Replace(exceptPolicyText, `{"version": 1,`, `{"version": 1, "signing": {"allowAnyAction": true},`, 1)
	p, err := policy.Parse([]byte(text), "p.json", func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	fenced, beside := grantRS+"/private/1", grantRS+"/public/1"
	if got := policyRefusal(p, testDID, "read", "reports", fenced, false); got != "" {
		t.Errorf("without the grant only its own block and the * block hold: %s", got)
	}
	if got := policyRefusal(p, testDID, "read", "reports", fenced, true, rootDID, testDID); !strings.Contains(got, "(resource outside scope)") {
		t.Errorf("under the root's grant: %q", got)
	}
	if got := policyRefusal(p, rootDID, "read", "reports", fenced, false); !strings.Contains(got, "(resource outside scope)") {
		t.Errorf("into its own fence: %q", got)
	}
	if got := policyRefusal(p, testDID, "read", "reports", beside, true, rootDID, testDID); got != "" {
		t.Errorf("beside the fence: %s", got)
	}
	if got := policyRefusal(p, rootDID, "write", "elsewhere", "anything", false); got != "" {
		t.Errorf("another action: %s", got)
	}
	if got := handOnRefusal(p, testDID, "read", "reports", grantRS, true, rootDID, testDID); got == "" {
		t.Error("a grant reached into the root's fence")
	}
	if got := handOnRefusal(p, testDID, "read", "reports", beside, true, rootDID, testDID); got != "" {
		t.Errorf("a grant beside the fence: %s", got)
	}
}

// When an except refuses, no rule added can open it, so the sidecar offers its
// owner no command, and says which entry holds and what to do.
func TestARefusalByAnExceptOffersNoCommand(t *testing.T) {
	p := exceptPolicy(t)
	for _, anyAction := range []bool{false, true} {
		p.Signing.AllowAnyAction = anyAction
		got := policyRefusal(p, rootDID, "read", "reports", grantRS+"/private/1", false)
		if strings.Contains(got, "vouch policy init") || !strings.Contains(got, "An except in rule root-fence leaves this resource out") {
			t.Errorf("any action %v, covered: %q", anyAction, got)
		}
		got = policyRefusal(p, rootDID, "read", "reports", grantRS+"/a&b", false)
		if strings.Contains(got, "vouch policy init") || !strings.Contains(got, "needs a resource of its own") ||
			!strings.Contains(got, `(it holds "&", which ends a command in a shell)`) {
			t.Errorf("any action %v, not plain: %q", anyAction, got)
		}
		got = handOnRefusal(p, testDID, "read", "reports", grantRS, true, rootDID, testDID)
		if strings.Contains(got, "vouch policy init") || !strings.Contains(got, "root-fence") {
			t.Errorf("any action %v, a grant: %q", anyAction, got)
		}
	}
}
