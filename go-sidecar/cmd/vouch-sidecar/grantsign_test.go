package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/policy"
)

const grantIntent = `{"intent":{"action":"read.file","target":"report","resource":"https://api.example.com/reports/1","delegatee":"did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"}}`

func grantPolicy(t *testing.T, allow string) *policy.Policy {
	t.Helper()
	signing := ""
	if allow != "" {
		signing = `, "signing": {"allowGrants": ` + allow + `}`
	}
	p, err := policy.Parse([]byte(`{"version": 1, "rules": [{"did": "`+testDID+`", "allow": [{"action": "*", "target": "*", "resource": "**"}]}]`+signing+`}`),
		"p.json", func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// An intent that names a delegatee is a grant: both signing paths refuse it
// unless the policy sets signing.allowGrants, with or without a policy file.
func TestSignRefusesAGrantUnlessThePolicyAllowsGrants(t *testing.T) {
	cases := map[string]serverConfig{
		"no policy":         {},
		"policy, no switch": {policy: grantPolicy(t, "")},
		"allowGrants false": {policy: grantPolicy(t, "false")},
	}
	for name, cfg := range cases {
		cfg.defaultValidSeconds, cfg.maxValidSeconds = 300, 3600
		h := localHandler(t, newTestSigner(t), cfg)
		for _, path := range []string{"/sign", "/sign/hybrid"} {
			rec := do(t, h, http.MethodPost, path, grantIntent)
			if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "signing.allowGrants") {
				t.Fatalf("%s %s: status %d: %s", name, path, rec.Code, rec.Body.String())
			}
			if rec := do(t, h, http.MethodPost, path, goodIntent); rec.Code != http.StatusOK {
				t.Fatalf("%s %s: a plain intent: status %d: %s", name, path, rec.Code, rec.Body.String())
			}
		}
	}
	// A delegatee of any value (null, a number) still makes it a grant.
	h := localHandler(t, newTestSigner(t), serverConfig{policy: grantPolicy(t, "")})
	for _, body := range []string{
		`{"intent":{"action":"a","target":"t","resource":"r","delegatee":null}}`,
		`{"intent":{"action":"a","target":"t","resource":"r","delegatee":7}}`,
	} {
		if rec := do(t, h, http.MethodPost, "/sign", body); rec.Code != http.StatusForbidden {
			t.Fatalf("%s: status %d: %s", body, rec.Code, rec.Body.String())
		}
	}
}

// With signing.allowGrants the grant is signed, and the consent question
// names who gets the authority and for how long.
func TestAnAllowedGrantAsksGrantAuthorityTo(t *testing.T) {
	for _, path := range []string{"/sign", "/sign/hybrid"} {
		ask := &fakeAsker{answer: true}
		h := localHandler(t, newTestSigner(t), serverConfig{
			policy:              grantPolicy(t, "true"),
			consent:             &consentPolicy{mode: consentAlways, ask: ask},
			defaultValidSeconds: 300,
			maxValidSeconds:     3600,
		})
		rec := do(t, h, http.MethodPost, path, grantIntent)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status %d: %s", path, rec.Code, rec.Body.String())
		}
		if len(ask.asked) != 1 {
			t.Fatalf("%s: asked %d questions", path, len(ask.asked))
		}
		q := ask.asked[0]
		if !strings.Contains(q, "Grant authority to: did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK") ||
			!strings.Contains(q, "Valid for: 5m0s") || strings.Contains(q, "Sign this action") {
			t.Fatalf("%s: question %q", path, q)
		}
		// A plain intent still gets the plain question.
		if rec := do(t, h, http.MethodPost, path, goodIntent); rec.Code != http.StatusOK ||
			!strings.Contains(ask.asked[1], "Sign this action") {
			t.Fatalf("%s: plain intent: %d %v", path, rec.Code, ask.asked)
		}
		// Refused at the prompt is refused.
		ask.answer = false
		if rec := do(t, h, http.MethodPost, path, grantIntent); rec.Code != http.StatusForbidden {
			t.Fatalf("%s: declined grant: status %d", path, rec.Code)
		}
	}
}

// A grant covers everything under its resource, so a rule for the resource
// alone, or for one level under it, does not let the sidecar hand it on.
func TestAGrantNeedsARuleForEverythingUnderIt(t *testing.T) {
	for resource, want := range map[string]int{
		"reports/**": http.StatusOK, "**": http.StatusOK, "reports/q3/**": http.StatusOK,
		"reports/q3": http.StatusForbidden, "reports/*": http.StatusForbidden,
	} {
		p, err := policy.Parse([]byte(`{"version": 1, "target": "files", "rules": [{"did": "`+testDID+`", "allow": [{"action": "read", "resource": "`+resource+`"}]}], "signing": {"allowGrants": true}}`),
			"p.json", func(string) string { return "" })
		if err != nil {
			t.Fatal(err)
		}
		h := localHandler(t, newTestSigner(t), serverConfig{policy: p, defaultValidSeconds: 300, maxValidSeconds: 3600})
		plain := `"action":"read","target":"files","resource":"reports/q3"`
		grant := plain + `,"delegatee":"did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"`
		if rec := do(t, h, http.MethodPost, "/sign", `{"intent":{`+plain+`}}`); rec.Code != http.StatusOK {
			t.Errorf("%s: a plain intent: %d %s", resource, rec.Code, rec.Body.String())
		}
		rec := do(t, h, http.MethodPost, "/sign", `{"intent":{`+grant+`}}`)
		if rec.Code != want || (want != http.StatusOK && !strings.Contains(rec.Body.String(), theCommand(t, "read", "files", "reports/q3"))) {
			t.Errorf("%s: a grant: %d %s", resource, rec.Code, rec.Body.String())
		}
	}
}

// With credential.maxGrantLifetime the sidecar makes no grant that lasts
// longer, and a plain call credential is not held to it.
func TestSignRefusesAGrantLongerThanMaxGrantLifetime(t *testing.T) {
	p, err := policy.Parse([]byte(`{"version": 1, "rules": [{"did": "`+testDID+`", "allow": [{"action": "*", "target": "*", "resource": "**"}]}], "signing": {"allowGrants": true, "maxValidity": "2h"}, "credential": {"maxGrantLifetime": "10m"}}`),
		"p.json", func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	h := localHandler(t, newTestSigner(t), serverConfig{policy: p, defaultValidSeconds: 300, maxValidSeconds: 7200})
	long := strings.Replace(grantIntent, `{"intent":`, `{"validSeconds":3600,"intent":`, 1)
	for _, path := range []string{"/sign", "/sign/hybrid"} {
		rec := do(t, h, http.MethodPost, path, long)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "credential.maxGrantLifetime") {
			t.Fatalf("%s: a long grant: status %d: %s", path, rec.Code, rec.Body.String())
		}
		if rec := do(t, h, http.MethodPost, path, grantIntent); rec.Code != http.StatusOK {
			t.Fatalf("%s: a 5 minute grant: status %d: %s", path, rec.Code, rec.Body.String())
		}
		plain := strings.Replace(goodIntent, `{"intent":`, `{"validSeconds":3600,"intent":`, 1)
		if rec := do(t, h, http.MethodPost, path, plain); rec.Code != http.StatusOK {
			t.Fatalf("%s: a plain intent: status %d: %s", path, rec.Code, rec.Body.String())
		}
	}
}

// With no lifetime asked for, a grant ends at credential.maxGrantLifetime
// when that is shorter than the default.
func TestSignCutsADefaultGrantToMaxGrantLifetime(t *testing.T) {
	p, err := policy.Parse([]byte(`{"version": 1, "rules": [{"did": "`+testDID+`", "allow": [{"action": "*", "target": "*", "resource": "**"}]}], "signing": {"allowGrants": true}, "credential": {"maxGrantLifetime": "1m"}}`),
		"p.json", func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	h := localHandler(t, newTestSigner(t), serverConfig{policy: p, defaultValidSeconds: 300, maxValidSeconds: 3600})
	rec := do(t, h, http.MethodPost, "/sign", grantIntent)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var got map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	cred, _ := got["credential"].(map[string]any)
	if cred == nil {
		cred = got
	}
	from, _ := time.Parse(time.RFC3339Nano, cred["validFrom"].(string))
	until, _ := time.Parse(time.RFC3339Nano, cred["validUntil"].(string))
	if until.Sub(from) != time.Minute {
		t.Fatalf("grant lasts %s: %s", until.Sub(from), rec.Body.String())
	}
}
