package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/policy"
)

// The operator's own revoked list: the sidecar signs nothing for who is on it.
func TestSignsNothingForWhoIsRevoked(t *testing.T) {
	p := newGrantParties(t)
	folder := t.TempDir()
	file, list := filepath.Join(folder, "vouch-policy.json"), filepath.Join(folder, "vouch-revoked.json")
	raw, _ := json.Marshal(map[string]any{
		"version": 1,
		"signing": map[string]any{"allowGrants": true},
		"rules": []any{map[string]any{"did": testDID, "allow": []any{
			map[string]any{"action": "read", "target": "reports", "resource": "**"},
		}}},
	})
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Load(file)
	if err != nil {
		t.Fatal(err)
	}
	desk := localHandler(t, newTestSigner(t), serverConfig{
		policy: pol, token: "tok", allowedOrigins: map[string]bool{extOrigin: true},
		consent: &consentPolicy{mode: consentAlways, ask: &fakeAsker{answer: true}},
	})
	text := func() (int, string) {
		rec := do(t, desk, http.MethodPost, "/sign/content", `{"content":"x"}`, fromOrigin(extOrigin, "tok"))
		return rec.Code, rec.Body.String()
	}
	if code, said := text(); code != http.StatusOK {
		t.Fatal(code, said)
	}
	h := localHandler(t, p.agent, serverConfig{policy: pol})
	held := readGrant(t, p.root, testDID, nil)
	ask := func(delegatee string) (int, string) {
		intent := intentFor("read", grantRS+"/1")
		if delegatee != "" {
			intent["delegatee"] = delegatee
		}
		body, _ := json.Marshal(map[string]any{"intent": intent, "parentCredential": held})
		rec := do(t, h, http.MethodPost, "/sign", string(body))
		return rec.Code, rec.Body.String()
	}
	if code, said := ask(""); code != http.StatusOK {
		t.Fatal(code, said)
	}
	for _, c := range []struct{ revoked, to string }{{testDID, ""}, {rootDID, ""}, {midDID, midDID}} {
		if err := os.WriteFile(list, []byte(`{"version":1,"revoked":[{"did":"`+c.revoked+`"}]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		code, said := ask(c.to)
		if code != http.StatusForbidden || !strings.Contains(said, "this server revoked the agent, or one above it") {
			t.Errorf("%s: %d %s", c.revoked, code, said)
		}
		if code, said := text(); (code == http.StatusForbidden) != (c.revoked == testDID) {
			t.Errorf("a text, with %s revoked: %d %s", c.revoked, code, said)
		}
	}
	if code, said := ask(""); code != http.StatusOK {
		t.Fatal(code, said)
	}
	if err := os.Remove(list); err != nil {
		t.Fatal(err)
	}
	if code, said := ask(""); code != http.StatusForbidden || !strings.Contains(said, "revoked list cannot be used") {
		t.Fatal(code, said)
	}
}
