package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/pqdefault"
	"github.com/vouch-protocol/vouch/go-sidecar/policy"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// A grant asked for with an agent's line names the agent's DID and its keys,
// and the consent question and the revoked list go by the DID.
func TestAGrantCanNameItsAgentByItsLine(t *testing.T) {
	before := pqdefault.Classical
	pqdefault.Classical = false
	t.Cleanup(func() { pqdefault.Classical = before })
	agent, err := signer.NewAgentIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	line, err := agent.AgentLine()
	if err != nil {
		t.Fatal(err)
	}
	did, keys, err := signer.ReadAgentLine(line)
	if err != nil || keys == nil {
		t.Fatal(line, keys, err)
	}

	folder := t.TempDir()
	file := filepath.Join(folder, "vouch-policy.json")
	raw := `{"version": 1, "signing": {"allowGrants": true}, "rules": [{"did": "` + testDID + `", "allow": [{"action": "*", "target": "*", "resource": "**"}]}]}`
	if err := os.WriteFile(file, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Load(file)
	if err != nil {
		t.Fatal(err)
	}
	ask := &fakeAsker{answer: true}
	h := localHandler(t, newTestSigner(t), serverConfig{
		policy: pol, consent: &consentPolicy{mode: consentAlways, ask: ask},
		defaultValidSeconds: 300, maxValidSeconds: 3600,
	})
	sign := func(to string, more map[string]any) (int, string) {
		intent := map[string]any{"action": "read", "target": "docs", "resource": "docs", "delegatee": to}
		for name, value := range more {
			intent[name] = value
		}
		body, _ := json.Marshal(map[string]any{"intent": intent})
		rec := do(t, h, http.MethodPost, "/sign", string(body))
		return rec.Code, rec.Body.String()
	}

	code, said := sign(line, nil)
	if code != http.StatusOK || !strings.Contains(said, `"delegatee":"`+did+`"`) || !strings.Contains(said, keys.MLDSA) {
		t.Fatal(code, said)
	}
	if len(ask.asked) != 1 || !strings.Contains(ask.asked[0], "Grant authority to: "+did+"\n") {
		t.Fatalf("asked %q", ask.asked)
	}
	for to, more := range map[string]map[string]any{
		did + "=":         nil,
		did + "=zNotAKey": nil,
		line:              {"delegateeKeys": map[string]any{"mldsa": keys.MLDSA}},
	} {
		if code, said := sign(to, more); code != http.StatusBadRequest || !strings.Contains(said, "delegatee") {
			t.Errorf("%.80s: %d %s", to, code, said)
		}
	}

	list := `{"version":1,"revoked":[{"did":"` + did + `"}]}`
	if err := os.WriteFile(filepath.Join(folder, "vouch-revoked.json"), []byte(list), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, to := range []string{did, line} {
		if code, said := sign(to, nil); code != http.StatusForbidden || !strings.Contains(said, "revoked") {
			t.Errorf("%.80s: %d %s", to, code, said)
		}
	}
	if len(ask.asked) != 1 {
		t.Fatalf("asked %q", ask.asked)
	}
}
