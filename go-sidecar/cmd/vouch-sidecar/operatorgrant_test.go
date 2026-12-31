package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// VOUCH_GRANT: the operator names the grant, and every request is signed under
// it, by the rules of a grant sent in a request.

func grantFile(t *testing.T, value any) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "grant.json")
	raw, ok := value.(string)
	if !ok {
		text, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		raw = string(text)
	}
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func signAsOperatorSet(t *testing.T, p grantParties, cfg serverConfig, grant string, body map[string]any) (int, string) {
	t.Helper()
	cfg.grant, cfg.grantSet = grant, true
	raw, _ := json.Marshal(body)
	rec := do(t, localHandler(t, p.agent, cfg), http.MethodPost, "/sign", string(raw))
	return rec.Code, rec.Body.String()
}

func TestSignsUnderTheOperatorsGrant(t *testing.T) {
	p := newGrantParties(t)
	g1 := readGrant(t, p.root, midDID, nil)
	g2 := readGrant(t, p.mid, testDID, []map[string]any{g1})
	for name, held := range map[string]any{
		"a grant":       readGrant(t, p.root, testDID, nil),
		"a grant chain": []any{g1, g2},
		"with a BOM":    "\ufeff" + string(mustJSON(t, readGrant(t, p.root, testDID, nil))),
	} {
		code, body := signAsOperatorSet(t, p, serverConfig{}, grantFile(t, held), map[string]any{"intent": intentFor("read", grantRS+"/1")})
		if code != http.StatusOK {
			t.Fatalf("%s: %d %s", name, code, body)
		}
		var cred map[string]any
		if err := json.Unmarshal([]byte(body), &cred); err != nil {
			t.Fatal(err)
		}
		verifiesUnderRoot(t, p, cred)
	}
}

func TestRefusesWhatTheOperatorsGrantDoesNotCover(t *testing.T) {
	p := newGrantParties(t)
	good := readGrant(t, p.root, testDID, nil)
	expired, err := p.root.Sign(signer.SignOptions{
		Intent:       map[string]any{"action": "read", "target": "reports", "resource": grantRS, "delegatee": testDID},
		ValidSeconds: 60, ValidFrom: time.Now().Add(-time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	capped, err := p.root.Sign(signer.SignOptions{
		Intent: map[string]any{"action": "read", "target": "reports", "resource": grantRS, "delegatee": testDID,
			"policy": map[string]any{"maxSpend": 10}},
		ValidSeconds: 600,
	})
	if err != nil {
		t.Fatal(err)
	}
	spends := intentFor("read", grantRS+"/1")
	spends["amount"] = 11
	inside := intentFor("read", grantRS+"/1")
	strange := readGrant(t, p.root, midDID, nil)
	strange["credentialSubject"].(map[string]any)["intent"].(map[string]any)["delegatee"] = "did:web:evil\n\x1b[31mRED"
	ending := readGrant(t, p.root, midDID, nil)
	ending["credentialSubject"].(map[string]any)["intent"].(map[string]any)["delegatee"] = testDID + "#\n\x1b[31mRED"
	cases := []struct {
		name, grant, want string
		intent            map[string]any
	}{
		{"another action", grantFile(t, good), "action", intentFor("update", grantRS+"/1")},
		{"another resource", grantFile(t, good), "resource", intentFor("read", "https://api.example.com/payroll")},
		{"expired", grantFile(t, expired), "expired", inside},
		{"over the cap", grantFile(t, capped), "maxSpend", spends},
		{"no amount under a cap", grantFile(t, capped), "maxSpend", inside},
		{"for another agent", grantFile(t, readGrant(t, p.root, midDID, nil)), "is for " + midDID, inside},
		{"for a strange name", grantFile(t, strange), "is for a DID with unusual characters", inside},
		{"for a strange ending", grantFile(t, ending), "is for a DID with unusual characters", inside},
		{"empty", "", "set but empty", inside},
		{"the grant itself", string(mustJSON(t, good)), "takes the path", inside},
		{"missing", filepath.Join(t.TempDir(), "none.json"), "no such file", inside},
		{"a folder", t.TempDir(), "not a file", inside},
		{"not JSON", grantFile(t, "grant"), "not JSON", inside},
		{"not a grant", grantFile(t, "[]"), "not a grant", inside},
		{"not a grant either", grantFile(t, `"x"`), "not a grant", inside},
		{"not text", grantFile(t, "{\"a\": \"\xff\"}"), "UTF-8", inside},
		{"too large", grantFile(t, `{"a": "`+strings.Repeat("x", maxGrantFileBytes)+`"}`), "too large", inside},
	}
	for _, c := range cases {
		code, body := signAsOperatorSet(t, p, serverConfig{}, c.grant, map[string]any{"intent": c.intent})
		if code != http.StatusForbidden || !strings.Contains(body, c.want) {
			t.Errorf("%s: want 403 with %q, got %d %s", c.name, c.want, code, body)
		}
		if strings.Contains(body, "RED") {
			t.Errorf("%s: a strange name was repeated: %s", c.name, body)
		}
	}
}

// A caller cannot swap the operator's grant for one of its own.
func TestRefusesAGrantInTheRequestWhileTheOperatorSetOne(t *testing.T) {
	p := newGrantParties(t)
	wide, err := p.root.Sign(signer.SignOptions{
		Intent:       map[string]any{"action": []any{"read", "update"}, "target": "reports", "resource": "https://api.example.com", "delegatee": testDID},
		ValidSeconds: 600,
	})
	if err != nil {
		t.Fatal(err)
	}
	path := grantFile(t, readGrant(t, p.root, testDID, nil))
	for _, sent := range []any{wide, []any{}, "x"} {
		code, body := signAsOperatorSet(t, p, serverConfig{}, path, map[string]any{"intent": intentFor("update", grantRS+"/1"), "parentCredential": sent})
		if code != http.StatusForbidden || !strings.Contains(body, "cannot name another") {
			t.Errorf("%v: want 403, got %d %s", sent, code, body)
		}
		// A grant sent under any other name is refused too, as unknown.
		code, body = signAsOperatorSet(t, p, serverConfig{}, path, map[string]any{"intent": intentFor("update", grantRS+"/1"), "parent_credential": sent})
		if code != http.StatusBadRequest || !strings.Contains(body, "unknown field in the request") {
			t.Errorf("parent_credential %v: want 400, got %d %s", sent, code, body)
		}
	}
}

func TestReadsTheOperatorsGrantForEachRequest(t *testing.T) {
	p := newGrantParties(t)
	path := grantFile(t, readGrant(t, p.root, testDID, nil))
	h := localHandler(t, p.agent, serverConfig{grant: path, grantSet: true})
	ask := func() int {
		raw, _ := json.Marshal(map[string]any{"intent": intentFor("read", grantRS+"/1")})
		return do(t, h, http.MethodPost, "/sign", string(raw)).Code
	}
	if code := ask(); code != http.StatusOK {
		t.Fatalf("got %d", code)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if code := ask(); code != http.StatusForbidden {
		t.Fatalf("a removed grant must refuse, got %d", code)
	}
}

// What the sidecar hands on under the operator's grant is the whole chain,
// and its delegatee can sign under it as it is.
func TestHandsOnTheWholeChainUnderTheOperatorsGrant(t *testing.T) {
	p := newGrantParties(t)
	helper := signerFor(t, "did:web:helper.example.com")
	g1 := readGrant(t, p.root, midDID, nil)
	for name, held := range map[string]any{
		"a grant":       readGrant(t, p.root, testDID, nil),
		"a grant chain": []any{g1, readGrant(t, p.mid, testDID, []map[string]any{g1})},
	} {
		intent := intentFor("read", grantRS+"/2026")
		intent["delegatee"] = helper.DID()
		code, body := signAsOperatorSet(t, p, serverConfig{policy: grantPolicy(t, "true")}, grantFile(t, held), map[string]any{"intent": intent})
		if code != http.StatusOK {
			t.Fatalf("%s: %d %s", name, code, body)
		}
		var chain []map[string]any
		if err := json.Unmarshal([]byte(body), &chain); err != nil {
			t.Fatalf("%s: not a chain: %v %s", name, err, body)
		}
		if _, err := helper.Sign(signer.SignOptions{Intent: intentFor("read", grantRS+"/2026/q3"), ParentChain: chain}); err != nil {
			t.Fatalf("%s: the delegatee cannot use it: %v", name, err)
		}
	}
}

// What every request would be told, the operator hears when the sidecar starts.
func TestSaysAtTheStartWhyNoRequestCanBeSigned(t *testing.T) {
	p := newGrantParties(t)
	good := readGrant(t, p.root, testDID, nil)
	until, err := time.Parse(time.RFC3339, good["validUntil"].(string))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		held any
		at   time.Time
		want string
	}{
		{good, time.Now(), ""},
		{[]any{good}, time.Now(), ""},
		{good, until.Add(time.Minute), "ended at " + good["validUntil"].(string)},
		{[]any{good}, until.Add(time.Minute), "ended at "},
		{good, time.Now().Add(-24 * 365 * time.Hour), "starts at "},
		{readGrant(t, p.root, midDID, nil), time.Now(), "is for " + midDID},
		{"{", time.Now(), "cannot be used"},
		{map[string]any{"validUntil": 3}, time.Now(), ""}, // signing says what is wrong
	} {
		err := grantAtStart(grantFile(t, tc.held), testDID, tc.at)
		if (tc.want == "") != (err == nil) || err != nil && !strings.Contains(err.Error(), tc.want) {
			t.Errorf("got %v, want %q", err, tc.want)
		}
	}
}

func TestAnswersNameNeitherTheGrantFileNorWhatIsInIt(t *testing.T) {
	p := newGrantParties(t)
	body := map[string]any{"intent": intentFor("read", grantRS+"/1")}
	for _, text := range []string{"sk-live-0123456789", `{"n": ` + strings.Repeat("9", 5000) + `}`, strings.Repeat("[", 20000)} {
		path := grantFile(t, text)
		code, said := signAsOperatorSet(t, p, serverConfig{}, path, body)
		if code != http.StatusForbidden || !strings.Contains(said, "cannot be used") {
			t.Fatalf("%d %.200s", code, said)
		}
		if strings.Contains(said, filepath.Dir(path)) || strings.Contains(said, "sk-live") || len(said) > 200 {
			t.Fatalf("the answer says too much: %.300s", said)
		}
	}
	held := grantFile(t, readGrant(t, p.root, testDID, nil))
	_, said := signAsOperatorSet(t, p, serverConfig{}, held, map[string]any{"intent": intentFor("write", grantRS+"/1")})
	if !strings.Contains(said, "the grant VOUCH_GRANT names") {
		t.Fatalf("the refusal does not say whose grant it is: %s", said)
	}
}
