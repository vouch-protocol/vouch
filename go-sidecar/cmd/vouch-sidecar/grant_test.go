package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/policy"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// The sidecar signs under a grant the way the SDK does: it takes the grant
// (or grant chain) under the SDK's field names, builds the links itself, and
// refuses an intent the grant does not cover, with the SDK's reason.

const (
	rootDID = "did:web:root.example.com"
	midDID  = "did:web:mid.example.com"
	grantRS = "https://api.example.com/reports"
)

type grantParties struct {
	root, mid *signer.Signer
	agent     *signer.Signer
}

func signerFor(t *testing.T, did string) *signer.Signer {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	s, err := signer.New(signer.Config{MLDSA44PrivateKey: testMLDSA44(), DID: did, Ed25519Seed: seed})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func newGrantParties(t *testing.T) grantParties {
	return grantParties{root: signerFor(t, rootDID), mid: signerFor(t, midDID), agent: newTestSigner(t)}
}

// readGrant is a read-only grant on grantRS from issuer to delegatee.
func readGrant(t *testing.T, issuer *signer.Signer, delegatee string, parent []map[string]any) map[string]any {
	t.Helper()
	cred, err := issuer.Sign(signer.SignOptions{
		Intent: map[string]any{
			"action": "read", "target": "reports", "resource": grantRS, "delegatee": delegatee,
		},
		ValidSeconds: 3600,
		ParentChain:  parent,
	})
	if err != nil {
		t.Fatal(err)
	}
	return cred
}

func signUnder(t *testing.T, p grantParties, body map[string]any) (int, map[string]any) {
	t.Helper()
	h := localHandler(t, p.agent, serverConfig{})
	raw, _ := json.Marshal(body)
	rec := do(t, h, http.MethodPost, "/sign", string(raw))
	if rec.Code != http.StatusOK {
		// Refusals are plain text.
		return rec.Code, map[string]any{"error": strings.TrimSpace(rec.Body.String())}
	}
	return rec.Code, decode(t, rec)
}

func intentFor(action, resource string) map[string]any {
	return map[string]any{"action": action, "target": "reports", "resource": resource}
}

func verifiesUnderRoot(t *testing.T, p grantParties, cred map[string]any) {
	t.Helper()
	ok, passport, err := signer.VerifyWith(cred,
		signer.WithPublicKey(p.agent.PublicKeyEd25519()),
		signer.WithTrustedRootKeys(map[string]ed25519.PublicKey{rootDID: p.root.PublicKeyEd25519()}),
		signer.WithChainKeys(map[string]ed25519.PublicKey{midDID: p.mid.PublicKeyEd25519()}),
		signer.WithoutReplayStore(),
	)
	if !ok || err != nil {
		t.Fatalf("credential signed under the grant does not verify under the root: %v %+v", err, passport)
	}
}

func TestSignsUnderAGrantSentAsParentCredential(t *testing.T) {
	p := newGrantParties(t)
	grant := readGrant(t, p.root, testDID, nil)
	for _, name := range []string{"parentCredential", "parent_credential"} {
		code, cred := signUnder(t, p, map[string]any{
			"intent": intentFor("read", grantRS+"/1"),
			name:     grant,
		})
		if code != http.StatusOK {
			t.Fatalf("%s: %d %v", name, code, cred)
		}
		chain, _ := cred["credentialSubject"].(map[string]any)["delegationChain"].([]any)
		if len(chain) != 1 {
			t.Fatalf("%s: the sidecar did not build the link: %v", name, cred["credentialSubject"])
		}
		link := chain[0].(map[string]any)
		if link["issuer"] != rootDID || link["subject"] != testDID || link["parentCredential"] == nil {
			t.Fatalf("%s: link is not built from the grant: %v", name, link)
		}
		verifiesUnderRoot(t, p, cred)
	}
}

func TestSignsUnderAGrantChain(t *testing.T) {
	p := newGrantParties(t)
	g1 := readGrant(t, p.root, midDID, nil)
	g2 := readGrant(t, p.mid, testDID, []map[string]any{g1})
	code, cred := signUnder(t, p, map[string]any{
		"intent":           intentFor("read", grantRS+"/7"),
		"parentCredential": []any{g1, g2},
	})
	if code != http.StatusOK {
		t.Fatalf("%d %v", code, cred)
	}
	if chain := cred["credentialSubject"].(map[string]any)["delegationChain"].([]any); len(chain) != 2 {
		t.Fatalf("want two links, got %d", len(chain))
	}
	verifiesUnderRoot(t, p, cred)
}

// The N4 attacks: under a read-only grant the sidecar refuses to sign an
// update, and a read outside the grant's resource, with the SDK's reason.
func TestRefusesAnIntentOutsideTheGrant(t *testing.T) {
	p := newGrantParties(t)
	grant := readGrant(t, p.root, testDID, nil)
	cases := []struct {
		name   string
		intent map[string]any
		reason string
	}{
		{"update under a read-only grant", intentFor("update", grantRS+"/1"), "non-expansion rule"},
		{"resource outside the grant", intentFor("read", "https://api.example.com/payroll"), "resource-narrowing rule"},
	}
	for _, c := range cases {
		code, out := signUnder(t, p, map[string]any{"intent": c.intent, "parentCredential": grant})
		if code != http.StatusForbidden {
			t.Fatalf("%s: want 403, got %d %v", c.name, code, out)
		}
		// The text is the one the SDK gives when it signs under the grant.
		_, sdkErr := p.agent.Sign(signer.SignOptions{Intent: c.intent, ParentCredential: grant})
		if sdkErr == nil || out["error"] != sdkErr.Error() || !strings.Contains(sdkErr.Error(), c.reason) {
			t.Fatalf("%s: reason %q, SDK says %v", c.name, out["error"], sdkErr)
		}
	}
}

func TestRefusesAGrantForSomeoneElse(t *testing.T) {
	p := newGrantParties(t)
	grant := readGrant(t, p.root, "did:web:other.example.com", nil)
	code, out := signUnder(t, p, map[string]any{"intent": intentFor("read", grantRS), "parentCredential": grant})
	if code != http.StatusForbidden || !strings.Contains(out["error"].(string), "not this signer") {
		t.Fatalf("%d %v", code, out)
	}
}

func TestRefusesATamperedGrant(t *testing.T) {
	p := newGrantParties(t)
	grant := readGrant(t, p.root, testDID, nil)
	// Widen the grant after it was signed: the chain check still passes the
	// read, but a verifier refuses it, so nothing wrong is accepted.
	grant["credentialSubject"].(map[string]any)["intent"].(map[string]any)["action"] = "update"
	code, cred := signUnder(t, p, map[string]any{"intent": intentFor("update", grantRS), "parentCredential": grant})
	if code == http.StatusOK {
		ok, _, _ := signer.VerifyWith(cred,
			signer.WithPublicKey(p.agent.PublicKeyEd25519()),
			signer.WithTrustedRootKeys(map[string]ed25519.PublicKey{rootDID: p.root.PublicKeyEd25519()}),
			signer.WithoutReplayStore(),
		)
		if ok {
			t.Fatal("a credential under a tampered grant verified")
		}
	}
}

func TestParentCredentialShapes(t *testing.T) {
	p := newGrantParties(t)
	grant := readGrant(t, p.root, testDID, nil)
	cases := map[string]map[string]any{
		"parentCredential must be a grant": {"parentCredential": "x"},
		"is empty":                         {"parentCredential": []any{}},
		"not both":                         {"parentCredential": grant, "parent_credential": grant},
	}
	cases["parentCredential must be a grant"+" (list)"] = map[string]any{"parentCredential": []any{grant, 1}}
	for want, extra := range cases {
		body := map[string]any{"intent": intentFor("read", grantRS)}
		for k, v := range extra {
			body[k] = v
		}
		code, out := signUnder(t, p, body)
		want = strings.TrimSuffix(want, " (list)")
		if code != http.StatusBadRequest || !strings.Contains(out["error"].(string), want) {
			t.Fatalf("%v: %d %v", extra, code, out)
		}
	}
	// null is no grant: the credential carries no chain.
	code, cred := signUnder(t, p, map[string]any{"intent": intentFor("read", grantRS), "parentCredential": nil})
	if code != http.StatusOK {
		t.Fatalf("%d %v", code, cred)
	}
	if _, has := cred["credentialSubject"].(map[string]any)["delegationChain"]; has {
		t.Fatal("a null parentCredential produced a chain")
	}
}

// Hand-built links are refused: the sidecar builds them from the grant.
func TestRefusesAHandBuiltChain(t *testing.T) {
	p := newGrantParties(t)
	grant := readGrant(t, p.root, testDID, nil)
	links, err := signer.DelegationLinks(grant, intentFor("read", grantRS), testDID)
	if err != nil {
		t.Fatal(err)
	}
	code, out := signUnder(t, p, map[string]any{"intent": intentFor("update", grantRS), "delegationChain": links})
	if code != http.StatusBadRequest || out["error"] != chainNotAccepted {
		t.Fatalf("%d %v", code, out)
	}
}

func TestRefusesUnknownFields(t *testing.T) {
	p := newGrantParties(t)
	for _, extra := range []string{"parentCredentials", "parent", "did", "expiry_seconds", "sensitive"} {
		code, out := signUnder(t, p, map[string]any{"intent": intentFor("read", grantRS), extra: 1})
		msg, _ := out["error"].(string)
		if code != http.StatusBadRequest || !strings.Contains(msg, "unknown field in the request: \""+extra+"\"") {
			t.Fatalf("%s: %d %v", extra, code, out)
		}
	}
}

func TestDelegationLinksHelper(t *testing.T) {
	p := newGrantParties(t)
	grant := readGrant(t, p.root, testDID, nil)
	intent := intentFor("read", grantRS+"/2")
	links, err := signer.DelegationLinks(grant, intent, testDID)
	if err != nil {
		t.Fatal(err)
	}
	// The same links the signer attaches when it signs under the grant.
	cred, err := p.agent.Sign(signer.SignOptions{Intent: intent, ParentCredential: grant})
	if err != nil {
		t.Fatal(err)
	}
	want, _ := json.Marshal(cred["credentialSubject"].(map[string]any)["delegationChain"])
	got, _ := json.Marshal(links)
	if string(want) != string(got) {
		t.Fatalf("helper links differ from the signer's:\n%s\n%s", got, want)
	}
	// A chain decoded from JSON works the same.
	var decoded any
	raw, _ := json.Marshal([]any{grant})
	json.Unmarshal(raw, &decoded)
	if _, err := signer.DelegationLinks(decoded, intent, testDID); err != nil {
		t.Fatal(err)
	}
	if _, err := signer.DelegationLinks(grant, intentFor("delete", grantRS), testDID); err == nil {
		t.Fatal("the helper built links for an intent outside the grant")
	}
	if _, err := signer.DelegationLinks(grant, intent, "did:web:someone.else"); err == nil {
		t.Fatal("the helper built links for someone the grant does not name")
	}
	if _, err := signer.DelegationLinks(42, intent, testDID); err == nil {
		t.Fatal("the helper took a parent that is not a grant")
	}
}

// The sidecar refuses a grant that was changed after it was signed. A did:key
// grant needs nothing for that; for another issuer the policy's pinned key
// (trust.keys) is used, and without one the sidecar signs and logs it.
func TestChecksTheSignatureOfAGrant(t *testing.T) {
	p := newGrantParties(t)
	body := func(grant map[string]any) string {
		raw, _ := json.Marshal(map[string]any{"intent": intentFor("read", grantRS+"/1"), "parentCredential": grant})
		return string(raw)
	}
	changed := func(grant map[string]any) map[string]any {
		raw, _ := json.Marshal(grant)
		var out map[string]any
		_ = json.Unmarshal(raw, &out)
		out["credentialSubject"].(map[string]any)["intent"].(map[string]any)["action"] = []any{"read", "delete"}
		return out
	}
	const refused = "the parent grant's signature does not verify"
	sign := func(cfg serverConfig, grant map[string]any) (int, string, string) {
		var logged strings.Builder
		cfg.logger = slog.New(slog.NewJSONHandler(&logged, nil))
		rec := do(t, localHandler(t, p.agent, cfg), http.MethodPost, "/sign", body(grant))
		return rec.Code, rec.Body.String(), logged.String()
	}

	seed := bytes.Repeat([]byte{7}, ed25519.SeedSize)
	named, err := signer.New(signer.Config{MLDSA44PrivateKey: testMLDSA44(), DID: "did:web:unused.example", Ed25519Seed: seed})
	if err != nil {
		t.Fatal(err)
	}
	key, err := named.PublicKeyMultikey()
	if err != nil {
		t.Fatal(err)
	}
	didKeyRoot, err := signer.New(signer.Config{MLDSA44PrivateKey: testMLDSA44(), DID: "did:key:" + key, Ed25519Seed: seed})
	if err != nil {
		t.Fatal(err)
	}
	grant := readGrant(t, didKeyRoot, testDID, nil)
	if code, text, logged := sign(serverConfig{}, grant); code != http.StatusOK || strings.Contains(logged, "without checking") {
		t.Fatalf("a good did:key grant: %d %s %s", code, text, logged)
	}
	if code, text, _ := sign(serverConfig{}, changed(grant)); code != http.StatusForbidden || !strings.Contains(text, refused) {
		t.Fatalf("a changed did:key grant: %d %s", code, text)
	}

	web := readGrant(t, p.root, testDID, nil)
	for _, g := range []map[string]any{web, changed(web)} {
		if code, text, logged := sign(serverConfig{}, g); code != http.StatusOK || !strings.Contains(logged, "without checking") || !strings.Contains(logged, rootDID) {
			t.Fatalf("no key at hand: %d %s %s", code, text, logged)
		}
	}
	rootKey, err := p.root.PublicKeyMultikey()
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := loadSidecarPolicy(writePolicy(t, `{"version": 1, "trust": {"keys": {"`+rootDID+`": "`+rootKey+`"}}, "signing": {"allowAnyAction": true}}`))
	if err != nil {
		t.Fatal(err)
	}
	cfg := serverConfig{policy: loaded.policy}
	if code, text, logged := sign(cfg, web); code != http.StatusOK || strings.Contains(logged, "without checking") {
		t.Fatalf("pinned key, good grant: %d %s %s", code, text, logged)
	}
	if code, text, _ := sign(cfg, changed(web)); code != http.StatusForbidden || !strings.Contains(text, refused) {
		t.Fatalf("pinned key, changed grant: %d %s", code, text)
	}
}

// A policy for a server's callers says nothing about what this sidecar may
// sign: with trust.roots, a "*" rule needs a grant from a root.
func TestAStarRuleNeedsAGrantFromARoot(t *testing.T) {
	p := newGrantParties(t)
	stranger := signerFor(t, "did:web:stranger.example.com")
	grant, strangers := readGrant(t, p.root, testDID, nil), readGrant(t, stranger, testDID, nil)
	const star = `{"did": "*", "allow": [{"action": "*", "resource": "**"}]}`
	own := `{"did": "` + testDID + `", "allow": [{"action": "read", "resource": "**"}]}`
	sign := func(trust, rules string, body map[string]any) (int, string) {
		t.Helper()
		pol, err := policy.Parse([]byte(`{"version": 1, "target": "reports", "trust": `+trust+`, "rules": [`+rules+`]}`), "p.json", func(string) string { return "" })
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(body)
		rec := do(t, localHandler(t, p.agent, serverConfig{policy: pol}), http.MethodPost, "/sign", string(raw))
		return rec.Code, rec.Body.String()
	}
	pin := func(named map[string]*signer.Signer) string {
		var keys []string
		for did, s := range named {
			key, err := s.PublicKeyMultikey()
			if err != nil {
				t.Fatal(err)
			}
			keys = append(keys, `"`+did+`": "`+key+`"`)
		}
		return `{"roots": ["` + rootDID + `"], "keys": {` + strings.Join(keys, ", ") + `}}`
	}
	roots := `{"roots": ["` + rootDID + `"]}`
	pinned := pin(map[string]*signer.Signer{rootDID: p.root, "did:web:stranger.example.com": stranger, midDID: p.mid})
	read := intentFor("read", grantRS)
	forger, err := signer.New(signer.Config{MLDSA44PrivateKey: testMLDSA44(), DID: rootDID, Ed25519Seed: bytes.Repeat([]byte{9}, ed25519.SeedSize)})
	if err != nil {
		t.Fatal(err)
	}
	forged := map[string]any{"intent": read, "parentCredential": readGrant(t, forger, testDID, nil)}
	toMid := readGrant(t, p.root, midDID, nil)
	chain := map[string]any{"intent": read, "parentCredential": []map[string]any{toMid, readGrant(t, p.mid, testDID, []map[string]any{toMid})}}
	// Some issuers write an empty chain on a grant that starts one.
	emptyChain := readGrant(t, p.root, testDID, nil)
	delete(emptyChain, "proof")
	emptyChain["credentialSubject"].(map[string]any)["delegationChain"] = []any{}
	emptyChain, err = p.root.AttachProof(emptyChain)
	if err != nil {
		t.Fatal(err)
	}
	alone := map[string]any{"intent": read}
	under := map[string]any{"intent": read, "parentCredential": grant}
	foreign := map[string]any{"intent": read, "parentCredential": strangers}

	for _, c := range []struct {
		name, trust, rules string
		body               map[string]any
		code               int
		says               string
	}{
		{"no grant", pinned, star, alone, http.StatusForbidden, "Send the grant as parentCredential"},
		{"a grant from the root", pinned, star, under, http.StatusOK, ""},
		{"a grant from the root with an empty chain", pinned, star, map[string]any{"intent": read, "parentCredential": emptyChain}, http.StatusOK, ""},
		{"a chain from the root", pinned, star, chain, http.StatusOK, ""},
		{"a grant from someone else", pinned, star, foreign, http.StatusForbidden, "does not start at one of the policy's trust.roots"},
		{"a made-up grant", pinned, star, forged, http.StatusForbidden, "signature does not verify"},
		// With no key for the root, nothing tells a real grant from a made-up one.
		{"a grant, key not pinned", roots, star, under, http.StatusForbidden, "Add that key to trust.keys in the policy"},
		{"a made-up grant, key not pinned", roots, star, forged, http.StatusForbidden, "cannot be checked here"},
		{"a rule for the sidecar", roots, star + "," + own, alone, http.StatusOK, ""},
		{"a rule for the sidecar, any grant", roots, star + "," + own, foreign, http.StatusOK, ""},
		{"another action than the sidecar's rule", roots, own, map[string]any{"intent": intentFor("write", grantRS)}, http.StatusForbidden, theCommand(t, "write", "reports", grantRS)},
		{"no roots", `{"issuers": ["` + rootDID + `"]}`, star, alone, http.StatusForbidden, "and this sidecar is not one. " + theCommand(t, "read", "reports", grantRS)},
		{"no roots, a grant", `{"issuers": ["` + rootDID + `"]}`, star, under, http.StatusForbidden, "does not allow this sidecar"},
		{"the sidecar is an issuer", `{"issuers": ["` + testDID + `"]}`, star, alone, http.StatusOK, ""},
		{"any issuer", `{"allowAnyIssuer": true}`, star, alone, http.StatusOK, ""},
		{"delegates are not accepted", `{"roots": ["` + rootDID + `"], "acceptDelegates": false}`, star, under, http.StatusForbidden, "does not allow this sidecar"},
	} {
		if code, out := sign(c.trust, c.rules, c.body); code != c.code || !strings.Contains(out, c.says) {
			t.Errorf("%s: got %d %s", c.name, code, strings.TrimSpace(out))
		}
	}
}

// The command a refusal gives names what was refused, and the text says how far
// running it goes. The words are the caller's.
func TestTheSuggestedCommandAllowsWhatWasRefused(t *testing.T) {
	p := &policy.Policy{Source: "/srv/a b/p.json"}
	const command = "vouch policy init '/srv/a b/p.json' --signer --did did:web:a.example "
	const start = "To allow it, for that resource and everything under it, the owner runs this and starts the sidecar again (leave out --resource to allow every resource): " + command
	const any = "To allow read on files for any arguments or resource, the owner runs this and starts the sidecar again: " + command + "--action read --target files"
	rule := func(resource string) string {
		return `To allow it, for that resource and everything under it, the owner adds this rule to /srv/a b/p.json and starts the sidecar again: {"did":"did:web:a.example","allow":[{"action":"read","target":"files","resource":"` + resource + `/**"}]}`
	}
	for _, c := range []struct{ action, target, resource, want string }{
		{"read", "files", "reports/q3", start + "--action read --target files --resource reports/q3"},
		// A query is one piece, with nothing under it.
		{"read", "files", "https://a.example/x?y=1&z", `To allow it, for that resource, the owner adds this rule to /srv/a b/p.json and starts the sidecar again: {"did":"did:web:a.example","allow":[{"action":"read","target":"files","resource":"https://a.example/x?y=1\u0026z"}]}`},
		{"read", "files", "https://a.example/x?y=1", "To allow it, for that resource, the owner runs this and starts the sidecar again (leave out --resource to allow every resource): " + command + "--action read --target files --resource 'https://a.example/x?y=1'"},
		{"read it", "files", `{"path":"x"}`, `[{"action":"read it","target":"files","resource":"**"}]`},
		// A tool with no resource of its own is signed for by its arguments.
		{"read", "files", `{"path":"a b.txt"}`, any},
		{"read", "files", `{"path":"*"}`, any},
		{"read", "*", "{}", "The request holds a *"},
		{"read", "files", "{", rule("{")},
		{"read", "files", "https://", "The owner decides what to allow"},
		{"read", "files", "https:", "The owner decides what to allow"},
		{"read", "files", "x/./y", "No rule can name that resource"},
		{"read", "files", strings.Repeat("a", 201), "the owner adds a rule for did:web:a.example"},
		{"read", "files", "*", "The request holds a *"},
		{"read", "*", "reports", "The request holds a *"},
		{"re*", "files", "reports", "The request holds a *"},
		{"read,write", "files", "reports", `"action":"read,write"`},
		{"read", "files", "--force", rule("--force")},
		{"read", "files", "x; rm -rf ~", rule("x; rm -rf ~")},
		{"read", "files", "x\ny", "No rule can name that resource"},
		{"read", "files", "reports/Q3 é\u202e😀.pdf", rule(`reports/Q3 \u00e9\u202e\ud83d\ude00.pdf`)},
		{"read", "files", "", "No rule can name that resource"},
	} {
		got := allowIt(p, "did:web:a.example", c.action, c.target, c.resource, false)
		if !strings.Contains(got, c.want) || (!strings.Contains(c.want, command) && strings.Contains(got, "vouch policy init")) {
			t.Errorf("%q %q %q: %s", c.action, c.target, c.resource, got)
		}
	}
}

// A rule for a web address with a query allows that query alone, so the
// advice also says how to allow any query there.
func TestTheAdviceForAURLWithAQuerySaysHowToAllowAnyQuery(t *testing.T) {
	for _, c := range []struct{ resource, wide, word string }{
		{"GET https://a.example/v1/items?page=2", "GET https://a.example/v1/items?**", "query"},
		{"https://a.example/x#top", "https://a.example/x#**", "fragment"},
		{"https://a.example/?y=1", "https://a.example/?**", "query"},
	} {
		for _, source := range []string{"/srv/p.json", "<memory>"} {
			got := allowIt(&policy.Policy{Source: source}, "did:web:a.example", "read", "files", c.resource, false)
			if !strings.HasSuffix(got, ". To allow any "+c.word+" there, write "+c.wide+" instead") {
				t.Errorf("%s %s: %s", source, c.resource, got)
			}
		}
		pattern, err := policy.NormalizePattern(c.wide)
		if err != nil {
			t.Fatalf("%s: %v", c.wide, err)
		}
		for _, call := range []string{c.resource, c.wide[:len(c.wide)-2] + "x=9"} {
			r, ok := policy.NormalizeResource(call)
			if !ok || !policy.ResourceMatches(pattern, r) {
				t.Errorf("%s does not allow %s", c.wide, call)
			}
		}
	}
	if got := allowIt(&policy.Policy{Source: "/srv/p.json"}, "did:web:a.example", "read", "files", "reports/a?b", false); strings.Contains(got, "To allow any") {
		t.Errorf("a name: %s", got)
	}
}

// The advice for a grant on a long web address with a query takes no longer to
// write than for a short one many times over.
func TestTheAdviceForALongAddressIsWrittenAtOnce(t *testing.T) {
	p := &policy.Policy{Source: "/srv/p.json"}
	for _, value := range []string{"GET https://h/" + strings.Repeat("a/", 100000) + "a?q=1", "https://h/" + strings.Repeat("a/", 100000) + "?q=1"} {
		began := time.Now()
		allowIt(p, "did:web:a.example", "read", "files", value, true)
		folder := urlFolder(value)
		if took := time.Since(began); took > 2*time.Second {
			t.Errorf("%.20q took %v", value, took)
		}
		if want := strings.TrimRight(value[:strings.IndexByte(value, '?')], "/") + "/**"; folder != want {
			t.Errorf("%.20q: %.60q", value, folder)
		}
	}
}

// For a grant, which covers everything under the resource too, a web address
// with a query needs a rule for the address without its query and everything
// under it. The advice first asks for the address without its query, then
// names that rule.
func TestTheAdviceForAGrantOnAURLWithAQueryNamesItWithoutTheQuery(t *testing.T) {
	p := &policy.Policy{Source: "/srv/p.json"}
	const runs = "Or, to allow this one, for the address without its query and everything under it, the owner runs this and starts the sidecar again"
	for _, c := range []struct{ resource, folder, want string }{
		{"https://a.example/x?y=1", "https://a.example/x/**", runs},
		{"GET https://api.example/v1/items?page=2", "GET https://api.example/v1/items/**", "for the address without its query and everything under it"},
		{"https://a.example/x/?y=1", "https://a.example/x/**", runs},
		{"https://a.example?y=1", "https://a.example/**", runs},
		{"https://a.example/?y=1", "https://a.example/**", runs},
		// Anything that is not a web address reads as it always did.
		{"slack/#general", "", "for that resource and everything under it"},
	} {
		got := allowIt(p, "did:web:a.example", "read", "files", c.resource, true)
		if !strings.Contains(got, c.want) {
			t.Errorf("%s: %s", c.resource, got)
		}
		if c.folder == "" {
			continue
		}
		bare := c.resource[:strings.IndexAny(c.resource, "?#")]
		if !strings.HasPrefix(got, "Ask for the grant on "+bare+", without its query") {
			t.Errorf("%s: does not ask for %s first: %s", c.resource, bare, got)
		}
		if !strings.Contains(got, policy.ShellQuote(c.folder)) && !strings.Contains(got, `"resource":"`+c.folder+`"`) {
			t.Errorf("%s: names no rule for %s: %s", c.resource, c.folder, got)
		}
		pattern, err := policy.NormalizePattern(c.folder)
		if err != nil {
			t.Fatalf("%s: %v", c.folder, err)
		}
		rules, err := policy.Parse([]byte(`{"version": 1, "rules": [{"did": "did:web:a.example", "allow": [{"action": "read", "target": "files", "resource": `+asciiJSON(pattern)+`}]}]}`), "p.json", func(string) string { return "" })
		if err != nil {
			t.Fatal(err)
		}
		if !rules.Rules.CoversEverythingUnder("did:web:a.example", "read", "files", c.resource) {
			t.Errorf("%s: the rule it names, %s, does not cover it", c.resource, c.folder)
		}
	}
	for _, resource := range []string{"https://a.example/x/../y", "GET https://a.example/x/./y", "https://a.example/f?path=a/../b",
		"https:/a.example/x", "https://a.example/x%2Fy"} {
		if got := allowIt(p, "did:web:a.example", "read", "files", resource, false); got != urlForm {
			t.Errorf("%s: %s", resource, got)
		}
	}
}

// The advice shows a web address the way the rules read it, so what the owner
// writes is what matches.
func TestTheAdviceNamesAWebAddressInItsOneForm(t *testing.T) {
	p := &policy.Policy{Source: "/srv/p.json"}
	got := allowIt(p, "did:web:a.example", "read", "files", "GET HTTPS://API.example:0443/v1/my items?page=2", true)
	if !strings.HasPrefix(got, "Ask for the grant on GET https://api.example/v1/my%20items, without its query") ||
		!strings.Contains(got, `"resource":"GET https://api.example/v1/my%20items/**"`) {
		t.Error(got)
	}
	got = allowIt(p, "did:web:a.example", "read", "files", "https://API.example/caf%c3%a9", false)
	if !strings.HasSuffix(got, "--resource https://api.example/caf%C3%A9") {
		t.Error(got)
	}
	got = allowIt(p, "did:web:a.example", "read", "files", "https://API.example/x?q=a b", false)
	if !strings.HasSuffix(got, "write https://api.example/x?** instead") || !strings.Contains(got, "https://api.example/x?q=a%20b") {
		t.Error(got)
	}
}
