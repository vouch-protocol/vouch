package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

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
	s, err := signer.New(signer.Config{DID: did, Ed25519Seed: seed})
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
