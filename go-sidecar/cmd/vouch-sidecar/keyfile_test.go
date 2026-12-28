package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"

	"github.com/cloudflare/circl/sign"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// identityFromKeyFile reads identity-file text the way the keystore reads a
// saved identity. --key no longer takes this format (it takes a Multikey key
// file), but the keystore still does, so the identity-file rules are tested
// through it.
func identityFromKeyFile(raw []byte) (seed []byte, did string, pq sign.PrivateKey, err error) {
	dir, err := os.MkdirTemp("", "keystore")
	if err != nil {
		return nil, "", nil, err
	}
	defer os.RemoveAll(dir)
	var top map[string]any
	_ = json.Unmarshal(raw, &top)
	did, _ = top["id"].(string)
	if did == "" {
		did = testDID
	}
	path, err := keystorePath(dir, did)
	if err != nil {
		return nil, "", nil, err
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return nil, "", nil, err
	}
	id, err := identityFromKeystore(dir, did, "", nil)
	return id.seed, id.did, id.mldsa, err
}

func newPQKey(t *testing.T) sign.PrivateKey {
	t.Helper()
	_, key, err := mldsa44.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestMultikeyKeyFileRoundTrip(t *testing.T) {
	seed := seedOf(7)
	pq := newPQKey(t)
	for name, key := range map[string]sign.PrivateKey{"Ed25519 only": nil, "with ML-DSA-44": pq} {
		raw, err := encodeKeyFile(testDID, seed, key)
		if err != nil {
			t.Fatal(err)
		}
		id, err := parseKeyFile(raw)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if id.did != testDID || !bytes.Equal(id.seed, seed) || (key == nil) != (id.mldsa == nil) {
			t.Fatalf("%s: read back %+v", name, id)
		}
		if key != nil && !id.mldsa.Equal(key) {
			t.Fatalf("%s: ML-DSA-44 key differs", name)
		}
	}
}

func keyFileDoc(t *testing.T, edit func(doc map[string]any, methods []map[string]any)) []byte {
	t.Helper()
	raw, err := encodeKeyFile(testDID, seedOf(7), newPQKey(t))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	json.Unmarshal(raw, &doc)
	var methods []map[string]any
	for _, m := range doc["verificationMethod"].([]any) {
		methods = append(methods, m.(map[string]any))
	}
	edit(doc, methods)
	list := make([]any, len(methods))
	for i, m := range methods {
		list[i] = m
	}
	doc["verificationMethod"] = list
	return mustJSON(t, doc)
}

func TestBadMultikeyKeyFilesAreRefused(t *testing.T) {
	otherSecret, _ := signer.EncodeSecretMultikey("Ed25519", seedOf(8))
	otherPublic, _ := signer.EncodeEd25519Public(ed25519.NewKeyFromSeed(seedOf(8)).Public().(ed25519.PublicKey))
	cases := map[string]struct {
		raw  []byte
		want string
	}{
		"no id":            {keyFileDoc(t, func(d map[string]any, _ []map[string]any) { delete(d, "id") }), `"id" is a DID`},
		"id not a DID":     {keyFileDoc(t, func(d map[string]any, _ []map[string]any) { d["id"] = "agent" }), `"id" is a DID`},
		"unknown member":   {keyFileDoc(t, func(d map[string]any, _ []map[string]any) { d["private_key"] = "x" }), "unknown member"},
		"no methods":       {mustJSON(t, map[string]any{"id": testDID, "verificationMethod": []any{}}), "list of Multikey"},
		"wrong type":       {keyFileDoc(t, func(_ map[string]any, m []map[string]any) { m[0]["type"] = "JsonWebKey" }), `"Multikey"`},
		"other controller": {keyFileDoc(t, func(_ map[string]any, m []map[string]any) { m[0]["controller"] = "did:web:x" }), "controller"},
		"public mismatch":  {keyFileDoc(t, func(_ map[string]any, m []map[string]any) { m[0]["publicKeyMultibase"] = otherPublic }), "does not match"},
		"secret mismatch":  {keyFileDoc(t, func(_ map[string]any, m []map[string]any) { m[0]["secretKeyMultibase"] = otherSecret }), "does not match"},
		"public as secret": {keyFileDoc(t, func(_ map[string]any, m []map[string]any) { m[0]["secretKeyMultibase"] = m[0]["publicKeyMultibase"] }), "public key"},
		"wrong slot":       {keyFileDoc(t, func(_ map[string]any, m []map[string]any) { m[0]["id"] = testDID + "#key-9" }), "#key-1"},
		"pq in key-1":      {keyFileDoc(t, func(_ map[string]any, m []map[string]any) { m[1]["id"] = testDID + "#key-1" }), "#key-2"},
		"two Ed25519":      {keyFileDoc(t, func(_ map[string]any, m []map[string]any) { m[1] = m[0] }), "two Ed25519"},
		"no Ed25519":       {keyFileDoc(t, func(d map[string]any, m []map[string]any) { m[0] = m[1]; d["x"] = nil; delete(d, "x") }), "two ML-DSA keys"},
		"extra in method":  {keyFileDoc(t, func(_ map[string]any, m []map[string]any) { m[0]["d"] = "x" }), "unknown member"},
	}
	for name, c := range cases {
		_, err := parseKeyFile(c.raw)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	// Only the ML-DSA-44 key.
	pqOnly := keyFileDoc(t, func(_ map[string]any, m []map[string]any) { m[0] = m[1] })
	pqOnly = bytes.Replace(pqOnly, []byte(`},{`), []byte(`},{`), 1)
	var doc map[string]any
	json.Unmarshal(pqOnly, &doc)
	doc["verificationMethod"] = doc["verificationMethod"].([]any)[:1]
	if _, err := parseKeyFile(mustJSON(t, doc)); err == nil || !strings.Contains(err.Error(), "no Ed25519 key") {
		t.Fatalf("key file without an Ed25519 key: %v", err)
	}
}

// --key takes the Multikey key file only. An older JWK or identity file is
// refused with the command that converts it, never read quietly.
func TestKeyFlagTakesOnlyTheMultikeyKeyFile(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, raw []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	raw, _ := encodeKeyFile(testDID, seedOf(7), nil)
	id, err := resolveIdentity(keyOptions{keyPath: write("key.json", raw)})
	if err != nil || id.did != testDID || id.source != keyFromFile || !bytes.Equal(id.seed, seedOf(7)) {
		t.Fatalf("Multikey key file: %+v %v", id, err)
	}
	if _, err := resolveIdentity(keyOptions{keyPath: write("key.json", raw), did: "did:web:other.example.com"}); err == nil {
		t.Fatal("a key file for another DID was used")
	}
	for name, older := range map[string][]byte{
		"bare JWK":      mustJSON(t, privateJWK(t, seedOf(7))),
		"identity file": identityFile(t, testDID, seedOf(7)),
	} {
		_, err := resolveIdentity(keyOptions{keyPath: write(name, older), did: testDID})
		if err == nil || !strings.Contains(err.Error(), "vouch keys convert") {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestKeyFromTheKeyring(t *testing.T) {
	raw, _ := encodeKeyFile(testDID, seedOf(7), nil)
	saved := map[string]string{testDID: string(raw)}
	var asked []string
	defer func(old func(string, string) (string, error)) { keyringReader = old }(keyringReader)
	keyringReader = func(service, account string) (string, error) {
		asked = append(asked, service+"|"+account)
		if text, ok := saved[account]; ok && service == "vouch-protocol" {
			return text, nil
		}
		return "", errors.New("no such entry")
	}
	id, err := resolveIdentity(keyOptions{keyPath: "keyring:" + testDID})
	if err != nil || id.did != testDID || id.source != keyFromKeyring || !bytes.Equal(id.seed, seedOf(7)) {
		t.Fatalf("keyring key: %+v %v", id, err)
	}
	if asked[0] != "vouch-protocol|"+testDID {
		t.Fatalf("looked up %v", asked)
	}
	for _, bad := range []string{"keyring:", "keyring:agent", "keyring:did:web:a b", "keyring:did:web:" + strings.Repeat("a", 2049)} {
		if _, err := resolveIdentity(keyOptions{keyPath: bad}); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
	if _, err := resolveIdentity(keyOptions{keyPath: "keyring:did:web:missing.example.com"}); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("missing entry: %v", err)
	}
	if _, err := resolveIdentity(keyOptions{keyPath: "keyring:" + testDID, did: "did:web:other.example.com"}); err == nil {
		t.Fatal("a keyring key for another DID was used")
	}
	// An entry saved under one DID that holds another identity's key.
	saved["did:web:swapped.example.com"] = string(raw)
	if _, err := resolveIdentity(keyOptions{keyPath: "keyring:did:web:swapped.example.com"}); err == nil || !strings.Contains(err.Error(), "holds the key of") {
		t.Fatalf("swapped entry: %v", err)
	}
	// The old formats are refused: the old signing daemon's PEM, and the
	// JWK blob the 3.x Python keystore saved.
	saved["did:web:pem.example.com"] = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIA==\n-----END PRIVATE KEY-----"
	saved["did:web:jwk.example.com"] = `{"did":"did:web:jwk.example.com","private_key_jwk":"{}","public_key_jwk":"{}"}`
	for _, did := range []string{"did:web:pem.example.com", "did:web:jwk.example.com"} {
		if _, err := resolveIdentity(keyOptions{keyPath: "keyring:" + did}); err == nil {
			t.Fatalf("an old keyring entry for %s was read", did)
		}
	}
}

// The Linux keyring is read through secret-tool, with the names as arguments.
func TestSecretToolLookup(t *testing.T) {
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + argsFile + "\nprintf 'the-key-file\\n'\n"
	if err := os.WriteFile(filepath.Join(dir, "secret-tool"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	text, err := keyringCommand(context.Background(), "secret-tool", "lookup", "service", "vouch-protocol:a;b", "username", "a;b")
	if err != nil || text != "the-key-file" {
		t.Fatalf("%q %v", text, err)
	}
	args, _ := os.ReadFile(argsFile)
	if string(args) != "lookup\nservice\nvouch-protocol:a;b\nusername\na;b\n" {
		t.Fatalf("arguments %q", args)
	}
	if _, err := keyringCommand(context.Background(), "no-such-tool"); err == nil || !strings.Contains(err.Error(), "not installed") {
		t.Fatalf("missing tool: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Desktop options: browser origins, the token, consent, content signing
// ---------------------------------------------------------------------------

const extOrigin = "chrome-extension://abcdefghijklmnop"

type fakeAsker struct {
	answer bool
	asked  []string
}

func (f *fakeAsker) Ask(_ context.Context, _, question string) bool {
	f.asked = append(f.asked, question)
	return f.answer
}

func desktopHandler(t *testing.T, mode string, ask *fakeAsker) http.Handler {
	t.Helper()
	return localHandler(t, newTestSigner(t), serverConfig{
		token:          "tok",
		allowedOrigins: map[string]bool{extOrigin: true},
		consent:        &consentPolicy{mode: mode, ask: ask},
	})
}

func fromOrigin(origin string, token string) func(*http.Request) {
	return func(r *http.Request) {
		r.Header.Set("Origin", origin)
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
	}
}

func TestBrowserOriginsAreCheckedBeforeAnything(t *testing.T) {
	ask := &fakeAsker{answer: true}
	h := desktopHandler(t, consentAlways, ask)
	for _, path := range []string{"/health", "/did", "/sign", "/sign/content"} {
		rec := do(t, h, http.MethodGet, path, "", fromOrigin("https://evil.example.com", "tok"))
		if rec.Code != http.StatusForbidden || rec.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Fatalf("%s from another origin: %d %v", path, rec.Code, rec.Header())
		}
		// A browser caller always needs the token, even for /health.
		rec = do(t, h, http.MethodGet, path, "", fromOrigin(extOrigin, ""))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s without a token: %d", path, rec.Code)
		}
	}
	rec := do(t, h, http.MethodGet, "/health", "", fromOrigin(extOrigin, "tok"))
	if rec.Code != http.StatusOK || rec.Header().Get("Access-Control-Allow-Origin") != extOrigin {
		t.Fatalf("allowed origin: %d %v", rec.Code, rec.Header())
	}
	rec = do(t, h, http.MethodOptions, "/sign/content", "", fromOrigin(extOrigin, ""), func(r *http.Request) {
		r.Header.Set("Access-Control-Request-Method", "POST")
	})
	if rec.Code != http.StatusNoContent || !strings.Contains(rec.Header().Get("Access-Control-Allow-Headers"), "Authorization") {
		t.Fatalf("preflight: %d %v", rec.Code, rec.Header())
	}
	// Two Origin headers are refused.
	rec = do(t, h, http.MethodGet, "/health", "", func(r *http.Request) {
		r.Header.Add("Origin", extOrigin)
		r.Header.Add("Origin", "https://evil.example.com")
		r.Header.Set("Authorization", "Bearer tok")
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("two origins: %d", rec.Code)
	}
	// With no origin allowed at all, every browser request is refused.
	plain := localHandler(t, newTestSigner(t), serverConfig{})
	if rec := do(t, plain, http.MethodGet, "/health", "", fromOrigin(extOrigin, "")); rec.Code != http.StatusForbidden {
		t.Fatalf("no allowed origins: %d", rec.Code)
	}
	if len(ask.asked) != 0 {
		t.Fatalf("asked for consent on refused requests: %v", ask.asked)
	}
}

func TestConsentBeforeSigningAnIntent(t *testing.T) {
	ask := &fakeAsker{answer: false}
	h := desktopHandler(t, consentAlways, ask)
	rec := do(t, h, http.MethodPost, "/sign", goodIntent, fromOrigin(extOrigin, "tok"))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "denied by user") {
		t.Fatalf("denied: %d %s", rec.Code, rec.Body.String())
	}
	if len(ask.asked) != 1 || !strings.Contains(ask.asked[0], extOrigin) || !strings.Contains(ask.asked[0], "read.file") {
		t.Fatalf("question %v", ask.asked)
	}
	ask.answer = true
	if rec := do(t, h, http.MethodPost, "/sign", goodIntent, bearer("tok")); rec.Code != http.StatusOK {
		t.Fatalf("approved: %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(ask.asked[1], localProgram) {
		t.Fatalf("a local program is named as such: %v", ask.asked[1])
	}
}

func TestFirstUseAsksOncePerCaller(t *testing.T) {
	ask := &fakeAsker{answer: false}
	h := desktopHandler(t, consentFirstUse, ask)
	// A denial is not remembered: the next request asks again.
	for i := 0; i < 2; i++ {
		if rec := do(t, h, http.MethodPost, "/sign", goodIntent, fromOrigin(extOrigin, "tok")); rec.Code != http.StatusForbidden {
			t.Fatalf("denied: %d", rec.Code)
		}
	}
	ask.answer = true
	for i := 0; i < 3; i++ {
		if rec := do(t, h, http.MethodPost, "/sign", goodIntent, fromOrigin(extOrigin, "tok")); rec.Code != http.StatusOK {
			t.Fatalf("approved once: %d %s", rec.Code, rec.Body.String())
		}
	}
	if len(ask.asked) != 3 {
		t.Fatalf("asked %d times, want 3 (two denials, one approval)", len(ask.asked))
	}
	// A local program is another caller: it is asked on its own.
	ask.answer = false
	if rec := do(t, h, http.MethodPost, "/sign", goodIntent, bearer("tok")); rec.Code != http.StatusForbidden || len(ask.asked) != 4 {
		t.Fatalf("local program: %d, asked %d", rec.Code, len(ask.asked))
	}
}

// First-use approval of action credentials never covers free text: every
// content signature is asked about, and a grant is asked about apart.
func TestFirstUseApprovalDoesNotCoverContentOrGrants(t *testing.T) {
	ask := &fakeAsker{answer: true}
	h := desktopHandler(t, consentFirstUse, ask)
	if rec := do(t, h, http.MethodPost, "/sign", goodIntent, fromOrigin(extOrigin, "tok")); rec.Code != http.StatusOK {
		t.Fatalf("approved: %d %s", rec.Code, rec.Body.String())
	}
	if len(ask.asked) != 1 {
		t.Fatalf("asked %d times", len(ask.asked))
	}
	ask.answer = false
	rec := do(t, h, http.MethodPost, "/sign/content", `{"content":"I authorize wire transfer $100000"}`, fromOrigin(extOrigin, "tok"))
	if rec.Code != http.StatusForbidden || len(ask.asked) != 2 {
		t.Fatalf("content after a first-use approval: %d, asked %d", rec.Code, len(ask.asked))
	}
	ask.answer = true
	for i := 0; i < 2; i++ {
		if rec := do(t, h, http.MethodPost, "/sign/content", `{"content":"x"}`, fromOrigin(extOrigin, "tok")); rec.Code != http.StatusOK {
			t.Fatalf("content approved: %d", rec.Code)
		}
	}
	if len(ask.asked) != 4 {
		t.Fatalf("content was not asked about every time: asked %d, want 4", len(ask.asked))
	}
	c := &consentPolicy{mode: consentFirstUse, ask: ask}
	ctx := context.Background()
	ok, signed := c.approve(ctx, consentForCredential, extOrigin, "q")
	if !ok || len(ask.asked) != 5 {
		t.Fatal("first credential question")
	}
	signed()
	ask.answer = false
	if ok, _ := c.approve(ctx, consentForGrant, extOrigin, "q"); ok || len(ask.asked) != 6 {
		t.Fatal("a grant rode on a credential approval")
	}
	if ok, _ := c.approve(ctx, consentForCredential, extOrigin, "q"); !ok || len(ask.asked) != 6 {
		t.Fatal("the credential approval was not remembered")
	}
}

func TestContentSigning(t *testing.T) {
	ask := &fakeAsker{answer: true}
	h := desktopHandler(t, consentAlways, ask)
	rec := do(t, h, http.MethodPost, "/sign/content", `{"content":"Hello, world"}`, fromOrigin(extOrigin, "tok"))
	if rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	answer := decode(t, rec)
	if answer["origin"] != extOrigin || answer["did"] != testDID || !verifyContentSignature("Hello, world", answer) {
		t.Fatalf("answer %v", answer)
	}
	if verifyContentSignature("Hello, World", answer) {
		t.Fatal("the signature covers other content")
	}
	answer["origin"] = "https://elsewhere.example.com"
	if verifyContentSignature("Hello, world", answer) {
		t.Fatal("the signature does not cover the origin")
	}
	// The origin is the browser's, never a body field.
	rec = do(t, h, http.MethodPost, "/sign/content", `{"content":"x","origin":"https://bank.example.com"}`, fromOrigin(extOrigin, "tok"))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "unknown field") {
		t.Fatalf("origin in the body: %d %s", rec.Code, rec.Body.String())
	}
	for _, body := range []string{`{"content":""}`, `{"content":5}`, `{}`, `[]`} {
		if rec := do(t, h, http.MethodPost, "/sign/content", body, fromOrigin(extOrigin, "tok")); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: %d", body, rec.Code)
		}
	}
	ask.answer = false
	if rec := do(t, h, http.MethodPost, "/sign/content", `{"content":"x"}`, fromOrigin(extOrigin, "tok")); rec.Code != http.StatusForbidden {
		t.Fatalf("denied: %d", rec.Code)
	}
	// Without signing.consent, nothing signs free text.
	off := desktopHandler(t, consentNever, ask)
	if rec := do(t, off, http.MethodPost, "/sign/content", `{"content":"x"}`, fromOrigin(extOrigin, "tok")); rec.Code != http.StatusNotFound {
		t.Fatalf("consent off: %d", rec.Code)
	}
	// A local program needs the token too when one is set.
	if rec := do(t, h, http.MethodPost, "/sign/content", `{"content":"x"}`); rec.Code != http.StatusUnauthorized {
		t.Fatalf("no token: %d", rec.Code)
	}
}

func TestTokenFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), ".vouch")
	token, path, err := tokenFromFile(dir)
	if err != nil || len(token) < 40 {
		t.Fatalf("%q %v", token, err)
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("token file mode %v", info.Mode())
	}
	again, _, err := tokenFromFile(dir)
	if err != nil || again != token {
		t.Fatalf("the saved token is reused: %q %v", again, err)
	}
	os.Chmod(path, 0o644)
	if _, _, err := tokenFromFile(dir); err == nil {
		t.Fatal("a token file others can read was used")
	}
}

func TestOriginFlag(t *testing.T) {
	var o originList
	if err := o.Set("chrome-extension://a, moz-extension://b"); err != nil || len(o) != 2 {
		t.Fatalf("%v %v", o, err)
	}
	for _, bad := range []string{"*", "null", "example.com"} {
		if err := o.Set(bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
	if checkConsentMode("sometimes") == nil || checkConsentMode("prompt") == nil || checkConsentMode(consentFirstUse) != nil {
		t.Fatal("consent modes")
	}
}

func bearer(token string) func(*http.Request) {
	return func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+token) }
}
