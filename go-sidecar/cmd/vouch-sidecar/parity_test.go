package main

// The answers the Python sidecar gives, request by request, file by file.

import (
	"bufio"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// esc writes the JSON escape backslash-u for each "~u" in a test text.
func esc(text string) string { return strings.ReplaceAll(text, "~u", "\\u") }

const okIntent = `{"action":"read","target":"t","resource":"https://r.example/x"}`

func withIntent(extra string) string {
	if extra == "" {
		return `{"intent":` + okIntent + `}`
	}
	return `{"intent":` + okIntent + `,` + extra + `}`
}

func intentWith(member string) string {
	return `{"intent":{"action":"read","target":"t","resource":"https://r.example/x",` + member + `}}`
}

func answer(t *testing.T, h http.Handler, path, body string) (int, string) {
	t.Helper()
	rec := do(t, h, http.MethodPost, path, esc(body), func(r *http.Request) { r.Header.Set("Content-Type", "application/json") })
	return rec.Code, strings.TrimSpace(rec.Body.String())
}

func TestBodyErrorsFollowThePythonOrder(t *testing.T) {
	h := localHandler(t, newTestSigner(t), serverConfig{})
	nest := func(n int, inner string) string { return strings.Repeat("[", n) + inner + strings.Repeat("]", n) }
	for body, want := range map[string]string{
		// Not JSON, however it starts.
		``: notJSONText, `   `: notJSONText, `garbage`: notJSONText, `NaN`: notJSONText, `Infinity`: notJSONText,
		`{"intent":`: notJSONText, `{"intent":}`: notJSONText, `[1,2`: notJSONText, `{} {}`: notJSONText,
		withIntent("") + " x": notJSONText, `{"a":1}{"b":2}`: notJSONText,
		intentWith(`"n":NaN`): notJSONText, intentWith(`"n":Infinity`): notJSONText, intentWith(`"n":-Infinity`): notJSONText,
		intentWith(`"n":+1`): notJSONText, intentWith(`"n":01`): notJSONText, intentWith(`"n":0x10`): notJSONText,
		intentWith(`"n":1.`): notJSONText, intentWith("\"note\":\"a\tb\""): notJSONText,
		"\xef\xbb\xbf" + withIntent(""): notJSONText,
		intentWith("\"n\":\"\xff\""):    notJSONText, intentWith("\"n\":\"\xed\xa0\x80\""): notJSONText,
		// The first problem in document order wins.
		`[1e400]`:                         numberLimitText,
		`{"a":1e400`:                      numberLimitText,
		`{"a":{"b":1,"b":2},"c":1e400}`:   repeatText,
		`{"c":1e400,"a":{"b":1,"b":2}}`:   numberLimitText,
		`[{"a":1,"a":2}]`:                 repeatText,
		withIntent(`"x":[{"a":1,"a":1}]`): repeatText,
		`{"intent":` + okIntent + `,"~u0069ntent":` + okIntent + `}`: repeatText,
		// Lone surrogates are text that is not Unicode, also in names, and
		// two different ones are not a repeat.
		withIntent(`"~ud800":1,"~ud801":2`): notUnicodeText,
		withIntent(`"~ufffd":1,"~ud800":2`): notUnicodeText,
		intentWith(`"note":"~udc00"`):       notUnicodeText,
		`["~ud800"]`:                        notUnicodeText,
		// Then the shape.
		`[]`: notObjectText, `"x"`: notObjectText, `1`: notObjectText, `null`: notObjectText, `true`: notObjectText,
		// Depth comes first of all.
		intentWith(`"x":` + nest(70, `"~ud800"`)): tooDeepText,
		`{"a":1e400,"x":` + nest(70, "") + `}`:    tooDeepText,
		nest(65, ""):                              tooDeepText,
		strings.Repeat("[", 70):                   tooDeepText,
		intentWith(`"x":` + nest(2000, "1")):      tooDeepText,
	} {
		code, text := answer(t, h, "/sign", body)
		if code != http.StatusBadRequest || text != want {
			t.Errorf("%.80q: %d %q, want %q", esc(body), code, text, want)
		}
	}
	for _, body := range []string{withIntent(""), "\n" + withIntent("") + "\n", intentWith(`"note":"~ud83d~ude00"`),
		intentWith(`"n":9007199254740991.4`), intentWith(`"n":1e-400`), intentWith(`"x":` + nest(61, "1"))} {
		if code, text := answer(t, h, "/sign", body); code != http.StatusOK {
			t.Errorf("%.80q: %d %s", body, code, text)
		}
	}
}

func TestMembersAreCheckedInThePythonOrder(t *testing.T) {
	s := newTestSigner(t)
	h := localHandler(t, s, serverConfig{defaultValidSeconds: 300, maxValidSeconds: 3600, allowedActions: map[string]bool{"read": true}})
	const validityText = "validity must be between 1 and 3600 seconds; leave it out for the default of 300"
	for body, want := range map[string]string{
		// Intent checks, the allow-list and the post-quantum check come before
		// any other member's type.
		`{"intent":{"action":"read","resource":"r"},"validSeconds":"x"}`:               "intent.target is required and must be a string",
		`{"intent":{"action":"read","resource":"r"},"reputationScore":"x"}`:            "intent.target is required and must be a string",
		`{"intent":{"action":"write","target":"t","resource":"r"},"validSeconds":"x"}`: "this sidecar does not sign that action",
		withIntent(`"validSeconds":"x"`):                                               "validSeconds must be a whole number of seconds",
		withIntent(`"validSeconds":"60"`):                                              "validSeconds must be a whole number of seconds",
		withIntent(`"validSeconds":1.0`):                                               "validSeconds must be a whole number of seconds",
		withIntent(`"validSeconds":true`):                                              "validSeconds must be a whole number of seconds",
		withIntent(`"validSeconds":[60]`):                                              "validSeconds must be a whole number of seconds",
		withIntent(`"validSeconds":1e1`):                                               "validSeconds must be a whole number of seconds",
		withIntent(`"valid_seconds":60.5`):                                             "validSeconds must be a whole number of seconds",
		withIntent(`"validSeconds":60,"valid_seconds":"x"`):                            "",
		withIntent(`"validSeconds":null,"valid_seconds":"x"`):                          "validSeconds must be a whole number of seconds",
		withIntent(`"validSeconds":-1`):                                                validityText,
		withIntent(`"validSeconds":3601`):                                              validityText,
		withIntent(`"reputationScore":5.0`):                                            "reputationScore must be a whole number",
		withIntent(`"reputationScore":"5"`):                                            "reputationScore must be a whole number",
		withIntent(`"reputationScore":true`):                                           "reputationScore must be a whole number",
		withIntent(`"reputationScore":[]`):                                             "reputationScore must be a whole number",
		withIntent(`"delegationChain":[null]`):                                         "delegationChain must be a list of objects",
		withIntent(`"delegationChain":[1]`):                                            "delegationChain must be a list of objects",
		withIntent(`"delegationChain":[[]]`):                                           "delegationChain must be a list of objects",
		withIntent(`"delegationChain":{"a":1}`):                                        "delegationChain must be a list of objects",
		withIntent(`"delegationChain":true`):                                           "delegationChain must be a list of objects",
		withIntent(`"delegationChain":"x"`):                                            "delegationChain must be a list of objects",
		withIntent(`"credentialStatus":[]`):                                            "credentialStatus must be an object",
		withIntent(`"credentialStatus":false`):                                         "credentialStatus must be an object",
		withIntent(`"credentialStatus":0`):                                             "credentialStatus must be an object",
	} {
		code, text := answer(t, h, "/sign", body)
		if want == "" {
			if code != http.StatusOK {
				t.Errorf("%s: %d %s", body, code, text)
			}
			continue
		}
		if code < 400 || text != want {
			t.Errorf("%s: %d %q, want %q", body, code, text, want)
		}
	}
}

func TestFalseValuesMeanTheDefault(t *testing.T) {
	s := newTestSigner(t)
	pub := ed25519.PublicKey(mustPublicKey(t, s))
	h := localHandler(t, s, serverConfig{defaultValidSeconds: 300, maxValidSeconds: 3600})
	for _, value := range []string{"0", "-0", "false", `""`, "[]", "{}", "null", "0.0", "-0.0", "1e-400", "[ ]", "{ }"} {
		for _, name := range []string{"validSeconds", "valid_seconds"} {
			rec := do(t, h, http.MethodPost, "/sign", withIntent(`"`+name+`":`+value))
			if rec.Code != http.StatusOK || window(t, decode(t, rec)) != 300*time.Second {
				t.Fatalf("%s %s: %d %s", name, value, rec.Code, rec.Body.String())
			}
		}
	}
	rec := do(t, h, http.MethodPost, "/sign", withIntent(`"validSeconds":false,"valid_seconds":60`))
	if rec.Code != http.StatusOK || window(t, decode(t, rec)) != 60*time.Second {
		t.Fatalf("valid_seconds after a false validSeconds: %d %s", rec.Code, rec.Body.String())
	}
	// A false delegationChain is no chain; a chain of objects is signed as sent
	// and the credential verifies.
	for _, value := range []string{"[]", "{}", "0", "false", `""`, "null"} {
		rec := do(t, h, http.MethodPost, "/sign", withIntent(`"delegationChain":`+value))
		cred := decode(t, rec)
		if _, has := cred["credentialSubject"].(map[string]any)["delegationChain"]; rec.Code != http.StatusOK || has {
			t.Fatalf("delegationChain %s: %d %v", value, rec.Code, cred)
		}
	}
	for _, value := range []string{`[{}]`, `[{"a":null}]`, `[{"a":1},{"b":[1,2]}]`} {
		rec := do(t, h, http.MethodPost, "/sign", withIntent(`"delegationChain":`+value))
		if rec.Code != http.StatusOK {
			t.Fatalf("delegationChain %s: %d %s", value, rec.Code, rec.Body.String())
		}
		cred := decode(t, rec)
		var want any
		json.Unmarshal([]byte(value), &want)
		got, _ := json.Marshal(cred["credentialSubject"].(map[string]any)["delegationChain"])
		wantText, _ := json.Marshal(want)
		if string(got) != string(wantText) {
			t.Fatalf("delegationChain %s came back as %s", value, got)
		}
		if ok, err := signer.VerifyDataIntegrityProof(cred, pub); !ok || err != nil {
			t.Fatalf("delegationChain %s: the credential does not verify: %v", value, err)
		}
	}
}

func mustPublicKey(t *testing.T, s *signer.Signer) []byte {
	t.Helper()
	multikey, err := s.PublicKeyMultikey()
	if err != nil {
		t.Fatal(err)
	}
	_, raw, err := signer.MultikeyDecode(multikey)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestPayloadMembersBelongToThePayloadForm(t *testing.T) {
	h := localHandler(t, newTestSigner(t), serverConfig{})
	// The intent form never reads them, as the Python sidecar never does.
	for _, extra := range []string{`"sensitive":"yes"`, `"expiry_seconds":"x"`, `"recipient_kem_public_key":5`, `"payload":null`} {
		if code, text := answer(t, h, "/sign", withIntent(extra)); code != http.StatusOK {
			t.Fatalf("%s: %d %s", extra, code, text)
		}
	}
	payload := `{"payload":{"action":"read"},`
	for body, want := range map[string]string{
		payload + `"sensitive":"yes"}`:              "sensitive must be true or false",
		payload + `"expiry_seconds":"x"}`:           "expiry_seconds must be a whole number of seconds",
		payload + `"expiry_seconds":1.5}`:           "expiry_seconds must be a whole number of seconds",
		payload + `"recipient_kem_public_key":5}`:   "recipient_kem_public_key must be a string",
		`{"payload":[1]}`:                           "payload must be an object",
		`{"payload":{"action":"read"},"intent":{}}`: "send either intent or payload, not both",
	} {
		if code, text := answer(t, h, "/sign", body); code != http.StatusBadRequest || text != want {
			t.Errorf("%s: %d %q, want %q", body, code, text, want)
		}
	}
	if code, text := answer(t, h, "/sign", payload+`"validSeconds":"x","sensitive":null}`); code != http.StatusOK {
		t.Fatalf("the payload form: %d %s", code, text)
	}
}

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

func rawExchange(t *testing.T, addr, request string) (int, string, time.Duration) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	started := time.Now()
	if _, err := conn.Write([]byte(request)); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("%q: %v", request, err)
	}
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, strings.TrimSpace(string(body)), time.Since(started)
}

func TestHTTPLayerMatchesTheOtherSidecars(t *testing.T) {
	srv := httptest.NewServer(localHandler(t, newTestSigner(t), serverConfig{}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	post := func(target, headers, body string) string {
		return "POST " + target + " HTTP/1.1\r\nHost: 127.0.0.1\r\n" + headers +
			"Content-Length: " + itoa(len(body)) + "\r\n\r\n" + body
	}
	const ct = "Content-Type: application/json\r\n"
	intent := withIntent("")
	for name, c := range map[string]struct {
		request string
		status  int
		text    string
	}{
		"exact path":    {post("/sign", ct, intent), 200, ""},
		"query":         {post("/sign?x=1", ct, intent), 200, ""},
		"double slash":  {post("//sign", ct, intent), 404, "not found"},
		"dot segment":   {post("/./sign", ct, intent), 404, "not found"},
		"percent":       {post("/%73ign", ct, intent), 404, "not found"},
		"trailing":      {post("/sign/", ct, intent), 404, "not found"},
		"absolute form": {post("http://127.0.0.1/sign", ct, intent), 400, "the request target must be a path"},
		"no Host": {"POST /sign HTTP/1.0\r\n" + ct + "Content-Length: " + itoa(len(intent)) + "\r\n\r\n" + intent,
			400, "invalid request: the request has no Host header"},
		"two Content-Types": {post("/sign", ct+ct, intent), 400, "invalid request: the request repeats the Content-Type header"},
		"two Authorizations": {post("/sign", ct+"Authorization: Bearer a\r\nAuthorization: Bearer b\r\n", intent),
			400, "invalid request: the request repeats the Authorization header"},
		"chunked": {"POST /sign HTTP/1.1\r\nHost: 127.0.0.1\r\n" + ct + "Transfer-Encoding: chunked\r\n\r\n" +
			itohex(len(intent)) + "\r\n" + intent + "\r\n0\r\n\r\n", 400, "invalid request: send the body with a Content-Length header"},
		"too large, no body": {"POST /sign HTTP/1.1\r\nHost: 127.0.0.1\r\n" + ct + "Content-Length: 2097152\r\n\r\n",
			413, "the request is too large"},
		"too large on another path": {"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2097152\r\n\r\n",
			413, "the request is too large"},
		"zone id":  {"GET /health HTTP/1.1\r\nHost: [::1%25lo]\r\n\r\n", 403, "this sidecar only answers local requests"},
		"bad port": {"GET /health HTTP/1.1\r\nHost: [::1]:123456\r\n\r\n", 403, "this sidecar only answers local requests"},
	} {
		status, text, took := rawExchange(t, addr, c.request)
		if status != c.status || (c.text != "" && text != c.text) {
			t.Errorf("%s: %d %q, want %d %q", name, status, text, c.status, c.text)
		}
		if took > 2*time.Second {
			t.Errorf("%s: took %v", name, took)
		}
	}
}

// Header values are used with the spaces and tabs around them removed, as
// in the Python and TypeScript sidecars.
func TestHeaderValuesAreTrimmed(t *testing.T) {
	srv := httptest.NewServer(localHandler(t, newTestSigner(t), serverConfig{token: "t0ken"}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	intent := withIntent("")
	for auth, want := range map[string]int{"Bearer t0ken \t": 200, "Bearer  t0ken": 401, "bearer t0ken": 401} {
		request := "POST /sign HTTP/1.1\r\nHost: 127.0.0.1:8877\r\nContent-Type: \tapplication/json \r\n" +
			"Authorization: " + auth + "\r\nContent-Length: " + itoa(len(intent)) + "\r\n\r\n" + intent
		if status, text, _ := rawExchange(t, addr, request); status != want {
			t.Fatalf("%q: %d %s", auth, status, text)
		}
	}
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func itohex(n int) string {
	const digits = "0123456789abcdef"
	if n == 0 {
		return "0"
	}
	var out []byte
	for ; n > 0; n /= 16 {
		out = append([]byte{digits[n%16]}, out...)
	}
	return string(out)
}

// ---------------------------------------------------------------------------
// Allow-lists
// ---------------------------------------------------------------------------

func TestAllowlistIsReadByExactNames(t *testing.T) {
	dir := t.TempDir()
	write := func(text string) string {
		path := filepath.Join(dir, "allow.json")
		if err := os.WriteFile(path, []byte(esc(text)), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for text, want := range map[string]string{
		`{"actions":[{"name":"read"}],"Actions":[{"name":"write"}]}`:                   "read",
		`{"actions":[1,"x",null,{"name":5},{"name":""},{"Name":"w"},{"name":"read"}]}`: "read",
		`{"actions":[{"name":"read"},{"name":"~ud800"}]}`:                              "read",
		`{"actions":[{"name":"~ud800"},{"name":"read"}]}`:                              "read",
		`{"actions":[{"name":"a"}],"actions":[{"name":"read"}]}`:                       "read",
		`{"issuer":"","actions":[{"name":"read"}]}`:                                    "read",
		`{"issuer":"` + testDID + `","actions":[{"name":"read"}]}`:                     "read",
	} {
		allowed, err := loadAllowlist(write(text), testDID)
		if err != nil || len(allowed) != 1 || !allowed[want] {
			t.Fatalf("%s: %v %v", text, allowed, err)
		}
	}
	// A name with a lone surrogate is a name that never matches.
	if allowed, err := loadAllowlist(write(`{"actions":[{"name":"~ud800"}]}`), testDID); err != nil || allowed == nil || len(allowed) != 0 {
		t.Fatalf("a lone surrogate name: %v %v", allowed, err)
	}
	nest := strings.Repeat("[", 64) + strings.Repeat("]", 64)
	for text, want := range map[string]string{
		`{"ACTIONS":[{"NAME":"read"}]}`:                                       "names no actions",
		`{"Actions":[{"name":"read"}]}`:                                       "names no actions",
		`{"actions":{"name":"read"}}`:                                         "names no actions",
		`{"actions":[{"name":NaN}]}`:                                          "is not valid JSON",
		`{"actions":[{"name":"read"}],"x":Infinity}`:                          "is not valid JSON",
		`{"actions":[{"name":"read"}],"x":` + nest + `}`:                      "nested too deeply (more than 64 levels)",
		`{"actions":[{"name":"read"}],"x":` + strings.Repeat("9", 4301) + `}`: "holds a number that is too long",
		`[{"name":"read"}]`:                                                   "is not an allow-list",
		`{"issuer":true,"actions":[{"name":"read"}]}`:                         "cannot be used: its issuer is not a DID",
		`{"issuer":0,"actions":[{"name":"read"}]}`:                            "cannot be used: its issuer is not a DID",
		`{"issuer":["did:web:x"],"actions":[{"name":"read"}]}`:                "cannot be used: its issuer is not a DID",
		`{"issuer":null,"actions":[{"name":"read"}]}`:                         "cannot be used: its issuer is not a DID",
		`{"issuer":{},"actions":[{"name":"read"}]}`:                           "cannot be used: its issuer is not a DID",
		`{"issuer":"did:web:other","actions":[{"name":"read"}]}`:              "but this sidecar signs as",
	} {
		if _, err := loadAllowlist(write(text), testDID); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("%.70s: %v, want %q", text, err, want)
		}
	}
}

// ---------------------------------------------------------------------------
// --key and identity files
// ---------------------------------------------------------------------------

func TestKeyPathFollowsLinksToARegularFile(t *testing.T) {
	dir := t.TempDir()
	// A Kubernetes Secret volume: key.json -> ..data/key.json -> ..2026/key.json.
	versioned := filepath.Join(dir, "..2026_11_28")
	os.Mkdir(versioned, 0o700)
	os.WriteFile(filepath.Join(versioned, "key.json"), identityFile(t, testDID, seedOf(5)), 0o600)
	os.Symlink("..2026_11_28", filepath.Join(dir, "..data"))
	os.Symlink(filepath.Join("..data", "key.json"), filepath.Join(dir, "key.json"))
	id, err := resolveIdentity(keyOptions{keyPath: filepath.Join(dir, "key.json")})
	if err != nil || id.did != testDID || id.source != keyFromFile {
		t.Fatalf("a linked key file: %v", err)
	}

	// The file a link leads to still gets the strict rules.
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skip("no FIFOs here")
	}
	os.Symlink(fifo, filepath.Join(dir, "to-fifo.json"))
	big := filepath.Join(dir, "big.json")
	os.WriteFile(big, make([]byte, maxIdentityFileBytes+1), 0o600)
	os.Symlink(big, filepath.Join(dir, "to-big.json"))
	os.Symlink(dir, filepath.Join(dir, "to-dir.json"))
	for name, want := range map[string]string{
		"fifo": "not a regular file", "to-fifo.json": "not a regular file", "to-big.json": "too large",
		"to-dir.json": "not a regular file", "missing.json": "cannot read the key file",
	} {
		done := make(chan error, 1)
		go func() {
			_, err := resolveIdentity(keyOptions{keyPath: filepath.Join(dir, name), did: testDID})
			done <- err
		}()
		select {
		case err := <-done:
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("%s: %v, want %q", name, err, want)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("%s: the read hung", name)
		}
	}

	// Files in the keystore are never read through a link, and one that
	// leads out of the keystore is not an identity saved there, as in Python.
	store := t.TempDir()
	path, _ := keystorePath(store, testDID)
	os.WriteFile(filepath.Join(store, "real"), identityFile(t, testDID, seedOf(5)), 0o600)
	os.Symlink(filepath.Join(store, "real"), path)
	if _, err := resolveIdentity(keyOptions{did: testDID, keystoreDir: store}); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("a linked keystore file: %v", err)
	}
	os.Remove(path)
	os.Symlink(filepath.Join(versioned, "key.json"), path)
	if _, err := resolveIdentity(keyOptions{did: testDID, keystoreDir: store}); err == nil || !strings.Contains(err.Error(), "no signing key") {
		t.Fatalf("a keystore link that leads elsewhere: %v", err)
	}
}

func TestKeyFileNeedsAPublicKeyOnlyWhenItsIDIsText(t *testing.T) {
	without := func(edit func(map[string]any)) []byte {
		return editedIdentity(t, func(d map[string]any) {
			delete(d, "public_key")
			edit(d)
		})
	}
	other := privateJWK(t, seedOf(9))
	otherPublic := string(mustJSON(t, map[string]string{"kty": "OKP", "crv": "Ed25519", "x": other["x"]}))
	for name, raw := range map[string][]byte{
		"id null":              without(func(d map[string]any) { d["id"] = nil }),
		"id false":             without(func(d map[string]any) { d["id"] = false }),
		"id 5, other key":      editedIdentity(t, func(d map[string]any) { d["id"] = 5; d["public_key"] = otherPublic }),
		"no id, no public key": without(func(d map[string]any) { delete(d, "id") }),
	} {
		if _, _, _, err := identityFromKeyFile(raw); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	for name, raw := range map[string][]byte{
		"id text, no public key":  without(func(map[string]any) {}),
		"id empty, no public key": without(func(d map[string]any) { d["id"] = "" }),
	} {
		if _, _, _, err := identityFromKeyFile(raw); err == nil || !strings.Contains(err.Error(), "it has no public key") {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestPaddedXIsRefusedOnEveryPath(t *testing.T) {
	jwk := privateJWK(t, seedOf(5))
	padded := jwk["x"] + "="
	// A bare JWK.
	bare := mustJSON(t, map[string]string{"kty": "OKP", "crv": "Ed25519", "d": jwk["d"], "x": padded})
	if _, _, _, err := identityFromKeyFile(bare); err == nil {
		t.Fatal("bare JWK with a padded x was accepted")
	}
	// The private JWK inside an identity file, by --key and in the keystore.
	privatePadded := editedIdentity(t, func(d map[string]any) {
		d["private_key"] = string(mustJSON(t, map[string]string{"kty": "OKP", "crv": "Ed25519", "d": jwk["d"], "x": padded}))
	})
	publicPadded := editedIdentity(t, func(d map[string]any) {
		d["public_key"] = string(mustJSON(t, map[string]string{"kty": "OKP", "crv": "Ed25519", "x": padded}))
	})
	for name, raw := range map[string][]byte{"private x": privatePadded, "public x": publicPadded} {
		if _, _, _, err := identityFromKeyFile(raw); err == nil {
			t.Fatalf("--key %s padded: accepted", name)
		}
		dir := t.TempDir()
		writeRaw(t, dir, testDID, raw)
		if _, err := resolveIdentity(keyOptions{did: testDID, keystoreDir: dir}); err == nil {
			t.Fatalf("keystore %s padded: accepted", name)
		}
	}
}

func TestIdentityFilesAreReadAsStrictlyAsPython(t *testing.T) {
	good := string(identityFile(t, testDID, seedOf(5)))
	member := func(text string) []byte { return []byte(strings.Replace(good, "{", "{"+text+",", 1)) }
	nest := strings.Repeat("[", 64) + strings.Repeat("]", 64)
	for name, c := range map[string]struct {
		raw  []byte
		want string
	}{
		"a JSON list":        {[]byte("[" + good + "]"), "it is not a JSON object"},
		"a JSON string":      {[]byte(`"x"`), "it is not a JSON object"},
		"too deep":           {member(`"zz":` + nest), "it is nested too deeply (more than 64 levels)"},
		"too deep, broken":   {[]byte(strings.Repeat("[", 65)), "it is nested too deeply (more than 64 levels)"},
		"long number":        {member(`"zz":` + strings.Repeat("1", 4301)), "it holds a number that is too long"},
		"NaN":                {member(`"zz":NaN`), "it is not valid JSON"},
		"repeat then number": {member(`"zz":1,"zz":2,"zy":` + strings.Repeat("1", 4301)), "it holds a number that is too long"},
		"lone surrogate":     {member(esc(`"zz":"~ud800"`)), "it holds text that is not valid Unicode"},
	} {
		if _, _, _, err := identityFromKeyFile(c.raw); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: %v, want %q", name, err, c.want)
		}
	}
	// 4300 digits and 1e400 are numbers Python reads.
	for _, text := range []string{`"zz":` + strings.Repeat("1", 4300), `"zz":1e400`} {
		if _, _, _, err := identityFromKeyFile(member(text)); err != nil {
			t.Fatalf("%.20s: %v", text, err)
		}
	}
	// The JWK texts inside are read as strictly as the file.
	jwkMember := func(name, extra string) []byte {
		return editedIdentity(t, func(d map[string]any) {
			text := d[name].(string)
			d[name] = text[:len(text)-1] + "," + extra + "}"
		})
	}
	for name, c := range map[string]struct {
		raw  []byte
		want string
	}{
		"public NaN":       {jwkMember("public_key", `"zz":NaN`), "its Ed25519 key cannot be read"},
		"private NaN":      {jwkMember("private_key", `"zz":NaN`), "not a JWK"},
		"public deep":      {jwkMember("public_key", `"zz":`+nest), "it is nested too deeply"},
		"private deep":     {jwkMember("private_key", `"zz":`+nest), "it is nested too deeply"},
		"public long":      {jwkMember("public_key", `"zz":`+strings.Repeat("7", 4301)), "it holds a number that is too long"},
		"private long":     {jwkMember("private_key", `"zz":`+strings.Repeat("7", 4301)), "it holds a number that is too long"},
		"public -Infinity": {jwkMember("public_key", `"zz":-Infinity`), "its Ed25519 key cannot be read"},
	} {
		if _, _, _, err := identityFromKeyFile(c.raw); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("--key %s: %v, want %q", name, err, c.want)
		}
		dir := t.TempDir()
		writeRaw(t, dir, testDID, c.raw)
		if _, err := resolveIdentity(keyOptions{did: testDID, keystoreDir: dir}); err == nil {
			t.Fatalf("keystore %s: accepted", name)
		}
	}
	// A repeated member in a JWK text keeps its last copy, as json.loads does.
	dir := t.TempDir()
	writeRaw(t, dir, testDID, jwkMember("public_key", `"kty":"OKP"`))
	if _, err := resolveIdentity(keyOptions{did: testDID, keystoreDir: dir}); err != nil {
		t.Fatalf("a repeated member in the public JWK: %v", err)
	}
}

func TestScryptSettingsTexts(t *testing.T) {
	fixtures, _ := loadFixtures(t)
	want := fixtures["locked-identity.json"]
	for name, c := range map[string]struct {
		n, r, p any
		text    string
	}{
		"n not a power of two": {3000000000, 8, 1, "malformed"},
		"r zero, n huge":       {json.Number("1099511627776"), 0, 1, "malformed"},
		"p text, n huge":       {json.Number("1099511627776"), 8, "x", "malformed"},
		"n a decimal":          {16384.5, 8, 1, "malformed"},
		"n true":               {true, 8, 1, "malformed"},
		"n beyond 2^(16r)":     {1 << 16, 1, 1, "malformed"},
		"n beyond 2^(16r), r3": {json.Number("281474976710656"), 3, 1, "malformed"},
		"n huge, r 4":          {json.Number("1099511627776"), 4, 1, "too much memory or time"},
		"n 2^40, r 8":          {json.Number("1099511627776"), 8, 1, "too much memory or time"},
		"n huge digits":        {json.Number("1" + strings.Repeat("0", 40)), 8, 1, "malformed"},
	} {
		dir := keystoreWith(t, "locked-identity.json", want.DID, func(d map[string]any) {
			p := d["kdf"].(map[string]any)["params"].(map[string]any)
			p["n"], p["r"], p["p"] = c.n, c.r, c.p
		})
		started := time.Now()
		_, err := resolveIdentity(keyOptions{keystoreDir: dir, passphrase: fixturePassphrase})
		if err == nil || !strings.Contains(err.Error(), c.text) || time.Since(started) > time.Second {
			t.Fatalf("%s: %v after %v, want %q", name, err, time.Since(started), c.text)
		}
	}
	// The saved settings still open the file.
	dir := keystoreWith(t, "locked-identity.json", want.DID, nil)
	if _, err := resolveIdentity(keyOptions{keystoreDir: dir, passphrase: fixturePassphrase}); err != nil {
		t.Fatal(err)
	}
}
