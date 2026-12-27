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

// theCommand is what the sidecar tells the owner of the policy p.json to run.
func theCommand(t *testing.T, action, target, resource string) string {
	t.Helper()
	file, err := filepath.Abs("p.json")
	if err != nil {
		t.Fatal(err)
	}
	return "To allow it, for that resource and everything under it, the owner runs this and starts the sidecar again (leave out --resource to allow every resource): " +
		"vouch policy init " + file + " --signer --did " + testDID + " --action " + action + " --target " + target + " --resource " + resource
}

func TestMembersAreCheckedInThePythonOrder(t *testing.T) {
	s := newTestSigner(t)
	h := localHandler(t, s, serverConfig{defaultValidSeconds: 300, maxValidSeconds: 3600, policy: actionPolicy(t, "read")})
	const validityText = "validity must be between 1 and 3600 seconds; leave it out for the default of 300"
	const unknownText = `unknown field in the request: "valid_seconds"; a sign request carries intent, ` +
		"and optionally validSeconds, reputationScore, credentialStatus and parentCredential"
	lifetimeText := signer.ErrInvalidValidSeconds.Error()
	for body, want := range map[string]string{
		// Intent checks, the policy rules and the post-quantum check come before
		// any other member's type.
		`{"intent":{"action":"read","resource":"r"},"validSeconds":"x"}`:               "intent.target is required and must be a string",
		`{"intent":{"action":"read","resource":"r"},"reputationScore":"x"}`:            "intent.target is required and must be a string",
		`{"intent":{"action":"write","target":"t","resource":"r"},"validSeconds":"x"}`: "the policy does not allow this sidecar to sign that (no matching rule). " + theCommand(t, "write", "t", "r"),
		withIntent(`"validSeconds":"x"`):                                               lifetimeText,
		withIntent(`"validSeconds":"60"`):                                              lifetimeText,
		withIntent(`"validSeconds":1.0`):                                               lifetimeText,
		withIntent(`"validSeconds":true`):                                              lifetimeText,
		withIntent(`"validSeconds":[60]`):                                              lifetimeText,
		withIntent(`"validSeconds":1e1`):                                               lifetimeText,
		withIntent(`"validSeconds":60.5`):                                              lifetimeText,
		withIntent(`"valid_seconds":60`):                                               unknownText,
		withIntent(`"validSeconds":60,"valid_seconds":"x"`):                            unknownText,
		withIntent(`"validSeconds":null,"valid_seconds":"x"`):                          unknownText,
		withIntent(`"validSeconds":0`):                                                 lifetimeText,
		withIntent(`"validSeconds":-1`):                                                lifetimeText,
		withIntent(`"validSeconds":3601`):                                              validityText,
		withIntent(`"reputationScore":5.0`):                                            "reputationScore must be a whole number",
		withIntent(`"reputationScore":"5"`):                                            "reputationScore must be a whole number",
		withIntent(`"reputationScore":true`):                                           "reputationScore must be a whole number",
		withIntent(`"reputationScore":[]`):                                             "reputationScore must be a whole number",
		withIntent(`"delegationChain":[null]`):                                         chainNotAccepted,
		withIntent(`"delegationChain":[1]`):                                            chainNotAccepted,
		withIntent(`"delegationChain":[[]]`):                                           chainNotAccepted,
		withIntent(`"delegationChain":{"a":1}`):                                        chainNotAccepted,
		withIntent(`"delegationChain":true`):                                           chainNotAccepted,
		withIntent(`"delegationChain":"x"`):                                            chainNotAccepted,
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

func TestOnlyALeftOutLifetimeMeansTheDefault(t *testing.T) {
	s := newTestSigner(t)
	pub := ed25519.PublicKey(mustPublicKey(t, s))
	h := localHandler(t, s, serverConfig{defaultValidSeconds: 300, maxValidSeconds: 3600})
	// Only a lifetime left out means the default. An explicit 0 or any other
	// false value is refused (release 4.0: a lifetime is above zero).
	rec := do(t, h, http.MethodPost, "/sign", withIntent(`"reputationScore":1`))
	if rec.Code != http.StatusOK || window(t, decode(t, rec)) != 300*time.Second {
		t.Fatalf("left out: %d %s", rec.Code, rec.Body.String())
	}
	for _, value := range []string{"0", "-0", "false", `""`, "[]", "{}", "null", "0.0", "-0.0", "1e-400", "[ ]", "{ }"} {
		rec := do(t, h, http.MethodPost, "/sign", withIntent(`"validSeconds":`+value))
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), signer.ErrInvalidValidSeconds.Error()) {
			t.Fatalf("%s: %d %s", value, rec.Code, rec.Body.String())
		}
	}
	// A delegationChain of any value, false ones included, is refused: the
	// sidecar builds the links from the grant (parentCredential).
	for _, value := range []string{"[]", "{}", "0", "false", `""`, "null", `[{}]`, `[{"a":1},{"b":[1,2]}]`} {
		if code, text := answer(t, h, "/sign", withIntent(`"delegationChain":`+value)); code != http.StatusBadRequest || text != chainNotAccepted {
			t.Fatalf("delegationChain %s: %d %s", value, code, text)
		}
	}
	_ = pub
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
	// The intent form refuses them as unknown fields.
	for _, extra := range []string{`"sensitive":"yes"`, `"expiry_seconds":"x"`, `"recipient_kem_public_key":5`, `"payload":null`} {
		if code, text := answer(t, h, "/sign", withIntent(extra)); code != http.StatusBadRequest || !strings.Contains(text, "unknown field in the request") {
			t.Fatalf("%s: %d %s", extra, code, text)
		}
	}
	// The payload form is not served, whatever else the request carries.
	for _, body := range []string{
		`{"payload":{"action":"read"}}`,
		`{"payload":{"action":"read"},"sensitive":"yes"}`,
		`{"payload":[1]}`,
		`{"payload":{"action":"read"},"intent":{"action":"a","target":"t","resource":"r"}}`,
	} {
		for _, path := range []string{"/sign", "/sign/hybrid"} {
			if code, text := answer(t, h, path, body); code != http.StatusBadRequest || text != payloadFormRefusal {
				t.Errorf("%s %s: %d %q, want 400 %q", path, body, code, text, payloadFormRefusal)
			}
		}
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

// ---------------------------------------------------------------------------
// --key and identity files
// ---------------------------------------------------------------------------

func TestKeyPathFollowsLinksToARegularFile(t *testing.T) {
	dir := t.TempDir()
	// A Kubernetes Secret volume: key.json -> ..data/key.json -> ..2026/key.json.
	versioned := filepath.Join(dir, "..2026_11_28")
	os.Mkdir(versioned, 0o700)
	os.WriteFile(filepath.Join(versioned, "key.json"), multikeyFile(t, testDID, seedOf(5)), 0o600)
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
	if _, err := resolveIdentity(keyOptions{did: testDID, keystoreDir: store}); err == nil || !strings.Contains(err.Error(), "is a link, and links are not followed there") {
		t.Fatalf("a linked keystore file: %v", err)
	}
	os.Remove(path)
	os.Symlink(filepath.Join(versioned, "key.json"), path)
	if _, err := resolveIdentity(keyOptions{did: testDID, keystoreDir: store}); err == nil || !strings.Contains(err.Error(), "is a link, and links are not followed there") {
		t.Fatalf("a keystore link that leads elsewhere: %v", err)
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
		"private NaN":      {jwkMember("private_key", `"zz":NaN`), "its Ed25519 key cannot be read"},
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
