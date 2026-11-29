package main

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// within fails the test when f does not return in time.
func within(t *testing.T, name string, f func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- f() }()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		t.Fatalf("%s: did not return", name)
		return nil
	}
}

// A keystore entry, or the keystore folder itself, that is a link to a path
// under itself is answered at once with "no signing key", as in Python.
func TestKeystoreLinkLoopsAnswerAtOnce(t *testing.T) {
	const did = "did:web:x.example"
	entry := t.TempDir()
	os.Symlink("did-web-x.example.json/sub", filepath.Join(entry, "did-web-x.example.json"))

	home := t.TempDir()
	os.Symlink("keys/sub", filepath.Join(home, "keys"))
	folder := filepath.Join(home, "keys")

	for name, c := range map[string]struct{ dir, want string }{
		"entry":  {entry, "no signing key"},
		"folder": {folder, "cannot use the keystore " + folder + ": it is not a folder, or it is a link that loops or leads nowhere"},
	} {
		for _, flag := range []string{did, ""} {
			err := within(t, name, func() error {
				_, err := resolveIdentity(keyOptions{did: flag, keystoreDir: c.dir})
				return err
			})
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("%s, --did %q: %v", name, flag, err)
			}
		}
	}
	// realpathLoose leaves a path it cannot resolve as it is written.
	if got := realpathLoose(filepath.Join(entry, "did-web-x.example.json")); got != filepath.Join(entry, "did-web-x.example.json", "sub") {
		t.Fatalf("realpathLoose: %s", got)
	}
}

// JWK "d": no padding, or exactly the padding its length needs.
func TestBase64URLPaddingMustBeCanonical(t *testing.T) {
	for text, ok := range map[string]bool{
		"QUJD": true, "QUJD=": false, "QUJD==": false,
		"QUI": true, "QUI=": true, "QUI==": false,
		"QQ": true, "QQ==": true, "QQ=": false, "QQ===": false,
		"": false, "==": false, "Q": false,
	} {
		if _, err := decodeBase64URL(text); (err == nil) != ok {
			t.Fatalf("%q: %v", text, err)
		}
	}
	jwk := privateJWK(t, seedOf(5))
	for d, ok := range map[string]bool{jwk["d"]: true, jwk["d"] + "=": true, jwk["d"] + "==": false} {
		raw := mustJSON(t, map[string]string{"kty": "OKP", "crv": "Ed25519", "d": d})
		if _, _, _, err := identityFromKeyFile(raw); (err == nil) != ok {
			t.Fatalf("d %q: %v", d, err)
		}
	}
}

func TestContentTypeTrimsOnlySpacesAndTabs(t *testing.T) {
	h := localHandler(t, newTestSigner(t), serverConfig{})
	for contentType, want := range map[string]int{
		" \tapplication/json\t ":       http.StatusOK,
		"APPLICATION/Json; charset=x":  http.StatusOK,
		"application/json\xc2\xa0":     http.StatusUnsupportedMediaType, // no-break space
		"\xe2\x80\x83application/json": http.StatusUnsupportedMediaType, // em space
		"application/json\v":           http.StatusUnsupportedMediaType,
		"appl\xc4\xb0cation/json":      http.StatusUnsupportedMediaType, // U+0130, which Go would lower to "i"
	} {
		rec := do(t, h, http.MethodPost, "/sign", goodIntent, func(r *http.Request) { r.Header.Set("Content-Type", contentType) })
		if rec.Code != want {
			t.Fatalf("%q: %d %s", contentType, rec.Code, rec.Body.String())
		}
	}
}

func TestShortBodiesAndLongLengths(t *testing.T) {
	srv := httptest.NewServer(localHandler(t, newTestSigner(t), serverConfig{}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	intent := withIntent("")

	// The client sends part of the body, then closes its side.
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	conn.Write([]byte("POST /sign HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n" +
		"Content-Length: " + itoa(len(intent)+20) + "\r\n\r\n" + intent))
	conn.(*net.TCPConn).CloseWrite()
	reply := make([]byte, 4096)
	n, _ := conn.Read(reply)
	if got := string(reply[:n]); !strings.HasPrefix(got, "HTTP/1.1 400") ||
		!strings.Contains(got, "invalid request: the body is shorter than its Content-Length header") {
		t.Fatalf("short body: %q", got)
	}

	// More than 16 digits is too large, leading zeros included.
	padded := strings.Repeat("0", 17-len(itoa(len(intent)))) + itoa(len(intent))
	status, text, _ := rawExchange(t, addr, "POST /sign HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"+
		"Content-Length: "+padded+"\r\n\r\n"+intent)
	if status != http.StatusRequestEntityTooLarge || text != "the request is too large" {
		t.Fatalf("17 digits: %d %q", status, text)
	}
	sixteen := strings.Repeat("0", 16-len(itoa(len(intent)))) + itoa(len(intent))
	if status, text, _ := rawExchange(t, addr, "POST /sign HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"+
		"Content-Length: "+sixteen+"\r\n\r\n"+intent); status != http.StatusOK {
		t.Fatalf("16 digits: %d %q", status, text)
	}
}

func TestKeyFilePrivateKeyNullAndPaths(t *testing.T) {
	raw := editedIdentity(t, func(d map[string]any) { d["private_key"] = nil })
	if _, _, _, err := identityFromKeyFile(raw); err == nil || err.Error() != "the key must be an Ed25519 JWK (kty OKP, crv Ed25519)" {
		t.Fatalf("private_key null: %v", err)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "key.json")
	os.WriteFile(path, identityFile(t, testDID, seedOf(5)), 0o600)
	for _, p := range []string{path + "/", path + "//"} {
		if id, err := resolveIdentity(keyOptions{keyPath: p}); err != nil || id.did != testDID {
			t.Fatalf("%q: %v", p, err)
		}
	}
	os.Symlink("loop-b.json", filepath.Join(dir, "loop-a.json"))
	os.Symlink("loop-a.json", filepath.Join(dir, "loop-b.json"))
	os.Symlink("self.json", filepath.Join(dir, "self.json"))
	for _, name := range []string{"loop-a.json", "self.json"} {
		_, err := resolveIdentity(keyOptions{keyPath: filepath.Join(dir, name), did: testDID})
		if err == nil || err.Error() != "the key file is damaged: identity file is damaged: it is not a regular file" {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

func TestOptionsStarIsRefusedAsATargetThatIsNotAPath(t *testing.T) {
	srv := httptest.NewUnstartedServer(nil)
	srv.Config = newHTTPServer("", localHandler(t, newTestSigner(t), serverConfig{}))
	srv.Start()
	defer srv.Close()
	status, text, _ := rawExchange(t, strings.TrimPrefix(srv.URL, "http://"), "OPTIONS * HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
	if status != http.StatusBadRequest || text != "the request target must be a path" {
		t.Fatalf("OPTIONS *: %d %q", status, text)
	}
}

func TestHealthModeIsStandard(t *testing.T) {
	for sensitive, want := range map[bool]string{false: "standard", true: "sensitive"} {
		for _, hybrid := range []bool{false, true} {
			h := localHandler(t, newTestSigner(t), serverConfig{sensitive: sensitive, hybrid: hybrid})
			if got := decode(t, do(t, h, http.MethodGet, "/health", ""))["mode"]; got != want {
				t.Fatalf("sensitive %v hybrid %v: mode %v", sensitive, hybrid, got)
			}
		}
	}
}

// Every method reaches the sidecar's own handler: the signing paths answer
// 405 to anything but POST, the read-only paths answer as for GET, and HEAD
// gets no body.
func TestEveryMethodGetsTheSidecarsAnswer(t *testing.T) {
	srv := httptest.NewServer(localHandler(t, newTestSigner(t), serverConfig{}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	for _, method := range []string{"GET", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE", "FOO", "post", "get"} {
		for _, path := range []string{"/sign", "/sign/hybrid"} {
			status, text, _ := rawExchange(t, addr, method+" "+path+" HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
			if status != http.StatusMethodNotAllowed || text != "method not allowed" {
				t.Fatalf("%s %s: %d %q", method, path, status, text)
			}
		}
		if method == "PUT" || method == "DELETE" || method == "PATCH" || method == "post" {
			continue
		}
		for _, path := range []string{"/health", "/did", "/pubkey", "/.well-known/did.json"} {
			status, text, _ := rawExchange(t, addr, method+" "+path+" HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
			if status != http.StatusOK || !strings.HasPrefix(text, "{") {
				t.Fatalf("%s %s: %d %q", method, path, status, text)
			}
		}
	}
	for _, path := range []string{"/health", "/sign", "/nowhere"} {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		conn.Write([]byte("HEAD " + path + " HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"))
		reply := make([]byte, 8192)
		total := 0
		for {
			n, err := conn.Read(reply[total:])
			total += n
			if err != nil {
				break
			}
		}
		conn.Close()
		if _, body, _ := strings.Cut(string(reply[:total]), "\r\n\r\n"); body != "" {
			t.Fatalf("HEAD %s sent a body: %q", path, body)
		}
	}
}

// Something in the keystore's place that is not a folder is said so; a
// folder that is not there yet holds no identity.
func TestKeystoreFolderMustBeAFolder(t *testing.T) {
	base := t.TempDir()
	file := filepath.Join(base, "file")
	os.WriteFile(file, []byte("x"), 0o600)
	dangling := filepath.Join(base, "dangling")
	os.Symlink("nowhere", dangling)
	loop := filepath.Join(base, "loop")
	os.Symlink("loop", loop)
	for _, dir := range []string{file, dangling, loop} {
		_, err := resolveIdentity(keyOptions{did: testDID, keystoreDir: dir})
		want := "cannot use the keystore " + dir + ": it is not a folder, or it is a link that loops or leads nowhere"
		if err == nil || err.Error() != want {
			t.Fatalf("%s: %v", dir, err)
		}
	}
	if _, err := resolveIdentity(keyOptions{keystoreDir: filepath.Join(base, "missing")}); err == nil || !strings.Contains(err.Error(), "no signing key") {
		t.Fatalf("a missing folder: %v", err)
	}
	// A folder reached through a link is a folder.
	real := t.TempDir()
	saveIdentity(t, real, testDID, seedOf(5))
	linked := filepath.Join(base, "linked")
	os.Symlink(real, linked)
	if id, err := resolveIdentity(keyOptions{keystoreDir: linked}); err != nil || id.did != testDID {
		t.Fatalf("a linked folder: %v", err)
	}
}

// Links are followed before the ".." after them, as the operating system,
// Python and TypeScript do: keys -> a/../b with a -> x/y is x/b.
func TestKeystoreLinkThroughDotDot(t *testing.T) {
	home := t.TempDir()
	os.MkdirAll(filepath.Join(home, "x", "y"), 0o700)
	os.MkdirAll(filepath.Join(home, "x", "b"), 0o700)
	os.Symlink("x/y", filepath.Join(home, "a"))
	os.Symlink("a/../b", filepath.Join(home, "keys"))
	saveIdentity(t, filepath.Join(home, "x", "b"), testDID, seedOf(5))
	keys := filepath.Join(home, "keys")
	if got := realpathLoose(keys); got != filepath.Join(home, "x", "b") {
		t.Fatalf("realpathLoose: %s", got)
	}
	for _, flag := range []string{testDID, ""} {
		if id, err := resolveIdentity(keyOptions{did: flag, keystoreDir: keys}); err != nil || id.did != testDID {
			t.Fatalf("--did %q: %v", flag, err)
		}
	}
	// Parts that do not exist are kept as written; a link loop is left as
	// written from the link where it starts.
	if got := realpathLoose(filepath.Join(home, "missing", "..", "a", "f.json")); got != filepath.Join(home, "x", "y", "f.json") {
		t.Fatalf("missing parts: %s", got)
	}
}

// A client that stops sending its body and keeps the connection open still
// gets its answer once the time for reading runs out.
func TestStalledBodyGetsAnAnswer(t *testing.T) {
	saved := timeouts
	defer func() { timeouts = saved }()
	timeouts.read, timeouts.write, timeouts.readHeader = 300*time.Millisecond, 300*time.Millisecond, 300*time.Millisecond
	srv := httptest.NewUnstartedServer(nil)
	srv.Config = newHTTPServer("", localHandler(t, newTestSigner(t), serverConfig{}))
	srv.Start()
	defer srv.Close()
	conn, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	conn.Write([]byte("POST /sign HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"intent\":"))
	reply := make([]byte, 4096)
	n, _ := io.ReadAtLeast(conn, reply, 12)
	if got := string(reply[:n]); !strings.HasPrefix(got, "HTTP/1.1 400") || !strings.Contains(got, shortBodyText) {
		t.Fatalf("stalled body: %q", got)
	}
}

// The body is read before any other check, on every path, as in Python: a
// short body gets the short-body answer whatever else is wrong.
func TestShortBodyComesBeforeOtherChecks(t *testing.T) {
	srv := httptest.NewServer(localHandler(t, newTestSigner(t), serverConfig{token: "t0ken"}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	for _, head := range []string{
		"POST /sign HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: text/plain\r\n",
		"PUT /sign HTTP/1.1\r\nHost: 127.0.0.1\r\n",
		"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n",
		"POST /nowhere HTTP/1.1\r\nHost: 127.0.0.1\r\n",
		"POST /sign HTTP/1.1\r\nHost: evil.example\r\n",
	} {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		conn.Write([]byte(head + "Content-Length: 50\r\n\r\n{\"a\":1}"))
		conn.(*net.TCPConn).CloseWrite()
		reply, _ := io.ReadAll(conn)
		conn.Close()
		if got := string(reply); !strings.HasPrefix(got, "HTTP/1.1 400") || !strings.Contains(got, shortBodyText) {
			t.Fatalf("%q: %q", head, got)
		}
	}
}
