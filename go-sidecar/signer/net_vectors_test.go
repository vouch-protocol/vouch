package signer_test

// The safe fetch and the sidecar client against the shared vectors:
// test-vectors/safe-fetch, sidecar-client and sidecar-token-hosts.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/policy"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// wire is a server on this machine that stands for every address: it keeps
// what was sent and answers with reply, over TLS when TLS is offered.
type wire struct {
	mu       sync.Mutex
	address  string
	reply    []byte
	requests []string
	dialed   []string
	secured  []string
	roots    *x509.CertPool
}

var wireHosts = []string{
	"example.com", "agent.example", "empty.agent.example", "status.example", "xn--exmple-cua.com", "localhost", "sidecar.example", "partner.example",
	"vouch-sidecar", "VOUCH-SIDECAR", "vouch_sidecar", "sidecar", "notlocalhost", "Kube", strings.Repeat("a", 63),
}

func newWire(t *testing.T) *wire {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "wire"}, IsCA: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, BasicConstraintsValid: true,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	// Every host and address the vectors use over https.
	template.DNSNames = wireHosts
	for _, ip := range []string{
		"127.0.0.1", "::1", "93.184.215.14", "2606:4700:4700::1111", "10.0.0.5", "10.255.255.255",
		"172.16.0.1", "172.31.255.255", "172.18.0.2", "192.168.1.20", "169.254.10.1", "fc00::1",
		"fd12:3456:789a::1", "fd00::5", "fe80::1", "febf:ffff::1", "127.255.255.254", "127.0.10.200", "127.5.6.7",
	} {
		template.IPAddresses = append(template.IPAddresses, net.ParseIP(ip))
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	w := &wire{roots: x509.NewCertPool()}
	w.roots.AddCert(cert)
	serving := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	w.address = listener.Addr().String()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			w.serve(conn, serving)
		}
	}()
	return w
}

type peeked struct {
	net.Conn
	r *bufio.Reader
}

func (p peeked) Read(b []byte) (int, error) { return p.r.Read(b) }

func (w *wire) serve(conn net.Conn, serving *tls.Config) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	reader := bufio.NewReader(conn)
	first, err := reader.Peek(1)
	if err != nil {
		return
	}
	var stream net.Conn = peeked{conn, reader}
	if first[0] == 0x16 {
		secure := tls.Server(stream, serving)
		defer secure.Close()
		stream = secure
	}
	var got []byte
	buffer := make([]byte, 64*1024)
	for {
		n, err := stream.Read(buffer)
		got = append(got, buffer[:n]...)
		if head, body, found := bytes.Cut(got, []byte("\r\n\r\n")); found {
			length := 0
			for _, line := range strings.Split(string(head), "\r\n") {
				if value, ok := strings.CutPrefix(line, "Content-Length: "); ok {
					length, _ = strconv.Atoi(value)
				}
			}
			if len(body) >= length {
				break
			}
		}
		if err != nil {
			return
		}
	}
	w.mu.Lock()
	w.requests = append(w.requests, string(got))
	reply := w.reply
	w.mu.Unlock()
	// A client that has read enough may already be gone.
	_, _ = stream.Write(reply)
}

func (w *wire) answer(reply []byte) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.reply, w.requests, w.dialed, w.secured = reply, nil, nil, nil
}

func (w *wire) sent() (requests, dialed []string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.requests), slices.Clone(w.dialed)
}

func (w *wire) network(found ...string) signer.Network {
	return signer.Network{
		Resolve: func(_ context.Context, host string) ([]net.IP, error) {
			if strings.Contains(host, "%") {
				return nil, errors.New("no such name")
			}
			out := []net.IP{}
			for _, ip := range found {
				out = append(out, net.ParseIP(ip))
			}
			return out, nil
		},
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			w.mu.Lock()
			w.dialed = append(w.dialed, address)
			w.mu.Unlock()
			return (&net.Dialer{}).DialContext(ctx, network, w.address)
		},
		TLS: &tls.Config{RootCAs: w.roots},
	}
}

func okAnswer(body []byte) []byte {
	return append([]byte("HTTP/1.1 200 OK\r\nContent-Length: "+strconv.Itoa(len(body))+"\r\n\r\n"), body...)
}

type vectorCase struct {
	Name  string
	Kind  string
	DID   string
	URL   string
	Hosts []string
	IPs   []any
	Parts []struct {
		B64   []byte
		Count int
	}
	Token      *string
	TokenSaved bool
	Method     string
	Path       string
	Body       map[string]any
	MayRefuse  bool
	FreeWords  bool
	Expect     map[string]any
}

type vectorFile struct {
	LookedUp string
	Answer   []byte
	Cases    []vectorCase
	Answers  []vectorCase
	Bodies   []vectorCase
}

func netVector(t *testing.T, parts ...string) vectorFile {
	t.Helper()
	var out vectorFile
	if err := json.Unmarshal(readVector(t, parts...), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func joined(c vectorCase) []byte {
	var out []byte
	for _, part := range c.Parts {
		out = append(out, bytes.Repeat(part.B64, max(part.Count, 1))...)
	}
	return out
}

var fetchedAt = map[string]string{
	"document":   "did:web:example.com",
	"log":        "did:webvh:QmUy89VrfryQ254CeHZzQfmcKqByPoKNGqYykP3SeXuegQ:example.com",
	"statusList": "https://example.com/status/1",
}

// fetch is one fetch of the kind: the text of a document or a log, or a status
// list as an object.
func fetch(kind, at string, hosts []string, network signer.Network) (any, error) {
	ctx := context.Background()
	switch kind {
	case "document":
		text, err := signer.SafeFetchDIDDocument(ctx, at, hosts, network)
		return string(text), err
	case "log":
		text, err := signer.SafeFetchDIDLog(ctx, at, hosts, network)
		return string(text), err
	}
	return signer.SafeFetchJSON(ctx, at, network)
}

// sameBody says whether got is the body the case expects: the text itself, or
// for a status list the same object.
func sameBody(t *testing.T, got any, expect map[string]any, prefix string) bool {
	t.Helper()
	var want []byte
	if text, ok := expect[prefix].(string); ok {
		want = []byte(text)
	} else if text, ok := expect[prefix+"B64"].(string); ok {
		want, _ = base64.StdEncoding.DecodeString(text)
	}
	if text, ok := got.(string); ok {
		if want != nil {
			return text == string(want)
		}
		hash := sha256.Sum256([]byte(text))
		return hex.EncodeToString(hash[:]) == expect[prefix+"Sha256"]
	}
	if want == nil {
		return true // a long status list is an object here, so its text is gone
	}
	var object map[string]any
	return json.Unmarshal(want, &object) == nil && reflect.DeepEqual(got, any(object))
}

func TestSafeFetchAgainstTheSharedURLs(t *testing.T) {
	w, file := newWire(t), netVector(t, "safe-fetch", "urls.json")
	for _, c := range file.Cases {
		// The status list's host list is a verifier setting, not part of this call.
		if c.Kind == "statusList" && c.Hosts != nil {
			continue
		}
		at := c.DID + c.URL
		w.answer(okAnswer([]byte("{}")))
		_, err := fetch(c.Kind, at, c.Hosts, w.network(file.LookedUp))
		requests, dialed := w.sent()
		if why, ok := c.Expect["refusal"].(string); ok {
			if err == nil || len(dialed) != 0 {
				t.Errorf("%s: not refused (%v, %v)", c.Name, err, dialed)
			} else if !c.FreeWords && c.Expect["stage"] != "lookup" && err.Error() != why {
				t.Errorf("%s: %q, Python says %q", c.Name, err, why)
			}
			continue
		}
		if c.MayRefuse && err != nil {
			continue
		}
		if err != nil || len(requests) != 1 {
			t.Errorf("%s: %v", c.Name, err)
			continue
		}
		if requests[0] != c.Expect["request"] {
			t.Errorf("%s: sent %q", c.Name, requests[0])
		}
		if _, port, _ := net.SplitHostPort(dialed[0]); port != strconv.Itoa(int(c.Expect["port"].(float64))) {
			t.Errorf("%s: dialed %s", c.Name, dialed[0])
		}
	}
}

func TestSafeFetchAgainstTheSharedAddresses(t *testing.T) {
	w := newWire(t)
next:
	for _, c := range netVector(t, "safe-fetch", "addresses.json").Cases {
		var ips []string
		for _, one := range c.IPs {
			// Only text that is an address can come out of a look-up here.
			ip, ok := one.(string)
			if !ok || net.ParseIP(ip) == nil {
				continue next
			}
			ips = append(ips, ip)
		}
		w.answer(okAnswer([]byte("{}")))
		_, err := signer.SafeFetchJSON(context.Background(), "https://status.example/list", w.network(ips...))
		_, dialed := w.sent()
		if allowed := c.Expect["allowed"] == true; (err == nil) != allowed && !(c.MayRefuse && err != nil) {
			t.Errorf("%s: %v, allowed %v", c.Name, err, allowed)
		}
		if (len(dialed) == 0) != (err != nil) {
			t.Errorf("%s: dialed %v, %v", c.Name, dialed, err)
		}
	}
}

func TestSafeFetchAgainstTheSharedAnswers(t *testing.T) {
	w, file := newWire(t), netVector(t, "safe-fetch", "answers.json")
	network := w.network("93.184.215.14")
	for _, c := range file.Answers {
		w.answer(joined(c))
		got, err := fetch(c.Kind, fetchedAt[c.Kind], nil, network)
		switch why, refused := c.Expect["refusal"].(string); {
		case refused:
			if err == nil || err.Error() != why {
				t.Errorf("%s: %v, Python says %q", c.Name, err, why)
			}
		case c.Expect["status"] != float64(200):
			if err == nil {
				t.Errorf("%s: taken", c.Name)
			}
		case err == nil:
			if !sameBody(t, got, c.Expect, "body") {
				t.Errorf("%s: another body", c.Name)
			}
		case c.Kind == "log": // Other bodies have rules of their own: see bodies.
			t.Errorf("%s: %v", c.Name, err)
		}
	}
	for _, c := range file.Bodies {
		w.answer(okAnswer(joined(c)))
		got, err := fetch(c.Kind, fetchedAt[c.Kind], nil, network)
		switch why, refused := c.Expect["refusal"].(string); {
		case refused:
			if !c.MayRefuse && (err == nil || err.Error() != why) {
				t.Errorf("%s: %v, Python says %q", c.Name, err, why)
			}
		case err != nil:
			if !c.MayRefuse {
				t.Errorf("%s: %v", c.Name, err)
			}
		case !sameBody(t, got, c.Expect, "text"):
			t.Errorf("%s: another text", c.Name)
		}
	}
}

// A server that answers with no document or log did answer: a guard refuses the
// agent, also with both of its keys pinned. An error page is a fetch that
// failed, and then the pins count.
func TestAGuardTellsAnUnusableAnswerFromAFailedFetch(t *testing.T) {
	signer.RealPQDefaults(t)
	raw, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "delegatee-keys", "vector.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Guards []struct {
			Name, StoreID, Now, Action string
			Policy                     json.RawMessage
			Arguments, Credential      map[string]any
			Bodies, Logs               map[string]*string
		}
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	unusable := map[string]string{
		"a-did-document-that-is-not-json-and-both-pins": "<html></html>",
		"a-did-log-that-is-an-empty-body-and-both-pins": "\xff",
	}
	w, ran := newWire(t), 0
	network := w.network("93.184.215.14")
	for _, given := range vector.Guards {
		body, ok := unusable[given.Name]
		if !ok {
			continue
		}
		var did string
		for name := range given.Bodies {
			did = name
		}
		for name := range given.Logs {
			did = name
		}
		at, err := time.Parse(time.RFC3339, given.Now)
		if err != nil {
			t.Fatal(err)
		}
		for reply, allowed := range map[string]bool{
			string(okAnswer([]byte(body))):                   false,
			"HTTP/1.1 500 Down\r\nContent-Length: 0\r\n\r\n": true,
		} {
			w.answer([]byte(reply))
			parsed, err := policy.Parse(given.Policy, "<test>", func(string) string { return "" })
			if err != nil {
				t.Fatal(err)
			}
			store, err := signer.NewMemoryJobStore(given.StoreID)
			if err != nil {
				t.Fatal(err)
			}
			guard, err := signer.NewGuard(parsed.GuardPolicy(), signer.WithGuardLog(nil), signer.WithAudit(signer.Audit{Off: true}),
				signer.WithGuardJobStore(store), signer.WithGuardClock(func() time.Time { return at }),
				signer.WithGuardDIDDocumentFetcher(func(string) (doc map[string]any, err error) {
					text, err := signer.SafeFetchDIDDocument(context.Background(), did, nil, network)
					if err != nil {
						return nil, err
					}
					return doc, json.Unmarshal([]byte(text), &doc)
				}),
				signer.WithGuardDIDLogFetcher(func(string) ([]byte, error) {
					text, err := signer.SafeFetchDIDLog(context.Background(), did, nil, network)
					return []byte(text), err
				}))
			if err != nil {
				t.Fatal(err)
			}
			d := guard.CheckCall(map[string]any{"action": given.Action, "arguments": given.Arguments, "credential": given.Credential}, signer.CheckCallOptions{})
			if d.Allowed != allowed {
				t.Errorf("%s: allowed %v, want %v (%s)", given.Name, d.Allowed, allowed, d.Reason)
			}
			ran++
		}
	}
	if ran != 4 {
		t.Errorf("%d cases ran, want 4", ran)
	}
}

// sidecarCall makes the case's request. Made is false when this API cannot.
func sidecarCall(c vectorCase, client *signer.SidecarClient) (made bool, err error) {
	ctx := context.Background()
	switch c.Path {
	case "/health":
		_, err = client.Health(ctx)
	case "/did":
		_, err = client.DID(ctx)
	case "/pubkey":
		_, err = client.PublicKeys(ctx)
	case "/sign/content":
		_, err = client.SignContent(ctx, c.Body["content"].(string))
	default:
		intent, ok := c.Body["intent"].(map[string]any)
		if !ok {
			return false, nil // A request with no intent cannot be made through this API.
		}
		options := signer.SidecarSignOptions{PostQuantum: signer.Bool(c.Path == "/sign/hybrid")}
		if v, ok := c.Body["validSeconds"].(float64); ok {
			options.ValidSeconds = int(v)
		}
		if v, ok := c.Body["reputationScore"].(float64); ok {
			score := int(v)
			options.ReputationScore = &score
		}
		options.CredentialStatus, _ = c.Body["credentialStatus"].(map[string]any)
		if chain, ok := c.Body["parentCredential"].([]any); ok {
			for _, link := range chain {
				options.ParentChain = append(options.ParentChain, link.(map[string]any))
			}
		}
		_, err = client.Sign(ctx, intent, options)
	}
	return true, err
}

// sameRequest is the head byte for byte and the body as the same JSON, since a
// Go map has no order of its own.
func sameRequest(sent string, expected []byte) bool {
	head, body, _ := strings.Cut(sent, "\r\n\r\n")
	wantHead, wantBody, _ := strings.Cut(string(expected), "\r\n\r\n")
	if head != wantHead || len(body) != len(wantBody) {
		return false
	}
	var a, b any
	if wantBody == "" {
		return body == ""
	}
	return json.Unmarshal([]byte(body), &a) == nil && json.Unmarshal([]byte(wantBody), &b) == nil && reflect.DeepEqual(a, b)
}

func TestSidecarClientAgainstTheSharedVectors(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the saved token file is checked by Unix permissions")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("VOUCH_SIDECAR_TOKEN", "")
	t.Setenv("VOUCH_SIDECAR_URL", "")
	folder := filepath.Join(home, ".vouch")
	file := filepath.Join(folder, "sidecar-token")
	save := func(token string) {
		if err := os.MkdirAll(folder, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(token+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	w, vector := newWire(t), netVector(t, "sidecar-client", "requests.json")
	for _, c := range vector.Cases {
		options := signer.SidecarClientOptions{URL: c.URL, Network: w.network("8.8.8.8", "10.0.0.5")}
		if c.TokenSaved {
			save(*c.Token)
		} else {
			token := ""
			if c.Token != nil {
				token = *c.Token
			}
			options.Token = &token
		}
		w.answer(vector.Answer)
		made, err := sidecarCall(c, signer.NewSidecarClient(options))
		_ = os.Remove(file)
		if !made {
			continue
		}
		requests, dialed := w.sent()
		if why, ok := c.Expect["refusal"].(string); ok {
			var refused *signer.SidecarError
			if !errors.As(err, &refused) || refused.Reason != why || len(dialed) != 0 {
				t.Errorf("%s: %v (%v), Python says %q", c.Name, err, dialed, why)
			}
			continue
		}
		if c.MayRefuse && err != nil {
			continue
		}
		if err != nil || len(requests) != 1 {
			t.Errorf("%s: %v", c.Name, err)
			continue
		}
		want, _ := base64.StdEncoding.DecodeString(c.Expect["bytesB64"].(string))
		if !sameRequest(requests[0], want) {
			t.Errorf("%s: sent %q, Python sends %q", c.Name, requests[0], want)
		}
		host, port, _ := net.SplitHostPort(dialed[0])
		if port != strconv.Itoa(int(c.Expect["port"].(float64))) {
			t.Errorf("%s: dialed %s", c.Name, dialed[0])
		}
		if c.Expect["privateOnly"] == true && host != "10.0.0.5" {
			t.Errorf("%s: dialed %s", c.Name, dialed[0])
		}
	}

	var hosts struct {
		Cases []struct {
			URL                 string
			ThisMachine, Nearby bool
		}
	}
	if err := json.Unmarshal(readVector(t, "sidecar-token-hosts", "vector.json"), &hosts); err != nil {
		t.Fatal(err)
	}
	for _, c := range hosts.Cases {
		secure := "https" + strings.TrimPrefix(c.URL, "http")
		// Whether the request that went out held the token. Nothing sent is no.
		carries := func(url string, token *string) bool {
			w.answer(vector.Answer)
			client := signer.NewSidecarClient(signer.SidecarClientOptions{URL: url, Token: token, Network: w.network("10.0.0.5")})
			_, _ = client.Health(context.Background())
			requests, _ := w.sent()
			return len(requests) > 0 && strings.Contains(requests[0], "Bearer t0k3n")
		}
		given := "t0k3n"
		if carries(c.URL, &given) != c.Nearby {
			t.Errorf("%s: a given token, nearby %v", c.URL, c.Nearby)
		}
		// A certificate cannot name a host with an underscore.
		if c.Nearby && !strings.Contains(c.URL, "_") && !carries(secure, &given) {
			t.Errorf("%s: a given token", secure)
		}
		save("t0k3n")
		if carries(c.URL, nil) != c.ThisMachine || carries(secure, nil) != c.ThisMachine {
			t.Errorf("%s: the saved token, this machine %v", c.URL, c.ThisMachine)
		}
		if err := os.Remove(file); err != nil {
			t.Fatal(err)
		}
	}
}
