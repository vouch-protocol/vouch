package signer_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

type vectorCall struct {
	Pages            [][]any         `json:"pages"`
	Tool             string          `json:"tool"`
	Arguments        any             `json:"arguments"`
	ArgumentsText    *string         `json:"argumentsText"`
	Target           *string         `json:"target"`
	ParentCredential json.RawMessage `json:"parentCredential"`
	Expect           struct {
		Refusal   *string        `json:"refusal"`
		Mistake   *string        `json:"mistake"`
		Sign      map[string]any `json:"sign"`
		Arguments map[string]any `json:"arguments"`
	} `json:"expect"`
}

func listing(pages [][]any) func(context.Context, string) (json.RawMessage, error) {
	return func(_ context.Context, cursor string) (json.RawMessage, error) {
		at, _ := strconv.Atoi(cursor)
		tools := []any{}
		for _, entry := range pages[at] {
			one, _ := entry.(map[string]any)
			if n, ok := one["manyTools"].(float64); ok {
				for i := 0; i < int(n); i++ {
					tools = append(tools, map[string]any{"name": "t" + strconv.Itoa(i), "inputSchema": map[string]any{"type": "object"},
						"_meta": map[string]any{"com.vouch-protocol/intent": map[string]any{"arguments": "all"}}})
				}
				continue
			}
			tools = append(tools, entry)
		}
		page := map[string]any{"tools": tools}
		if at+1 < len(pages) {
			page["nextCursor"] = strconv.Itoa(at + 1)
		}
		return json.Marshal(page)
	}
}

func readVector(t *testing.T, parts ...string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(append([]string{"..", "..", "test-vectors"}, parts...)...))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// Every case of the Python reference: the same calls sent with the same intent,
// and nothing sent where Python sends nothing. A grant in the file was made at
// the file's own time, so the cases that sign under one are checked only where
// Python refuses.
func TestCallAgainstTheSharedVectors(t *testing.T) {
	t.Setenv("VOUCH_GRANT", "")
	os.Unsetenv("VOUCH_GRANT")
	var vector struct {
		AgentSeed []byte `json:"agentSeed"`
		Agent     string `json:"agent"`
		Cases     []struct {
			Name  string       `json:"name"`
			Calls []vectorCall `json:"calls"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(readVector(t, "mcp-call", "vector.json"), &vector); err != nil {
		t.Fatal(err)
	}
	agent, err := signer.LoadAgentIdentity(signer.Config{DID: vector.Agent, Ed25519Seed: vector.AgentSeed})
	if err != nil {
		t.Fatal(err)
	}
	ran := 0
	for _, c := range vector.Cases {
		var pages [][]any
		var sent []signer.ToolRequest
		session := &signer.McpSession{
			ListTools: func(ctx context.Context, cursor string) (json.RawMessage, error) { return listing(pages)(ctx, cursor) },
			CallTool: func(_ context.Context, r signer.ToolRequest) (json.RawMessage, error) {
				sent = append(sent, r)
				return json.RawMessage(`"sent"`), nil
			},
		}
		for _, call := range c.Calls {
			pages = call.Pages
			arguments, isObject := call.Arguments.(map[string]any)
			if call.ArgumentsText != nil || (!isObject && call.Arguments != nil) || call.Tool == "" || (call.Target != nil && *call.Target == "") {
				continue // the language's own types refuse these, or cannot write them
			}
			var options signer.CallOptions
			if call.Target != nil {
				options.Target = *call.Target
			}
			if len(call.ParentCredential) > 0 && string(call.ParentCredential) != "null" {
				if call.Expect.Refusal == nil {
					continue
				}
				if call.ParentCredential[0] == '[' {
					err = json.Unmarshal(call.ParentCredential, &options.ParentChain)
				} else {
					var one map[string]any
					err = json.Unmarshal(call.ParentCredential, &one)
					options.ParentChain = []map[string]any{one}
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			before := len(sent)
			_, err := agent.Call(context.Background(), session, call.Tool, arguments, options)
			ran++
			if call.Expect.Refusal != nil || call.Expect.Mistake != nil {
				if err == nil || len(sent) != before {
					t.Fatalf("%s: sent, and Python refuses", c.Name)
				}
				continue
			}
			if err != nil {
				t.Fatalf("%s: %v", c.Name, err)
			}
			last := sent[len(sent)-1]
			var meta map[string]map[string]any
			var got map[string]any
			if err := json.Unmarshal(last.Meta, &meta); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(last.Arguments, &got); err != nil {
				t.Fatal(err)
			}
			intent := meta["com.vouch-protocol/credential"]["credentialSubject"].(map[string]any)["intent"].(map[string]any)
			for key, want := range call.Expect.Sign {
				if key != "validSeconds" && !reflect.DeepEqual(intent[key], want) {
					t.Fatalf("%s: %s is %v, want %v", c.Name, key, intent[key], want)
				}
			}
			if len(call.Expect.Arguments) > 0 && !reflect.DeepEqual(got, call.Expect.Arguments) {
				t.Fatalf("%s: arguments %v, want %v", c.Name, got, call.Expect.Arguments)
			}
		}
	}
	if ran < 100 {
		t.Fatalf("only %d calls ran", ran)
	}
}

func TestCallUnderAGrantAndInRounds(t *testing.T) {
	os.Unsetenv("VOUCH_GRANT")
	boss, _ := signer.NewAgentIdentity("")
	agent, _ := signer.NewAgentIdentity("")
	chain, err := boss.Delegate(signer.DelegateOptions{To: agent.DID(), Action: "read", Target: "crm", Resource: "customers"})
	if err != nil {
		t.Fatal(err)
	}
	pages := [][]any{{map[string]any{"name": "read", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"id": map[string]any{"type": "string"}}},
		"_meta": map[string]any{"com.vouch-protocol/intent": map[string]any{"resource": "customers/{id}"}}}}}
	var sent []signer.ToolRequest
	answers := []string{`{"resultType":"input_required","inputRequests":{"q":{}},"requestState":"s1"}`, `{"resultType":"input_required","requestState":"s2"}`, `{"content":[]}`}
	session := &signer.McpSession{
		ListTools: listing(pages),
		CallTool: func(_ context.Context, r signer.ToolRequest) (json.RawMessage, error) {
			sent = append(sent, r)
			return json.RawMessage(answers[min(len(sent), len(answers))-1]), nil
		},
		AnswerInput: func(context.Context, json.RawMessage) (json.RawMessage, error) {
			return json.RawMessage(`{"q":{"action":"accept"}}`), nil
		},
	}
	ctx := context.Background()
	if _, err := agent.Call(ctx, session, "read", map[string]any{"id": "7"}, signer.CallOptions{ParentChain: chain}); err != nil {
		t.Fatal(err)
	}
	if len(sent) != 3 || string(sent[0].Meta) == string(sent[1].Meta) || sent[2].RequestState != "s2" {
		t.Fatalf("each round is signed afresh: %d", len(sent))
	}
	// Outside the grant nothing is sent.
	sent = nil
	var notSent *signer.CallNotSent
	if _, err := agent.Call(ctx, session, "read", map[string]any{"id": "../7"}, signer.CallOptions{ParentChain: chain}); !errors.As(err, &notSent) || len(sent) != 0 {
		t.Fatalf("got %v", err)
	}
	// A server that keeps asking gets no more credentials.
	answers = []string{`{"resultType":"input_required","requestState":"s"}`}
	sent = nil
	if _, err := agent.Call(ctx, session, "read", map[string]any{"id": "7"}, signer.CallOptions{Target: "crm"}); !errors.As(err, &notSent) || len(sent) != 2 {
		t.Fatalf("rounds: %d %v", len(sent), err)
	}
	if _, err := agent.Call(ctx, session, "read", map[string]any{"id": "bad\xff"}, signer.CallOptions{Target: "crm"}); !errors.As(err, &notSent) {
		t.Fatalf("broken text: %v", err)
	}
}

func TestSignTools(t *testing.T) {
	os.Unsetenv("VOUCH_GRANT")
	agent, _ := signer.NewAgentIdentity("")
	ran := 0
	var seen []map[string]any
	tools, err := signer.SignTools(agent, map[string]signer.ToolFunc{
		"pay": func(_ context.Context, args map[string]any, credential map[string]any) (any, error) {
			ran++
			return args["invoice"], nil
		},
	}, signer.SignToolsOptions{Target: "billing", Resource: "invoices/{invoice}", Amount: "cost",
		OnSigned: func(c map[string]any, _ string) { seen = append(seen, c) }})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	out, err := tools["pay"](ctx, map[string]any{"invoice": "42", "cost": 10})
	if err != nil || out != "42" || ran != 1 {
		t.Fatal(out, err)
	}
	intent := seen[0]["credentialSubject"].(map[string]any)["intent"].(map[string]any)
	if intent["resource"] != "invoices/42" || intent["amount"] != float64(10) || intent["target"] != "billing" {
		t.Fatalf("intent %v", intent)
	}
	var refused *signer.SigningRefused
	for _, bad := range []map[string]any{{"invoice": "42"}, {"invoice": "42", "cost": -1}, {"cost": 1}, {"invoice": "*", "cost": 1}} {
		if _, err := tools["pay"](ctx, bad); !errors.As(err, &refused) {
			t.Fatalf("%v: %v", bad, err)
		}
	}
	if ran != 1 {
		t.Fatal("a refused call ran")
	}
	if _, err := signer.SignTools(agent, map[string]signer.ToolFunc{"x": nil}, signer.SignToolsOptions{}); err == nil {
		t.Fatal("a tool with no function")
	}
}

// -- the sidecar client ------------------------------------------------------

func TestSidecarClient(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("VOUCH_SIDECAR_TOKEN", "")
	t.Setenv("VOUCH_SIDECAR_URL", "")
	var auth, path, body string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		auth, path, body = r.Header.Get("Authorization"), r.URL.Path, string(raw)
		switch r.URL.Path {
		case "/pubkey":
			http.Redirect(w, r, "/health", http.StatusFound)
		case "/did":
			http.Error(w, "no\x1b[31m grant", http.StatusForbidden)
		case "/sign/content":
			w.Write([]byte("not json"))
		default:
			w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer server.Close()
	ctx := context.Background()
	token := "t0k3n"
	client := signer.NewSidecarClient(signer.SidecarClientOptions{URL: server.URL, Token: &token})
	made, err := client.Sign(ctx, map[string]any{"action": "a"}, signer.SidecarSignOptions{ValidSeconds: 5, PostQuantum: signer.Bool(true)})
	if err != nil || auth != "Bearer t0k3n" || path != "/sign/hybrid" || body != `{"intent":{"action":"a"},"validSeconds":5}` {
		t.Fatal(made, err, auth, path, body)
	}
	var refused *signer.SidecarError
	if _, err := client.DID(ctx); !errors.As(err, &refused) || refused.Status != 403 || refused.Reason != "no?[31m grant" {
		t.Fatalf("%v", err)
	}
	for _, call := range []func(context.Context) (map[string]any, error){client.PublicKeys, func(c context.Context) (map[string]any, error) { return client.SignContent(c, "x") }} {
		if _, err := call(ctx); !errors.As(err, &refused) || refused.Status != 0 {
			t.Fatalf("%v", err)
		}
	}
	// A token over plain http goes to nearby hosts only.
	for _, url := range []string{"http://sidecar.example:8877", "http://8.8.8.8", "http://user:pw@127.0.0.1:1", "http://127.1:8877"} {
		c := signer.NewSidecarClient(signer.SidecarClientOptions{URL: url, Token: &token})
		if _, err := c.Health(ctx); !errors.As(err, &refused) {
			t.Fatal(url, err)
		}
	}
	// A one-word name gets the token only at its private addresses.
	var dialed []string
	port := server.Listener.Addr().(*net.TCPAddr).Port
	at := func(found ...string) signer.Network {
		return signer.Network{
			Resolve: func(context.Context, string) ([]net.IP, error) {
				var ips []net.IP
				for _, f := range found {
					ips = append(ips, net.ParseIP(f))
				}
				return ips, nil
			},
			Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
				dialed = append(dialed, address)
				return (&net.Dialer{}).DialContext(ctx, network, server.Listener.Addr().String())
			},
		}
	}
	word := "http://vouch-sidecar:" + strconv.Itoa(port)
	auth = ""
	c := signer.NewSidecarClient(signer.SidecarClientOptions{URL: word, Token: &token, Network: at("8.8.8.8", "::ffff:8.8.8.8")})
	if _, err := c.Health(ctx); err == nil || len(dialed) != 0 || auth != "" || !strings.Contains(err.Error(), "private network") {
		t.Fatal(err, dialed)
	}
	c = signer.NewSidecarClient(signer.SidecarClientOptions{URL: word, Token: &token, Network: at("8.8.8.8", "10.0.0.5")})
	if _, err := c.Health(ctx); err != nil || len(dialed) != 1 || !strings.HasPrefix(dialed[0], "10.0.0.5:") {
		t.Fatal(err, dialed)
	}
	// The saved token goes to this machine only, and not from an exposed file.
	home := t.TempDir()
	t.Setenv("HOME", home)
	os.MkdirAll(filepath.Join(home, ".vouch"), 0o700)
	file := filepath.Join(home, ".vouch", "sidecar-token")
	os.WriteFile(file, []byte("saved-one\n"), 0o600)
	if _, err := signer.NewSidecarClient(signer.SidecarClientOptions{URL: server.URL}).Health(ctx); err != nil || auth != "Bearer saved-one" {
		t.Fatal(err, auth)
	}
	auth = "x"
	c = signer.NewSidecarClient(signer.SidecarClientOptions{URL: word, Network: at("10.0.0.5")})
	if _, err := c.Health(ctx); err != nil || auth != "" {
		t.Fatal(err, auth)
	}
	os.Chmod(file, 0o644)
	auth = "x"
	if _, err := signer.NewSidecarClient(signer.SidecarClientOptions{URL: server.URL}).Health(ctx); err == nil || auth != "x" {
		t.Fatal("an exposed token file was used", err)
	}
}

// -- safe fetch --------------------------------------------------------------

func TestSafeFetch(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "status.example"}, DNSNames: []string{"status.example"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, _ := x509.ParseCertificate(der)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/moved":
			http.Redirect(w, r, "https://status.example/list", http.StatusFound)
		case "/big":
			w.Write([]byte(`{"a":"` + strings.Repeat("x", 6<<20) + `"}`))
		case "/twice":
			w.Write([]byte(`[1]`))
		default:
			w.Write([]byte(`{"id":"list"}`))
		}
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	server.StartTLS()
	defer server.Close()
	pool := x509.NewCertPool()
	pool.AddCert(certificate)
	dialed := 0
	network := func(ips ...string) signer.Network {
		return signer.Network{
			Resolve: func(context.Context, string) ([]net.IP, error) {
				var out []net.IP
				for _, ip := range ips {
					out = append(out, net.ParseIP(ip))
				}
				return out, nil
			},
			Dial: func(ctx context.Context, n, address string) (net.Conn, error) {
				dialed++
				return (&net.Dialer{}).DialContext(ctx, n, server.Listener.Addr().String())
			},
			TLS: &tls.Config{RootCAs: pool},
		}
	}
	ctx := context.Background()
	out, err := signer.SafeFetchJSON(ctx, "https://status.example/list", network("93.184.216.34"))
	if err != nil || out["id"] != "list" {
		t.Fatal(out, err)
	}
	for _, path := range []string{"/moved", "/big", "/twice"} {
		if _, err := signer.SafeFetchJSON(ctx, "https://status.example"+path, network("93.184.216.34")); err == nil {
			t.Fatal(path)
		}
	}
	// A name with any address that is not public is not connected to.
	dialed = 0
	for _, ips := range [][]string{{"127.0.0.1"}, {"93.184.216.34", "10.0.0.1"}, {"::ffff:169.254.169.254"}, {}} {
		if _, err := signer.SafeFetchJSON(ctx, "https://status.example/list", network(ips...)); err == nil || dialed != 0 {
			t.Fatal(ips, err)
		}
	}
	for _, url := range []string{"http://status.example/list", "https://127.0.0.1/list", "https://localhost/x", "https://a@status.example/"} {
		if _, err := signer.SafeFetchJSON(ctx, url, network("93.184.216.34")); err == nil || dialed != 0 {
			t.Fatal(url, err)
		}
	}
	// The certificate is checked for the host of the address.
	if _, err := signer.SafeFetchJSON(ctx, "https://other.example/list", network("93.184.216.34")); err == nil {
		t.Fatal("a certificate for another host was taken")
	}
	if _, err := signer.SafeFetchDIDDocument(ctx, "did:web:status.example", []string{"else.example"}, network("93.184.216.34")); err == nil {
		t.Fatal("a host that is not listed")
	}
}

// What Python's sign_tools signs (test-vectors/sign-tools).
func TestSignToolsAgainstThePythonVector(t *testing.T) {
	t.Setenv("VOUCH_GRANT", "")
	os.Unsetenv("VOUCH_GRANT")
	agent, err := signer.NewAgentIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Cases []struct {
			Name, Tool, Target, Resource, Amount string
			// Kept as written: 2.0 stays 2.0.
			Arguments map[string]json.RawMessage
			Expect    map[string]any
		}
	}
	if err := json.Unmarshal(readVector(t, "sign-tools", "vector.json"), &doc); err != nil {
		t.Fatal(err)
	}
	for _, c := range doc.Cases {
		var intent map[string]any
		tools, err := signer.SignTools(agent, map[string]signer.ToolFunc{
			c.Tool: func(context.Context, map[string]any, map[string]any) (any, error) { return nil, nil },
		}, signer.SignToolsOptions{Target: c.Target, Resource: c.Resource, Amount: c.Amount,
			OnSigned: func(credential map[string]any, _ string) {
				intent = credential["credentialSubject"].(map[string]any)["intent"].(map[string]any)
			}})
		if err != nil {
			t.Fatal(err)
		}
		arguments := map[string]any{}
		for key, value := range c.Arguments {
			arguments[key] = value
		}
		_, err = tools[c.Tool](context.Background(), arguments)
		if c.Expect["refused"] == true {
			if err == nil {
				t.Errorf("%s: it ran", c.Name)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.Name, err)
			continue
		}
		for _, key := range []string{"action", "target", "resource", "amount"} {
			if fmt.Sprint(intent[key]) != fmt.Sprint(c.Expect[key]) {
				t.Errorf("%s: %s is %v, Python signs %v", c.Name, key, intent[key], c.Expect[key])
			}
		}
	}
}
