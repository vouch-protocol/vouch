package policy

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// Agent cards, OpenAI tool calls and Hasura against the shared vectors at
// test-vectors/agent-card and test-vectors/other-calls, which the Python guard
// made. README.md in each says what the members are.

type notYet struct {
	NotYet []string `json:"notYet"`
}

func (n notYet) skip(t *testing.T) {
	t.Helper()
	if listed(n.NotYet, "go") {
		t.Skip("the vector says Go does not give this answer yet")
	}
}

func TestAgentCardVector(t *testing.T) {
	realPQDefaults(t)
	var vector struct {
		Extension string `json:"extension"`
		Cases     []*struct {
			guardCase
			notYet
			Card      string `json:"card"`
			SingleUse bool   `json:"singleUse"`
		} `json:"cases"`
		Digests []struct {
			Name, Card, Target, Digest string
		} `json:"digests"`
		Signing []struct {
			Name, Issuer, Card, Signed string
			Seed                       []byte
			ParentCredential           json.RawMessage
			Intent                     map[string]any
			Error                      *string
		} `json:"signing"`
		Unreadable []struct {
			Name, Card, Policy string
			Now                string
		} `json:"unreadable"`
	}
	readSharedVector(t, &vector, "agent-card", "vector.json")
	if vector.Extension != signer.A2AExtensionURI {
		t.Errorf("the extension is %q in the vector", vector.Extension)
	}
	if len(vector.Cases) == 0 || len(vector.Digests) == 0 || len(vector.Unreadable) == 0 {
		t.Fatal("the vector has no cases")
	}
	for _, given := range vector.Cases {
		t.Run(given.Name, func(t *testing.T) {
			given.skip(t)
			host := &vectorHost{given: &given.guardCase, asked: map[string][]string{}, seen: map[string]string{}}
			line := ""
			d := vectorGuard(t, &given.guardCase, host, &line).CheckAgentCard(given.Card, given.SingleUse)
			tableHelp(t, given.Name, d)
			compareDecision(t, &given.guardCase, decisionValue(t, d, line), given.Expect)
			compareHost(t, &given.guardCase, host)
		})
	}
	for _, given := range vector.Signing {
		t.Run("signing "+given.Name, func(t *testing.T) {
			agent, err := signer.New(signer.Config{DID: given.Issuer, Ed25519Seed: given.Seed})
			if err != nil {
				t.Fatal(err)
			}
			opts := signer.AgentCardOptions{PostQuantum: signer.Bool(false)}
			if given.ParentCredential != nil && json.Unmarshal(given.ParentCredential, &opts.ParentChain) != nil {
				opts.ParentChain = make([]map[string]any, 1)
				if err := json.Unmarshal(given.ParentCredential, &opts.ParentChain[0]); err != nil {
					t.Fatal(err)
				}
			}
			signed, err := agent.SignAgentCard(given.Card, opts)
			if given.Error != nil {
				if err == nil || err.Error() != *given.Error {
					t.Fatalf("got the error %v, want %s", err, *given.Error)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			place := signed
			if signed["vouchCredential"] == nil {
				for _, entry := range signed["capabilities"].(map[string]any)["extensions"].([]any) {
					if entry := entry.(map[string]any); entry["uri"] == signer.A2AExtensionURI {
						place = entry["params"].(map[string]any)
					}
				}
			}
			intent := place["vouchCredential"].(map[string]any)["credentialSubject"].(map[string]any)["intent"]
			if !reflect.DeepEqual(intent, given.Intent) {
				t.Errorf("the intent is %v, want %v", intent, given.Intent)
			}
			place["vouchCredential"] = map[string]any{"id": "urn:example:credential"}
			var want map[string]any
			if err := json.Unmarshal([]byte(given.Signed), &want); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(signed, want) {
				t.Errorf("the card is %v, want %v", signed, want)
			}
		})
	}
	for _, given := range vector.Digests {
		t.Run("digest "+given.Name, func(t *testing.T) {
			digest, err := signer.AgentCardDigest(given.Card)
			target, _ := signer.AgentCardTarget(given.Card)
			if err != nil || digest != given.Digest || target != given.Target {
				t.Errorf("got %s %s %v, want %s %s", target, digest, err, given.Target, given.Digest)
			}
		})
	}
	for _, given := range vector.Unreadable {
		t.Run("unreadable "+given.Name, func(t *testing.T) {
			p, err := Parse([]byte(given.Policy), filepath.Join(t.TempDir(), "vouch-policy.json"), func(string) string { return "" })
			if err != nil {
				t.Fatal(err)
			}
			guard, err := p.Guard(signer.WithGuardLog(func(string, signer.GuardDecision) {}))
			if err != nil {
				t.Fatal(err)
			}
			if d := guard.CheckAgentCard([]byte(given.Card), false); d.Allowed || d.Reason == "" {
				t.Errorf("allowed %q", given.Card)
			}
		})
	}
}

func TestOpenAIToolCallVector(t *testing.T) {
	realPQDefaults(t)
	type openaiCase struct {
		guardCase
		notYet
		ToolCall  json.RawMessage `json:"toolCall"`
		Resource  *string         `json:"resource"`
		Amount    *string         `json:"amount"`
		Arguments map[string]any  `json:"arguments"`
	}
	var vector struct {
		OpenAI     []*openaiCase `json:"openai"`
		NoFunction []*openaiCase `json:"noFunction"`
	}
	readSharedVector(t, &vector, "other-calls", "vector.json")
	if len(vector.OpenAI) == 0 || len(vector.NoFunction) == 0 {
		t.Fatal("the vector has no cases")
	}
	decide := func(t *testing.T, given *openaiCase) (signer.ToolCallDecision, string, *vectorHost) {
		t.Helper()
		host := &vectorHost{given: &given.guardCase, asked: map[string][]string{}, seen: map[string]string{}}
		line := ""
		options := signer.OpenAIToolCallOptions{}
		if given.Resource != nil {
			options.Resource = *given.Resource
		}
		if given.Amount != nil {
			options.Amount = *given.Amount
		}
		guard := vectorGuard(t, &given.guardCase, host, &line)
		var credential any
		if given.Credential != nil {
			credential = *given.Credential
		}
		d := guard.CheckOpenAIToolCall(given.ToolCall, credential, options)
		return d, line, host
	}
	for _, given := range vector.OpenAI {
		t.Run(given.Name, func(t *testing.T) {
			given.skip(t)
			d, line, host := decide(t, given)
			tableHelp(t, given.Name, d.GuardDecision)
			compareDecision(t, &given.guardCase, decisionValue(t, d.GuardDecision, line), given.Expect)
			compareHost(t, &given.guardCase, host)
			var arguments map[string]any
			if d.Arguments != nil {
				if err := json.Unmarshal(d.Arguments, &arguments); err != nil {
					t.Fatal(err)
				}
			}
			if d.Allowed && !reflect.DeepEqual(arguments, given.Arguments) {
				t.Errorf("arguments: got %v, want %v", arguments, given.Arguments)
			}
			if !d.Allowed && d.Arguments != nil {
				t.Errorf("a refused call was given arguments: %s", d.Arguments)
			}
		})
	}
	for _, given := range vector.NoFunction {
		t.Run("no function "+given.Name, func(t *testing.T) {
			if d, _, _ := decide(t, given); d.Allowed || d.Arguments != nil {
				t.Errorf("allowed: %+v", d)
			}
		})
	}
}

// hasuraRoles is the roles member of a case.
type hasuraRoles struct {
	DIDRoles       [][2]string `json:"didRoles"`
	OrgRoles       [][2]string `json:"orgRoles"`
	OrgPrefixRoles [][2]string `json:"orgPrefixRoles"`
	DefaultRole    string      `json:"defaultRole"`
	DelegatedRole  string      `json:"delegatedRole"`
}

func (r *hasuraRoles) mapping() signer.RoleMapping {
	out := signer.RoleMapping{}
	if r == nil {
		return out
	}
	out.DefaultRole, out.DelegatedRole = r.DefaultRole, r.DelegatedRole
	out.DIDRoles = map[string]string{}
	for _, each := range r.DIDRoles {
		if _, there := out.DIDRoles[each[0]]; !there {
			out.DIDRoles[each[0]] = each[1]
		}
	}
	for _, each := range r.OrgRoles {
		out.OrgRoles = append(out.OrgRoles, signer.RoleFor{Name: each[0], Role: each[1]})
	}
	for _, each := range r.OrgPrefixRoles {
		out.OrgPrefixRoles = append(out.OrgPrefixRoles, signer.RoleFor{Name: each[0], Role: each[1]})
	}
	return out
}

func TestHasuraVector(t *testing.T) {
	realPQDefaults(t)
	var vector struct {
		Hasura []*struct {
			guardCase
			notYet
			Resource string            `json:"resource"`
			Header   string            `json:"header"`
			Headers  [][2]string       `json:"headers"`
			Roles    *hasuraRoles      `json:"roles"`
			Status   int               `json:"status"`
			Body     map[string]string `json:"body"`
		} `json:"hasura"`
		Sessions []struct {
			Name, Passport string
			Roles          *hasuraRoles
			Session        map[string]string
		} `json:"sessions"`
	}
	readSharedVector(t, &vector, "other-calls", "vector.json")
	if len(vector.Hasura) == 0 || len(vector.Sessions) == 0 {
		t.Fatal("the vector has no cases")
	}
	for _, given := range vector.Hasura {
		t.Run(given.Name, func(t *testing.T) {
			given.skip(t)
			host := &vectorHost{given: &given.guardCase, asked: map[string][]string{}, seen: map[string]string{}}
			line := ""
			webhook, err := signer.NewHasuraWebhook(vectorGuard(t, &given.guardCase, host, &line), signer.HasuraOptions{
				Resource: given.Resource, Header: given.Header, Roles: given.Roles.mapping(),
			})
			if err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(http.MethodGet, "/auth", nil)
			for _, header := range given.Headers {
				request.Header[header[0]] = append(request.Header[header[0]], header[1])
			}
			answer := httptest.NewRecorder()
			webhook.ServeHTTP(answer, request)
			var body map[string]string
			if err := json.Unmarshal(answer.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if answer.Code != given.Status || !reflect.DeepEqual(body, given.Body) {
				t.Errorf("got %d %v, want %d %v", answer.Code, body, given.Status, given.Body)
			}
			if want, _ := given.Expect["log"].(string); !given.FreeNote && line != want {
				t.Errorf("log:\n got %s\nwant %s", line, want)
			}
			compareHost(t, &given.guardCase, host)
		})
	}
	for _, given := range vector.Sessions {
		t.Run("session "+given.Name, func(t *testing.T) {
			var passport struct {
				Issuer          string                  `json:"issuer"`
				DelegationChain []signer.DelegationLink `json:"delegationChain"`
				Intent          json.RawMessage         `json:"intent"`
			}
			if err := json.Unmarshal([]byte(given.Passport), &passport); err != nil {
				t.Fatal(err)
			}
			got := given.Roles.mapping().SessionVariables(&signer.CredentialPassport{
				Issuer: passport.Issuer, DelegationChain: passport.DelegationChain,
				Intent: numbersAsWritten(t, passport.Intent),
			})
			if !reflect.DeepEqual(got, given.Session) {
				t.Errorf("got %v, want %v", got, given.Session)
			}
		})
	}
}

// numbersAsWritten reads an object with each number as json.Number.
func numbersAsWritten(t *testing.T, raw json.RawMessage) map[string]any {
	t.Helper()
	var out map[string]any
	if raw == nil {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}
