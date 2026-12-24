package signer_test

import (
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// CheckToolCall against the shared cases at
// test-vectors/resource-template/tool-call.json, which the guarded MCP server
// of the Python SDK made: a credential for the resource the vector gives is
// accepted, and the tool gets the arguments the vector gives.
func TestToolCallVector(t *testing.T) {
	raw, err := os.ReadFile("../../test-vectors/resource-template/tool-call.json")
	if errors.Is(err, os.ErrNotExist) {
		t.Skip("this checkout has no tool-call.json")
	}
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Cases []struct {
			Name           string         `json:"name"`
			Params         string         `json:"params"`
			Resource       string         `json:"resource"`
			Amount         string         `json:"amount"`
			SchemaDefaults map[string]any `json:"schemaDefaults"`
			Expect         struct {
				Refused bool `json:"refused"`
				Call    struct {
					Action         string  `json:"action"`
					Resource       *string `json:"resource"`
					ResourceAsSent string  `json:"resourceAsSent"`
					ResourceError  string  `json:"resourceError"`
					Amount         any     `json:"amount"`
				} `json:"call"`
				Arguments json.RawMessage `json:"arguments"`
			} `json:"expect"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	agent := newParty(t)
	for _, c := range vector.Cases {
		t.Run(c.Name, func(t *testing.T) {
			gate := newGuard(t, map[string]any{"trust": map[string]any{"issuers": []any{agent.did}}}, time.Now())
			var params map[string]json.RawMessage
			if err := json.Unmarshal([]byte(c.Params), &params); err != nil {
				t.Fatal(err)
			}
			opts := signer.ToolCallOptions{Resource: c.Resource, Amount: c.Amount}
			if len(c.SchemaDefaults) > 0 {
				properties := map[string]any{"path": map[string]any{}, "to": map[string]any{}}
				for name, value := range c.SchemaDefaults {
					properties[name] = map[string]any{"default": value}
				}
				opts.InputSchema = map[string]any{"properties": properties}
			}
			check := func(resource string) signer.ToolCallDecision {
				intent := map[string]any{"action": c.Expect.Call.Action, "target": guardTarget, "resource": resource}
				if c.Expect.Refused {
					intent["action"] = "read"
				}
				if amount, ok := c.Expect.Call.Amount.(float64); ok {
					intent["amount"] = amount
				}
				signed, err := agent.sign.Sign(signer.SignOptions{Intent: intent})
				if err != nil {
					t.Fatal(err)
				}
				params["_meta"], _ = json.Marshal(map[string]any{signer.CredentialMetaKey: signed})
				text, _ := json.Marshal(params)
				return gate.CheckToolCall(text, opts)
			}
			if c.Expect.Refused || c.Expect.Call.Resource == nil {
				d := check("anything")
				if d.Allowed || d.Reason != signer.GuardReasonMismatch {
					t.Fatalf("not refused as it should be: %+v", d.GuardDecision)
				}
				if why, found := strings.CutPrefix(c.Expect.Call.ResourceError, "TemplateError"); found && d.Detail != signer.GuardDetailTemplate+why {
					t.Errorf("detail\n got %s\nwant %s", d.Detail, signer.GuardDetailTemplate+why)
				}
				return
			}
			_, noNumber := c.Expect.Call.Amount.(string)
			for _, resource := range []string{*c.Expect.Call.Resource, c.Expect.Call.ResourceAsSent} {
				if resource == "" {
					continue
				}
				d := check(resource)
				if noNumber {
					if d.Allowed || d.Detail != signer.GuardDetailCallAmount {
						t.Errorf("an amount that is no number: %+v", d.GuardDecision)
					}
					continue
				}
				// The rules refuse a resource with a new line in it.
				if !d.Allowed && !(d.Reason == "invalid resource" && strings.Contains(resource, "\n")) {
					t.Fatalf("%s: %+v", resource, d.GuardDecision)
				}
				if !d.Allowed {
					continue
				}
				var got, want any
				if err := json.Unmarshal(d.Arguments, &got); err != nil {
					t.Fatal(err)
				}
				if err := json.Unmarshal(c.Expect.Arguments, &want); err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(got, want) {
					t.Errorf("arguments: got %v, want %v", got, want)
				}
			}
		})
	}
}
