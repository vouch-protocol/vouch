package signer

import (
	"encoding/json"
	"errors"
	"math"
	"os"
	"reflect"
	"slices"
	"testing"
)

// How each part of the shared cases is read. tool_call_vector_test.go runs them
// through the guard.
func TestToolCallVectorIsReadTheSameWay(t *testing.T) {
	raw, err := os.ReadFile("../../test-vectors/resource-template/tool-call.json")
	if errors.Is(err, os.ErrNotExist) {
		t.Skip("this checkout has no tool-call.json")
	}
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Cases []struct {
			Name             string
			Languages        []string
			Why              string
			Params           string
			Resource, Amount *string
			SchemaDefaults   map[string]any
			Expect           struct {
				Refused    bool
				Credential *string
				Call       struct {
					Action                        string
					Resource                      *string
					ResourceError, ResourceAsSent string
					Amount, SessionVoucher        any
					LogResource                   string
				}
				Arguments any
			}
		}
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	if len(vector.Cases) < 50 {
		t.Fatalf("only %d cases", len(vector.Cases))
	}
	text := func(s *string) string {
		if s == nil {
			return ""
		}
		return *s
	}
	plain := func(v any) (out any) {
		raw, _ := json.Marshal(v)
		_ = json.Unmarshal(raw, &out)
		return out
	}
	for _, c := range vector.Cases {
		t.Run(c.Name, func(t *testing.T) {
			if c.Languages != nil && !slices.Contains(c.Languages, "go") {
				t.Skip(c.Why)
			}
			read, problem := readToolCall(c.Params)
			if problem != "" {
				t.Fatal(problem)
			}
			properties := map[string]any{}
			for name, value := range c.SchemaDefaults {
				properties[name] = map[string]any{"default": value}
			}
			// The case tells the defaults, and not which arguments the tool takes.
			args := callArguments{sent: read.arguments, defaults: readSchema(map[string]any{"properties": properties}).defaults,
				resource: text(c.Resource), amount: text(c.Amount), problem: read.problem}
			resource, asSent, err := args.read()
			if c.Expect.Refused {
				if err == nil {
					t.Fatalf("gave %q", resource)
				}
				return
			}
			var credential any
			if c.Expect.Credential != nil {
				credential = *c.Expect.Credential
			}
			got := read.credential
			if raw, isRaw := got.([]byte); isRaw {
				got = string(raw)
			}
			if got != credential {
				t.Errorf("the credential: got %v, want %v", got, credential)
			}
			want := c.Expect.Call
			if read.name != want.Action {
				t.Errorf("the action: got %q, want %q", read.name, want.Action)
			}
			if want.Resource == nil {
				if err == nil || "TemplateError: "+err.Error() != want.ResourceError {
					t.Errorf("got %q (%v), want no resource, for %q", resource, err, want.ResourceError)
				}
			} else {
				if err != nil || resource != *want.Resource {
					t.Errorf("the resource: got %q (%v), want %q", resource, err, *want.Resource)
				}
				if want.ResourceAsSent == "" {
					want.ResourceAsSent = *want.Resource
				}
				if asSent != want.ResourceAsSent {
					t.Errorf("as sent: got %q, want %q", asSent, want.ResourceAsSent)
				}
			}
			switch amount := want.Amount.(type) {
			case string:
				if !math.IsNaN(args.spends()) {
					t.Errorf("the amount: got %v, want no number", args.spends())
				}
			case float64:
				if args.spends() != amount {
					t.Errorf("the amount: got %v, want %v", args.spends(), amount)
				}
			}
			if !reflect.DeepEqual(plain(read.voucher), want.SessionVoucher) {
				t.Errorf("the voucher: got %v, want %v", read.voucher, want.SessionVoucher)
			}
			if !reflect.DeepEqual(plain(args.counted()), c.Expect.Arguments) {
				t.Errorf("the arguments: got %v, want %v", args.counted(), c.Expect.Arguments)
			}
		})
	}
}
