package signer

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The DID registry and the trace spans against the shared vectors at
// test-vectors/did-registry, telemetry-span and guard-span.

func readExtraVector(t *testing.T, name string, into any) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", name, "vector.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, into); err != nil {
		t.Fatal(err)
	}
}

// said is what one side of a registry answers: true, false, or an error.
type said struct {
	answer any
	asked  *[]string
	name   string
}

func (s said) IsRevoked(context.Context, string) (bool, error) {
	*s.asked = append(*s.asked, s.name)
	if revoked, ok := s.answer.(bool); ok {
		return revoked, nil
	}
	return true, errors.New("no answer")
}

type saidStore struct {
	*MemoryRevocationStore
	said
}

func (s saidStore) IsRevoked(ctx context.Context, did string) (bool, error) {
	return s.said.IsRevoked(ctx, did)
}

func TestDIDRegistryVector(t *testing.T) {
	var vector struct {
		MaxBytes  int `json:"maxBytes"`
		Addresses []struct {
			Name, DID, Answer, URL string
		} `json:"addresses"`
		Lists []struct {
			Name, DID, Fetched string
			List               *struct {
				Text  string `json:"text"`
				B64   string `json:"b64"`
				PadTo int    `json:"padTo"`
			}
			Now     time.Time
			Revoked *bool
			NotYet  []string `json:"notYet"`
		} `json:"lists"`
		Together []struct {
			Name        string
			Own, Domain any
			Revoked     *bool
			Asked       []string
		} `json:"together"`
	}
	readExtraVector(t, "did-registry", &vector)
	if vector.MaxBytes != maxRevocationListBytes || len(vector.Addresses) == 0 || len(vector.Lists) == 0 || len(vector.Together) == 0 {
		t.Fatal("the vector is not the one this test reads")
	}
	for _, given := range vector.Addresses {
		t.Run("address "+given.Name, func(t *testing.T) {
			asked := ""
			store := NewHTTPRevocationStore(func(_ context.Context, url string, _ int) ([]byte, error) {
				asked = url
				return nil, ErrNoRevocationList
			})
			revoked, err := store.IsRevoked(context.Background(), given.DID)
			if revoked || asked != given.URL || (err != nil) != (given.Answer == "refuse") {
				t.Errorf("asked %q (%v, %v), want %s %q", asked, revoked, err, given.Answer, given.URL)
			}
		})
	}
	for _, given := range vector.Lists {
		t.Run("list "+given.Name, func(t *testing.T) {
			for _, each := range given.NotYet {
				if each == "go" {
					t.Skip("the vector says Go does not give this answer yet")
				}
			}
			store := NewHTTPRevocationStore(func(context.Context, string, int) ([]byte, error) {
				switch given.Fetched {
				case "notFound":
					return nil, ErrNoRevocationList
				case "failed":
					return nil, errors.New("unreachable")
				}
				body := []byte(given.List.Text)
				if given.List.B64 != "" {
					body, _ = base64.StdEncoding.DecodeString(given.List.B64)
				}
				if more := given.List.PadTo - len(body); more > 0 {
					body = append(body, strings.Repeat(" ", more)...)
				}
				return body, nil
			})
			store.now = func() time.Time { return given.Now }
			revoked, err := store.IsRevoked(context.Background(), given.DID)
			switch {
			case given.Revoked == nil:
				if !errors.Is(err, ErrRevocationUnavailable) {
					t.Errorf("got %v %v, want no answer", revoked, err)
				}
			case err != nil || revoked != *given.Revoked:
				t.Errorf("got %v %v, want %v", revoked, err, *given.Revoked)
			}
		})
	}
	for _, given := range vector.Together {
		t.Run("together "+given.Name, func(t *testing.T) {
			asked := []string{}
			registry := NewRevocationRegistry(
				saidStore{NewMemoryRevocationStore(), said{given.Own, &asked, "own"}},
				said{given.Domain, &asked, "domain"})
			revoked, err := registry.IsRevoked(context.Background(), "did:web:agent.example")
			// A guard refuses on a yes and on no answer.
			refused := revoked || err != nil
			if want := given.Revoked == nil || *given.Revoked; refused != want || (given.Revoked == nil) != (err != nil) {
				t.Errorf("got %v %v, want %v", revoked, err, given.Revoked)
			}
			if !reflect.DeepEqual(asked, given.Asked) {
				t.Errorf("asked %v, want %v", asked, given.Asked)
			}
		})
	}
}

// -- spans ---------------------------------------------------------------------

type testSpan struct {
	Name       string            `json:"name"`
	Attributes map[string]string `json:"attributes"`
	Events     []testEvent       `json:"events"`
	ended      int
}

type testEvent struct {
	Name       string            `json:"name"`
	Attributes map[string]string `json:"attributes"`
}

func (s *testSpan) SetAttribute(key, value string) { s.Attributes[key] = value }
func (s *testSpan) AddEvent(name string, attributes map[string]string) {
	s.Events = append(s.Events, testEvent{name, attributes})
}
func (s *testSpan) End() { s.ended++ }

type testTracer struct{ spans []*testSpan }

func (t *testTracer) StartSpan(name string) TelemetrySpan {
	span := &testSpan{Name: name, Attributes: map[string]string{}, Events: []testEvent{}}
	t.spans = append(t.spans, span)
	return span
}

// traced turns the spans on for a test.
func traced(t *testing.T, partners ...string) *testTracer {
	t.Helper()
	tracer := &testTracer{}
	if err := EnableTelemetry(tracer, partners...); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(DisableTelemetry)
	return tracer
}

type spanDecision struct {
	Allowed  bool
	Reason   string
	Detail   string
	Issuer   string
	RuleID   string `json:"ruleId"`
	Passport *struct {
		Iss          string `json:"iss"`
		CredentialID string `json:"credentialId"`
	}
}

func (d spanDecision) guard() GuardDecision {
	out := GuardDecision{Allowed: d.Allowed, Reason: d.Reason, Detail: d.Detail, Issuer: d.Issuer, RuleID: d.RuleID}
	if d.Passport != nil {
		out.Passport = &CredentialPassport{Issuer: d.Passport.Iss, CredentialID: d.Passport.CredentialID}
	}
	return out
}

func TestTelemetrySpanVector(t *testing.T) {
	var vector struct {
		Reasons []struct {
			Reason any
			Shown  string
		}
		Details []struct {
			Detail string
			Shown  *string
		}
		Texts []struct {
			Text          any
			Action, Other *string
		}
		Suites []struct {
			Name       string
			Credential any
			Shown      *string
		}
		Partners []struct {
			DIDs  any `json:"dids"`
			Taken bool
		}
		Spans []struct {
			Name, Kind, Transport string
			RecordRefusedIssuers  []string `json:"recordRefusedIssuers"`
			Call                  struct{ Action, Tier string }
			Decision              spanDecision
			DID                   string `json:"did"`
			Intent                map[string]any
			Credential            json.RawMessage
			TrustedRoots          []string `json:"trustedRoots"`
			Voucher               map[string]any
			ValidatorKey          string `json:"validatorKey"`
			Now                   string
			Span                  *testSpan
		}
	}
	readExtraVector(t, "telemetry-span", &vector)
	if len(vector.Reasons) == 0 || len(vector.Details) == 0 || len(vector.Texts) == 0 || len(vector.Spans) == 0 {
		t.Fatal("the vector has no cases")
	}
	orEmpty := func(text *string) string {
		if text == nil {
			return ""
		}
		return *text
	}
	for _, each := range vector.Reasons {
		reason, typed := each.Reason.(string)
		if !typed {
			continue // Go's reasons are strings
		}
		if got := FixedReason(reason); got != each.Shown {
			t.Errorf("reason %q: %q, want %q", each.Reason, got, each.Shown)
		}
	}
	for _, each := range vector.Details {
		tracer := traced(t)
		startGuardSpan(GuardCall{Action: "read"})(GuardDecision{Reason: GuardReasonMismatch, Detail: each.Detail})
		if got := tracer.spans[0].Attributes["vouch.refusal.detail"]; got != orEmpty(each.Shown) {
			t.Errorf("detail %q: %q, want %q", each.Detail, got, orEmpty(each.Shown))
		}
	}
	for _, each := range vector.Texts {
		text, typed := each.Text.(string)
		if !typed {
			continue // Go takes strings only
		}
		action := ShowableAction(text)
		if action != orEmpty(each.Action) {
			t.Errorf("action %q: %q, want %q", text, action, orEmpty(each.Action))
		}
		if got := label(text, "<session>"); text != "" && got != orEmpty(each.Other) {
			t.Errorf("text %q: %q, want %q", text, got, orEmpty(each.Other))
		}
	}
	for _, each := range vector.Suites {
		if got := proofSuites(each.Credential); got != orEmpty(each.Shown) {
			t.Errorf("suites %s: %q, want %q", each.Name, got, orEmpty(each.Shown))
		}
	}
	for i, each := range vector.Partners {
		var dids []string
		list, typed := each.DIDs.([]any)
		typed = typed || each.DIDs == nil
		for _, value := range list {
			text, ok := value.(string)
			typed = typed && ok
			dids = append(dids, text)
		}
		if !typed {
			continue // Go's signature takes strings only
		}
		err := EnableTelemetry(&testTracer{}, dids...)
		DisableTelemetry()
		if (err == nil) != each.Taken {
			t.Errorf("partners %d %v: %v, want taken %v", i, each.DIDs, err, each.Taken)
		}
	}
	for _, given := range vector.Spans {
		t.Run(given.Name, func(t *testing.T) {
			tracer := traced(t, given.RecordRefusedIssuers...)
			switch given.Kind {
			case "guard":
				call := GuardCall{Action: given.Call.Action, Tier: given.Call.Tier, Transport: given.Transport}
				startGuardSpan(call)(given.Decision.guard())
			case "sign", "delegate":
				var credential map[string]any
				if err := json.Unmarshal(given.Credential, &credential); err != nil {
					t.Fatal(err)
				}
				(&Signer{did: given.DID}).startSignSpan(SignOptions{Intent: given.Intent})(credential, nil)
			case "verify":
				var text string
				var credential map[string]any
				if err := json.Unmarshal(given.Credential, &text); err != nil {
					t.Fatal(err)
				}
				if err := json.Unmarshal([]byte(text), &credential); err != nil {
					t.Skip("Go takes a credential that is an object only")
				}
				options := []VerifyOption{WithNow(given.Now), WithoutReplayStore()}
				if len(given.TrustedRoots) > 0 {
					options = append(options, WithTrustedRoots(given.TrustedRoots...))
				}
				_, _, _, _ = VerifyWithReason(credential, options...)
			case "voucher.verify":
				now, err := time.Parse(time.RFC3339, given.Now)
				if err != nil {
					t.Fatal(err)
				}
				_, _ = VerifySessionVoucher(given.Voucher, map[string]string{"did:key:" + given.ValidatorKey: ""},
					SessionVoucherOptions{Now: now})
			default:
				t.Fatalf("kind %q", given.Kind)
			}
			if len(tracer.spans) != 1 || tracer.spans[0].ended != 1 {
				t.Fatalf("%d spans", len(tracer.spans))
			}
			got := *tracer.spans[0]
			got.ended = 0
			if !reflect.DeepEqual(got, *given.Span) {
				t.Errorf("\n got %+v\nwant %+v", got, *given.Span)
			}
		})
	}
}

// A real grant and a real voucher check give one span each.
func TestDelegateAndVoucherCallsGiveOneSpan(t *testing.T) {
	agent, err := NewAgentIdentity("")
	if err != nil {
		t.Fatal(err)
	}
	tracer := traced(t)
	if _, err := agent.Delegate(DelegateOptions{To: "did:web:helper.example", Action: "read", Target: "files",
		Resource: "reports"}); err != nil {
		t.Fatal(err)
	}
	if len(tracer.spans) != 1 || tracer.spans[0].Name != "vouch.delegate" || tracer.spans[0].ended != 1 {
		t.Fatalf("delegate: %d spans", len(tracer.spans))
	}
	var vector struct {
		Spans []struct {
			Name         string
			Voucher      map[string]any
			ValidatorKey string `json:"validatorKey"`
			Now          string
		}
	}
	readExtraVector(t, "telemetry-span", &vector)
	for _, each := range vector.Spans {
		if each.Name != "a session" {
			continue
		}
		now, err := time.Parse(time.RFC3339, each.Now)
		if err != nil {
			t.Fatal(err)
		}
		tracer = traced(t)
		verdict, err := VerifySessionVoucher(each.Voucher, map[string]string{"did:key:" + each.ValidatorKey: ""},
			SessionVoucherOptions{Now: now})
		if err != nil || !verdict.OK {
			t.Fatal(verdict.Reason, err)
		}
		if len(tracer.spans) != 1 || tracer.spans[0].Name != "vouch.voucher.verify" || tracer.spans[0].ended != 1 {
			t.Fatalf("voucher: %d spans", len(tracer.spans))
		}
		return
	}
	t.Fatal("the vector has no session case")
}

func TestGuardSpanVector(t *testing.T) {
	var vector struct {
		Cases []struct {
			Name, Action, Reason, Detail string
			Allowed                      bool
			Expect                       map[string]string
			Absent                       []string
		}
	}
	readExtraVector(t, "guard-span", &vector)
	if len(vector.Cases) == 0 {
		t.Fatal("the vector has no cases")
	}
	for _, given := range vector.Cases {
		tracer := traced(t)
		startGuardSpan(GuardCall{Action: given.Action})(
			GuardDecision{Allowed: given.Allowed, Reason: given.Reason, Detail: given.Detail})
		got := tracer.spans[0].Attributes
		for key, want := range given.Expect {
			if got[key] != want {
				t.Errorf("%s: %s is %q, want %q", given.Name, key, got[key], want)
			}
		}
		for _, key := range given.Absent {
			if value, there := got[key]; there {
				t.Errorf("%s: %s is %q", given.Name, key, value)
			}
		}
	}
}
