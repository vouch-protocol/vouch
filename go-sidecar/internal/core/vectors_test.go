package core

// The shared vectors the Rust core is held to, run from Go through the same
// C ABI calls the Go SDK makes: the verifier decision
// (test-vectors/verify-decision), issuance (test-vectors/issuance) and
// LivePass trust decay (test-vectors/trust_entropy).

import (
	"bytes"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func loadVector(t *testing.T, rel string, out any) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "test-vectors", rel))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(out); err != nil {
		t.Fatalf("parse %s: %v", rel, err)
	}
}

// requestText writes a case's request as the vector holds it (numbers keep
// their literal form, so 60.0 reaches the core as 60.0).
func requestText(t *testing.T, v any) []byte {
	t.Helper()
	b, err := Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func decodeNumbers(t *testing.T, b []byte) any {
	t.Helper()
	var v any
	if err := IntoNumbers(b, &v); err != nil {
		t.Fatalf("decode %s: %v", b, err)
	}
	return v
}

// sameJSON compares two JSON values with numbers compared by value.
func sameJSON(a, b any) bool {
	na, _ := json.Marshal(a)
	nb, _ := json.Marshal(b)
	var x, y any
	_ = json.Unmarshal(na, &x)
	_ = json.Unmarshal(nb, &y)
	return reflect.DeepEqual(x, y)
}

// What the published 4.3.0 packages issued is accepted or refused as the
// changelog's upgrade section says.
func TestArtifactsOfRelease430(t *testing.T) {
	var v struct {
		Cases []struct {
			Name    string         `json:"name"`
			Request map[string]any `json:"request"`
			Expect  map[string]any `json:"expect"`
		} `json:"cases"`
	}
	loadVector(t, "compat-4.3.0/vector.json", &v)
	if len(v.Cases) != 81 {
		t.Fatalf("%d cases", len(v.Cases))
	}
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			answer, err := call1raw(fnVerifyDecision, requestText(t, c.Request), false)
			if err != nil {
				t.Fatal(err)
			}
			got := decodeNumbers(t, answer).(map[string]any)
			for _, k := range []string{"valid", "reason", "cause"} {
				if !sameJSON(got[k], c.Expect[k]) {
					t.Fatalf("%s = %v, want %v", k, got[k], c.Expect[k])
				}
			}
		})
	}
}

func TestVerifyDecisionVector(t *testing.T) {
	var v struct {
		Cases []struct {
			Name    string         `json:"name"`
			Request map[string]any `json:"request"`
			Expect  map[string]any `json:"expect"`
		} `json:"cases"`
	}
	loadVector(t, "verify-decision/vector.json", &v)
	if len(v.Cases) < 100 {
		t.Fatalf("only %d cases", len(v.Cases))
	}
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			answer, err := call1raw(fnVerifyDecision, requestText(t, c.Request), false)
			wantErr, _ := c.Expect["error"].(string)
			if err != nil {
				if wantErr == "" {
					t.Fatalf("error %v", err)
				}
				if (wantErr == "missing_mldsa_key") != strings.Contains(err.Error(), "missing_mldsa_key") {
					t.Fatalf("error %v, want %s", err, wantErr)
				}
				return
			}
			if wantErr != "" {
				t.Fatalf("answered %s, want error %s", answer, wantErr)
			}
			got := decodeNumbers(t, answer).(map[string]any)
			for _, k := range []string{"valid", "reason", "cause", "windowTime", "passport"} {
				if !sameJSON(got[k], c.Expect[k]) {
					t.Fatalf("%s = %v, want %v", k, got[k], c.Expect[k])
				}
			}
			want, _ := c.Expect["replay"].(map[string]any)
			replay, _ := got["replay"].(map[string]any)
			if (want == nil) != (replay == nil) {
				t.Fatalf("replay = %v, want %v", replay, want)
			}
			if want != nil {
				for _, k := range []string{"key", "singleUse", "expiresAt"} {
					if !sameJSON(replay[k], want[k]) {
						t.Fatalf("replay.%s = %v, want %v", k, replay[k], want[k])
					}
				}
			}
		})
	}
}

func withoutMLProofValue(v any) any {
	b, _ := json.Marshal(v)
	var copy map[string]any
	_ = json.Unmarshal(b, &copy)
	if proofs, ok := copy["proof"].([]any); ok {
		for _, p := range proofs {
			if m, ok := p.(map[string]any); ok && m["cryptosuite"] == "mldsa44-jcs-2024" {
				delete(m, "proofValue")
			}
		}
	}
	return copy
}

func TestIssuanceVector(t *testing.T) {
	var v struct {
		Cases []struct {
			Name    string         `json:"name"`
			Request map[string]any `json:"request"`
			Expect  struct {
				Credential map[string]any `json:"credential"`
				Error      *string        `json:"error"`
			} `json:"expect"`
		} `json:"cases"`
	}
	loadVector(t, "issuance/vector.json", &v)
	if len(v.Cases) < 20 {
		t.Fatalf("only %d cases", len(v.Cases))
	}
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			answer, err := call1raw(fnIssueCredential, requestText(t, c.Request), true)
			if err != nil {
				if c.Expect.Error == nil {
					t.Fatalf("refused: %v", err)
				}
				if got := strings.TrimPrefix(err.Error(), "json error: "); got != *c.Expect.Error {
					t.Fatalf("refused %q, want %q", got, *c.Expect.Error)
				}
				return
			}
			if c.Expect.Error != nil {
				t.Fatalf("signed, want refusal %q", *c.Expect.Error)
			}
			got := decodeNumbers(t, answer)
			want := any(c.Expect.Credential)
			if pq, _ := c.Request["postQuantum"].(bool); pq {
				// ML-DSA-44 signing is randomized: all but its proofValue is fixed.
				got, want = withoutMLProofValue(got), withoutMLProofValue(want)
			}
			if !sameJSON(got, want) {
				t.Fatalf("credential differs:\n got %s", answer)
			}
		})
	}
}

func TestParentChecksVector(t *testing.T) {
	var v struct {
		ParentChecks []struct {
			Name    string         `json:"name"`
			Request map[string]any `json:"request"`
			Expect  any            `json:"expect"`
		} `json:"parentChecks"`
	}
	loadVector(t, "issuance/vector.json", &v)
	if len(v.ParentChecks) < 30 {
		t.Fatalf("only %d parents", len(v.ParentChecks))
	}
	for _, c := range v.ParentChecks {
		t.Run(c.Name, func(t *testing.T) {
			answer, err := CheckParentGrants(c.Request)
			if err != nil {
				t.Fatal(err)
			}
			if !sameJSON(decodeNumbers(t, answer), c.Expect) {
				t.Fatalf("got %s, want %v", answer, c.Expect)
			}
		})
	}
}

func TestTrustEntropyVector(t *testing.T) {
	var v struct {
		Pinned struct {
			Now string `json:"now"`
		} `json:"pinned"`
		Cases []struct {
			Name     string         `json:"name"`
			Function string         `json:"function"`
			Input    map[string]any `json:"input"`
			Expected map[string]any `json:"expected"`
		} `json:"cases"`
	}
	loadVector(t, "trust_entropy/vector.json", &v)
	ran := 0
	for _, c := range v.Cases {
		if c.Function != "compute_trust_at" && c.Function != "evaluate_trust" {
			continue
		}
		ran++
		t.Run(c.Name, func(t *testing.T) {
			at, _ := c.Input["at_time"].(string)
			if at == "" {
				at = v.Pinned.Now
			}
			threshold := any(0)
			if th, ok := c.Input["threshold"]; ok {
				threshold = th
			}
			answer, err := EvaluateTrust(map[string]any{"livePass": c.Input["live_pass"], "threshold": threshold, "now": at})
			if err != nil {
				t.Fatal(err)
			}
			var got struct {
				Trust          float64 `json:"trust"`
				Threshold      float64 `json:"threshold"`
				Passed         bool    `json:"passed"`
				ElapsedSeconds float64 `json:"elapsedSeconds"`
				InitialTrust   float64 `json:"initialTrust"`
				DecayLambda    float64 `json:"decayLambda"`
			}
			if err := Into(answer, &got); err != nil {
				t.Fatal(err)
			}
			num := func(k string) float64 {
				n, _ := c.Expected[k].(json.Number)
				f, _ := n.Float64()
				return f
			}
			if math.Abs(got.Trust-num("trust")) > 1e-15 {
				t.Fatalf("trust %v, want %v", got.Trust, num("trust"))
			}
			if c.Function == "evaluate_trust" {
				passed, _ := c.Expected["passed"].(bool)
				if got.Passed != passed || got.Threshold != num("threshold") || got.ElapsedSeconds != num("elapsed_seconds") ||
					got.InitialTrust != num("initial_trust") || got.DecayLambda != num("decay_lambda") {
					t.Fatalf("got %+v, want %v", got, c.Expected)
				}
			}
		})
	}
	if ran < 8 {
		t.Fatalf("only %d trust cases", ran)
	}
	if _, err := EvaluateTrust(map[string]any{"livePass": map[string]any{"type": []any{"VerifiableCredential"}}, "threshold": 0.5, "now": v.Pinned.Now}); err == nil || !strings.Contains(err.Error(), "LivePass") {
		t.Fatalf("a live pass that is not a LivePass: %v", err)
	}
}

// TestRevokedListVector is a server's own list of revoked agents and grants
// (test-vectors/revoked-list): what each list says to one call.
func TestRevokedListVector(t *testing.T) {
	var v struct {
		Credential   json.RawMessage `json:"credential"`
		Now          json.RawMessage `json:"now"`
		TrustedRoots json.RawMessage `json:"trustedRoots"`
		ResolvedKeys json.RawMessage `json:"resolvedKeys"`
		// Absent means required, as the core reads it.
		RequirePostQuantum *bool `json:"requirePostQuantum"`
		Cases              []struct {
			Name        string `json:"name"`
			RevokedList string `json:"revokedList"`
			Expect      struct {
				Valid  bool    `json:"valid"`
				Reason *string `json:"reason"`
				Entry  *string `json:"entry"`
			} `json:"expect"`
		} `json:"cases"`
	}
	loadVector(t, "revoked-list/vector.json", &v)
	if len(v.Cases) < 30 {
		t.Fatalf("only %d cases", len(v.Cases))
	}
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			request := map[string]any{
				"credential": v.Credential, "now": v.Now, "trustedRoots": v.TrustedRoots,
				"resolvedKeys": v.ResolvedKeys, "checkStatus": false, "revokedList": c.RevokedList,
			}
			if v.RequirePostQuantum != nil {
				request["requirePostQuantum"] = *v.RequirePostQuantum
			}
			answer, err := call1raw(fnVerifyDecision, requestText(t, request), false)
			if err != nil {
				t.Fatal(err)
			}
			var got struct {
				Valid        bool    `json:"valid"`
				Reason       *string `json:"reason"`
				RevokedEntry *string `json:"revokedEntry"`
			}
			if err := json.Unmarshal([]byte(answer), &got); err != nil {
				t.Fatal(err)
			}
			if got.Valid != c.Expect.Valid || !reflect.DeepEqual(got.Reason, c.Expect.Reason) ||
				!reflect.DeepEqual(got.RevokedEntry, c.Expect.Entry) {
				t.Fatalf("got %s, want %+v", answer, c.Expect)
			}
		})
	}
}
