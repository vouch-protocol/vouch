package signer

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
)

// The shared vector of grants that name their agent's keys
// (test-vectors/delegatee-keys), which the Python reference wrote. A whole
// guard replays its "guards" in the policy package.
type delegateeVector struct {
	Cases []struct {
		Name    string         `json:"name"`
		Request map[string]any `json:"request"`
		Expect  map[string]any `json:"expect"`
	} `json:"cases"`
	Lines []struct {
		Name string `json:"name"`
		Text string `json:"text"`
		Read *struct {
			DID           string         `json:"did"`
			DelegateeKeys *DelegateeKeys `json:"delegateeKeys"`
		} `json:"read"`
	} `json:"lines"`
	Names []struct {
		Name     string         `json:"name"`
		Document map[string]any `json:"document"`
		Also     []string       `json:"also"`
		DIDs     []string       `json:"dids"`
	} `json:"names"`
	Fleets []struct {
		Name               string            `json:"name"`
		Credentials        []map[string]any  `json:"credentials"`
		TrustedRoot        map[string]string `json:"trustedRoot"`
		MLDSAKeys          map[string]string `json:"mldsaKeys"`
		RequirePostQuantum bool              `json:"requirePostQuantum"`
		Expect             struct {
			OK         bool    `json:"ok"`
			Reason     *string `json:"reason"`
			KeyNamedBy *string `json:"keyNamedBy"`
		} `json:"expect"`
	} `json:"fleets"`
	VitalsKeys []struct {
		Name    string `json:"name"`
		Request struct {
			Card                map[string]any `json:"card"`
			OwnerMLDSAPublicKey string         `json:"ownerMldsaPublicKey"`
			Given               *DelegateeKeys `json:"given"`
		} `json:"request"`
		Expect struct {
			JobVitalsKeysAnswer
			Error bool `json:"error"`
		} `json:"expect"`
	} `json:"vitalsKeys"`
}

// The keys of the vitals service a card is counted at.
func TestKeysInGrantsVectorVitalsKeys(t *testing.T) {
	entries := readDelegateeVector(t).VitalsKeys
	if len(entries) == 0 {
		t.Fatal("the vector has no vitals keys")
	}
	for _, given := range entries {
		t.Run(given.Name, func(t *testing.T) {
			r := given.Request
			got, err := JobVitalsKeys(r.Card, r.OwnerMLDSAPublicKey, r.Given)
			if (err != nil) != given.Expect.Error {
				t.Fatalf("%+v, %v", got, err)
			}
			if err == nil && !reflect.DeepEqual(got, given.Expect.JobVitalsKeysAnswer) {
				t.Fatalf("got %+v, want %+v", got, given.Expect.JobVitalsKeysAnswer)
			}
		})
	}
}

func readDelegateeVector(t *testing.T) delegateeVector {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "delegatee-keys", "vector.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector delegateeVector
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	return vector
}

// anyMLDSA is a Multikey of any ML-DSA level.
func anyMLDSA(t *testing.T, text any) sign.PublicKey {
	t.Helper()
	key, err := ParseMLDSAPublicKey(mldsaKeyBytes(text))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestKeysInGrantsVectorCases(t *testing.T) {
	realPQDefaults(t)
	ran := 0
	for _, given := range readDelegateeVector(t).Cases {
		names, sent := given.Request["callersByName"].([]any)
		if !sent {
			continue // this verifier always sends them
		}
		ran++
		t.Run(given.Name, func(t *testing.T) {
			r := given.Request
			resolved, _ := r["resolvedKeys"].(map[string]any)
			mldsa, _ := r["mldsaKeys"].(map[string]any)
			slhdsa, _ := r["slhdsa128Keys"].(map[string]any)
			roots, _ := r["trustedRoot"].([]any)
			require, said := r["requirePostQuantum"].(bool)
			now, _ := r["now"].(string)
			opts := []VerifyOption{
				WithNow(now), WithoutReplayStore(), WithRequirePostQuantum(require || !said),
				WithKeyResolver(func(did string) (ed25519.PublicKey, error) {
					if key, ok := edKey(resolved[did]); ok {
						return key, nil
					}
					return nil, nil
				}),
				WithMLDSAKeyResolver(func(did string) (sign.PublicKey, error) {
					if mldsa[did] == nil {
						return nil, nil
					}
					return ParseMLDSAPublicKey(mldsaKeyBytes(mldsa[did]))
				}),
				WithSLHDSA128KeyResolver(func(did string) ([]byte, error) {
					text, _ := slhdsa[did].(string)
					if text == "" {
						return nil, nil
					}
					_, raw, err := MultikeyDecode(text)
					return raw, err
				}),
				func(c *verifyConfig) {
					for _, name := range names {
						c.callersByName = append(c.callersByName, name.(string))
					}
				},
			}
			for _, root := range roots {
				opts = append(opts, WithTrustedRoot(root.(string)))
			}
			var credential map[string]any
			if err := json.Unmarshal([]byte(r["credential"].(string)), &credential); err != nil {
				t.Fatal(err)
			}
			outcome, err := verifyWithOutcome(credential, opts...)
			valid := given.Expect["valid"] == true
			if outcome.Valid != valid {
				t.Fatalf("valid: got %v (%q, %v), want %v", outcome.Valid, outcome.Reason, err, valid)
			}
			if valid {
				if by, _ := given.Expect["keyNamedBy"].(string); outcome.Passport.KeyNamedBy != by {
					t.Errorf("key named by %q, want %q", outcome.Passport.KeyNamedBy, by)
				}
			} else if reason, has := given.Expect["reason"].(string); has {
				if outcome.Reason != reason {
					t.Errorf("reason: got %q (%v), want %q", outcome.Reason, err, reason)
				}
			} else if !errors.Is(err, ErrMissingMLDSAKey) {
				t.Errorf("got %v, want a missing ML-DSA key", err)
			}
		})
	}
	if ran == 0 {
		t.Fatal("the vector has no cases")
	}
}

func TestAgentLineVector(t *testing.T) {
	for _, given := range readDelegateeVector(t).Lines {
		t.Run(given.Name, func(t *testing.T) {
			did, keys, err := ReadAgentLine(given.Text)
			if given.Read == nil {
				if err == nil {
					t.Fatalf("read as %s", did)
				}
				return
			}
			if err != nil || did != given.Read.DID || !reflect.DeepEqual(keys, given.Read.DelegateeKeys) {
				t.Fatalf("got %s %v %v, want %v", did, keys, err, *given.Read)
			}
			if keys == nil {
				keys = &DelegateeKeys{}
			}
			if line, err := WriteAgentLine(did, *keys); err != nil || line != strings.TrimSpace(given.Text) {
				t.Errorf("written as %q (%v)", line, err)
			}
		})
	}
}

func TestCallersByNameVector(t *testing.T) {
	for _, given := range readDelegateeVector(t).Names {
		t.Run(given.Name, func(t *testing.T) {
			got, err := coreCallersByName(given.Document, given.Also)
			want := map[string]bool{}
			for _, did := range given.DIDs {
				want[did] = true
			}
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Errorf("got %v (%v), want %v", got, err, want)
			}
		})
	}
}

func TestKeysInGrantsVectorFleets(t *testing.T) {
	realPQDefaults(t)
	vector := readDelegateeVector(t)
	at, err := parseISO8601(vector.Cases[0].Request["now"].(string))
	if err != nil {
		t.Fatal(err)
	}
	wallClock = func() time.Time { return at }
	t.Cleanup(func() { wallClock = time.Now })
	for _, given := range vector.Fleets {
		t.Run(given.Name, func(t *testing.T) {
			roots, keys := map[string][]byte{}, map[string]sign.PublicKey{}
			for did, text := range given.TrustedRoot {
				key, _ := edKey(text)
				roots[did] = key
			}
			for did, text := range given.MLDSAKeys {
				keys[did] = anyMLDSA(t, text)
			}
			result := VerifyDelegatedChain(given.Credentials, VerifyDelegatedChainOptions{
				TrustedRoot: roots, MLDSAKeys: keys, RequirePostQuantum: Bool(given.RequirePostQuantum), WithoutReplay: true,
			})
			want := ""
			if given.Expect.Reason != nil {
				want = *given.Expect.Reason
			}
			if result.OK != given.Expect.OK || result.Reason != want {
				t.Fatalf("got %v %q, want %v %q", result.OK, result.Reason, given.Expect.OK, want)
			}
			by := ""
			if given.Expect.KeyNamedBy != nil {
				by = *given.Expect.KeyNamedBy
			}
			if result.OK && result.Leaf.KeyNamedBy != by {
				t.Errorf("key named by %q, want %q", result.Leaf.KeyNamedBy, by)
			}
		})
	}
}

// A request that leaves the names out is one a guard forgot: the core says so
// where it still answers, so this test fails when this verifier forgets.
func TestTheVerifierAlwaysSendsTheNames(t *testing.T) {
	realPQDefaults(t)
	for _, given := range readDelegateeVector(t).Cases {
		if given.Expect["namesNotSent"] != true {
			continue
		}
		answer, err := core.VerifyDecision(given.Request)
		if err != nil || !strings.Contains(string(answer), `"namesNotSent":true`) {
			t.Fatalf("%s: got %s (%v)", given.Name, answer, err)
		}
		return
	}
	t.Fatal("the vector has no case with the names left out")
}

func TestAHandMadePolicySaysWhomItsRulesName(t *testing.T) {
	realPQDefaults(t)
	made := make([]*AgentIdentity, 3)
	for i := range made {
		one, err := NewAgentIdentity("")
		if err != nil {
			t.Fatal(err)
		}
		made[i] = one
	}
	owner, lead, known := made[0], made[1], made[2]
	line := func(a *AgentIdentity) string {
		text, err := a.AgentLine()
		if err != nil {
			t.Fatal(err)
		}
		return text
	}
	grant := func(from *AgentIdentity, to string, under []map[string]any) []map[string]any {
		chain, err := from.Delegate(DelegateOptions{
			Action: "read", Target: "acme", Resource: "docs", To: to, ParentChain: under, ValidSeconds: 600,
		})
		if err != nil {
			t.Fatal(err)
		}
		return chain
	}
	ed, err := owner.Signer().PublicKeyMultikey()
	if err != nil {
		t.Fatal(err)
	}
	ml, err := owner.Signer().PublicKeyMLDSAMultikey()
	if err != nil {
		t.Fatal(err)
	}
	check := func(names []string, under []map[string]any) GuardDecision {
		call, err := known.Sign(SignOptions{
			Intent: map[string]any{"action": "read", "target": "acme", "resource": "docs/q3"}, ParentChain: under,
		})
		if err != nil {
			t.Fatal(err)
		}
		guard, err := NewGuard(GuardPolicy{
			Target: "acme", Roots: []string{owner.DID()}, Keys: map[string]GuardKey{owner.DID(): {Ed25519: ed, MLDSA: ml}},
			Rules: allowRules(""), RuleDIDs: names, DelegatesAccepted: true,
		}, WithGuardLog(nil), WithAudit(Audit{Off: true}))
		if err != nil {
			t.Fatal(err)
		}
		return guard.Check(call, GuardCall{Action: "read", Resource: "docs/q3"})
	}
	below := grant(lead, line(known), grant(owner, line(lead), nil))
	if d := check([]string{}, below); !d.Allowed || d.Passport.KeyNamedBy != lead.DID() {
		t.Errorf("rules that name nobody: %+v", d)
	}
	if d := check([]string{known.DID()}, below); d.Allowed || !strings.Contains(d.Note, "trust.keys") {
		t.Errorf("rules that name the caller: %+v", d)
	}
	if d := check(nil, below); d.Allowed || d.Note != noteNoRuleDIDs {
		t.Errorf("a policy that does not say: %+v", d)
	}
	if d := check(nil, grant(owner, line(known), nil)); !d.Allowed {
		t.Errorf("the root's own word: %+v", d)
	}
}

// mldsaKeyBytes is the raw ML-DSA public key a Multikey ("u...") names, of any
// level, else nil.
func mldsaKeyBytes(key any) []byte {
	text, _ := key.(string)
	if !strings.HasPrefix(text, "u") {
		return nil
	}
	algorithm, raw, err := MultikeyDecode(text)
	if err != nil || !isMLDSALevel(algorithm) {
		return nil
	}
	return raw
}
