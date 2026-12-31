package signer

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
)

type governorVector struct {
	People map[string]struct {
		DID, Seed                      string
		MldsaPublicKey, MldsaSecretKey string
	}
	Pins map[string]any
	Task []struct {
		Name            string
		MaxTaskSeconds  any
		Amounts, Epochs map[string]any
		Steps           []struct {
			Tool, Arguments, Credential, Now string
			Expect                           struct {
				Allowed bool
				Reason  string
			}
		}
	}
	Levels []struct {
		Name       string
		Request    any
		Results    []any
		Assignment any
	}
	Compile struct {
		Request    map[string]any
		Sources    any
		PolicyHash string
		Intents    map[string]any
	}
	Signing struct {
		Call struct {
			Grant, Anchors    any
			Tool, Arguments   string
			Target, Now       string
			CredentialSubject any
		}
	}
	Epoch []struct {
		Name  string
		Steps []struct {
			Op, Mode  string
			OK        bool `json:"ok"`
			Epoch     int64
			Published []int64
		}
	}
}

func loadGovernorVector(t *testing.T) governorVector {
	t.Helper()
	raw, err := os.ReadFile("../../test-vectors/governor/vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var v governorVector
	if err := decodeExact(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func (v governorVector) signer(t *testing.T, name string) *Signer {
	t.Helper()
	seed, err := hex.DecodeString(v.People[name].Seed)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(v.People[name].MldsaSecretKey)
	if err != nil {
		t.Fatal(err)
	}
	ml := new(mldsa44.PrivateKey)
	if err := ml.UnmarshalBinary(raw); err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{DID: v.People[name].DID, Ed25519Seed: seed, MLDSAPrivateKey: ml})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func parsedTime(t *testing.T, text string) time.Time {
	t.Helper()
	at, err := time.Parse(time.RFC3339, text)
	if err != nil {
		t.Fatal(err)
	}
	return at
}

// same compares two values as JSON.
func same(a, b any) bool {
	read := func(v any) (out any) {
		text, _ := json.Marshal(v)
		_ = json.Unmarshal(text, &out)
		return out
	}
	return reflect.DeepEqual(read(a), read(b))
}

func TestGovernorTaskVectors(t *testing.T) {
	v := loadGovernorVector(t)
	for _, c := range v.Task {
		used := map[string]bool{}
		mark := func(slot any) bool {
			key := slot.(map[string]any)["key"].(string)
			first := !used[key]
			used[key] = true
			return first
		}
		for _, step := range c.Steps {
			got := func() any {
				first, err := taskAsk(map[string]any{"fn": "governor.task", "tool": step.Tool, "arguments": step.Arguments})
				if err != nil {
					t.Fatal(c.Name, err)
				}
				if first["next"] == "done" {
					return first["answer"]
				}
				request := taskRecord(map[string]any{
					"fn": "governor.task", "tool": step.Tool, "arguments": step.Arguments,
					"credential": step.Credential, "governor": v.People["governor"].DID, "now": step.Now,
				}, map[string]any{"maxTaskSeconds": c.MaxTaskSeconds})
				if c.Amounts != nil {
					request["amounts"] = c.Amounts
				}
				if c.Epochs != nil {
					request["epochs"] = map[string]any{}
				}
				out, err := taskAsk(request)
				if err != nil {
					t.Fatal(c.Name, err)
				}
				if out["next"] == "epochs" {
					known := map[string]any{}
					for _, did := range out["dids"].([]any) {
						known[did.(string)] = c.Epochs[did.(string)]
					}
					request["epochs"] = known
					if out, err = taskAsk(request); err != nil {
						t.Fatal(c.Name, err)
					}
				}
				if out["next"] == "done" {
					return out["answer"]
				}
				if !mark(out["counted"]) {
					return out["ifReplayed"]
				}
				for _, slot := range out["slots"].([]any) {
					if mark(slot) {
						return out["ifAllowed"]
					}
				}
				return out["ifUsedUp"]
			}().(map[string]any)
			if got["allowed"] != step.Expect.Allowed || (!step.Expect.Allowed && got["reason"] != step.Expect.Reason) {
				t.Errorf("%s: %v", c.Name, got)
			}
		}
	}
}

func TestGovernorLevelAndSigningVectors(t *testing.T) {
	v := loadGovernorVector(t)
	for _, c := range v.Levels {
		results := []any{}
		for {
			out, err := taskAsk(map[string]any{
				"fn": "governor.levels", "request": c.Request, "owner": v.People["owner"].DID,
				"worker": v.People["worker"].DID, "results": results,
			})
			if err != nil {
				t.Fatal(c.Name, err)
			}
			if out["next"] == "done" {
				if !same(out["assignment"], c.Assignment) {
					t.Error(c.Name, out["assignment"])
				}
				break
			}
			results = append(results, c.Results[len(results)])
		}
	}

	r := v.Compile.Request
	seconds, _ := r["validSeconds"].(json.Number).Int64()
	epoch, _ := r["workerEpoch"].(json.Number).Int64()
	plan, err := CompileTask(v.signer(t, "governor"), CompileTaskOptions{
		Tools: r["tools"], Assignment: r["assignment"].(map[string]any), Standing: r["standing"],
		Worker: r["worker"].(string), Target: r["target"].(string), ValidSeconds: seconds,
		WorkerEpoch: &epoch, Now: parsedTime(t, r["now"].(string)),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !same(plan.Sources, v.Compile.Sources) || plan.PolicyHash != v.Compile.PolicyHash {
		t.Fatal(plan.Sources, plan.PolicyHash)
	}
	for tool, intent := range v.Compile.Intents {
		chain := plan.Grants[tool]
		if !same(chain[len(chain)-1]["credentialSubject"].(map[string]any)["intent"], intent) {
			t.Error(tool)
		}
	}

	c := v.Signing.Call
	call, err := SignGovernedCall(v.signer(t, "worker"), c.Grant, c.Tool, c.Arguments, GovernedCallOptions{
		Target: c.Target, Anchors: c.Anchors, Now: parsedTime(t, c.Now), PostQuantum: Bool(true),
	})
	if err != nil {
		t.Fatal(err)
	}
	subject := call.Credential["credentialSubject"].(map[string]any)
	for name, want := range c.CredentialSubject.(map[string]any) {
		if !same(subject[name], want) {
			t.Error(name, subject[name])
		}
	}
	// Both proofs: the justification is added without dropping the ML-DSA one.
	proofs, _ := call.Credential["proof"].([]any)
	if len(proofs) != 2 || proofs[1].(map[string]any)["cryptosuite"] != "mldsa44-jcs-2024" {
		t.Fatalf("the call carries %v", call.Credential["proof"])
	}
}

func TestGovernorEpochVectors(t *testing.T) {
	v := loadGovernorVector(t)
	for _, c := range v.Epoch {
		governor, worker := limitSigner(t), limitSigner(t).DID()
		store := NewMemoryLimitStore(0)
		var saved map[string]heldRecord
		mode, held := "ok", int64(0)
		published := []int64{}
		publish := func(state map[string]any) ([]int64, error) {
			epoch := int64(state["credentialSubject"].(map[string]any)["authorityEpoch"].(float64))
			published = append(published, epoch)
			switch mode {
			case "fail":
				return nil, errors.New("down")
			case "deaf":
				return nil, nil
			case "stuck":
				return []int64{held}, nil
			}
			held = max(held, epoch)
			return []int64{held}, nil
		}
		issuing := NewIssuingEpochs(governor, publish, IssuingEpochsOptions{Store: store})
		for at, step := range c.Steps {
			switch step.Op {
			case "new":
				issuing = NewIssuingEpochs(governor, publish, IssuingEpochsOptions{Store: store})
			case "mode":
				mode = step.Mode
			case "save":
				saved = copyRecords(store.records)
			case "restore":
				store.records = saved
			case "wipe":
				store.records = map[string]heldRecord{}
			default:
				published = []int64{}
				run := map[string]func(string) (int64, error){
					"start": issuing.Start, "cancel": issuing.Cancel, "read": issuing.Read,
				}[step.Op]
				epoch, err := run(worker)
				if (err == nil) != step.OK || (step.OK && epoch != step.Epoch) || !same(published, step.Published) {
					t.Errorf("%s, step %d (%s): %d %v %v", c.Name, at, step.Op, epoch, err, published)
				}
			}
		}
	}
}

func copyRecords(records map[string]heldRecord) map[string]heldRecord {
	out := map[string]heldRecord{}
	for key, record := range records {
		out[key] = record
	}
	return out
}

func TestEndWorkerAuthorityRefusesANegativeEpoch(t *testing.T) {
	governor := limitSigner(t)
	if _, err := EndWorkerAuthority(governor, "did:example:worker", -1, 0, time.Time{}); err == nil {
		t.Fatal("an epoch below zero was ended")
	}
	state, err := EndWorkerAuthority(governor, "did:example:worker", 0, 0, time.Time{})
	if err != nil || fmt.Sprint(state["credentialSubject"].(map[string]any)["authorityEpoch"]) != "1" {
		t.Fatal(state, err)
	}
}
