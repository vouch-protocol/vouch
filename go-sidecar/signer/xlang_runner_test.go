package signer

// The Go leg of the cross-language checks (tests/xlang in the repository
// root). It runs only when VOUCH_XLANG_IN names a cases file:
//
//	VOUCH_XLANG_IN=cases.json VOUCH_XLANG_OUT=outcomes.json \
//	  go test ./signer -run TestXLangRunner -count=1
//
// Each case runs through the Go API (signer, attenuation) and through the C
// ABI call the Go API makes (internal/core), and one outcome per
// implementation is written to VOUCH_XLANG_OUT. Nothing goes to the network.

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"

	"github.com/vouch-protocol/vouch/go-sidecar/attenuation"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
)

type xlangOutcome = map[string]any

func xlangErr(err error) xlangOutcome {
	return xlangOutcome{"error": strings.TrimPrefix(err.Error(), "json error: ")}
}

func xlangJSON(answer []byte, err error) xlangOutcome {
	if err != nil {
		return xlangErr(err)
	}
	var out any
	if e := json.Unmarshal(answer, &out); e != nil {
		return xlangOutcome{"error": "answer is not JSON: " + e.Error()}
	}
	if m, ok := out.(map[string]any); ok {
		return m
	}
	return xlangOutcome{"value": out}
}

func xlangDecisionCore(r map[string]any) xlangOutcome {
	answer, err := core.VerifyDecision(r)
	if err != nil {
		if strings.Contains(err.Error(), "missing_mldsa_key") {
			return xlangOutcome{"error": "missing_mldsa_key"}
		}
		return xlangOutcome{"error": "invalid_request"}
	}
	var got map[string]any
	if err := json.Unmarshal(answer, &got); err != nil {
		return xlangOutcome{"error": "answer is not JSON"}
	}
	return xlangOutcome{"valid": got["valid"], "reason": got["reason"]}
}

// xlangFailingStore is a replay store that cannot answer.
type xlangFailingStore struct{}

func (xlangFailingStore) CheckAndMark(string, time.Time) (bool, error) {
	return false, errors.New("replay store unavailable")
}

// xlangDecisionAPI runs a decision request through VerifyWithReason, or
// returns nil when the Go API cannot express it (see apiOptions).
func xlangDecisionAPI(r map[string]any, store ReplayStore) xlangOutcome {
	opts, _, ok := apiOptions(r)
	if !ok {
		return nil
	}
	fetched := []any{}
	if v, has := r["resolvedKeys"].(map[string]any); has {
		keys := map[string]ed25519.PublicKey{}
		for did, raw := range v {
			if k, good := edKey(raw); good {
				keys[did] = k
			}
		}
		opts = append(opts, WithKeyResolver(func(did string) (ed25519.PublicKey, error) {
			fetched = append(fetched, did)
			if k, ok := keys[did]; ok {
				return k, nil
			}
			return nil, errors.New("not in the case")
		}))
	}
	if store != nil {
		opts = append(opts, WithReplayStore(store))
	}
	// The cases are the core's decision; the did:key pin rule is the host's
	// and has its own tests.
	opts = append(opts, WithoutPinnedDidKey())
	cred := r["credential"].(map[string]any)
	valid, _, reason, err := VerifyWithReason(cred, opts...)
	if errors.Is(err, ErrMissingMLDSAKey) {
		return xlangOutcome{"error": "missing_mldsa_key", "fetched": fetched}
	}
	if err != nil && !errors.Is(err, ErrNoVerificationKey) && !errors.Is(err, ErrChainRootsRequired) {
		if reason == "" {
			return xlangOutcome{"error": "invalid_request", "fetched": fetched}
		}
	}
	var why any
	if reason != "" {
		why = reason
	}
	return xlangOutcome{"valid": valid, "reason": why, "fetched": fetched}
}

func xlangSign(in map[string]any) xlangOutcome {
	seed, err := hex.DecodeString(in["seed"].(string))
	if err != nil {
		return xlangErr(err)
	}
	did, _ := in["did"].(string)
	s, err := New(Config{DID: did, Ed25519Seed: seed, DefaultExpirySeconds: 300})
	if err != nil {
		return xlangOutcome{"refused": true, "error": err.Error()}
	}
	intent := map[string]any{}
	if m, ok := in["intent"].(map[string]any); ok {
		for k, v := range m {
			intent[k] = v
		}
	}
	if f, ok := in["nanField"].(string); ok && f != "" {
		intent[f] = math.NaN()
	}
	// As the Python leg does: one Ed25519 proof unless the case says
	// "postQuantum": true (the signer holds no ML-DSA key, so that refuses).
	postQuantum, _ := in["postQuantum"].(bool)
	opts := SignOptions{Intent: intent, PostQuantum: Bool(postQuantum)}
	if id, ok := in["credentialId"].(string); ok {
		opts.CredentialID = id
	}
	if n, ok := in["validSeconds"].(float64); ok {
		if n != math.Trunc(n) {
			// Go's option is an int: a fraction cannot be expressed.
			return xlangOutcome{"unexpressible": true}
		}
		opts.ValidSeconds = int(n)
	}
	if v, ok := in["validFrom"].(string); ok {
		t, err := time.Parse(time.RFC3339Nano, v)
		if err != nil {
			return xlangOutcome{"unexpressible": true}
		}
		opts.ValidFrom = t
	}
	cred, err := s.Sign(opts)
	if err != nil {
		return xlangOutcome{"refused": true, "error": err.Error()}
	}
	return xlangOutcome{"refused": false, "credential": cred}
}

func xlangComposite(in map[string]any) xlangOutcome {
	edRaw, err := base64.StdEncoding.DecodeString(in["ed25519PublicB64"].(string))
	if err != nil {
		return xlangErr(err)
	}
	mlRaw, err := base64.StdEncoding.DecodeString(in["mldsaPublicB64"].(string))
	if err != nil {
		return xlangErr(err)
	}
	ml := new(mldsa44.PublicKey)
	if err := ml.UnmarshalBinary(mlRaw); err != nil {
		return xlangErr(err)
	}
	// The public proof helpers on a composite proof: accepted if any accepts.
	cred, _ := in["credential"].(map[string]any)
	set, _ := in["credentialSet"].(map[string]any)
	single, _ := VerifyDataIntegrityProof(cred, ed25519.PublicKey(edRaw))
	dual, _ := VerifyDualProof(set, ed25519.PublicKey(edRaw), ml)
	return xlangOutcome{"accepted": single || dual}
}

func xlangRun(op string, in map[string]any) map[string]xlangOutcome {
	out := map[string]xlangOutcome{}
	switch op {
	case "decision":
		out["go_core"] = xlangDecisionCore(in)
		if api := xlangDecisionAPI(in, nil); api != nil {
			out["go_api"] = api
		}
	case "inputs_needed":
		out["go_core"] = xlangJSON(core.VerifyInputsNeeded(in))
	case "structure_only":
		out["go_core"] = xlangJSON(core.CheckStructureOnly(in))
	case "live_pass":
		out["go_core"] = xlangJSON(core.VerifyLivePass(in))
	case "evaluate_trust":
		if _, isNum := in["threshold"].(float64); isNum {
			out["go_core"] = xlangJSON(core.EvaluateTrust(in))
		} else {
			// A threshold that is not a finite number cannot be written as
			// JSON: the Go side refuses it before the core.
			req := map[string]any{"livePass": in["livePass"], "now": in["now"]}
			switch in["threshold"] {
			case "NaN":
				req["threshold"] = math.NaN()
			case "Infinity":
				req["threshold"] = math.Inf(1)
			case "-Infinity":
				req["threshold"] = math.Inf(-1)
			}
			out["go_core"] = xlangJSON(core.EvaluateTrust(req))
		}
	case "attenuation":
		out["go_core"] = xlangJSON(core.AttenuationRules(in))
		if in["fn"] == "nonExpansion" {
			parent, _ := in["parent"].(map[string]any)
			child, _ := in["child"].(map[string]any)
			dim := attenuation.NonExpansion(parent, child)
			if dim == "" {
				out["go_api"] = xlangOutcome{"ok": nil}
			} else {
				out["go_api"] = xlangOutcome{"ok": dim}
			}
		}
	case "validate_chain":
		text, _ := in["text"].(string)
		out["go_core"] = xlangJSON(core.ValidateDelegationChain([]byte(text)))
		out["go_api"] = xlangJSON([]byte(attenuation.ValidateChainJSON(text)), nil)
	case "grant_chain":
		out["go_core"] = xlangJSON(core.GrantChainRules(in))
	case "jcs":
		text, _ := in["text"].(string)
		if c, err := core.Canonicalize([]byte(text)); err != nil {
			out["go_core"] = xlangErr(err)
		} else {
			out["go_core"] = xlangOutcome{"canonical": string(c)}
		}
		if coreOnly, _ := in["coreOnly"].(bool); !coreOnly {
			if c, err := CanonicalizeJSON([]byte(text)); err != nil {
				out["go_api"] = xlangErr(err)
			} else {
				out["go_api"] = xlangOutcome{"canonical": string(c)}
			}
		}
	case "normalize_root":
		out["go_core"] = xlangJSON(core.NormalizeTrustedRoot(in))
	case "guard_session_refusal":
		out["go_core"] = xlangJSON(core.GuardSessionRefusal(in))
	case "guard_authority_refusal":
		out["go_core"] = xlangJSON(core.GuardAuthorityRefusal(in))
	case "live_pass_authority":
		text, _ := json.Marshal(in["livePass"])
		got := xlangJSON(core.LivePassAuthority(text))
		if _, bad := got["error"]; bad {
			out["go_core"] = got
		} else {
			out["go_core"] = xlangOutcome{"authority": got["authority"]}
		}
	case "attached_authority_state":
		var state []byte
		if s, ok := in["state"].(string); ok {
			state = []byte(s)
		}
		req := map[string]any{}
		for k, v := range in {
			if k != "state" {
				req[k] = v
			}
		}
		out["go_core"] = xlangJSON(core.CheckAttachedAuthorityState(state, req))
	case "json_no_duplicates":
		text, _ := in["text"].(string)
		if err := core.CheckJSONNoDuplicates([]byte(text)); err != nil {
			out["go_core"] = xlangErr(err)
		} else {
			out["go_core"] = xlangOutcome{"ok": true}
		}
	case "equivocation_proof":
		key, _ := in["publicKey"].(string)
		var pub ed25519.PublicKey
		if strings.HasPrefix(key, "did:key:") {
			if k, ok := edKey(strings.TrimPrefix(key, "did:key:")); ok {
				pub = k
			}
		} else if raw, err := base64.StdEncoding.DecodeString(key); err == nil {
			pub = ed25519.PublicKey(raw)
		}
		ok, reason := VerifyEquivocationProof(in["proof"], pub)
		out["go_api"] = xlangOutcome{"valid": ok, "reason": reason}
	case "sign":
		out["go_api"] = xlangSign(in)
	case "replay_sequence":
		fail, _ := in["storeFails"].(bool)
		var store ReplayStore = NewMemoryReplayStore(1000)
		if fail {
			store = xlangFailingStore{}
		}
		results := []any{}
		reqs, _ := in["requests"].([]any)
		for _, raw := range reqs {
			r, _ := raw.(map[string]any)
			got := xlangDecisionAPI(r, store)
			if got == nil {
				results = append(results, xlangOutcome{"unexpressible": true})
				continue
			}
			delete(got, "fetched")
			results = append(results, got)
		}
		out["go_api"] = xlangOutcome{"results": results}
	case "composite_proof":
		out["go_api"] = xlangComposite(in)
	}
	return out
}

func TestXLangRunner(t *testing.T) {
	in := os.Getenv("VOUCH_XLANG_IN")
	if in == "" {
		t.Skip("set VOUCH_XLANG_IN (tests/xlang runs this)")
	}
	raw, err := os.ReadFile(in)
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Cases []struct {
			ID    string         `json:"id"`
			Op    string         `json:"op"`
			Input map[string]any `json:"input"`
		} `json:"cases"`
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	if err := dec.Decode(&file); err != nil {
		t.Fatal(err)
	}
	out := map[string]map[string]xlangOutcome{}
	for _, c := range file.Cases {
		func() {
			defer func() {
				if r := recover(); r != nil {
					out[c.ID] = map[string]xlangOutcome{"go_runner": {"error": "panic", "panic": strings.TrimSpace(strings.SplitN(errorText(r), "\n", 2)[0])}}
				}
			}()
			out[c.ID] = xlangRun(c.Op, c.Input)
		}()
	}
	text, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(os.Getenv("VOUCH_XLANG_OUT"), text, 0o600); err != nil {
		t.Fatal(err)
	}
}

func errorText(r any) string {
	switch v := r.(type) {
	case error:
		return v.Error()
	case string:
		return v
	default:
		b, _ := json.Marshal(v)
		return string(b)
	}
}
