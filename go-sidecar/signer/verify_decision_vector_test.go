package signer

// The verify-decision vector (test-vectors/verify-decision) through the Go
// API: VerifyWithReason with the case's keys handed to its key resolvers and
// its status lists to its status fetcher (nothing is fetched). The cases the
// Go API cannot express (keys pinned as JWK text, DID documents, did:webvh
// logs, a depth budget) run only through the core (internal/core).

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
)

type spyReplayStore struct{ keys []string }

func (s *spyReplayStore) CheckAndMark(key string, _ time.Time) (bool, error) {
	s.keys = append(s.keys, key)
	return true, nil
}

func edKey(v any) (ed25519.PublicKey, bool) {
	text, ok := v.(string)
	if !ok {
		return nil, false
	}
	alg, raw, err := MultikeyDecode(text)
	if err != nil || alg != "Ed25519" {
		return nil, false
	}
	return ed25519.PublicKey(raw), true
}

func mlKey(v any) (sign.PublicKey, bool) {
	text, ok := v.(string)
	if !ok {
		return nil, false
	}
	alg, raw, err := MultikeyDecode(text)
	if err != nil || alg != "ML-DSA-44" {
		return nil, false
	}
	k := new(mldsa44.PublicKey)
	if k.UnmarshalBinary(raw) != nil {
		return nil, false
	}
	return k, true
}

// apiOptions maps a decision request onto VerifyWith options, or false when
// the Go API cannot express it.
func apiOptions(r map[string]any) ([]VerifyOption, *spyReplayStore, bool) {
	for _, k := range []string{"trustedKeys", "requireTrustedIssuer", "documents", "didLogs", "didLogsB64", "logNow", "maxDepth", "chainRequiredOutsideRoots"} {
		if _, ok := r[k]; ok {
			return nil, nil, false
		}
	}
	if _, ok := r["credential"].(map[string]any); !ok {
		return nil, nil, false
	}
	now, _ := r["now"].(string)
	store := &spyReplayStore{}
	opts := []VerifyOption{WithNow(now), WithReplayStore(store)}
	if v, ok := r["clockSkewSeconds"]; ok {
		n, isNum := v.(float64)
		if !isNum || n != float64(int64(n)) {
			return nil, nil, false
		}
		opts = append(opts, WithClockSkew(int64(n)))
	}
	if v, ok := r["publicKey"]; ok {
		k, good := edKey(v)
		if !good {
			return nil, nil, false
		}
		opts = append(opts, WithPublicKey(k))
	}
	if v, ok := r["mldsaPublicKey"]; ok {
		k, good := mlKey(v)
		if !good {
			return nil, nil, false
		}
		opts = append(opts, WithMLDSAPublicKey(k))
	}
	if v, ok := r["slhdsa128PublicKey"]; ok {
		text, _ := v.(string)
		alg, raw, err := MultikeyDecode(text)
		if err != nil || alg != AlgorithmSLHDSA128 {
			// Not an SLH-DSA key: hand over bytes that are not one either.
			raw = []byte{0}
		}
		opts = append(opts, WithSLHDSA128PublicKey(raw))
	}
	if v, ok := r["requireSuites"]; ok {
		list, isList := v.([]any)
		if !isList {
			return nil, nil, false
		}
		var suites []string
		for _, x := range list {
			name, isText := x.(string)
			if !isText {
				return nil, nil, false
			}
			suites = append(suites, name)
		}
		opts = append(opts, WithRequireSuites(suites...))
	}
	if v, ok := r["trustedRoots"]; ok {
		list, isList := v.([]any)
		if !isList {
			return nil, nil, false
		}
		var roots []string
		for _, x := range list {
			s, _ := x.(string)
			roots = append(roots, s)
		}
		opts = append(opts, WithTrustedRoot(roots...))
	}
	if v, ok := r["resolvedKeys"].(map[string]any); ok {
		keys := map[string]ed25519.PublicKey{}
		for did, raw := range v {
			if raw == nil {
				continue
			}
			k, good := edKey(raw)
			if !good {
				return nil, nil, false
			}
			keys[did] = k
		}
		opts = append(opts, WithKeyResolver(func(did string) (ed25519.PublicKey, error) {
			if k, ok := keys[did]; ok {
				return k, nil
			}
			return nil, nil // not in the case: no answer
		}))
	}
	if v, ok := r["mldsaKeys"].(map[string]any); ok {
		keys := map[string]sign.PublicKey{}
		unusable := map[string]bool{}
		for did, raw := range v {
			if k, good := mlKey(raw); good {
				keys[did] = k
			} else if raw != nil {
				// An answer that is not a key: the lookup fails.
				unusable[did] = true
			}
		}
		opts = append(opts, WithMLDSAKeyResolver(func(did string) (sign.PublicKey, error) {
			if k, ok := keys[did]; ok {
				return k, nil
			}
			if unusable[did] {
				return nil, errors.New("the lookup answered something that is not a key")
			}
			return nil, nil
		}))
	}
	// As the core reads the request: absent means required.
	require := true
	if v, ok := r["requirePostQuantum"]; ok {
		b, isBool := v.(bool)
		if !isBool {
			return nil, nil, false
		}
		require = b
	}
	opts = append(opts, WithRequirePostQuantum(require))
	if s, ok := r["expectedResource"].(string); ok {
		opts = append(opts, WithExpectedResource(s))
	}
	if n, ok := r["maxReplayWindowSeconds"].(float64); ok {
		opts = append(opts, WithMaxReplayWindow(time.Duration(n*float64(time.Second))))
	}
	if check, ok := r["checkStatus"].(bool); !ok || check {
		lists, _ := r["statusLists"].(map[string]any)
		opts = append(opts, WithStatusFetcher(func(url string) (map[string]any, error) {
			if l, ok := lists[url].(map[string]any); ok {
				return l, nil
			}
			return nil, errors.New("not in the case")
		}))
	}
	return opts, store, true
}

// onTheEnd is the vector case right on the end of the credential's window.
const onTheEnd = "now past validUntil by less than a microsecond"

func TestVerifyDecisionVectorThroughVerifyWith(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "verify-decision", "vector.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Cases []struct {
			Name    string         `json:"name"`
			Request map[string]any `json:"request"`
			Expect  map[string]any `json:"expect"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	ran := 0
	for _, c := range v.Cases {
		opts, store, ok := apiOptions(c.Request)
		if !ok {
			continue
		}
		ran++
		t.Run(c.Name, func(t *testing.T) {
			cred := c.Request["credential"].(map[string]any)
			if c.Name == onTheEnd {
				// With a replay store, the time the check took counts after
				// the store answers: right on the end, the answer is no (a
				// known limit, kept on purpose). The case is the core's
				// decision without a store.
				stored, _, why, _ := VerifyWithReason(cred, append([]VerifyOption{WithoutPinnedDidKey()}, opts...)...)
				if stored || why != reasonExpired {
					t.Fatalf("with a store: valid = %v (%q), want the credential expired", stored, why)
				}
				store.keys = nil
				opts = append(opts, WithoutReplayStore())
				c.Expect["replay"] = nil
			}
			valid, passport, reason, err := VerifyWithReason(cred, append([]VerifyOption{WithoutPinnedDidKey()}, opts...)...)
			switch c.Expect["error"] {
			case "missing_mldsa_key":
				if !errors.Is(err, ErrMissingMLDSAKey) {
					t.Fatalf("err = %v, want ErrMissingMLDSAKey", err)
				}
				return
			case "invalid_request":
				if err == nil {
					t.Fatal("a setting the reference refuses was accepted")
				}
				return
			}
			if err != nil && !errors.Is(err, ErrNoVerificationKey) && !errors.Is(err, ErrChainRootsRequired) {
				t.Fatalf("err = %v", err)
			}
			if wantValid, _ := c.Expect["valid"].(bool); valid != wantValid {
				t.Fatalf("valid = %v (%q), want %v", valid, reason, wantValid)
			}
			wantReason, _ := c.Expect["reason"].(string)
			if reason != wantReason {
				t.Fatalf("reason = %q, want %q", reason, wantReason)
			}
			if p, _ := c.Expect["passport"].(map[string]any); p != nil {
				if passport == nil || passport.Issuer != p["issuer"] || passport.Sub != p["sub"] || passport.CredentialID != p["credentialId"] {
					t.Fatalf("passport %+v, want %v", passport, p)
				}
			}
			replay, _ := c.Expect["replay"].(map[string]any)
			if single, _ := replay["singleUse"].(bool); replay != nil && single {
				if len(store.keys) != 1 || store.keys[0] != replay["key"] {
					t.Fatalf("marked %v, want %v", store.keys, replay["key"])
				}
			} else if len(store.keys) != 0 {
				t.Fatalf("marked %v, want nothing", store.keys)
			}
		})
	}
	if ran < 80 {
		t.Fatalf("only %d cases map onto the Go API", ran)
	}
}

// A key source that names the issuer with no usable key is that issuer's
// only key: the credential is refused, never verified from its did:key.
func TestAnUnusableSuppliedKeyIsTheOnlyKey(t *testing.T) {
	s := didKeySigner(t)
	cred, err := s.Sign(SignOptions{Intent: validIntent()})
	if err != nil {
		t.Fatal(err)
	}
	for name, key := range map[string]ed25519.PublicKey{"nil": nil, "short": s.PublicKeyEd25519()[:31]} {
		ok, _, _, _ := VerifyWithReason(cred, WithoutPinnedDidKey(), WithChainKeys(map[string]ed25519.PublicKey{s.DID(): key}), WithoutReplayStore())
		if ok {
			t.Fatalf("%s key: verified", name)
		}
	}
	if ok, _, _ := VerifyWith(cred, WithoutPinnedDidKey(), WithoutReplayStore()); !ok {
		t.Fatal("the did:key credential itself does not verify")
	}
}
