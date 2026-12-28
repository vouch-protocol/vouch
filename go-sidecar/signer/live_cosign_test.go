package signer

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
)

type liveCosignVector struct {
	Prepare []struct {
		Name    string         `json:"name"`
		Request map[string]any `json:"request"`
		Expect  map[string]any `json:"expect"`
	} `json:"prepare"`
	Build []struct {
		Name           string         `json:"name"`
		Seed           string         `json:"seed"`
		Authority      string         `json:"authority"`
		AuthorityEpoch int64          `json:"authorityEpoch"`
		Status         string         `json:"status"`
		Nonce          string         `json:"nonce"`
		Created        string         `json:"created"`
		Expect         map[string]any `json:"expect"`
	} `json:"build"`
	Verify []struct {
		Name    string         `json:"name"`
		Request map[string]any `json:"request"`
		Expect  map[string]any `json:"expect"`
	} `json:"verify"`
}

func readLiveCosignVector(t *testing.T) liveCosignVector {
	t.Helper()
	var v liveCosignVector
	if err := json.Unmarshal(readVector(t, "live-cosign", "vector.json"), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func sameJSON(t *testing.T, a, b any) bool {
	t.Helper()
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	var p, q any
	_ = json.Unmarshal(x, &p)
	_ = json.Unmarshal(y, &q)
	return reflect.DeepEqual(p, q)
}

// test-vectors/live-cosign: every request gives the reference's answer.
func TestLiveCosignVectorThroughTheCore(t *testing.T) {
	v := readLiveCosignVector(t)
	for _, c := range append(v.Prepare, v.Verify...) {
		answer, err := core.AuthorityStateRules(c.Request)
		if text, refused := c.Expect["error"].(string); refused {
			if err == nil || coreError(err).Error() != text {
				t.Errorf("%s: want %q, got %v", c.Name, text, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.Name, err)
			continue
		}
		var got any
		_ = json.Unmarshal(answer, &got)
		if !sameJSON(t, got, c.Expect) {
			t.Errorf("%s: got %s", c.Name, answer)
		}
	}
	if len(v.Verify) < 20 {
		t.Fatalf("only %d verify cases", len(v.Verify))
	}
}

func TestBuildLiveAuthorityCosignMatchesTheReference(t *testing.T) {
	v := readLiveCosignVector(t)
	for _, c := range v.Build {
		seed, _ := base64.StdEncoding.DecodeString(c.Seed)
		key := ed25519.NewKeyFromSeed(seed)
		created, _ := time.Parse(time.RFC3339, c.Created)
		got, err := BuildLiveAuthorityCosign(LiveCosignOptions{
			AuthorityDID: c.Authority, AuthorityEpoch: c.AuthorityEpoch, Status: c.Status,
			Nonce: c.Nonce, Created: created,
		}, func(b []byte) ([]byte, error) { return ed25519.Sign(key, b), nil })
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if !sameJSON(t, got, c.Expect) {
			t.Errorf("%s: got %v", c.Name, got)
		}
	}
}

func TestVerifyLiveAuthorityCosignMatchesTheReference(t *testing.T) {
	v := readLiveCosignVector(t)
	ran := 0
	for _, c := range v.Verify {
		r := c.Request
		limit, whole := r["maxAgeSeconds"].(float64)
		if !whole || limit != float64(int64(limit)) {
			continue
		}
		key, _ := base64.StdEncoding.DecodeString(r["groupPublicKey"].(string))
		now, err := time.Parse(time.RFC3339Nano, r["now"].(string))
		if err != nil {
			t.Fatal(err)
		}
		got := VerifyLiveAuthorityCosign(r["cosign"], key, r["expectedNonce"].(string), time.Duration(limit)*time.Second, now)
		if got.OK != (c.Expect["ok"] == true) || got.Reason != c.Expect["reason"] {
			t.Errorf("%s: got %+v, want %v", c.Name, got, c.Expect)
		}
		if epoch, ok := c.Expect["authorityEpoch"].(float64); ok && (got.AuthorityEpoch == nil || *got.AuthorityEpoch != int64(epoch)) {
			t.Errorf("%s: epoch %v", c.Name, got.AuthorityEpoch)
		}
		ran++
	}
	if ran < 19 {
		t.Fatalf("only %d cases ran", ran)
	}
}

func TestLiveCosignIsGoodOnceForItsNonceAndItsWindow(t *testing.T) {
	_, group, _ := ed25519.GenerateKey(nil)
	_, outsider, _ := ed25519.GenerateKey(nil)
	created := time.Date(2026, 8, 2, 10, 0, 0, 0, time.UTC)
	signWith := func(k ed25519.PrivateKey) func([]byte) ([]byte, error) {
		return func(b []byte) ([]byte, error) { return ed25519.Sign(k, b), nil }
	}
	cosign, err := BuildLiveAuthorityCosign(LiveCosignOptions{AuthorityDID: "did:web:a.example", AuthorityEpoch: 4,
		Nonce: "action-1", Created: created}, signWith(group))
	if err != nil {
		t.Fatal(err)
	}
	public := group.Public().(ed25519.PublicKey)
	at := func(s int) time.Time { return created.Add(time.Duration(s) * time.Second) }
	if r := VerifyLiveAuthorityCosign(cosign, public, "action-1", 0, at(1)); !r.OK {
		t.Fatalf("fresh co-sign refused: %+v", r)
	}
	if r := VerifyLiveAuthorityCosign(cosign, public, "action-2", 0, at(1)); r.OK || r.Reason != "cosign_nonce_mismatch" {
		t.Errorf("replayed: %+v", r)
	}
	if r := VerifyLiveAuthorityCosign(cosign, public, "action-1", 0, at(31)); r.OK || !strings.HasPrefix(r.Reason, "cosign_stale") {
		t.Errorf("stale: %+v", r)
	}
	if r := VerifyLiveAuthorityCosign(cosign, outsider.Public().(ed25519.PublicKey), "action-1", 0, at(1)); r.OK ||
		r.Reason != "cosign_signature_invalid" || r.AuthorityEpoch != nil {
		t.Errorf("outsider key: %+v", r)
	}
	notMember, _ := BuildLiveAuthorityCosign(LiveCosignOptions{AuthorityDID: "did:web:a.example", AuthorityEpoch: 4,
		Nonce: "action-1", Created: created}, signWith(outsider))
	if r := VerifyLiveAuthorityCosign(notMember, public, "action-1", 0, at(1)); r.OK {
		t.Error("a co-sign by a key outside the group verified")
	}
	changed := cloneMap(t, cosign)
	changed["authorityEpoch"] = 5
	if r := VerifyLiveAuthorityCosign(changed, public, "action-1", 0, at(1)); r.OK {
		t.Error("a changed epoch verified")
	}
	text, _ := json.Marshal(cosign)
	if r := VerifyLiveAuthorityCosign(string(text), public, "action-1", 0, at(1)); !r.OK {
		t.Errorf("as text: %+v", r)
	}
	if r := VerifyLiveAuthorityCosign("{not json", public, "action-1", 0, at(1)); r.OK || r.Reason != "cosign_malformed" {
		t.Errorf("bad text: %+v", r)
	}
	if r := VerifyLiveAuthorityCosign(cosign, public[:31], "action-1", 0, at(1)); r.OK {
		t.Error("a short key verified")
	}
}

func TestBuildLiveAuthorityCosignRefusesABadSigner(t *testing.T) {
	opts := LiveCosignOptions{AuthorityDID: "did:web:a.example", AuthorityEpoch: 1}
	if _, err := BuildLiveAuthorityCosign(opts, func([]byte) ([]byte, error) { return nil, errors.New("no quorum") }); err == nil {
		t.Error("a failed signer made a co-sign")
	}
	if _, err := BuildLiveAuthorityCosign(opts, func([]byte) ([]byte, error) { return make([]byte, 10), nil }); err == nil {
		t.Error("10 bytes made a co-sign")
	}
	if _, err := BuildLiveAuthorityCosign(opts, func([]byte) ([]byte, error) { panic("boom") }); err == nil {
		t.Error("a panicking signer made a co-sign")
	}
	if _, err := BuildLiveAuthorityCosign(opts, nil); err == nil {
		t.Error("no signer made a co-sign")
	}
	bad := opts
	bad.Status = "paused"
	sign := func(b []byte) ([]byte, error) { return make([]byte, 64), nil }
	if _, err := BuildLiveAuthorityCosign(bad, sign); err == nil {
		t.Error("a bad status was co-signed")
	}
	bad = opts
	bad.AuthorityEpoch = -1
	if _, err := BuildLiveAuthorityCosign(bad, sign); err == nil {
		t.Error("a negative epoch was co-signed")
	}
	made, err := BuildLiveAuthorityCosign(opts, sign)
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := made["nonce"].(string); len(n) != 32 {
		t.Errorf("fresh nonce %q", made["nonce"])
	}
}
