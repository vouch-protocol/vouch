package main

import (
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/pqdefault"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// realPQDefaults runs the rest of a test with the real post-quantum defaults.
func realPQDefaults(t *testing.T) {
	t.Helper()
	before := pqdefault.Classical
	pqdefault.Classical = false
	t.Cleanup(func() { pqdefault.Classical = before })
}

// keystoreHome is a home folder whose keystore holds testDID with its Ed25519
// key alone.
func keystoreHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	keys := filepath.Join(home, ".vouch", "keys")
	if err := os.MkdirAll(keys, 0o700); err != nil {
		t.Fatal(err)
	}
	saveIdentity(t, keys, testDID, seedOf(6))
	return home
}

// By default the sidecar signs with both keys, so an identity without its
// ML-DSA key does not start, and the message names the command that adds it.
func TestTheSidecarNeedsAPostQuantumKeyByDefault(t *testing.T) {
	home := keystoreHome(t)
	out, err := runMainWithEnv(t, home, []string{"VOUCH_SIDECAR_TEST_PQ=real"}, "--port", "0")
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() <= 0 || strings.Contains(out, "listening") {
		t.Fatalf("an identity with no post-quantum key started: err=%v output=%s", err, out)
	}
	if !strings.Contains(out, "vouch init --did "+testDID+" --add-post-quantum-key") {
		t.Fatalf("the refusal does not say how to add the key: %s", out)
	}
}

// signing.hybrid false, or -hybrid=false, signs with the Ed25519 key alone, so
// the same identity gets past the key check. A bad tracing address stops the
// start right after it, so the test never leaves a server running.
func TestTheEd25519OnlyOptOutStartsWithoutAPostQuantumKey(t *testing.T) {
	home := keystoreHome(t)
	optOut := writePolicy(t, `{"version": 1, "signing": {"hybrid": false, "allowAnyAction": true}}`)
	hybridOn := writePolicy(t, `{"version": 1, "signing": {"hybrid": true, "allowAnyAction": true}}`)
	for name, c := range map[string]struct {
		policy string
		args   []string
	}{
		"signing.hybrid false": {optOut, nil},
		"-hybrid=false":        {openPolicyFile(t), []string{"-hybrid=false"}},
		"-hybrid=false wins":   {hybridOn, []string{"-hybrid=false"}},
	} {
		args := append([]string{"--port", "0", "--otel-endpoint", "collector:4318"}, c.args...)
		out, err := runMainWithEnv(t, home, []string{"VOUCH_SIDECAR_TEST_PQ=real", policyEnv + "=" + c.policy}, args...)
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() <= 0 {
			t.Fatalf("%s: err=%v output=%s", name, err, out)
		}
		if strings.Contains(out, "post-quantum") {
			t.Fatalf("%s: the opt-out still asked for a post-quantum key: %s", name, out)
		}
	}
	// -hybrid=true over a policy that turns it off asks for the key again.
	out, _ := runMainWithEnv(t, home, []string{"VOUCH_SIDECAR_TEST_PQ=real", policyEnv + "=" + optOut}, "--port", "0", "-hybrid=true")
	if !strings.Contains(out, "--add-post-quantum-key") {
		t.Fatalf("-hybrid=true did not win over signing.hybrid false: %s", out)
	}
}

// With no policy setting, signing.hybrid and credential.requirePostQuantum
// are on.
func TestThePolicyTurnsBothProofsOnByDefault(t *testing.T) {
	realPQDefaults(t)
	settings, err := loadSidecarPolicy(openPolicyFile(t))
	if err != nil {
		t.Fatal(err)
	}
	if !settings.hybrid || !settings.policy.RequirePostQuantum {
		t.Fatalf("hybrid=%v requirePostQuantum=%v", settings.hybrid, settings.policy.RequirePostQuantum)
	}
	off, err := loadSidecarPolicy(writePolicy(t,
		`{"version": 1, "signing": {"hybrid": false, "allowAnyAction": true}, "credential": {"requirePostQuantum": false}}`))
	if err != nil {
		t.Fatal(err)
	}
	if off.hybrid || off.policy.RequirePostQuantum {
		t.Fatalf("the opt-out was not read: hybrid=%v requirePostQuantum=%v", off.hybrid, off.policy.RequirePostQuantum)
	}
}

// An ephemeral identity holds a throwaway key of each kind, and /sign makes
// both proofs. With hybrid off, /sign makes the Ed25519 proof alone.
func TestAnEphemeralSidecarSignsBothProofs(t *testing.T) {
	realPQDefaults(t)
	id := identity{did: testDID, seed: seedOf(8), source: keyEphemeral}
	s, postQuantum, err := newSigner(id, 300, true)
	if err != nil || postQuantum != pqPerRun || s.PublicKeyMLDSA() == nil {
		t.Fatalf("ephemeral: %v %v", postQuantum, err)
	}
	for _, c := range []struct {
		hybrid bool
		want   string
	}{
		{true, signer.CryptosuiteEddsaJcs2022 + "+" + signer.CryptosuiteMLDSA44Jcs2024},
		{false, signer.CryptosuiteEddsaJcs2022},
	} {
		h := localHandler(t, s, serverConfig{hybrid: c.hybrid, postQuantum: postQuantum, keySource: keyEphemeral})
		rec := do(t, h, http.MethodPost, "/sign", goodIntent)
		if rec.Code != http.StatusOK {
			t.Fatalf("hybrid %v: %d %s", c.hybrid, rec.Code, rec.Body)
		}
		if got := strings.Join(signer.ProofSuites(decode(t, rec)), "+"); got != c.want {
			t.Fatalf("hybrid %v: /sign made %s, want %s", c.hybrid, got, c.want)
		}
	}
}

// A saved identity without its post-quantum key does not get one made up.
func TestNoPostQuantumKeyIsMadeUpForASavedIdentity(t *testing.T) {
	realPQDefaults(t)
	id := identity{did: testDID, seed: seedOf(8), source: keyFromKeystore}
	if _, _, err := newSigner(id, 300, true); err == nil || !strings.Contains(err.Error(), "--add-post-quantum-key") {
		t.Fatalf("hybrid without a key: %v", err)
	}
	s, postQuantum, err := newSigner(id, 300, false)
	if err != nil || postQuantum != pqNone || s.PublicKeyMLDSA() != nil {
		t.Fatalf("Ed25519 only: %v %v", postQuantum, err)
	}
}

// The key shapes the sidecar never repeats include the private ML-DSA
// Multikeys of every level, written in base64url.
func TestPrivateMLDSAKeysAreNeverShownAsADID(t *testing.T) {
	for _, level := range []string{signer.AlgorithmMLDSA44, signer.AlgorithmMLDSA65, signer.AlgorithmMLDSA87} {
		_, private, err := signer.GenerateMLDSAKey(level)
		if err != nil {
			t.Fatal(err)
		}
		packed, _ := private.MarshalBinary()
		secret, err := signer.EncodeSecretMultikey(level, packed)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(secret, "u") {
			t.Fatalf("%s: the secret Multikey is not base64url: %.4s", level, secret)
		}
		if shownDID("did:web:"+secret[:4]+"example") != "the value given (not a DID)" || !grantKeyShape.MatchString(secret[:4]) {
			t.Fatalf("%s: a private key %.4s... was not recognized", level, secret)
		}
	}
}
