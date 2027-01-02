package main

// The sidecar's heartbeats and the live passes it takes carry both
// signatures, Ed25519 and ML-DSA. The vitals service's ML-DSA key comes from
// the policy's trust.keys, never from the service.

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// newBothKeysSigner is a did:key signer with an ML-DSA key too, and its line.
func newBothKeysSigner(t *testing.T) (*signer.Signer, string) {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	did, err := signer.DIDKeyFromEd25519(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	_, second, err := signer.GenerateMLDSAKey("")
	if err != nil {
		t.Fatal(err)
	}
	s, err := signer.New(signer.Config{DID: did, Ed25519Seed: seed, MLDSAPrivateKey: second})
	if err != nil {
		t.Fatal(err)
	}
	key, err := s.PublicKeyMLDSAMultikey()
	if err != nil {
		t.Fatal(err)
	}
	line, err := signer.WriteAgentLine(did, signer.DelegateeKeys{MLDSA: key})
	if err != nil {
		t.Fatal(err)
	}
	return s, line
}

func proofCount(v map[string]any) int {
	if list, ok := v["proof"].([]any); ok {
		return len(list)
	}
	return 1
}

func TestSidecarHeartbeatsCarryBothSignatures(t *testing.T) {
	realPQDefaults(t)
	s, line := newBothKeysSigner(t)
	f := newFakeVitals(t, signer.WithAgentKeys(line))
	vitalsIdentity := f.vitals.DID()
	identity := strings.TrimPrefix(vitalsIdentity, "did:key:")
	// The fake service's ML-DSA key, as an operator pins it: from its own
	// identity, never from what it sends.
	pinned := map[string]signer.GuardKey{vitalsIdentity: {Ed25519: identity, MLDSA: f.mldsa}}
	target, err := newHTTPVitals(f.server.URL, []string{vitalsIdentity}, pinned)
	if err != nil {
		t.Fatal(err)
	}
	beats := newSidecarBeats(s, target, nil, beatEvery, nil)
	beats.firstWait = 20 * time.Millisecond
	beats.start()
	t.Cleanup(beats.close)
	waitFor(t, 10*time.Second, "a live pass", func() bool {
		beats.mu.Lock()
		defer beats.mu.Unlock()
		return beats.facts.livePass != nil
	})
	received, _ := f.snapshot()
	if n := proofCount(received[0]); n != 2 {
		t.Fatalf("the heartbeat has %d proofs, want 2", n)
	}
	beats.mu.Lock()
	pass := beats.facts.livePass
	beats.mu.Unlock()
	if n := proofCount(pass); n != 2 {
		t.Fatalf("the live pass has %d proofs, want 2", n)
	}

	// No ML-DSA key pinned for the service: its pass is not used.
	bare, err := newHTTPVitals(f.server.URL, []string{vitalsIdentity}, nil)
	if err != nil {
		t.Fatal(err)
	}
	subject := pass["credentialSubject"].(map[string]any)
	own, _ := s.PublicKeyMultikey()
	if err := bare.checkPass(pass, own, s.DID(), subject["sessionId"].(string)); err == nil || !strings.Contains(err.Error(), "mldsa_key_missing") {
		t.Fatalf("a pass checked with no ML-DSA key: %v", err)
	}
	// One signature cut off: refused.
	cut := map[string]any{}
	for k, v := range pass {
		cut[k] = v
	}
	cut["proof"] = pass["proof"].([]any)[0]
	if err := target.checkPass(cut, own, s.DID(), subject["sessionId"].(string)); err == nil {
		t.Fatal("a live pass with one signature was used")
	}
}
