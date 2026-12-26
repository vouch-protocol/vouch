package signer

import (
	"crypto/ed25519"
	"testing"
)

// A signer given no post-quantum key makes none: one made for the process alone
// is in no DID document, so nobody could check what it signed.
func TestNewSignerMakesNoPostQuantumKey(t *testing.T) {
	s, err := New(Config{DID: "did:web:a.example.com", Ed25519Seed: make([]byte, ed25519.SeedSize)})
	if err != nil {
		t.Fatal(err)
	}
	opts := SignOptions{Intent: map[string]any{"action": "read", "target": "files", "resource": "a"}}
	credential, err := s.Sign(opts)
	if err != nil {
		t.Fatal(err)
	}
	calls := map[string]func() error{
		"SignPostQuantum":   func() error { _, err := s.SignPostQuantum(opts); return err },
		"SignHybrid":        func() error { _, err := s.SignHybrid(opts); return err },
		"AttachHybridProof": func() error { _, err := s.AttachHybridProof(credential); return err },
		"AttachProofSet":    func() error { _, err := s.AttachProofSet(credential); return err },
		"SignToken":         func() error { _, err := s.SignToken(SignRequest{}); return err },
		"multikey":          func() error { _, err := s.PublicKeyMLDSA44Multikey(); return err },
	}
	for name, call := range calls {
		if call() == nil {
			t.Error(name, "must refuse")
		}
	}
	if s.PublicKeyMLDSA44() != nil {
		t.Error("there is no post-quantum public key")
	}
}
