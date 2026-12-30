package signer

import (
	"crypto/ed25519"
	"errors"
	"testing"
)

// A lifetime below zero is born expired: every builder refuses it before it
// signs anything. Zero is Go's "not set" and keeps meaning the default.
func TestNegativeLifetimeIsRefusedEverywhere(t *testing.T) {
	s := newTestSigner(t, "did:web:agent.example.com")
	intent := map[string]any{"action": "read", "target": "t", "resource": "r"}
	list, err := NewStatusList("https://example.com/sl", "revocation", 131072)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(int) error{
		"Sign": func(v int) error {
			_, err := s.Sign(SignOptions{Intent: intent, ValidSeconds: v})
			return err
		},
		"BuildVouchCredential": func(v int) error {
			_, err := BuildVouchCredential(BuildVouchCredentialOptions{IssuerDID: s.DID(), Intent: intent, ValidSeconds: v})
			return err
		},
		"BuildAuthorityState": func(v int) error {
			_, err := BuildAuthorityState(BuildAuthorityStateOptions{IssuerDID: s.DID(), AuthorityEpoch: 1, ValidSeconds: v})
			return err
		},
		"BuildStatusListCredential": func(v int) error {
			_, err := BuildStatusListCredential(BuildStatusListCredentialOptions{IssuerDID: s.DID(), StatusList: list, ValidSeconds: v})
			return err
		},
		"BuildRootOfTrust": func(v int) error {
			_, err := BuildRootOfTrust(s, RootOfTrustOptions{Name: "root", ValidSeconds: v})
			return err
		},
		"EnrollDevice": func(v int) error {
			_, err := EnrollDevice(s, EnrollDeviceOptions{DeviceDID: "did:web:device.example.com", Action: "read", Target: "t", Resource: "r", ValidSeconds: v})
			return err
		},
	}
	for name, build := range cases {
		for _, bad := range []int{-1, -3600} {
			if err := build(bad); !errors.Is(err, ErrInvalidValidSeconds) {
				t.Errorf("%s(%d): want ErrInvalidValidSeconds, got %v", name, bad, err)
			}
		}
		if err := build(0); err != nil {
			t.Errorf("%s(0) should use the default, got %v", name, err)
		}
		if err := build(1); err != nil {
			t.Errorf("%s(1) should sign, got %v", name, err)
		}
	}
}

func TestNegativeDefaultExpiryIsRefused(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := New(Config{DID: "did:web:a.example.com", Ed25519Seed: seed, DefaultExpirySeconds: -5, MLDSAPrivateKey: testMLDSAKey(t)}); !errors.Is(err, ErrInvalidValidSeconds) {
		t.Fatalf("New: want ErrInvalidValidSeconds, got %v", err)
	}
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	if _, err := NewBackend("did:web:a.example.com", pub, func(d []byte) []byte { return nil }, -5); !errors.Is(err, ErrInvalidValidSeconds) {
		t.Fatalf("NewBackend: want ErrInvalidValidSeconds, got %v", err)
	}
}
