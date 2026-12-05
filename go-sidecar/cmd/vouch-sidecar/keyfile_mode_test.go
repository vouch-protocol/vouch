//go:build !windows

package main

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// A key file other users can change is refused; one they can read is used.
func TestAKeyFileOthersCanChangeIsRefused(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = 7
	did, err := signer.DIDKeyFromEd25519(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	text, err := encodeKeyFile(did, seed, nil)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "agent.key.json")
	if err := os.WriteFile(path, text, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readKeyFile(path); err != nil {
		t.Fatalf("a private key file: %v", err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readKeyFile(path); err != nil {
		t.Fatalf("a readable key file is used with a warning: %v", err)
	}
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := readKeyFile(path); err == nil || !strings.Contains(err.Error(), "changed by other users") {
		t.Fatalf("a world-writable key file: %v", err)
	}
}
