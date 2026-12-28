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

// A key file that grants its group or other users any permission is
// refused with the chmod 600 fix; one only its owner can reach is used.
func TestAKeyFileOthersCanReachIsRefused(t *testing.T) {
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
	for _, tc := range []struct {
		mode os.FileMode
		want string // "" is accepted
	}{
		{0o600, ""},
		{0o400, ""},
		{0o640, "can be read by other users"},
		{0o604, "can be read by other users"},
		{0o644, "can be read by other users"},
		{0o440, "can be read by other users"},
		{0o610, "can be read by other users"},
		{0o601, "can be read by other users"},
		{0o620, "can be changed by other users"},
		{0o602, "can be changed by other users"},
		{0o666, "can be changed by other users"},
	} {
		if err := os.Chmod(path, tc.mode); err != nil {
			t.Fatal(err)
		}
		_, err := readKeyFile(path)
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("mode %#o: %v", tc.mode, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "chmod 600")):
			t.Errorf("mode %#o: %v, want a refusal that says %q and chmod 600", tc.mode, err, tc.want)
		}
	}
	// A link to a file others can read is refused as the file is.
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link.key.json")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readKeyFile(link); err == nil || !strings.Contains(err.Error(), "can be read by other users") {
		t.Fatalf("a link to a readable key file: %v", err)
	}
}
