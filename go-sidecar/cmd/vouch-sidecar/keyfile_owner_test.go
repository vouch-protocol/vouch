//go:build !windows

package main

import (
	"crypto/ed25519"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// A saved identity in the keystore is held to the same owner-only rule as
// a key file named with --key.
func TestAKeystoreIdentityOthersCanReachIsRefused(t *testing.T) {
	for _, tc := range []struct {
		mode os.FileMode
		want string
	}{
		{0o600, ""},
		{0o400, ""},
		{0o644, "can be read by other users"},
		{0o640, "can be read by other users"},
		{0o666, "can be changed by other users"},
		{0o620, "can be changed by other users"},
	} {
		dir := t.TempDir()
		saveIdentity(t, dir, testDID, seedOf(1))
		path, _ := keystorePath(dir, testDID)
		if err := os.Chmod(path, tc.mode); err != nil {
			t.Fatal(err)
		}
		_, err := resolveIdentity(keyOptions{did: testDID, keystoreDir: dir})
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("mode %#o: %v", tc.mode, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("mode %#o: %v, want a refusal that says %q", tc.mode, err, tc.want)
		}
		// The keystore with no DID named finds it, then refuses it the same way.
		_, err = resolveIdentity(keyOptions{keystoreDir: dir})
		if tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("mode %#o, found by listing: %v", tc.mode, err)
		}
	}
}

// A key file, a keystore identity or a token owned by another user is
// refused, even when only its owner can read it.
func TestPrivateFilesOwnedBySomeoneElseAreRefused(t *testing.T) {
	me := currentUID
	t.Cleanup(func() { currentUID = me })
	someoneElse := func() int { return os.Geteuid() + 1 }

	seed := make([]byte, ed25519.SeedSize)
	seed[0] = 9
	did, err := signer.DIDKeyFromEd25519(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	text, err := encodeKeyFile(did, seed, nil)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "agent.key.json")
	if err := os.WriteFile(keyPath, text, 0o600); err != nil {
		t.Fatal(err)
	}
	store := t.TempDir()
	saveIdentity(t, store, testDID, seedOf(1))
	tokenDir := t.TempDir()
	if _, _, err := tokenFromFile(tokenDir); err != nil {
		t.Fatal(err)
	}

	currentUID = someoneElse
	if _, err := readKeyFile(keyPath); err == nil || !strings.Contains(err.Error(), "belongs to another user") {
		t.Errorf("key file: %v", err)
	}
	if _, err := resolveIdentity(keyOptions{did: testDID, keystoreDir: store}); err == nil || !strings.Contains(err.Error(), "belongs to another user") {
		t.Errorf("keystore identity: %v", err)
	}
	if _, _, err := tokenFromFile(tokenDir); err == nil || !strings.Contains(err.Error(), "owned by another user") {
		t.Errorf("token: %v", err)
	}
	currentUID = me
	if _, err := readKeyFile(keyPath); err != nil {
		t.Errorf("own key file: %v", err)
	}
}

// Root may hand a program its key, as Kubernetes does: a file of root's that
// its group may read, and nobody else.
func TestAKeyFileFromRootIsForItsGroupOnly(t *testing.T) {
	me := currentUID
	t.Cleanup(func() { currentUID = me })
	currentUID = func() int { return 65532 }
	for mode, want := range map[os.FileMode]string{
		0o440: "", 0o400: "", 0o640: "",
		0o644: "fsGroup on the pod", 0o444: "fsGroup on the pod", 0o660: "fsGroup on the pod", 0o441: "fsGroup on the pod",
	} {
		err := checkOpenedPrivateFile(ownedBy{uid: 0, mode: mode})
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("root's file, mode %#o: %v", mode, err)
		}
	}
	if err := checkOpenedPrivateFile(ownedBy{uid: 1234, mode: 0o440}); err == nil || !strings.Contains(err.Error(), "belongs to another user") {
		t.Errorf("someone else's file: %v", err)
	}
	if err := checkOpenedPrivateFile(ownedBy{uid: 65532, mode: 0o440}); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Errorf("one's own file that a group can read: %v", err)
	}
	// Many containers run as root and get the same Secret.
	currentUID = func() int { return 0 }
	if err := checkOpenedPrivateFile(ownedBy{uid: 0, mode: 0o440}); err != nil {
		t.Errorf("root's file for a program that runs as root: %v", err)
	}
	if err := checkOpenedPrivateFile(ownedBy{uid: 0, mode: 0o444}); err == nil {
		t.Error("root's file that everybody can read was accepted")
	}
	if err := checkOpenedPrivateFile(ownedBy{uid: 1234, mode: 0o600}); err == nil {
		t.Error("root used a file that somebody else owns")
	}
}

// ownedBy is a file of the user uid.
type ownedBy struct {
	os.FileInfo
	uid  uint32
	mode os.FileMode
}

func (f ownedBy) Mode() os.FileMode { return f.mode }
func (f ownedBy) Sys() any          { return &syscall.Stat_t{Uid: f.uid, Mode: uint32(f.mode)} }

// A key file reached through a link is used only when the link itself is
// owned by this user or by root: anyone else could point it elsewhere.
func TestALinkToAKeyFileMustBeOwnedByThisUserOrRoot(t *testing.T) {
	uid := uint32(os.Geteuid())
	if !linkOwnerAllowed(uid) || !linkOwnerAllowed(0) || linkOwnerAllowed(uid+1) {
		t.Fatal("link owner rule")
	}
	me := currentUID
	t.Cleanup(func() { currentUID = me })
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = 3
	did, err := signer.DIDKeyFromEd25519(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	text, err := encodeKeyFile(did, seed, nil)
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "agent.key.json")
	if err := os.WriteFile(target, text, 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link.key.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readKeyFile(link); err != nil {
		t.Fatalf("own link to own file: %v", err)
	}
	// Seen as another user (not root), the same link is someone else's.
	if os.Geteuid() != 0 {
		currentUID = func() int { return os.Geteuid() + 1 }
		if _, err := readKeyFile(link); err == nil || !strings.Contains(err.Error(), "link that belongs to another user") {
			t.Fatalf("someone else's link: %v", err)
		}
	}
}

// A relative link is followed the way the system does it: a folder link on the
// way is followed before "..", so the key is the one the link names.
func TestARelativeLinkLeadsWhereTheSystemSays(t *testing.T) {
	home := t.TempDir()
	key := func(path string, first byte) string {
		seed := make([]byte, ed25519.SeedSize)
		seed[0] = first
		did, err := signer.DIDKeyFromEd25519(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
		if err != nil {
			t.Fatal(err)
		}
		text, err := encodeKeyFile(did, seed, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, text, 0o600); err != nil {
			t.Fatal(err)
		}
		return did
	}
	want := key(filepath.Join(home, "data", "secret", "agent.json"), 5)
	key(filepath.Join(home, "secret", "agent.json"), 6) // another key of mine
	if err := os.Mkdir(filepath.Join(home, "data", "keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	for link, to := range map[string]string{
		"data/keys/agent.json": "../secret/agent.json",
		"keys":                 "data/keys",
	} {
		if err := os.Symlink(to, filepath.Join(home, link)); err != nil {
			t.Fatal(err)
		}
	}
	top, err := readKeyFile(filepath.Join(home, "keys", "agent.json"))
	if err != nil {
		t.Fatal(err)
	}
	if text := fmt.Sprintf("%s", top); !strings.Contains(text, want) {
		t.Errorf("the key of another file was read: %.200s", text)
	}
}

// A saved identity that is a link is not followed, and the message says so
// in place of "no signing key".
func TestALinkAmongTheSavedIdentitiesIsNamed(t *testing.T) {
	outside, store := t.TempDir(), t.TempDir()
	saveIdentity(t, outside, testDID, seedOf(1))
	files, err := filepath.Glob(filepath.Join(outside, "*.json"))
	if err != nil || len(files) != 1 {
		t.Fatal(files, err)
	}
	link := filepath.Join(store, filepath.Base(files[0]))
	if err := os.Symlink(files[0], link); err != nil {
		t.Fatal(err)
	}
	for _, did := range []string{"", testDID} {
		_, err := resolveIdentity(keyOptions{did: did, keystoreDir: store})
		if err == nil || !strings.Contains(err.Error(), link+" is a link, and links are not followed there. Put the file itself in its place, or convert it") || !strings.HasSuffix(err.Error(), "to the new file, which has no passphrase") {
			t.Errorf("did %q: %v", did, err)
		}
	}
}

// A link named for the DID is never opened when it leads to a FIFO: opening
// one can have effects, and with nobody writing it would wait for ever.
func TestALinkToAFIFOIsNamedWithoutOpeningIt(t *testing.T) {
	outside, store := t.TempDir(), t.TempDir()
	fifo := filepath.Join(outside, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skip(err)
	}
	link := filepath.Join(store, "did-web-a.example.json")
	if err := os.Symlink(fifo, link); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- linkProblem(link) }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), link+" is a link, and links are not followed there") {
			t.Error(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the FIFO was opened")
	}
	if err := linkProblem(filepath.Join(store, "nowhere.json")); err != nil {
		t.Error("not a link:", err)
	}
	if err := os.Symlink(filepath.Join(outside, "gone"), filepath.Join(store, "gone.json")); err != nil {
		t.Fatal(err)
	}
	if err := linkProblem(filepath.Join(store, "gone.json")); err == nil || !strings.Contains(err.Error(), "leads to no file that can be opened") {
		t.Error(err)
	}
}

// A link that hides no identity stops nothing; one that may hide one is named.
func TestALinkThatHidesNoIdentityIsPassedOver(t *testing.T) {
	outside, store := t.TempDir(), t.TempDir()
	for name, text := range map[string]string{"notes": "host-1", "settings": `{"theme": "dark"}`} {
		if err := os.WriteFile(filepath.Join(outside, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(outside, name), filepath.Join(store, name+".json")); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(store, "folder.json")); err != nil {
		t.Fatal(err)
	}
	if err := keystoreProblem(store); err != nil {
		t.Errorf("harmless links: %v", err)
	}
	for text, named := range map[string]bool{
		"":                                 true,
		"\xef\xbb\xbf":                     true,
		"\xff\xfe{\x00":                    true,
		"\xef\xbb\xbf{\"private_key\": 1}": true,
		`{"loss": NaN}`:                    true,
		"\x0c{\"theme\": \"dark\"}":        false,
		`{"b": {"private_key": 1}, "a": [` + strings.Repeat("0,", 150_000) + "0]}": true,
		`{"id": "did:web:a.example", "verificationMethod": []}`:                    false,
		`{"id": 5, "did": "did:web:x"}`:                                            false,
		`{"id": "did:web:a.example", "private_key": "{}"}`:                         true,
		`{"id": "did:web:a.example", "encrypted": true, "cipher": {}}`:             true,
		`{"verificationMethod": [{"secretKeyMultibase": "z3u2"}]}`:                 true,
		`{"kty": "OKP", "d": "x"}`:                                                 true,
		`{"id": "did:web:a.example", "private_k`:                                   true,
		"{\"a\": \"\xff\"}":                                                        true,
	} {
		one := t.TempDir()
		if err := os.WriteFile(filepath.Join(outside, "target"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(outside, "target"), filepath.Join(one, "a.json")); err != nil {
			t.Fatal(err)
		}
		if err := keystoreProblem(one); (err != nil) != named {
			t.Errorf("%q: %v", text, err)
		}
	}
	loop := t.TempDir()
	if err := os.Symlink("x.json", filepath.Join(loop, "x.json")); err != nil {
		t.Fatal(err)
	}
	if err := keystoreProblem(loop); err == nil || !strings.Contains(err.Error(), "x.json is a link that leads to no file that can be opened. Put the file itself in its place, or remove the link") {
		t.Errorf("a loop: %v", err)
	}
	gone := filepath.Join(store, "gone.json")
	if err := os.Symlink(filepath.Join(outside, "nowhere"), gone); err != nil {
		t.Fatal(err)
	}
	if err := keystoreProblem(store); err == nil || !strings.Contains(err.Error(), gone+" is a link that leads to no file") {
		t.Errorf("a link that leads nowhere: %v", err)
	}
}

// The message for a saved identity names the file and the whole command.
func TestASavedIdentityIsNamedWithTheCommandThatFixesIt(t *testing.T) {
	store := filepath.Join(t.TempDir(), "my keys")
	if err := os.Mkdir(store, 0o700); err != nil {
		t.Fatal(err)
	}
	saveIdentity(t, store, testDID, seedOf(1))
	files, _ := filepath.Glob(filepath.Join(store, "*.json"))
	if err := os.Chmod(files[0], 0o640); err != nil {
		t.Fatal(err)
	}
	_, err := resolveIdentity(keyOptions{did: testDID, keystoreDir: store})
	want := "the identity file " + files[0] + " can be read by other users, so it is not used; run chmod 600 '" + files[0] + "'"
	if err == nil || err.Error() != want {
		t.Errorf("got  %v\nwant %s", err, want)
	}
}

// A token file that is not a regular file (a FIFO here) is refused without
// blocking on it.
func TestATokenThatIsNotARegularFileIsRefusedAtOnce(t *testing.T) {
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, tokenFileName), 0o600); err != nil {
		t.Skip("no FIFOs here:", err)
	}
	done := make(chan error, 1)
	go func() {
		_, _, err := tokenFromFile(dir)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a FIFO was used as the token")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("reading the token blocked on a FIFO")
	}
}
