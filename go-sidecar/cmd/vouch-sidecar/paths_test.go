package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/policy"
)

// A path is read as the system reads it: a link is followed before the ".."
// after it. work/current is a link to real/release, so current/../x is real/x.
func linkedFolders(t *testing.T) (work, real string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("Windows takes a .. out of a path before it follows a link")
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	work, real = filepath.Join(root, "work"), filepath.Join(root, "real")
	for _, folder := range []string{work, filepath.Join(real, "release")} {
		if err := os.MkdirAll(folder, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(real, "release"), filepath.Join(work, "current")); err != nil {
		t.Fatal(err)
	}
	t.Chdir(work)
	return work, real
}

func TestTheIdentityIsTheOneInTheFolderThePathMeans(t *testing.T) {
	work, real := linkedFolders(t)
	const other = "did:web:other.example.com"
	for folder, did := range map[string]string{real: testDID, work: other} {
		keys := filepath.Join(folder, "id", "keys")
		if err := os.MkdirAll(keys, 0o700); err != nil {
			t.Fatal(err)
		}
		saveIdentity(t, keys, did, seedOf(5))
	}
	for _, value := range []string{"current/../id", work + "/current/../id"} {
		t.Setenv("VOUCH_DIR", value)
		dir := defaultKeystoreDir()
		if got := listKeystore(dir); len(got) != 1 || got[0] != testDID {
			t.Errorf("%s: %v", value, got)
		}
		for _, flag := range []string{testDID, ""} {
			if id, err := resolveIdentity(keyOptions{did: flag, keystoreDir: dir}); err != nil || id.did != testDID {
				t.Errorf("%s, --did %q: %s, %v", value, flag, id.did, err)
			}
		}
		if _, err := resolveIdentity(keyOptions{did: other, keystoreDir: dir}); err == nil {
			t.Errorf("%s: signs as an identity of another folder", value)
		}
	}
	// Through a folder that is not there, the system finds no identity either.
	t.Setenv("VOUCH_DIR", "missing/../id")
	if id, err := resolveIdentity(keyOptions{keystoreDir: defaultKeystoreDir()}); err == nil {
		t.Errorf("an identity through a missing folder: %s", id.did)
	}
}

func TestTheGrantIsTheOneThePathMeans(t *testing.T) {
	work, real := linkedFolders(t)
	_ = os.WriteFile(filepath.Join(real, "grant.json"), []byte(`{"it":"real"}`), 0o600)
	_ = os.WriteFile(filepath.Join(work, "grant.json"), []byte(`{"it":"text"}`), 0o600)
	for _, source := range []string{"current/../grant.json", work + "/current/../grant.json"} {
		grant, err := operatorGrant(source, testDID)
		if held, _ := grant.(map[string]any); err != nil || held["it"] != "real" {
			t.Errorf("%s: %v, %v", source, grant, err)
		}
	}
	if _, err := operatorGrant("missing/../grant.json", testDID); err == nil {
		t.Error("a grant through a missing folder")
	}
}

func TestTheTokenIsInTheFolderThePathMeans(t *testing.T) {
	work, real := linkedFolders(t)
	_, file, err := tokenFromFile(work + "/current/../home")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(real, "home", tokenFileName)); err != nil {
		t.Errorf("the token is at %s: %v", file, err)
	}
}

func TestTheCommandToAllowACallNamesThePolicyThatWasLoaded(t *testing.T) {
	work, real := linkedFolders(t)
	document := []byte(`{"version": 1, "rules": [{"did": "` + testDID + `", "allow": [{"action": "read", "target": "a", "resource": "a"}]}]}`)
	for _, folder := range []string{work, real} {
		_ = os.WriteFile(filepath.Join(folder, "p.json"), document, 0o600)
	}
	for source, want := range map[string]string{
		"current/../p.json": filepath.Join(real, "p.json"),
		"p.json":            filepath.Join(work, "p.json"),
		"./p.json":          filepath.Join(work, "p.json"),
	} {
		p, err := policy.Load(source)
		if err != nil {
			t.Fatal(err)
		}
		if said := allowIt(p, testDID, "pay", "bank", "accounts/1", false); !strings.Contains(said, "vouch policy init "+want+" --signer") {
			t.Errorf("%s: %s", source, said)
		}
	}
}
