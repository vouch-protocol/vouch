package paths

import (
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The folders: work/current is a link to real/release, as many deploys have
// one. As text, current/../p.json looks like work/p.json. It is real/p.json.
func deploy(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("Windows takes a .. out of a path before it follows a link")
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, folder := range []string{"work/shared", "real/shared", "real/release"} {
		if err := os.MkdirAll(filepath.Join(root, folder), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(root, "real", "release"), filepath.Join(root, "work", "current")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "work", "shared", "file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(filepath.Join(root, "work"))
	return root
}

func TestAFullPathNamesTheSameFile(t *testing.T) {
	root := deploy(t)
	for given, want := range map[string]string{
		"p.json":                   "work/p.json",
		"./p.json":                 "work/p.json",
		"shared//./p.json":         "work/shared/p.json",
		"shared/../p.json":         "work/p.json",
		"../real/p.json":           "real/p.json",
		"current/p.json":           "work/current/p.json",
		"shared/../current/p.json": "work/current/p.json",
		"current/../p.json":        "real/p.json",
		"current/../shared/p.json": "real/shared/p.json",
		"current/..":               "real",
		"shared/..":                "work",
		"current/":                 "work/current",
		// The system finds nothing there, so what is said is what was typed.
		"missing/../p.json":     "work/missing/../p.json",
		"shared/file/../p.json": "work/shared/file/../p.json",
	} {
		for _, path := range []string{given, root + "/work/" + given} {
			if got := AsFound(path); got != root+"/"+want {
				t.Errorf("%s: %s, want %s", path, got, want)
			}
			if got := AsWritten(path); !filepath.IsAbs(got) || Real(got) != Real(root+"/work/"+given) {
				t.Errorf("%s: %s is another file", path, got)
			}
		}
	}
}

func TestTwoFoldersThatShareOneFileAreStillTwoFolders(t *testing.T) {
	root := deploy(t)
	_ = os.WriteFile(filepath.Join(root, "real", "data"), nil, 0o600)
	for _, folder := range []string{"real", "work"} {
		if err := os.Symlink(filepath.Join(root, "real", "data"), filepath.Join(root, folder, "p.json")); err != nil {
			t.Fatal(err)
		}
	}
	if got := AsFound("current/../p.json"); got != filepath.Join(root, "real", "p.json") {
		t.Fatal(got)
	}
}

// A shell that went to a folder through a link calls it by the link. The
// system starts from the folder itself.
func TestAFolderThatWasEnteredThroughALink(t *testing.T) {
	root := deploy(t)
	t.Chdir(filepath.Join(root, "work", "current"))
	if at, _ := os.Getwd(); at != filepath.Join(root, "work", "current") {
		t.Skipf("this system calls the folder %s", at)
	}
	for given, want := range map[string]string{
		"../shared/p.json": "real/shared/p.json",
		"../p.json":        "real/p.json",
		// The folder by its real path, as Python and Node give it, so the file
		// stays the same one when the link is later pointed elsewhere.
		"p.json": "real/release/p.json",
	} {
		if got := AsFound(given); got != filepath.Join(root, want) {
			t.Errorf("%s: %s, want %s", given, got, want)
		}
		if got := AsWritten(given); got != filepath.Join(root, want) {
			t.Errorf("%s: AsWritten is %s", given, got)
		}
		if got := Real(AsWritten(given)); got != Real(filepath.Join(root, want)) {
			t.Errorf("%s: %s is another file", given, got)
		}
		if got := Real(given); got != Real(filepath.Join(root, want)) {
			t.Errorf("%s: %s is another file", given, got)
		}
	}
}

func TestAPathThatStartsWithDotsIsCountedFromTheFolderThisRunsIn(t *testing.T) {
	root := deploy(t)
	t.Chdir(filepath.Join(root, "work", "current"))
	for given, want := range map[string]string{
		"../p.json": root + "/real/p.json", "./.././shared/p.json": root + "/real/shared/p.json",
		"../..": root, strings.Repeat("../", 40) + "p.json": "/p.json",
	} {
		if got := AsWritten(given); got != want {
			t.Errorf("%s: %s, want %s", given, got, want)
		}
	}
}

func TestJoinLeavesThePathAsItIs(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip()
	}
	for _, c := range [][3]string{
		{"a", "b", "a/b"}, {"a/", "b", "a/b"}, {"", "b", "b"}, {"/", "b", "/b"},
		{"a/..", "b", "a/../b"}, {"a", "/b", "/b"}, {"a", "../b", "a/../b"},
	} {
		if got := Join(c[0], c[1]); got != c[2] {
			t.Errorf("%q and %q: %q, want %q", c[0], c[1], got, c[2])
		}
	}
}

// A leading ~ is read the way Python's os.path.expanduser reads it, for every
// setting: the identity folder, a key file, a grant and a file of bindings.
func TestALeadingTildeIsReadAsInPython(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Python finds another user's home folder by a guess on Windows")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	for given, want := range map[string]string{
		"~":                         home,
		"~/":                        home,
		"~/key.json":                home + "/key.json",
		"~//key.json":               home + "/key.json",
		"~/a/../key.json":           home + "/a/../key.json",
		"key/~/x":                   "key/~/x",
		"./~/x":                     "./~/x",
		"~no-such-user-here/x.json": "~no-such-user-here/x.json",
	} {
		if got, err := ExpandHome(given); err != nil || got != want {
			t.Errorf("%s: %s, want %s (%v)", given, got, want, err)
		}
	}
	me, err := user.Current()
	if err != nil || me.HomeDir == "" {
		t.Skip("this system does not list its users")
	}
	for given, want := range map[string]string{
		"~" + me.Username:                 me.HomeDir,
		"~" + me.Username + "/grant.json": filepath.Join(me.HomeDir, "grant.json"),
		"~" + me.Username + "//key.json":  filepath.Join(me.HomeDir, "key.json"),
	} {
		if got, err := ExpandHome(given); err != nil || got != want {
			t.Errorf("%s: %s, want %s (%v)", given, got, want, err)
		}
	}
}
