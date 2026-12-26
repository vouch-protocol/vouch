package policy_test

import (
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/policy"
)

// A policy path is read as the system reads it: a link is followed before the
// ".." after it. The world's folder is real/shared, work/current is a link to
// real/release, and work/shared is what "current/../shared" looks like as text.
func throughALink(t *testing.T) (w *revokedWorld, work string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("Windows takes a .. out of a path before it follows a link")
	}
	w = newRevokedWorld(t)
	root := w.folder
	w.folder = filepath.Join(root, "real", "shared")
	work = filepath.Join(root, "work")
	for _, folder := range []string{w.folder, filepath.Join(root, "real", "release"), filepath.Join(work, "shared")} {
		if err := os.MkdirAll(folder, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(root, "real", "release"), filepath.Join(work, "current")); err != nil {
		t.Fatal(err)
	}
	w.policyFile = filepath.Join(w.folder, "vouch-policy.json")
	w.writePolicy(nil)
	t.Chdir(work)
	return w, work
}

const linkedPolicy = "current/../shared/vouch-policy.json"

func (w *revokedWorld) askWith(file string) string {
	w.t.Helper()
	p, err := policy.Load(file)
	if err != nil {
		w.t.Fatal(err)
	}
	g, err := guardOf(p)
	return w.ask(must(w.t, g, err), w.call(w.grant))
}

func TestTheRevokedListIsNextToThePolicyThatWasLoaded(t *testing.T) {
	w, work := throughALink(t)
	if got := w.askWith(linkedPolicy); got != "allowed" {
		t.Fatalf("nobody is revoked: %q", got)
	}
	w.revoke(map[string]any{"did": w.agent.DID()})
	for _, file := range []string{linkedPolicy, work + "/" + linkedPolicy} {
		if got := w.askWith(file); got != saidAgent {
			t.Errorf("%s: %s", file, got)
		}
	}
	t.Setenv("VOUCH_POLICY", linkedPolicy)
	if got := w.askWith(""); got != saidAgent {
		t.Errorf("VOUCH_POLICY: %s", got)
	}
	p, _ := policy.Load(linkedPolicy)
	if got := p.RevokedList().Path(); got != w.list() {
		t.Errorf("the list is %s, not %s", got, w.list())
	}
	// A policy that was parsed from this file, not loaded.
	raw, _ := os.ReadFile(w.policyFile)
	parsed, err := policy.Parse(raw, linkedPolicy, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	if got := parsed.RevokedList().Path(); got != w.list() {
		t.Errorf("the list is %s, not %s", got, w.list())
	}
}

func TestTheRevokedListOfAServerStartedInAFolderThatIsALink(t *testing.T) {
	w, work := throughALink(t)
	w.revoke(map[string]any{"did": w.agent.DID()})
	t.Chdir(filepath.Join(work, "current"))
	if got := w.askWith("../shared/vouch-policy.json"); got != saidAgent {
		t.Error(got)
	}
}

func TestAListThePolicyNamesAndThatIsNotThereRefuses(t *testing.T) {
	w, work := throughALink(t)
	w.writePolicy(map[string]any{"revokedList": "vouch-revoked.json"})
	w.put(filepath.Join(work, "shared", "vouch-revoked.json"), []byte(`{"version":1,"revoked":[]}`))
	p, err := policy.Load(linkedPolicy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := guardOf(p); err == nil || !strings.Contains(err.Error(), "the revoked list is not there") {
		t.Fatalf("the server started: %v", err)
	}
}

// The policy lies in work. The list its name means is in real, or nowhere.
func TestTheNameOfTheListIsReadTheSameWay(t *testing.T) {
	w, work := throughALink(t)
	w.policyFile = filepath.Join(work, "vouch-policy.json")
	w.put(filepath.Join(work, "shared", "vouch-revoked.json"), []byte(`{"version":1,"revoked":[]}`))
	w.revoke(map[string]any{"did": w.agent.DID()})
	for _, named := range []string{"current/../shared/vouch-revoked.json", work + "/current/../shared/vouch-revoked.json"} {
		w.writePolicy(map[string]any{"revokedList": named})
		if got := w.askWith("vouch-policy.json"); got != saidAgent {
			t.Errorf("%s: %s", named, got)
		}
	}
	for _, named := range []string{"missing/../shared/vouch-revoked.json", work + "/missing/../shared/vouch-revoked.json"} {
		w.writePolicy(map[string]any{"revokedList": named})
		p, err := policy.Load("vouch-policy.json")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := guardOf(p); err == nil || !strings.Contains(err.Error(), "the revoked list is not there") {
			t.Errorf("%s: the server started: %v", named, err)
		}
	}
	// What people see is as short as the path can be.
	w.writePolicy(map[string]any{"revokedList": "current/../../work/./shared/none.json"})
	p, _ := policy.Load("vouch-policy.json")
	if got, want := p.RevokedList().Path(), filepath.Join(work, "shared", "none.json"); got != want {
		t.Errorf("the list is shown as %s, not %s", got, want)
	}
}

// The policy is a link whose file is gone for a moment. Its folder still counts.
func TestTheListOfAPolicyWhoseFileIsGoneForAMoment(t *testing.T) {
	w, work := throughALink(t)
	link := filepath.Join(work, "vouch-policy.json")
	if err := os.Symlink(w.policyFile, link); err != nil {
		t.Fatal(err)
	}
	p, err := policy.Load(link)
	if err != nil {
		t.Fatal(err)
	}
	g, err := guardOf(p)
	g = must(t, g, err)
	if err := os.Remove(w.policyFile); err != nil {
		t.Fatal(err)
	}
	w.revoke(map[string]any{"did": w.agent.DID()})
	if got := w.ask(g, w.call(w.grant)); got != saidAgent {
		t.Error(got)
	}
}

// One policy, loaded by two ways of writing its path. The link then leads to a
// release that has no list: the list is gone, it never was none.
func TestAListThatIsGoneIsMissedHoweverThePolicyPathIsWritten(t *testing.T) {
	w, work := throughALink(t)
	root := filepath.Dir(work)
	w.folder = filepath.Join(root, "real", "release")
	w.policyFile = filepath.Join(w.folder, "vouch-policy.json")
	w.writePolicy(nil)
	w.revoke(map[string]any{"did": w.agent.DID()})
	if got := w.askWith("current/vouch-policy.json"); got != saidAgent {
		t.Fatal(got)
	}
	later := filepath.Join(root, "later")
	if err := os.Mkdir(later, 0o700); err != nil {
		t.Fatal(err)
	}
	w.put(filepath.Join(later, "vouch-policy.json"), w.document(nil))
	link := filepath.Join(work, "current")
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(later, link); err != nil {
		t.Fatal(err)
	}
	for _, written := range []string{"current/vouch-policy.json", "shared/../current/vouch-policy.json"} {
		p, err := policy.Load(written)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := guardOf(p); err == nil || !strings.Contains(err.Error(), "the revoked list is not there") {
			t.Errorf("%s: the server started: %v", written, err)
		}
	}
}

func TestTheIdentityFolderIsReadTheSameWay(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip()
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	for value, want := range map[string]string{
		"":                 home + "/.vouch",
		"~":                home,
		"~/current/../id":  home + "/current/../id",
		"/w/current/../id": "/w/current/../id",
		" ../id ":          "../id",
		// A user that is not known: the value as it is, as in Python.
		"~no-such-user-here/id": "~no-such-user-here/id",
	} {
		env := func(name string) string { return map[string]string{"VOUCH_DIR": value}[name] }
		if got, err := policy.VouchDir(env); err != nil || got != want {
			t.Errorf("VOUCH_DIR=%s: %s, want %s (%v)", value, got, want, err)
		}
		if got := policy.CLIPolicyPath(env); got != want+"/policy.json" {
			t.Errorf("VOUCH_DIR=%s: %s", value, got)
		}
	}
	// ~name/ is that user's home folder, from the user list, as in Python.
	me, err := user.Current()
	if err != nil || me.HomeDir == "" {
		t.Skip("this system does not list its users")
	}
	env := func(string) string { return "~" + me.Username + "/vouch" }
	if got, err := policy.VouchDir(env); err != nil || got != me.HomeDir+"/vouch" {
		t.Errorf("~%s/vouch: %s (%v)", me.Username, got, err)
	}
}

// A policy built in code names a list by a relative path. The server runs in a
// folder it reached through a link. When the link is later pointed elsewhere,
// the list is still the one in the folder the server runs in.
func TestTheListOfAPolicyBuiltInCodeStaysInTheFolderItRunsIn(t *testing.T) {
	_, work := throughALink(t)
	root := filepath.Dir(work)
	release := filepath.Join(root, "real", "release")
	link := filepath.Join(work, "current")
	t.Chdir(link)
	t.Setenv("PWD", link)
	p := &policy.Policy{Source: "<code>", RevokedListFile: "vouch-revoked.json"}
	l := p.RevokedList()
	want := filepath.Join(release, "vouch-revoked.json")
	if got := l.Path(); got != want {
		t.Fatalf("the list is %s, not %s", got, want)
	}
	later := filepath.Join(root, "later")
	if err := os.Mkdir(later, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(later, link); err != nil {
		t.Fatal(err)
	}
	if got := l.Path(); got != want {
		t.Errorf("after the link moved, the list is %s, not %s", got, want)
	}
}

// The policy is loaded as current/../shared/... and its list revokes the
// agent. The link then leads to a release whose shared folder has no list, or
// that has no shared folder. The guard built before, the list held from before
// and one made anew all refuse: the list is gone, it never was none.
func TestAListThatIsGoneIsMissedAfterALinkBeforeTheDotsMoves(t *testing.T) {
	for _, laterHasShared := range []bool{true, false} {
		w, work := throughALink(t)
		w.revoke(map[string]any{"did": w.agent.DID()})
		p, err := policy.Load(linkedPolicy)
		if err != nil {
			t.Fatal(err)
		}
		g, err := guardOf(p)
		g = must(t, g, err)
		held := p.RevokedList()
		if _, listed, err := held.Read(); err != nil || !listed {
			t.Fatalf("the list was not read: %v %v", listed, err)
		}
		if got := w.ask(g, w.call(w.grant)); got != saidAgent {
			t.Fatal(got)
		}
		later := filepath.Join(filepath.Dir(work), "later")
		if err := os.MkdirAll(filepath.Join(later, "release"), 0o700); err != nil {
			t.Fatal(err)
		}
		if laterHasShared {
			if err := os.Mkdir(filepath.Join(later, "shared"), 0o700); err != nil {
				t.Fatal(err)
			}
			w.put(filepath.Join(later, "shared", "vouch-policy.json"), w.document(nil))
		}
		link := filepath.Join(work, "current")
		if err := os.Remove(link); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(later, "release"), link); err != nil {
			t.Fatal(err)
		}
		for name, list := range map[string]*policy.RevokedList{"held": held, "new": p.RevokedList()} {
			if _, _, err := list.Read(); err == nil || !strings.Contains(err.Error(), "the revoked list is not there") {
				t.Errorf("shared %v, %s list: %v", laterHasShared, name, err)
			}
		}
		if got := w.ask(g, w.call(w.grant)); got == "allowed" {
			t.Errorf("shared %v: the revoked agent is let in", laterHasShared)
		}
	}
}

// Two different policies, one written with a ".." after a link. The one that
// never had a list is not taken for the one that had.
func TestAPolicyIsNotTakenForAnotherOneThatHadAList(t *testing.T) {
	w, work := throughALink(t)
	w.revoke(map[string]any{"did": w.agent.DID()})
	if got := w.askWith(linkedPolicy); got != saidAgent {
		t.Fatal(got)
	}
	w.put(filepath.Join(work, "shared", "vouch-policy.json"), w.document(nil))
	p, err := policy.Load("shared/vouch-policy.json")
	if err != nil {
		t.Fatal(err)
	}
	text, listed, err := p.RevokedList().Read()
	if err != nil || listed || text != "" {
		t.Errorf("a policy that never had a list: %q %v %v", text, listed, err)
	}
}
