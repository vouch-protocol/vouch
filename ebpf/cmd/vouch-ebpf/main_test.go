package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/vouch-protocol/vouch/ebpf/rules"
)

func grant(scope string) json.RawMessage {
	return json.RawMessage(`{"credentialSubject": {"intent": {"kernelScope": ` + scope + `}}}`)
}

func digest(t *testing.T, g json.RawMessage) string {
	t.Helper()
	set, err := rules.CompileGrant(g)
	if err != nil {
		t.Fatal(err)
	}
	return set.Digest()
}

func TestCheckRequest(t *testing.T) {
	root := grant(`[{"kind": "file", "path": "/srv", "ops": ["read", "write"]}]`)
	child := grant(`[{"kind": "file", "path": "/srv/a", "ops": ["read"]}]`)
	wider := grant(`[{"kind": "file", "path": "/", "ops": ["read"]}]`)

	if _, err := checkRequest(request{Grants: []json.RawMessage{root, child}, Digests: []string{digest(t, root), digest(t, child)}}); err != nil {
		t.Fatalf("a good chain was refused: %v", err)
	}
	cases := map[string]request{
		"no grants":       {},
		"missing digest":  {Grants: []json.RawMessage{root}},
		"tampered digest": {Grants: []json.RawMessage{root}, Digests: []string{digest(t, child)}},
		"wider child":     {Grants: []json.RawMessage{root, wider}, Digests: []string{digest(t, root), digest(t, wider)}},
		"no kernelScope":  {Grants: []json.RawMessage{json.RawMessage(`{"credentialSubject": {"intent": {}}}`)}, Digests: []string{"u"}},
	}
	for name, req := range cases {
		if _, err := checkRequest(req); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestServeRefusesBeforeLoading(t *testing.T) {
	root := grant(`[{"kind": "file", "path": "/srv", "ops": ["read"]}]`)
	req, _ := json.Marshal(map[string]any{"grants": []json.RawMessage{root}, "digests": []string{"uWRONG"}})
	var out bytes.Buffer
	code := serve(nil, bytes.NewReader(append(req, '\n')), &out)
	if code == 0 || !strings.Contains(out.String(), `"status":"refused"`) {
		t.Fatalf("serve = %d, %s", code, out.String())
	}
	out.Reset()
	if code := serve(nil, strings.NewReader("not json\n"), &out); code == 0 || !strings.Contains(out.String(), "refused") {
		t.Fatalf("serve on bad input = %d, %s", code, out.String())
	}
}

func TestParentOf(t *testing.T) {
	if _, err := parentOf(-5); err == nil {
		t.Fatal("parentOf accepted a bad process id")
	}
	if got, err := parentOf(os.Getpid()); err != nil || got != os.Getppid() {
		t.Fatalf("parentOf(self) = %d, %v", got, err)
	}
}

// The helper moves only a direct child of the launcher that runs as the
// launcher's user, and only for a launcher that started it.
func TestLauncherAndChildChecks(t *testing.T) {
	me := os.Getpid()
	owner, err := checkLauncher(me)
	if err != nil {
		t.Fatalf("this process as launcher: %v", err)
	}
	if owner != os.Getuid() {
		t.Fatalf("owner %d, want %d", owner, os.Getuid())
	}
	if os.Getppid() > 1 {
		if _, err := checkLauncher(os.Getppid()); err != nil {
			t.Fatalf("the parent as launcher: %v", err)
		}
	}
	for _, bad := range []int{0, 1, -3} {
		if _, err := checkLauncher(bad); err == nil {
			t.Errorf("launcher %d accepted", bad)
		}
	}

	child := testProc("sleep")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = child.Process.Kill(); _ = child.Wait() })
	// A child of this process is not one of its ancestors.
	if _, err := checkLauncher(child.Process.Pid); err == nil {
		t.Error("a process that did not start the helper was accepted as its launcher")
	}
	if err := checkChild(child.Process.Pid, me); err != nil {
		t.Errorf("a direct child was refused: %v", err)
	}
	if err := checkOwner(child.Process.Pid, os.Getuid()); err != nil {
		t.Errorf("the child's owner: %v", err)
	}
	if err := checkOwner(child.Process.Pid, os.Getuid()+1); err == nil {
		t.Error("a process of another user was accepted")
	}
	// The launcher's own parent, the helper itself, and process 1 are not
	// children of the launcher.
	for _, pid := range []int{os.Getppid(), me, 1} {
		if err := checkChild(pid, me); err == nil {
			t.Errorf("process %d accepted as the launcher's child", pid)
		}
	}
	// A grandchild is refused too.
	sh := testProc("spawn")
	out, _ := sh.StdoutPipe()
	if err := sh.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sh.Process.Kill(); _ = sh.Wait() })
	var grandchild int
	if _, err := fmt.Fscan(out, &grandchild); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Kill(grandchild, unix.SIGKILL) })
	if err := checkChild(grandchild, me); err == nil {
		t.Error("a grandchild of the launcher was accepted")
	}
}

func TestCompileRefusedThroughSudo(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs administrator rights")
	}
	t.Setenv("SUDO_UID", "1000")
	if code := compile([]string{"/etc/shadow"}); code == 0 {
		t.Fatal("compile ran through sudo")
	}
}

// A chain with breaker labels needs the launcher's starting labels, and
// every writable entry in every grant must state its labels.
func TestCheckRequestBreaker(t *testing.T) {
	labeled := grant(`[{"kind": "file", "path": "/srv/secret", "ops": ["read"], "labels": ["private_data"]},
		{"kind": "file", "path": "/srv/work", "ops": ["read", "write"], "labels": []}]`)
	start := []string{}
	ok := request{Grants: []json.RawMessage{labeled}, Digests: []string{digest(t, labeled)}, BreakerStart: &start}
	if _, err := checkRequest(ok); err != nil {
		t.Fatalf("a good breaker request was refused: %v", err)
	}
	noStart := ok
	noStart.BreakerStart = nil
	if _, err := checkRequest(noStart); err == nil || !strings.Contains(err.Error(), "breakerStart") {
		t.Errorf("no breakerStart: %v", err)
	}
	// The root has no labels of its own, and leaves a writable place
	// unlabeled; its child turns the breaker on.
	root := grant(`[{"kind": "file", "path": "/srv", "ops": ["read", "write"]}]`)
	child := grant(`[{"kind": "file", "path": "/srv/secret", "ops": ["read"], "labels": ["private_data"]}]`)
	chain := request{Grants: []json.RawMessage{root, child}, Digests: []string{digest(t, root), digest(t, child)}, BreakerStart: &start}
	if _, err := checkRequest(chain); err == nil || !strings.Contains(err.Error(), "grant 1") {
		t.Errorf("an unlabeled writable place in the chain: %v", err)
	}
	// Without labels anywhere, nothing changes.
	plain := request{Grants: []json.RawMessage{root}, Digests: []string{digest(t, root)}}
	if _, err := checkRequest(plain); err != nil {
		t.Errorf("a chain without labels: %v", err)
	}
}
