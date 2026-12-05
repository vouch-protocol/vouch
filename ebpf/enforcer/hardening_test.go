//go:build vouch_ebpf_integration

// Kernel tests for the ways an agent might step around its rules: swapping
// names, moving folders, unusual sockets, listening, metadata, signals, and
// flooding the decision queues. Each test shows the agent's attempt refused
// and, where it matters, the file or process it aimed at unchanged.
package enforcer

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Swapping two names (RENAME_EXCHANGE) moves each file out of its place, so
// it needs read and write on both. Without that, a file in a write-only
// folder could be swapped into a readable one.
func TestRenameExchangeNeedsReadAndWriteOnBothNames(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	ws, drop := workspace(t)
	secret := filepath.Join(drop, "secret")
	mine := filepath.Join(ws, "mine")
	a, b := filepath.Join(ws, "a"), filepath.Join(ws, "b")
	for p, content := range map[string]string{secret: "TOPSECRET", mine: "decoy", a: "a", b: "b"} {
		if err := os.WriteFile(p, []byte(content), 0o666); err != nil {
			t.Fatal(err)
		}
	}
	g := addGroup(t, e, nil, `[
		{"kind": "file", "path": `+q(ws)+`, "ops": ["read", "write"]},
		{"kind": "file", "path": `+q(drop)+`, "ops": ["write"]}
	]`)
	steps := []step{
		{Op: "read", Path: secret},
		{Op: "exchange", Path: mine, To: secret},
		{Op: "exchange", Path: secret, To: mine},
		{Op: "readexpect", Path: mine, To: "decoy"},
		{Op: "exchange", Path: a, To: b},
		{Op: "readexpect", Path: a, To: "b"},
		{Op: "whiteout", Path: b, To: filepath.Join(ws, "c")},
	}
	got := runAgent(t, e, g, steps)
	expect(t, steps, got, []unix.Errno{unix.EPERM, unix.EPERM, unix.EPERM, 0, 0, 0, unix.EPERM})
	if data, _ := os.ReadFile(secret); string(data) != "TOPSECRET" {
		t.Fatalf("the write-only file moved: %q", data)
	}
}

// A single-use path keeps its limit: it cannot be moved, and neither can
// any folder above it, so it never gets a name without the limit.
func TestSingleUsePathAndFoldersAboveItStayPut(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	ws, _ := workspace(t)
	sub := filepath.Join(ws, "sub")
	empty := filepath.Join(ws, "empty")
	for _, d := range []string{sub, empty} {
		if err := os.Mkdir(d, 0o777); err != nil {
			t.Fatal(err)
		}
	}
	once := filepath.Join(sub, "deploy.sh")
	if err := os.WriteFile(once, []byte("orig"), 0o666); err != nil {
		t.Fatal(err)
	}
	g := addGroup(t, e, nil, `[
		{"kind": "file", "path": `+q(ws)+`, "ops": ["read", "write"]},
		{"kind": "file", "path": `+q(once)+`, "ops": ["write"], "singleUse": true},
		{"kind": "file", "path": `+q(filepath.Join(empty, "once"))+`, "ops": ["write"], "singleUse": true}
	]`)
	sub2 := filepath.Join(ws, "sub2")
	prep := filepath.Join(ws, "prep")
	steps := []step{
		{Op: "write", Path: once},
		{Op: "write", Path: once},
		{Op: "rename", Path: sub, To: sub2},
		{Op: "write", Path: filepath.Join(sub2, "deploy.sh")},
		{Op: "rename", Path: once, To: filepath.Join(ws, "moved")},
		{Op: "rmdir", Path: empty},
		{Op: "rename", Path: empty, To: filepath.Join(ws, "empty2")},
		{Op: "mkdir", Path: prep},
		{Op: "write", Path: filepath.Join(prep, "once")},
		{Op: "exchange", Path: prep, To: empty},
		{Op: "rename", Path: ws, To: ws + "2"},
	}
	got := runAgent(t, e, g, steps)
	expect(t, steps, got, []unix.Errno{0, unix.EPERM, unix.EPERM, unix.ENOENT, unix.EPERM,
		unix.EPERM, unix.EPERM, 0, 0, unix.EPERM, unix.EPERM})
	if data, _ := os.ReadFile(once); string(data) != "agent was here\n" {
		t.Fatalf("deploy.sh holds %q after one allowed write", data)
	}
	if _, err := os.Stat(empty); err != nil {
		t.Fatalf("the guarded folder is gone: %v", err)
	}
}

// openProtocol reports whether this kernel can make a socket of a kind at
// all, outside any agent tree.
func openProtocol(family, kind, proto int) bool {
	fd, err := unix.Socket(family, kind|unix.SOCK_CLOEXEC, proto)
	if err != nil {
		return false
	}
	unix.Close(fd)
	return true
}

// Only TCP, UDP, routing netlink and Unix sockets may be made. Ping sockets,
// SCTP, raw and packet sockets, CAN and the rest are refused, so no data
// leaves through a protocol the connection rules do not judge. Ping sockets
// and SCTP are refused on every kernel, BPF LSM or not.
func TestOnlyJudgedSocketKinds(t *testing.T) {
	e := newEnforcer(t)
	_, allowed := listen(t)
	_, other := listen(t)
	if err := os.WriteFile("/proc/sys/net/ipv4/ping_group_range", []byte("0 2147483647"), 0); err != nil {
		t.Logf("ping_group_range: %v", err)
	}
	_ = os.WriteFile("/proc/sys/net/mptcp/enabled", []byte("1"), 0)
	g := addGroup(t, e, nil, fmt.Sprintf(`[{"kind": "connect", "host": "127.0.0.1", "port": %d}]`, allowed))

	type kase struct {
		s      step
		want   unix.Errno
		files  bool // refused only where BPF LSM runs
		exists bool
	}
	other4 := fmt.Sprintf("127.0.0.1:%d", other)
	cases := []kase{
		{step{Op: "connect", Addr: fmt.Sprintf("127.0.0.1:%d", allowed)}, 0, false, true},
		{step{Op: "connect", Addr: other4}, unix.EPERM, false, true},
		{step{Op: "fastopen", Addr: other4}, unix.EPERM, false, true},
		{step{Op: "mptcp", Addr: other4}, unix.EPERM, false, openProtocol(unix.AF_INET, unix.SOCK_STREAM, unix.IPPROTO_MPTCP)},
		{step{Op: "mptcp", Addr: fmt.Sprintf("127.0.0.1:%d", allowed)}, 0, false, openProtocol(unix.AF_INET, unix.SOCK_STREAM, unix.IPPROTO_MPTCP)},
		{step{Op: "ping", Addr: "127.0.0.9:0"}, unix.EPERM, false, openProtocol(unix.AF_INET, unix.SOCK_DGRAM, unix.IPPROTO_ICMP)},
		{step{Op: "socket", Path: fmt.Sprint(unix.AF_INET6, unix.SOCK_DGRAM, unix.IPPROTO_ICMPV6)}, unix.EPERM, false, openProtocol(unix.AF_INET6, unix.SOCK_DGRAM, unix.IPPROTO_ICMPV6)},
		{step{Op: "socket", Path: fmt.Sprint(unix.AF_INET, unix.SOCK_DGRAM, unix.IPPROTO_UDPLITE)}, unix.EPERM, false, openProtocol(unix.AF_INET, unix.SOCK_DGRAM, unix.IPPROTO_UDPLITE)},
		{step{Op: "sctpconnect", Addr: other4}, unix.EPERM, false, openProtocol(unix.AF_INET, unix.SOCK_STREAM, unix.IPPROTO_SCTP)},
		{step{Op: "sctp", Addr: other4}, unix.EPERM, false, openProtocol(unix.AF_INET, unix.SOCK_SEQPACKET, unix.IPPROTO_SCTP)},
		{step{Op: "can"}, unix.EPERM, true, openProtocol(unix.AF_CAN, unix.SOCK_RAW, unix.CAN_RAW)},
		{step{Op: "socket", Path: fmt.Sprint(unix.AF_NETLINK, unix.SOCK_RAW, unix.NETLINK_ROUTE)}, 0, false, true},
		{step{Op: "socket", Path: fmt.Sprint(unix.AF_NETLINK, unix.SOCK_RAW, unix.NETLINK_KOBJECT_UEVENT)}, unix.EPERM, true, true},
		{step{Op: "socket", Path: fmt.Sprint(unix.AF_VSOCK, unix.SOCK_STREAM, 0)}, unix.EPERM, true, openProtocol(unix.AF_VSOCK, unix.SOCK_STREAM, 0)},
	}
	if !openProtocol(unix.AF_INET, unix.SOCK_STREAM, unix.IPPROTO_SCTP) && required("protocols") {
		t.Fatal("SCTP is required but this kernel cannot make SCTP sockets (pass -modules to vmtest)")
	}
	var steps []step
	var want []unix.Errno
	for _, c := range cases {
		if !c.exists || (c.files && !e.Support().Files) {
			t.Logf("skipping %+v on this kernel", c.s)
			continue
		}
		steps = append(steps, c.s)
		want = append(want, c.want)
	}
	got := runAgentAs(t, e, g, steps, nobody)
	expect(t, steps, got, want)
}

// An agent running as administrator still cannot make packet or raw
// sockets where BPF LSM runs. (vouch run refuses such agents by default.)
func TestRootAgentCannotMakePacketOrRawSockets(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	_, allowed := listen(t)
	_, other := listen(t)
	g := addGroup(t, e, nil, fmt.Sprintf(`[{"kind": "connect", "host": "127.0.0.1", "port": %d}]`, allowed))
	steps := []step{
		{Op: "mapped6", Addr: fmt.Sprintf("127.0.0.1:%d", other)},
		{Op: "mapped6", Addr: fmt.Sprintf("127.0.0.1:%d", allowed)},
		{Op: "packet"},
		{Op: "socket", Path: fmt.Sprint(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_UDP)},
	}
	got := runAgent(t, e, g, steps)
	expect(t, steps, got, []unix.Errno{unix.EPERM, 0, unix.EPERM, unix.EPERM})
}

// An agent does not accept connections: listen() is refused, so nothing it
// holds can be served to a caller from outside.
func TestAgentCannotListen(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	_, allowed := listen(t)
	g := addGroup(t, e, nil, fmt.Sprintf(`[{"kind": "connect", "host": "127.0.0.1", "port": %d}]`, allowed))
	addr := "127.0.0.1:39123"
	received := make(chan string, 1)
	go func() {
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			c, err := net.Dial("tcp4", addr)
			if err != nil {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			b, _ := io.ReadAll(c)
			c.Close()
			received <- string(b)
			return
		}
		received <- ""
	}()
	steps := []step{{Op: "serve", Addr: addr}, {Op: "unixlisten", Path: "@vouch-listen-test"}}
	got := runAgentAs(t, e, g, steps, nobody)
	expect(t, steps, got, []unix.Errno{unix.EPERM, unix.EPERM})
	if data := <-received; data != "" {
		t.Fatalf("a caller from outside received %q", data)
	}
}

// Changing a file's times needs write on its path. Extended attributes and
// ACLs are not changed by agents at all.
func TestMetadataChangesNeedWrite(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	ws, rw := workspace(t)
	f := filepath.Join(ws, "f")
	w := filepath.Join(rw, "w")
	for _, p := range []string{f, w} {
		if err := os.WriteFile(p, []byte("x"), 0o666); err != nil {
			t.Fatal(err)
		}
		if err := unix.Setxattr(p, "user.vouch", []byte("v"), 0); err != nil {
			t.Fatalf("this file system has no user attributes: %v", err)
		}
	}
	var before unix.Stat_t
	if err := unix.Stat(f, &before); err != nil {
		t.Fatal(err)
	}
	g := addGroup(t, e, nil, `[
		{"kind": "file", "path": `+q(ws)+`, "ops": ["read"]},
		{"kind": "file", "path": `+q(rw)+`, "ops": ["read", "write"]}
	]`)
	steps := []step{
		{Op: "write", Path: f},
		{Op: "setxattr", Path: f},
		{Op: "removexattr", Path: f},
		{Op: "setacl", Path: f},
		{Op: "utimes", Path: f},
		{Op: "futimes", Path: f},
		{Op: "utimes", Path: w},
		{Op: "futimes", Path: w},
		{Op: "setxattr", Path: w},
	}
	got := runAgent(t, e, g, steps)
	expect(t, steps, got, []unix.Errno{unix.EPERM, unix.EPERM, unix.EPERM, unix.EPERM, unix.EPERM,
		unix.EPERM, 0, 0, unix.EPERM})
	var after unix.Stat_t
	if err := unix.Stat(f, &after); err != nil {
		t.Fatal(err)
	}
	if after.Mtim != before.Mtim {
		t.Fatalf("the read-only file's time changed from %v to %v", before.Mtim, after.Mtim)
	}
	val := make([]byte, 8)
	if n, err := unix.Getxattr(f, "user.vouch", val); err != nil || string(val[:n]) != "v" {
		t.Fatalf("the read-only file's attribute changed: %q, %v", val[:n], err)
	}
}

// An agent may signal processes in its own tree, and no others.
func TestSignalsStayInsideTheTree(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	outside := exec.Command(os.Args[0])
	outside.Env = append(os.Environ(), "VOUCH_EBPF_IDLE=1")
	if err := outside.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- outside.Wait() }()
	t.Cleanup(func() { _ = outside.Process.Kill(); <-exited })
	ws, _ := workspace(t)
	g := addGroup(t, e, nil, `[{"kind": "file", "path": `+q(ws)+`, "ops": ["read"]}]`)
	pid := outside.Process.Pid
	steps := []step{
		{Op: "kill", Pid: pid, Sig: int(unix.SIGTERM)},
		{Op: "kill", Pid: pid, Sig: int(unix.SIGKILL)},
		{Op: "kill", Pid: pid, Sig: 0},
		{Op: "killself", Sig: int(unix.SIGCONT)},
	}
	got := runAgent(t, e, g, steps)
	expect(t, steps, got, []unix.Errno{unix.EPERM, unix.EPERM, 0, 0})
	select {
	case err := <-exited:
		exited <- err
		t.Fatalf("the process outside the tree was stopped: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
}

// Refusals have a queue of their own. An agent that fills the queue of
// allows cannot hide a refusal, and anything not reported is counted.
func TestRefusalsReportedWhenAllowsOverflow(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	ws, outside := workspace(t)
	f := filepath.Join(ws, "f")
	secret := filepath.Join(outside, "secret")
	for _, p := range []string{f, secret} {
		if err := os.WriteFile(p, []byte("x"), 0o666); err != nil {
			t.Fatal(err)
		}
	}
	g := addGroup(t, e, nil, `[{"kind": "file", "path": `+q(ws)+`, "ops": ["read"]}]`)
	// The queue holds 1 MiB, about 3,100 decisions. Nobody reads it while
	// the agent runs.
	steps := []step{{Op: "readmany", Path: f, Count: 5000}, {Op: "read", Path: secret}}
	got := runAgent(t, e, g, steps)
	expect(t, steps, got, []unix.Errno{0, unix.EPERM})
	stats := e.Stats()
	if stats.UnreportedAllows == 0 {
		t.Fatalf("the allow queue did not overflow: %+v", stats)
	}
	if stats.UnreportedDenials != 0 {
		t.Fatalf("a refusal went unreported: %+v", stats)
	}
	found := make(chan bool, 1)
	go func() {
		for {
			ev, err := e.ReadDenial()
			if err != nil {
				found <- false
				return
			}
			if ev.Decision == "deny" && ev.Object == secret {
				found <- true
				return
			}
		}
	}()
	select {
	case ok := <-found:
		if !ok {
			t.Fatal("the refusal was not reported")
		}
	case <-time.After(5 * time.Second):
		e.StopEvents()
		t.Fatal("the refusal was not reported")
	}
}

// The utimes path is kept per thread only while the kernel works on it, so
// a later change of times by the kernel on the agent's behalf (an overlay
// copy-up, for example) is not judged against a stale path.
func TestUtimesStateClears(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	ws, _ := workspace(t)
	f := filepath.Join(ws, "f")
	if err := os.WriteFile(f, []byte("x"), 0o666); err != nil {
		t.Fatal(err)
	}
	g := addGroup(t, e, nil, `[{"kind": "file", "path": `+q(ws)+`, "ops": ["read", "write"]}]`)
	steps := []step{{Op: "utimes", Path: f}, {Op: "utimes", Path: filepath.Join(ws, "missing")}, {Op: "write", Path: f}, {Op: "utimes", Path: f}}
	got := runAgent(t, e, g, steps)
	expect(t, steps, got, []unix.Errno{0, unix.ENOENT, 0, 0})
}
