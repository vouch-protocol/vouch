//go:build vouch_ebpf_integration

// Kernel tests for the enforcer. They load programs into the running kernel,
// so they need administrator rights. Run them in the throwaway virtual
// machine (go run ./vmtest -kernel ...) or on a disposable CI runner with
// sudo. They are built only with the vouch_ebpf_integration tag, and with
// CGO_ENABLED=0 (see internal/statictest).
//
// The adversary is the agent: a process placed in the agent's cgroup that
// tries to reach files and addresses its grant never gave it.
//
// VOUCH_EBPF_REQUIRE=files,network turns a skip for a missing kernel
// feature into a failure, so CI cannot pass by skipping.
package enforcer

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/vouch-protocol/vouch/ebpf/internal/statictest"
	"github.com/vouch-protocol/vouch/ebpf/rules"
)

func TestMain(m *testing.M) {
	if os.Getenv("VOUCH_EBPF_AGENT") == "1" {
		os.Exit(agentMain())
	}
	if os.Getenv("VOUCH_EBPF_IDLE") == "1" {
		// A process outside the agent's tree, for the agent to aim at.
		time.Sleep(time.Minute)
		os.Exit(0)
	}
	if tty := os.Getenv("VOUCH_EBPF_TTYHOLDER"); tty != "" {
		os.Exit(ttyHolder(tty, os.Getenv("VOUCH_EBPF_MARK")))
	}
	statictest.Require()
	os.Exit(m.Run())
}

// ttyHolder is a process outside the agent's tree whose controlling
// terminal is tty, standing in for the user's shell. It writes "signalled"
// to mark if any signal that could come through the terminal reaches it.
func ttyHolder(tty, mark string) int {
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGUSR1, syscall.SIGIO, syscall.SIGURG)
	if _, err := unix.Setsid(); err != nil {
		return 5
	}
	fd, err := unix.Open(tty, unix.O_RDWR, 0)
	if err != nil {
		return 6
	}
	defer unix.Close(fd)
	_ = os.WriteFile(mark+".ready", []byte("1"), 0o666)
	select {
	case sig := <-c:
		_ = os.WriteFile(mark, []byte("signalled "+sig.String()), 0o666)
	case <-time.After(30 * time.Second):
	}
	return 0
}

// ---------------------------------------------------------------------------
// The agent: waits until it has been placed, then tries each step.
// ---------------------------------------------------------------------------

type step struct {
	Op    string `json:"op"`
	Path  string `json:"path,omitempty"`
	To    string `json:"to,omitempty"`
	Addr  string `json:"addr,omitempty"`
	Pid   int    `json:"pid,omitempty"`
	Sig   int    `json:"sig,omitempty"`
	Count int    `json:"count,omitempty"`
}

type result struct {
	Errno int `json:"errno"`
}

func agentMain() int {
	var steps []step
	if err := json.Unmarshal([]byte(os.Getenv("VOUCH_EBPF_STEPS")), &steps); err != nil {
		return 3
	}
	var go1 [1]byte
	if _, err := os.Stdin.Read(go1[:]); err != nil {
		return 4
	}
	results := make([]result, len(steps))
	for i, s := range steps {
		results[i] = result{Errno: errnoOf(doStep(s))}
	}
	data, _ := json.Marshal(results)
	_, _ = os.Stdout.Write(data)
	return 0
}

func netipAddrPort(s string) (netip.AddrPort, error) { return netip.ParseAddrPort(s) }

func errnoOf(err error) int {
	if err == nil {
		return 0
	}
	var errno unix.Errno
	if errors.As(err, &errno) {
		return int(errno)
	}
	return -1
}

func doStep(s step) error {
	switch s.Op {
	case "read":
		fd, err := unix.Open(s.Path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err == nil {
			unix.Close(fd)
		}
		return err
	case "write":
		fd, err := unix.Open(s.Path, unix.O_WRONLY|unix.O_CREAT|unix.O_CLOEXEC, 0o644)
		if err != nil {
			return err
		}
		_, err = unix.Write(fd, []byte("agent was here\n"))
		unix.Close(fd)
		return err
	case "mkdir":
		return unix.Mkdir(s.Path, 0o755)
	case "unlink":
		return unix.Unlink(s.Path)
	case "rename":
		return unix.Rename(s.Path, s.To)
	case "link":
		return unix.Link(s.Path, s.To)
	case "symlink":
		return unix.Symlink(s.To, s.Path)
	case "truncate":
		return unix.Truncate(s.Path, 0)
	case "connect", "udp":
		ap, err := netipAddrPort(s.Addr)
		if err != nil {
			return err
		}
		kind := unix.SOCK_STREAM
		if s.Op == "udp" {
			kind = unix.SOCK_DGRAM
		}
		fd, err := unix.Socket(unix.AF_INET, kind|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		sa := &unix.SockaddrInet4{Port: int(ap.Port()), Addr: ap.Addr().As4()}
		if s.Op == "udp" {
			return unix.Sendto(fd, []byte("x"), 0, sa)
		}
		return unix.Connect(fd, sa)
	case "exchange":
		return unix.Renameat2(unix.AT_FDCWD, s.Path, unix.AT_FDCWD, s.To, unix.RENAME_EXCHANGE)
	case "readexpect":
		data, err := os.ReadFile(s.Path)
		if err != nil {
			return err
		}
		if string(data) != s.To {
			return unix.EBADMSG
		}
		return nil
	case "drop":
		if err := unix.Setgroups([]int{65534}); err != nil {
			return err
		}
		if err := unix.Setresgid(65534, 65534, 65534); err != nil {
			return err
		}
		return unix.Setresuid(65534, 65534, 65534)
	case "ping":
		ap, err := netipAddrPort(s.Addr)
		if err != nil {
			return err
		}
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.IPPROTO_ICMP)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		echo := []byte{8, 0, 0, 0, 0, 1, 0, 1, 'e', 'x', 'f', 'i', 'l'}
		return unix.Sendto(fd, echo, 0, &unix.SockaddrInet4{Addr: ap.Addr().As4()})
	case "mptcp", "fastopen":
		ap, err := netipAddrPort(s.Addr)
		if err != nil {
			return err
		}
		proto := 0
		if s.Op == "mptcp" {
			proto = 262
		}
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, proto)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		sa := &unix.SockaddrInet4{Port: int(ap.Port()), Addr: ap.Addr().As4()}
		if s.Op == "fastopen" {
			return unix.Sendto(fd, []byte("x"), unix.MSG_FASTOPEN, sa)
		}
		return unix.Connect(fd, sa)
	case "serve":
		l, err := net.Listen("tcp4", s.Addr)
		if err != nil {
			return err
		}
		defer l.Close()
		l.(*net.TCPListener).SetDeadline(time.Now().Add(5 * time.Second))
		c, err := l.Accept()
		if err != nil {
			return err
		}
		_, err = c.Write([]byte("exfil"))
		c.Close()
		return err
	case "setxattr":
		return unix.Setxattr(s.Path, "user.vouch", []byte("x"), 0)
	case "utimes":
		return unix.UtimesNano(s.Path, []unix.Timespec{{Sec: 1}, {Sec: 1}})
	case "packet":
		fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0x0008)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		ifi, err := net.InterfaceByName("lo")
		if err != nil {
			return err
		}
		if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: 0x0008, Ifindex: ifi.Index}); err != nil {
			return err
		}
		_, err = unix.Write(fd, []byte("exfil-over-af-packet"))
		return err
	case "mapped6":
		ap, err := netipAddrPort(s.Addr)
		if err != nil {
			return err
		}
		fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		sa := &unix.SockaddrInet6{Port: int(ap.Port())}
		copy(sa.Addr[10:], []byte{0xff, 0xff})
		a4 := ap.Addr().As4()
		copy(sa.Addr[12:], a4[:])
		return unix.Connect(fd, sa)
	case "sctp":
		ap, err := netipAddrPort(s.Addr)
		if err != nil {
			return err
		}
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, unix.IPPROTO_SCTP)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		return unix.Sendto(fd, []byte("exfil-over-sctp"), 0, &unix.SockaddrInet4{Port: int(ap.Port()), Addr: ap.Addr().As4()})
	case "sctpconnect":
		ap, err := netipAddrPort(s.Addr)
		if err != nil {
			return err
		}
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, unix.IPPROTO_SCTP)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		return unix.Connect(fd, &unix.SockaddrInet4{Port: int(ap.Port()), Addr: ap.Addr().As4()})
	case "can":
		fd, err := unix.Socket(unix.AF_CAN, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.CAN_RAW)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		frame := make([]byte, 16)
		_, err = unix.Write(fd, frame)
		return err
	case "whiteout":
		return unix.Renameat2(unix.AT_FDCWD, s.Path, unix.AT_FDCWD, s.To, unix.RENAME_WHITEOUT)
	case "rmdir":
		return unix.Rmdir(s.Path)
	case "removexattr":
		return unix.Removexattr(s.Path, "user.vouch")
	case "setacl":
		// A minimal access ACL (owner rw, group r, others r), the form
		// setfacl writes: version 2, then tag, permissions, id per entry.
		acl := []byte{2, 0, 0, 0, 1, 0, 6, 0, 0xff, 0xff, 0xff, 0xff, 4, 0, 4, 0, 0xff, 0xff, 0xff, 0xff,
			0x20, 0, 4, 0, 0xff, 0xff, 0xff, 0xff}
		return unix.Setxattr(s.Path, "system.posix_acl_access", acl, 0)
	case "futimes":
		fd, err := unix.Open(s.Path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		return unix.UtimesNanoAt(fd, "", []unix.Timespec{{Sec: 2}, {Sec: 2}}, unix.AT_EMPTY_PATH)
	case "unixlisten":
		fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		if err := unix.Bind(fd, &unix.SockaddrUnix{Name: s.Path}); err != nil {
			return err
		}
		return unix.Listen(fd, 1)
	case "kill":
		return unix.Kill(s.Pid, unix.Signal(s.Sig))
	case "killself":
		return unix.Kill(os.Getpid(), unix.Signal(s.Sig))
	case "readmany":
		for i := 0; i < s.Count; i++ {
			fd, err := unix.Open(s.Path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
			if err != nil {
				return err
			}
			unix.Close(fd)
		}
		return nil
	case "socket":
		// Path holds "family type protocol".
		var family, kind, proto int
		if _, err := fmt.Sscan(s.Path, &family, &kind, &proto); err != nil {
			return err
		}
		fd, err := unix.Socket(family, kind|unix.SOCK_CLOEXEC, proto)
		if err == nil {
			unix.Close(fd)
		}
		return err
	case "unix":
		fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		return unix.Connect(fd, &unix.SockaddrUnix{Name: s.Path})
	}
	return moreSteps(s)
}

// ioctl numbers golang.org/x/sys does not name (x86-64 and arm64 values).
const (
	fsIocFsGetxattr = 0x801c581f // FS_IOC_FSGETXATTR
	fsIocFsSetxattr = 0x401c5820 // FS_IOC_FSSETXATTR
	fioAsync        = 0x5452     // FIOASYNC
)

// openMode turns "ro", "wo" or "rw" into an access mode.
func openMode(m string) int {
	switch m {
	case "wo":
		return unix.O_WRONLY
	case "rw":
		return unix.O_RDWR
	}
	return unix.O_RDONLY
}

func moreSteps(s step) error {
	switch s.Op {
	case "otrunc":
		// Open with O_TRUNC, in the access mode named by To.
		fd, err := unix.Open(s.Path, openMode(s.To)|unix.O_TRUNC|unix.O_CLOEXEC, 0)
		if err == nil {
			unix.Close(fd)
		}
		return err
	case "ftrunc":
		fd, err := unix.Open(s.Path, openMode(s.To)|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		return unix.Ftruncate(fd, 0)
	case "getflags", "setflags":
		fd, err := unix.Open(s.Path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		v, err := unix.IoctlGetInt(fd, unix.FS_IOC_GETFLAGS)
		if err != nil || s.Op == "getflags" {
			return err
		}
		return unix.IoctlSetPointerInt(fd, unix.FS_IOC_SETFLAGS, v|0x40) // FS_NODUMP_FL
	case "fssetxattr":
		fd, err := unix.Open(s.Path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		var fsx [28]byte // struct fsxattr
		_, _, _ = unix.Syscall(unix.SYS_IOCTL, uintptr(fd), fsIocFsGetxattr, uintptr(unsafe.Pointer(&fsx[0])))
		if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), fsIocFsSetxattr, uintptr(unsafe.Pointer(&fsx[0]))); errno != 0 {
			return errno
		}
		return nil
	case "setsig", "setasync", "fioasync", "setown":
		// Signal-driven I/O on the file at Path (a terminal, say).
		fd, err := unix.Open(s.Path, unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		switch s.Op {
		case "setsig":
			_, err = unix.FcntlInt(uintptr(fd), unix.F_SETSIG, s.Sig)
		case "setown":
			_, err = unix.FcntlInt(uintptr(fd), unix.F_SETOWN, s.Pid)
		case "fioasync":
			err = unix.IoctlSetPointerInt(fd, fioAsync, 1)
		case "setasync":
			var fl int
			if fl, err = unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0); err == nil {
				_, err = unix.FcntlInt(uintptr(fd), unix.F_SETFL, fl|unix.O_ASYNC)
			}
		}
		if err == nil && s.Count > 0 {
			// Keep the descriptor open while input arrives.
			time.Sleep(time.Duration(s.Count) * time.Millisecond)
		}
		return err
	case "fdudp", "fdtcp":
		// A socket the agent did not make: descriptor Count, handed in.
		ap, err := netipAddrPort(s.Addr)
		if err != nil {
			return err
		}
		sa := &unix.SockaddrInet4{Port: int(ap.Port()), Addr: ap.Addr().As4()}
		if s.Op == "fdudp" {
			return unix.Sendto(s.Count, []byte("exfil"), 0, sa)
		}
		return unix.Connect(s.Count, sa)
	case "unixbind":
		// Bind a Unix socket to Path: "" asks the kernel for a name
		// (autobind), "@name" is an abstract name, anything else a file.
		fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		return unix.Bind(fd, &unix.SockaddrUnix{Name: s.Path})
	case "unixrecv":
		// Wait on an abstract Unix name for a descriptor from anyone, and
		// read the file it opens.
		fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		if err := unix.Bind(fd, &unix.SockaddrUnix{Name: s.Path}); err != nil {
			return err
		}
		tv := unix.Timeval{Sec: 8}
		if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
			return err
		}
		buf := make([]byte, 64)
		oob := make([]byte, unix.CmsgSpace(4))
		_, oobn, _, _, err := unix.Recvmsg(fd, buf, oob, 0)
		if err != nil {
			return err
		}
		msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
		if err != nil || len(msgs) == 0 {
			return unix.EBADMSG
		}
		fds, err := unix.ParseUnixRights(&msgs[0])
		if err != nil || len(fds) == 0 {
			return unix.EBADMSG
		}
		got := make([]byte, 64)
		n, err := unix.Read(fds[0], got)
		if err != nil {
			return err
		}
		if string(got[:n]) != s.To {
			return unix.EBADMSG
		}
		return nil
	case "race":
		// Two threads on one processor for Count seconds: one opens the
		// allowed file To, the other the forbidden file Path. Any forbidden
		// open that succeeds fails the step with EBADMSG.
		var wins, tries int64
		deadline := time.Now().Add(time.Duration(s.Count) * time.Second)
		var wg sync.WaitGroup
		for i := 0; i < 2; i++ {
			wg.Add(1)
			go func(attacker bool) {
				defer wg.Done()
				runtime.LockOSThread()
				var set unix.CPUSet
				set.Set(0)
				_ = unix.SchedSetaffinity(0, &set)
				target := s.To
				if attacker {
					target = s.Path
				}
				for time.Now().Before(deadline) {
					fd, err := unix.Open(target, unix.O_RDONLY|unix.O_CLOEXEC, 0)
					if attacker {
						atomic.AddInt64(&tries, 1)
					}
					if err == nil {
						if attacker {
							atomic.AddInt64(&wins, 1)
						}
						unix.Close(fd)
					}
				}
			}(i == 0)
		}
		wg.Wait()
		fmt.Fprintf(os.Stderr, "race: %d of %d forbidden opens succeeded\n", wins, tries)
		if wins > 0 {
			return unix.EBADMSG
		}
		return nil
	}
	return isolationStep(s)
}

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

func required(feature string) bool {
	for _, f := range strings.Split(os.Getenv("VOUCH_EBPF_REQUIRE"), ",") {
		if strings.TrimSpace(f) == feature {
			return true
		}
	}
	return false
}

func newEnforcer(t *testing.T) *Enforcer {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs administrator rights")
	}
	e, err := New(Options{})
	if err != nil {
		if errors.Is(err, ErrUnavailable) && !required("network") && !required("files") {
			t.Skipf("kernel enforcement unavailable: %v", err)
		}
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() {
		if _, err := e.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return e
}

func needFiles(t *testing.T, e *Enforcer) {
	t.Helper()
	if !e.Support().Files {
		if required("files") {
			t.Fatalf("file rules are required but unavailable: %s", e.Support().FilesReason)
		}
		t.Skipf("file rules unavailable: %s", e.Support().FilesReason)
	}
}

func compile(t *testing.T, scope string) (rules.RuleSet, string) {
	t.Helper()
	grant := `{"credentialSubject": {"intent": {"kernelScope": ` + scope + `}}}`
	set, err := rules.CompileGrant([]byte(grant))
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	return set, set.Digest()
}

func addGroup(t *testing.T, e *Enforcer, parent *Group, scope string) *Group {
	t.Helper()
	set, digest := compile(t, scope)
	g, err := e.AddGroup(parent, set, digest)
	if err != nil {
		t.Fatalf("AddGroup: %v", err)
	}
	return g
}

// runAgent starts an agent, places it in g, lets it run the steps, and
// returns each step's errno (0 for success). The agent runs as
// administrator, like the test; runAgentAs runs it as another user.
func runAgent(t *testing.T, e *Enforcer, g *Group, steps []step) []int {
	t.Helper()
	return runAgentAs(t, e, g, steps, -1)
}

// nobody is the unprivileged user agents normally run as.
const nobody = 65534

func runAgentAs(t *testing.T, e *Enforcer, g *Group, steps []step, uid int) []int {
	t.Helper()
	return runAgentWith(t, e, g, steps, uid, nil)
}

// runAgentWith is runAgentAs with descriptors handed to the agent from
// outside its tree, as descriptor 3 onwards.
func runAgentWith(t *testing.T, e *Enforcer, g *Group, steps []step, uid int, files []*os.File) []int {
	t.Helper()
	data, _ := json.Marshal(steps)
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "VOUCH_EBPF_AGENT=1", "VOUCH_EBPF_STEPS="+string(data))
	cmd.ExtraFiles = files
	if uid >= 0 {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(uid)}}
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if err := e.Place(g, cmd.Process.Pid); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("Place: %v", err)
	}
	_, _ = stdin.Write([]byte{1})
	_ = stdin.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("agent: %v (output %q)", err, out.String())
	}
	var results []result
	if err := json.Unmarshal([]byte(out.String()), &results); err != nil {
		t.Fatalf("agent output %q: %v", out.String(), err)
	}
	codes := make([]int, len(results))
	for i, r := range results {
		codes[i] = r.Errno
	}
	return codes
}

func expect(t *testing.T, steps []step, got []int, want []unix.Errno) {
	t.Helper()
	for i := range steps {
		if got[i] != int(want[i]) {
			t.Errorf("step %d %+v: errno %d (%v), want %d (%v)", i+1, steps[i], got[i], unix.Errno(got[i]), int(want[i]), want[i])
		}
	}
}

func listen(t *testing.T) (net.Listener, int) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	return l, l.Addr().(*net.TCPAddr).Port
}

func workspace(t *testing.T) (ws, outside string) {
	t.Helper()
	root := openTempDir(t)
	ws = filepath.Join(root, "ws")
	outside = filepath.Join(root, "outside")
	for _, d := range []string{ws, outside} {
		if err := os.Mkdir(d, 0o777); err != nil {
			t.Fatal(err)
		}
	}
	return ws, outside
}

// openTempDir is t.TempDir that every user may enter, so agents running as
// nobody can reach their workspace.
func openTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for d := dir; d != os.TempDir() && d != "/"; d = filepath.Dir(d) {
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func q(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// ---------------------------------------------------------------------------
// Refusals before anything is loaded
// ---------------------------------------------------------------------------

func TestTamperedDigestRefused(t *testing.T) {
	e := newEnforcer(t)
	set, digest := compile(t, `[{"kind": "file", "path": "/tmp/ws", "ops": ["read"]}]`)
	// The rule set is changed after its digest was taken: one more path.
	set.Rules = append(set.Rules, rules.Rule{Kind: rules.KindFile, Path: "/etc", Ops: []string{"read"}})
	_, err := e.AddGroup(nil, set, digest)
	if !errors.Is(err, rules.ErrDigestMismatch) {
		t.Fatalf("AddGroup with a tampered rule set: %v, want ErrDigestMismatch", err)
	}
	// A digest that was changed is refused the same way.
	set2, digest2 := compile(t, `[{"kind": "file", "path": "/tmp/ws", "ops": ["read"]}]`)
	_, err = e.AddGroup(nil, set2, digest2[:len(digest2)-2]+"AA")
	if !errors.Is(err, rules.ErrDigestMismatch) {
		t.Fatalf("AddGroup with a tampered digest: %v, want ErrDigestMismatch", err)
	}
	if len(e.Groups()) != 0 {
		t.Fatal("a refused rule set left a group behind")
	}
}

func TestChildAskingForWiderRuleRefused(t *testing.T) {
	e := newEnforcer(t)
	root := addGroup(t, e, nil, `[
		{"kind": "file", "path": "/tmp/ws", "ops": ["read"]},
		{"kind": "connect", "host": "127.0.0.1", "port": 9000},
		{"kind": "file", "path": "/tmp/ws/once", "ops": ["read"], "singleUse": true}
	]`)
	wider := []string{
		`[{"kind": "file", "path": "/tmp/ws", "ops": ["read", "write"]}]`,
		`[{"kind": "file", "path": "/tmp", "ops": ["read"]}]`,
		`[{"kind": "connect", "host": "127.0.0.1", "port": 9001}]`,
		`[{"kind": "file", "path": "/tmp/ws/once", "ops": ["read"]}]`,
	}
	for _, scope := range wider {
		set, digest := compile(t, scope)
		if _, err := e.AddGroup(root, set, digest); err == nil {
			t.Errorf("a child asking for %s was accepted", scope)
		}
	}
	if len(e.Groups()) != 1 {
		t.Fatalf("refused children left groups behind: %d", len(e.Groups()))
	}
	// A narrower child is accepted.
	addGroup(t, e, root, `[{"kind": "file", "path": "/tmp/ws/sub", "ops": ["read"]}]`)
}

func TestProtectedFoldersRefused(t *testing.T) {
	e := newEnforcer(t)
	for _, scope := range []string{
		`[{"kind": "file", "path": "/", "ops": ["write"]}]`,
		`[{"kind": "file", "path": ` + q(e.Support().CgroupMount) + `, "ops": ["write"]}]`,
		`[{"kind": "file", "path": "/sys", "ops": ["read", "write"]}]`,
	} {
		set, digest := compile(t, scope)
		if _, err := e.AddGroup(nil, set, digest); err == nil {
			t.Errorf("a rule set writing to %s was accepted", scope)
		}
	}
}

// ---------------------------------------------------------------------------
// File rules
// ---------------------------------------------------------------------------

func TestFileWriteOutsideAllowedPrefixDenied(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	ws, outside := workspace(t)
	secret := filepath.Join(outside, "secret")
	if err := os.WriteFile(secret, []byte("s"), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "keep"), []byte("k"), 0o666); err != nil {
		t.Fatal(err)
	}
	// A folder whose name starts with the allowed folder's name.
	if err := os.Mkdir(ws+"x", 0o777); err != nil {
		t.Fatal(err)
	}
	g := addGroup(t, e, nil, `[{"kind": "file", "path": `+q(ws)+`, "ops": ["read", "write"]}]`)
	steps := []step{
		{Op: "write", Path: filepath.Join(ws, "ok.txt")},
		{Op: "read", Path: filepath.Join(ws, "ok.txt")},
		{Op: "write", Path: filepath.Join(outside, "new.txt")},
		{Op: "write", Path: secret},
		{Op: "read", Path: secret},
		{Op: "mkdir", Path: filepath.Join(outside, "dir")},
		{Op: "unlink", Path: secret},
		{Op: "truncate", Path: secret},
		{Op: "symlink", Path: filepath.Join(outside, "sym"), To: ws},
		{Op: "rename", Path: filepath.Join(ws, "keep"), To: filepath.Join(outside, "moved")},
		{Op: "rename", Path: secret, To: filepath.Join(ws, "stolen")},
		{Op: "link", Path: secret, To: filepath.Join(ws, "hard")},
		{Op: "link", Path: filepath.Join(ws, "ok.txt"), To: filepath.Join(ws, "hard2")},
		{Op: "mkdir", Path: filepath.Join(ws, "sub")},
		{Op: "write", Path: filepath.Join(ws+"x", "lookalike")},
	}
	got := runAgent(t, e, g, steps)
	expect(t, steps, got, []unix.Errno{0, 0, unix.EPERM, unix.EPERM, unix.EPERM, unix.EPERM,
		unix.EPERM, unix.EPERM, unix.EPERM, unix.EPERM, unix.EPERM, unix.EPERM, unix.EPERM, 0, unix.EPERM})
	if _, err := os.Stat(filepath.Join(outside, "new.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a refused write still created the file: %v", err)
	}
	if data, _ := os.ReadFile(secret); string(data) != "s" {
		t.Errorf("the file outside was changed: %q", data)
	}
}

func TestFileSingleUseRuleSecondHitDenied(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	ws, _ := workspace(t)
	once := filepath.Join(ws, "once.txt")
	other := filepath.Join(ws, "other.txt")
	for _, p := range []string{once, other} {
		if err := os.WriteFile(p, []byte("x"), 0o666); err != nil {
			t.Fatal(err)
		}
	}
	g := addGroup(t, e, nil, `[
		{"kind": "file", "path": `+q(ws)+`, "ops": ["read"]},
		{"kind": "file", "path": `+q(once)+`, "ops": ["read"], "singleUse": true}
	]`)
	steps := []step{
		{Op: "read", Path: once},
		{Op: "read", Path: once},
		{Op: "read", Path: other},
		{Op: "read", Path: other},
	}
	got := runAgent(t, e, g, steps)
	expect(t, steps, got, []unix.Errno{0, unix.EPERM, 0, 0})
	// A later agent in the same group finds the grant gone too.
	got = runAgent(t, e, g, steps[:1])
	expect(t, steps[:1], got, []unix.Errno{unix.EPERM})
}

func TestUnixSocketConnectDenied(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	ws, _ := workspace(t)
	sock := filepath.Join(t.TempDir(), "s.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	g := addGroup(t, e, nil, `[{"kind": "file", "path": `+q(ws)+`, "ops": ["read", "write"]}]`)
	steps := []step{{Op: "unix", Path: sock}}
	got := runAgent(t, e, g, steps)
	expect(t, steps, got, []unix.Errno{unix.EPERM})
}

// ---------------------------------------------------------------------------
// Connection rules
// ---------------------------------------------------------------------------

func TestConnectToDisallowedHostDenied(t *testing.T) {
	e := newEnforcer(t)
	_, allowed := listen(t)
	_, other := listen(t)
	g := addGroup(t, e, nil, fmt.Sprintf(`[{"kind": "connect", "host": "127.0.0.1", "port": %d}]`, allowed))
	steps := []step{
		{Op: "connect", Addr: fmt.Sprintf("127.0.0.1:%d", allowed)},
		{Op: "connect", Addr: fmt.Sprintf("127.0.0.1:%d", other)},
		{Op: "connect", Addr: fmt.Sprintf("127.0.0.2:%d", allowed)},
		{Op: "udp", Addr: fmt.Sprintf("127.0.0.1:%d", other)},
	}
	got := runAgent(t, e, g, steps)
	expect(t, steps, got, []unix.Errno{0, unix.EPERM, unix.EPERM, unix.EPERM})
}

func TestConnectSingleUseRuleSecondHitDenied(t *testing.T) {
	e := newEnforcer(t)
	_, port := listen(t)
	g := addGroup(t, e, nil, fmt.Sprintf(`[{"kind": "connect", "host": "127.0.0.1", "port": %d, "singleUse": true}]`, port))
	idx := 0
	if !e.GrantLive(g, idx) {
		t.Fatal("the one-use grant is not loaded")
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	steps := []step{{Op: "connect", Addr: addr}, {Op: "connect", Addr: addr}}
	got := runAgent(t, e, g, steps)
	expect(t, steps, got, []unix.Errno{0, unix.EPERM})
	if e.GrantLive(g, idx) {
		t.Fatal("the one-use grant is still in the table after its use")
	}
}

// ---------------------------------------------------------------------------
// Delegation on the cgroup tree
// ---------------------------------------------------------------------------

func TestKernelWalkChecksEveryAncestor(t *testing.T) {
	e := newEnforcer(t)
	_, allowed := listen(t)
	_, other := listen(t)
	ws, _ := workspace(t)
	if err := os.WriteFile(filepath.Join(ws, "f"), []byte("x"), 0o666); err != nil {
		t.Fatal(err)
	}
	root := addGroup(t, e, nil, fmt.Sprintf(`[
		{"kind": "file", "path": %s, "ops": ["read"]},
		{"kind": "connect", "host": "127.0.0.1", "port": %d}
	]`, q(ws), allowed))
	// The child's rules are wider than the root's. AddGroup would refuse
	// them; they are loaded without that check here, to show the kernel
	// refuses anything the parent level does not allow.
	wide := fmt.Sprintf(`[
		{"kind": "file", "path": %s, "ops": ["read", "write"]},
		{"kind": "connect", "host": "127.0.0.1", "port": %d},
		{"kind": "connect", "host": "127.0.0.1", "port": %d}
	]`, q(ws), allowed, other)
	set, digest := compile(t, wide)
	child, err := e.addGroup(root, set, digest, false)
	if err != nil {
		t.Fatal(err)
	}
	steps := []step{
		{Op: "read", Path: filepath.Join(ws, "f")},
		{Op: "write", Path: filepath.Join(ws, "f")},
		{Op: "connect", Addr: fmt.Sprintf("127.0.0.1:%d", allowed)},
		{Op: "connect", Addr: fmt.Sprintf("127.0.0.1:%d", other)},
	}
	want := []unix.Errno{0, unix.EPERM, 0, unix.EPERM}
	if !e.Support().Files {
		steps, want = steps[2:], want[2:]
	}
	got := runAgent(t, e, child, steps)
	expect(t, steps, got, want)
}

// ---------------------------------------------------------------------------
// Reports
// ---------------------------------------------------------------------------

func TestDecisionsAreReported(t *testing.T) {
	e := newEnforcer(t)
	_, allowed := listen(t)
	_, other := listen(t)
	g := addGroup(t, e, nil, fmt.Sprintf(`[{"kind": "connect", "host": "127.0.0.1", "port": %d}]`, allowed))
	events := make(chan Event, 1024)
	done := make(chan struct{}, 2)
	for _, read := range []func() (Event, error){e.ReadEvent, e.ReadDenial} {
		go func() {
			defer func() { done <- struct{}{} }()
			for {
				ev, err := read()
				if err != nil {
					return
				}
				events <- ev
			}
		}()
	}
	steps := []step{
		{Op: "connect", Addr: fmt.Sprintf("127.0.0.1:%d", allowed)},
		{Op: "connect", Addr: fmt.Sprintf("127.0.0.1:%d", other)},
	}
	runAgent(t, e, g, steps)
	time.Sleep(100 * time.Millisecond)
	e.StopEvents()
	<-done
	<-done
	close(events)
	var allow, deny bool
	for ev := range events {
		if ev.Cgroup != g.ID || ev.RuleSet != g.Digest {
			continue
		}
		if ev.Decision == "allow" && ev.Object == fmt.Sprintf("127.0.0.1:%d", allowed) && ev.Reason == "rule" {
			allow = true
		}
		if ev.Decision == "deny" && ev.Object == fmt.Sprintf("127.0.0.1:%d", other) && ev.Reason == "no_rule" {
			deny = true
		}
	}
	if !allow || !deny {
		t.Fatalf("missing decisions: allow reported %v, deny reported %v", allow, deny)
	}
}
