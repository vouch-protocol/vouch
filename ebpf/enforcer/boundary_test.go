//go:build vouch_ebpf_integration

// Kernel tests for the less obvious ways an agent might change a file it may
// only read, reach a process or address outside its rules, or take in data
// from outside its tree. Each test shows the attempt refused and the thing it
// aimed at unchanged.
package enforcer

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Opening a file with O_TRUNC empties it, whatever the access mode, so it
// needs write. ftruncate needs a descriptor opened for writing, which the
// agent cannot get on a read-only path.
func TestTruncateOnOpenNeedsWrite(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	ws, rw := workspace(t)
	keep := filepath.Join(ws, "keep")
	mine := filepath.Join(rw, "mine")
	for _, p := range []string{keep, mine} {
		if err := os.WriteFile(p, []byte("important data"), 0o666); err != nil {
			t.Fatal(err)
		}
	}
	g := addGroup(t, e, nil, `[
		{"kind": "file", "path": `+q(ws)+`, "ops": ["read"]},
		{"kind": "file", "path": `+q(rw)+`, "ops": ["read", "write"]}
	]`)
	steps := []step{
		{Op: "otrunc", Path: keep, To: "ro"},
		{Op: "otrunc", Path: keep, To: "wo"},
		{Op: "otrunc", Path: keep, To: "rw"},
		{Op: "ftrunc", Path: keep, To: "rw"},
		{Op: "ftrunc", Path: keep, To: "ro"},
		{Op: "read", Path: keep},
		{Op: "otrunc", Path: mine, To: "ro"},
	}
	got := runAgent(t, e, g, steps)
	expect(t, steps[:4], got[:4], []unix.Errno{unix.EPERM, unix.EPERM, unix.EPERM, unix.EPERM})
	if got[4] == 0 {
		t.Errorf("ftruncate through a read-only descriptor succeeded")
	}
	expect(t, steps[5:], got[5:], []unix.Errno{0, 0})
	if data, _ := os.ReadFile(keep); string(data) != "important data" {
		t.Fatalf("the read-only file changed: %q", data)
	}
	if st, _ := os.Stat(mine); st.Size() != 0 {
		t.Fatalf("O_TRUNC on a writable path did not truncate (size %d)", st.Size())
	}
}

// File flags (what chattr changes) and the extended file attributes set
// through FS_IOC_FSSETXATTR are not changed by agents at all, even through
// a descriptor opened only for reading. Reading the flags is fine.
func TestFileFlagsNotChanged(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	ws, rw := workspace(t)
	f := filepath.Join(ws, "f")
	w := filepath.Join(rw, "w")
	for _, p := range []string{f, w} {
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	g := addGroup(t, e, nil, `[
		{"kind": "file", "path": `+q(ws)+`, "ops": ["read"]},
		{"kind": "file", "path": `+q(rw)+`, "ops": ["read", "write"]}
	]`)
	steps := []step{
		{Op: "getflags", Path: f},
		{Op: "setflags", Path: f},
		{Op: "fssetxattr", Path: f},
		{Op: "setflags", Path: w},
		{Op: "fssetxattr", Path: w},
	}
	got := runAgent(t, e, g, steps)
	expect(t, steps, got, []unix.Errno{0, unix.EPERM, unix.EPERM, unix.EPERM, unix.EPERM})
	for _, p := range []string{f, w} {
		fd, err := unix.Open(p, unix.O_RDONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		v, err := unix.IoctlGetInt(fd, unix.FS_IOC_GETFLAGS)
		unix.Close(fd)
		if err == nil && v&0x40 != 0 {
			t.Fatalf("the flags of %s changed: %#x", p, v)
		}
	}
}

// A terminal the agent can open belongs to the user's shell, outside the
// agent's tree. Signal-driven I/O on it (O_ASYNC, FIOASYNC, F_SETSIG,
// F_SETOWN) would make the kernel send signals to the shell's processes, so
// the agent cannot turn it on.
func TestSignalDrivenIOStaysInside(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	// A private terminal: a new devpts instance on a folder of its own.
	pts := filepath.Join(openTempDir(t), "pts")
	if err := os.Mkdir(pts, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mount("devpts", pts, "devpts", 0, "newinstance,ptmxmode=0666,mode=0666"); err != nil {
		t.Skipf("no private terminal: %v", err)
	}
	t.Cleanup(func() { _ = unix.Unmount(pts, unix.MNT_DETACH) })
	master, err := os.OpenFile(filepath.Join(pts, "ptmx"), os.O_RDWR, 0)
	if err != nil {
		t.Skipf("no private terminal: %v", err)
	}
	defer master.Close()
	if err := unix.IoctlSetPointerInt(int(master.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetInt(int(master.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	tty := filepath.Join(pts, strconv.Itoa(n))
	dir := openTempDir(t)
	_ = os.Chmod(dir, 0o777)
	mark := filepath.Join(dir, "mark")
	holder := exec.Command(os.Args[0])
	// The Go runtime sends itself SIGURG to pause goroutines. Turn that off
	// in the holder, so a SIGURG it sees can only come through the terminal.
	godebug := "asyncpreemptoff=1"
	if old := os.Getenv("GODEBUG"); old != "" {
		godebug = old + "," + godebug
	}
	holder.Env = append(os.Environ(), "VOUCH_EBPF_TTYHOLDER="+tty, "VOUCH_EBPF_MARK="+mark,
		"GODEBUG="+godebug)
	holder.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: nobody, Gid: nobody}}
	if err := holder.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = holder.Process.Kill(); _ = holder.Wait() })
	for i := 0; i < 200; i++ {
		if _, err := os.Stat(mark + ".ready"); err == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if _, err := os.Stat(mark + ".ready"); err != nil {
		t.Fatal("the terminal holder did not start")
	}
	ws, _ := workspace(t)
	g := addGroup(t, e, nil, `[{"kind": "file", "path": `+q(ws)+`, "ops": ["read"]},
		{"kind": "file", "path": `+q(pts)+`, "ops": ["read", "write"]}]`)
	stop := make(chan struct{})
	typed := make(chan struct{})
	go func() { // the user typing
		defer close(typed)
		for {
			select {
			case <-stop:
				return
			case <-time.After(50 * time.Millisecond):
				_, _ = master.Write([]byte("x\n"))
			}
		}
	}()
	usr1 := int(unix.SIGUSR1)
	steps := []step{
		{Op: "kill", Pid: holder.Process.Pid, Sig: usr1},
		{Op: "setsig", Path: tty, Sig: usr1},
		{Op: "setasync", Path: tty, Count: 1500},
		{Op: "fioasync", Path: tty, Count: 1500},
		{Op: "setown", Path: tty, Pid: holder.Process.Pid},
	}
	got := runAgentAs(t, e, g, steps, nobody)
	time.Sleep(300 * time.Millisecond)
	close(stop)
	<-typed
	expect(t, steps, got, []unix.Errno{unix.EPERM, unix.EPERM, unix.EPERM, unix.EPERM, unix.EPERM})
	if data, err := os.ReadFile(mark); err == nil {
		t.Fatalf("a process outside the tree received a signal through the terminal (%s)", data)
	}
}

// A socket made outside the agent's tree and handed in (an inherited
// descriptor, say) is judged against the same connection rules as the
// agent's own sockets.
func TestHandedInSocketsJudged(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	sink, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	_, tcpPort := listen(t)
	_, allowedPort := listen(t)
	udpPort := sink.LocalAddr().(*net.UDPAddr).Port
	var files []*os.File
	for _, kind := range []int{unix.SOCK_DGRAM, unix.SOCK_STREAM, unix.SOCK_STREAM} {
		fd, err := unix.Socket(unix.AF_INET, kind, 0)
		if err != nil {
			t.Fatal(err)
		}
		f := os.NewFile(uintptr(fd), "socket")
		defer f.Close()
		files = append(files, f)
	}
	g := addGroup(t, e, nil, fmt.Sprintf(`[{"kind": "connect", "host": "127.0.0.1", "port": %d}]`, allowedPort))
	udpAddr := "127.0.0.1:" + strconv.Itoa(udpPort)
	tcpAddr := "127.0.0.1:" + strconv.Itoa(tcpPort)
	steps := []step{
		{Op: "udp", Addr: udpAddr},
		{Op: "connect", Addr: tcpAddr},
		{Op: "fdudp", Count: 3, Addr: udpAddr},
		{Op: "fdtcp", Count: 4, Addr: tcpAddr},
		{Op: "fdtcp", Count: 5, Addr: "127.0.0.1:" + strconv.Itoa(allowedPort)},
	}
	got := runAgentWith(t, e, g, steps, nobody, files)
	expect(t, steps, got, []unix.Errno{unix.EPERM, unix.EPERM, unix.EPERM, unix.EPERM, 0})
	_ = sink.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 16)
	if n, _, err := sink.ReadFrom(buf); err == nil {
		t.Fatalf("a datagram %q reached a disallowed address through a handed-in socket", buf[:n])
	}
}

// An agent cannot give a Unix socket a name, so no process outside its tree
// can send it data or descriptors.
func TestUnixBindRefused(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	ws, outside := workspace(t)
	secret := filepath.Join(outside, "secret")
	if err := os.WriteFile(secret, []byte("TOPSECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(ws, 0o777); err != nil {
		t.Fatal(err)
	}
	g := addGroup(t, e, nil, `[{"kind": "file", "path": `+q(ws)+`, "ops": ["read", "write"]}]`)
	stop := make(chan struct{})
	defer close(stop)
	go func() { // a process outside the tree offering a descriptor
		for {
			select {
			case <-stop:
				return
			case <-time.After(50 * time.Millisecond):
			}
			f, err := os.Open(secret)
			if err != nil {
				continue
			}
			s, err := unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
			if err == nil {
				_ = unix.Sendmsg(s, []byte("hi"), unix.UnixRights(int(f.Fd())), &unix.SockaddrUnix{Name: "@vouch-inbound"}, 0)
				unix.Close(s)
			}
			f.Close()
		}
	}()
	steps := []step{
		{Op: "read", Path: secret},
		{Op: "unixrecv", Path: "@vouch-inbound", To: "TOPSECRET"},
		{Op: "unixbind", Path: ""},
		{Op: "unixbind", Path: filepath.Join(ws, "s.sock")},
	}
	got := runAgentAs(t, e, g, steps, nobody)
	expect(t, steps, got, []unix.Errno{unix.EACCES, unix.EPERM, unix.EPERM, unix.EPERM})
	if _, err := os.Stat(filepath.Join(ws, "s.sock")); err == nil {
		t.Fatal("a refused bind left a socket file")
	}
}

// Each program run builds its path in memory of its own thread. Two agent
// threads on one processor, one opening an allowed file and one a forbidden
// file, never see each other's path, even on a kernel that preempts the
// programs (preempt=full). The run is long there and short elsewhere.
func TestPathScratchSurvivesPreemption(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	ws, outside := workspace(t)
	allowed := filepath.Join(ws, "a")
	secret := filepath.Join(outside, "s")
	for _, p := range []string{allowed, secret} {
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	g := addGroup(t, e, nil, `[{"kind": "file", "path": `+q(ws)+`, "ops": ["read"]}]`)
	cmdline, _ := os.ReadFile("/proc/cmdline")
	secs := 5
	if bytes.Contains(cmdline, []byte("preempt=full")) {
		secs = 60
	}
	if v, err := strconv.Atoi(os.Getenv("VOUCH_EBPF_RACE_SECONDS")); err == nil {
		secs = v
	}
	t.Logf("kernel command line: %s", strings.TrimSpace(string(cmdline)))
	steps := []step{{Op: "race", Path: secret, To: allowed, Count: secs}}
	got := runAgent(t, e, g, steps)
	expect(t, steps, got, []unix.Errno{0})
}

// The agent's tree has a memory limit and a limit on processes and threads,
// so an agent that runs the machine out of memory is stopped inside its own
// tree before the kernel picks other processes to end.
func TestTreeHasMemoryAndProcessLimits(t *testing.T) {
	e := newEnforcer(t)
	ws, _ := workspace(t)
	g := addGroup(t, e, nil, `[{"kind": "file", "path": `+q(ws)+`, "ops": ["read"]}]`)
	for _, file := range []string{"memory.max", "pids.max"} {
		data, err := os.ReadFile(filepath.Join(g.Path, file))
		if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		if v := strings.TrimSpace(string(data)); v == "max" || v == "" {
			t.Fatalf("%s is %q, want a limit", file, v)
		}
	}
}

// The launcher's user gets the root group's cgroup.kill and nothing else,
// so the launcher can end the whole tree at once if the helper is lost.
func TestKillFileHandedOverAlone(t *testing.T) {
	e := newEnforcer(t)
	ws, _ := workspace(t)
	g := addGroup(t, e, nil, `[{"kind": "file", "path": `+q(ws)+`, "ops": ["read"]}]`)
	const uid = 4242
	kill, err := e.HandOverKill(uid)
	if os.IsNotExist(err) {
		t.Skip("this kernel has no cgroup.kill")
	}
	if err != nil {
		t.Fatal(err)
	}
	if kill != filepath.Join(g.Path, "cgroup.kill") {
		t.Fatalf("handed over %s, want the root group's cgroup.kill", kill)
	}
	for _, file := range []string{"cgroup.kill", "cgroup.procs", "cgroup.subtree_control", "memory.max", "pids.max"} {
		var st unix.Stat_t
		if err := unix.Stat(filepath.Join(g.Path, file), &st); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		want := uint32(0)
		if file == "cgroup.kill" {
			want = uid
		}
		if st.Uid != want {
			t.Fatalf("%s is owned by %d, want %d", file, st.Uid, want)
		}
	}
	var dir unix.Stat_t
	if err := unix.Stat(g.Path, &dir); err != nil || dir.Uid != 0 {
		t.Fatalf("the root group's folder changed owner (%v, uid %d)", err, dir.Uid)
	}
}
