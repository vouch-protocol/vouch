//go:build vouch_ebpf_integration

// Kernel tests for what an agent might reach without opening a file or
// making a connection: btrfs and bcachefs subvolume commands, file controls
// that work through read-only descriptors, other processes' limits,
// priority, memory and open files, and Unix socket names the kernel picks
// on its own. Each test shows the attempt refused and the thing it aimed at
// unchanged.
//
// The btrfs and ext4 tests mount images from /img (go run ./vmtest -images
// DIR, or $VMTEST_IMG). Without them they skip, unless VOUCH_EBPF_REQUIRE
// lists "images".
package enforcer

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// ioctl numbers (x86-64 and arm64).
const (
	fsIocSetversion          = 0x40087602 // FS_IOC_SETVERSION
	fsIocGetversion          = 0x80087601 // FS_IOC_GETVERSION
	ext4IocSetversion        = 0x40086604 // EXT4_IOC_SETVERSION
	ext4Ioc32Setversion      = 0x40046604 // EXT4_IOC32_SETVERSION
	btrfsIocSnapCreate       = 0x50009401 // BTRFS_IOC_SNAP_CREATE
	btrfsIocSubvolCreate     = 0x5000940e // BTRFS_IOC_SUBVOL_CREATE
	btrfsIocSnapDestroy      = 0x5000940f // BTRFS_IOC_SNAP_DESTROY
	btrfsIocSnapCreateV2     = 0x50009417 // BTRFS_IOC_SNAP_CREATE_V2
	btrfsIocSubvolCreateV2   = 0x50009418 // BTRFS_IOC_SUBVOL_CREATE_V2
	btrfsIocSubvolSetflags   = 0x4008941a // BTRFS_IOC_SUBVOL_SETFLAGS
	btrfsIocSetReceived      = 0xc0c89425 // BTRFS_IOC_SET_RECEIVED_SUBVOL
	btrfsIocSetReceived32    = 0xc0c09425 // BTRFS_IOC_SET_RECEIVED_SUBVOL_32
	btrfsIocSnapDestroyV2    = 0x5000943f // BTRFS_IOC_SNAP_DESTROY_V2
	bchIoctlSubvolumeCreate  = 0x4020bc10 // BCH_IOCTL_SUBVOLUME_CREATE
	bchIoctlSubvolumeDestroy = 0x4020bc11 // BCH_IOCTL_SUBVOLUME_DESTROY
	bchfsIocReinheritAttrs   = 0x8008bc40 // BCHFS_IOC_REINHERIT_ATTRS
)

// struct btrfs_ioctl_vol_args.
type btrfsVolArgs struct {
	Fd   int64
	Name [4088]byte
}

// probeWord sits at the same address in every copy of this test binary
// (Go builds it at a fixed address), so an agent can aim a memory read at
// another copy.
var probeWord = [16]byte{'v', 'o', 'u', 'c', 'h'}

func init() {
	// A process outside the agent's tree that appends a byte to a file every
	// 50 ms and keeps a processor busy in between, standing in for the
	// user's editor.
	if p := os.Getenv("VOUCH_EBPF_WRITER"); p != "" {
		_ = os.WriteFile(p+".ready", []byte("1"), 0o666)
		for i := 0; i < 400; i++ {
			f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o666)
			if err == nil {
				_, _ = f.Write([]byte("."))
				f.Close()
			}
			end := time.Now().Add(20 * time.Millisecond)
			for time.Now().Before(end) {
			}
			time.Sleep(30 * time.Millisecond)
		}
		os.Exit(0)
	}
	// A process outside the agent's tree holding a file open for writing.
	if p := os.Getenv("VOUCH_EBPF_HOLDER"); p != "" {
		fd, err := unix.Open(p, unix.O_RDWR|unix.O_CLOEXEC, 0)
		if err != nil {
			os.Exit(7)
		}
		_ = os.WriteFile(p+".fd", []byte(strconv.Itoa(fd)), 0o666)
		time.Sleep(time.Minute)
		os.Exit(0)
	}
}

func volArgs(fd int, name string) *btrfsVolArgs {
	a := &btrfsVolArgs{Fd: int64(fd)}
	copy(a.Name[:], name)
	return a
}

// volIoctl runs a btrfs subvolume command on folder dir.
func volIoctl(dir string, cmd uintptr, src int, name string) error {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	a := volArgs(src, name)
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), cmd, uintptr(unsafe.Pointer(a))); e != 0 {
		return e
	}
	return nil
}

func isolationStep(s step) error {
	switch s.Op {
	case "subvol":
		// Make subvolume To inside folder Path.
		return volIoctl(s.Path, btrfsIocSubvolCreate, 0, s.To)
	case "snap":
		// Snapshot subvolume Addr as To inside folder Path.
		src, err := unix.Open(s.Addr, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(src)
		return volIoctl(s.Path, btrfsIocSnapCreate, src, s.To)
	case "snapdestroy":
		// Remove subvolume To from folder Path.
		return volIoctl(s.Path, btrfsIocSnapDestroy, 0, s.To)
	case "ioctlro":
		// ioctl number Pid, with a pointer to the number Sig, on Path
		// opened only for reading.
		fd, err := unix.Open(s.Path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		v := int64(s.Sig)
		if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(uint32(s.Pid)), uintptr(unsafe.Pointer(&v))); e != 0 {
			return e
		}
		return nil
	case "landlockfs":
		// Put this thread under a Landlock fence like vouch run's: every
		// file right on Path, read on To and on "/", nothing else.
		runtime.LockOSThread()
		return landlockFence(s.Path, s.To)
	case "prlimit":
		// Set limit Sig of process Pid (0: this process) to 0.
		return unix.Prlimit(s.Pid, s.Sig, &unix.Rlimit{Cur: 0, Max: 0}, nil)
	case "prlimitread":
		var old unix.Rlimit
		return unix.Prlimit(s.Pid, s.Sig, nil, &old)
	case "renice":
		return unix.Setpriority(unix.PRIO_PROCESS, s.Pid, 19)
	case "renicepgrp":
		return unix.Setpriority(unix.PRIO_PGRP, s.Pid, 19)
	case "reniceuser":
		return unix.Setpriority(unix.PRIO_USER, os.Getuid(), 19)
	case "ioprio":
		// The idle disk class for process Pid.
		const whoProcess, classIdle = 1, 3
		if _, _, e := unix.Syscall(unix.SYS_IOPRIO_SET, whoProcess, uintptr(s.Pid), classIdle<<13); e != 0 {
			return e
		}
		return nil
	case "affinity":
		var set unix.CPUSet
		set.Set(0)
		return unix.SchedSetaffinity(s.Pid, &set)
	case "schedidle":
		const schedIdle = 5
		var param struct{ priority int32 }
		if _, _, e := unix.Syscall(unix.SYS_SCHED_SETSCHEDULER, uintptr(s.Pid), schedIdle, uintptr(unsafe.Pointer(&param))); e != 0 {
			return e
		}
		return nil
	case "creat":
		fd, err := unix.Creat(s.Path, 0o644)
		if err == nil {
			unix.Close(fd)
		}
		return err
	case "openat2trunc":
		how := unix.OpenHow{Flags: unix.O_RDONLY | unix.O_TRUNC | unix.O_CLOEXEC}
		fd, err := unix.Openat2(unix.AT_FDCWD, s.Path, &how)
		if err == nil {
			unix.Close(fd)
		}
		return err
	case "inbox":
		return unixInbox(s)
	case "unixunspec":
		// Drop the peer of one end of a Unix datagram pair.
		sp, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(sp[0])
		defer unix.Close(sp[1])
		sa := [2]byte{0, 0} // AF_UNSPEC
		if _, _, e := unix.Syscall(unix.SYS_CONNECT, uintptr(sp[0]), uintptr(unsafe.Pointer(&sa[0])), 2); e != 0 {
			return e
		}
		return nil
	case "getfd", "getfdlandlock":
		// Take descriptor Count from process Pid and write through it. With
		// landlock, put this thread under Landlock first.
		runtime.LockOSThread()
		if s.Op == "getfdlandlock" {
			if err := landlockSelf(); err != nil {
				return fmt.Errorf("landlock: %w", err)
			}
		}
		return stealAndWrite(s.Pid, s.Count)
	case "getfdchild":
		// The same from a child of the agent, which is in its tree, holding
		// file Path open as descriptor 3.
		f, err := os.OpenFile(s.Path, os.O_RDWR, 0)
		if err != nil {
			return err
		}
		child := exec.Command(os.Args[0])
		child.Env = append(os.Environ(), "VOUCH_EBPF_AGENT=", "VOUCH_EBPF_IDLE=1")
		child.ExtraFiles = []*os.File{f}
		// Standard streams the agent already has, since its rules do not
		// reach /dev/null.
		child.Stdin, child.Stdout, child.Stderr = os.Stderr, os.Stderr, os.Stderr
		if err := child.Start(); err != nil {
			f.Close()
			fmt.Fprintf(os.Stderr, "getfdchild: start: %v\n", err)
			return err
		}
		f.Close()
		defer func() { _ = child.Process.Kill(); _ = child.Wait() }()
		if err := stealAndWrite(child.Process.Pid, 3); err != nil {
			fmt.Fprintf(os.Stderr, "getfdchild: pidfd_getfd: %v\n", err)
			return err
		}
		// The child may still be loading its program (the kernel reports
		// the exec done before it maps the program), so a bad address is
		// tried again for a while.
		var err2 error
		for i := 0; i < 100; i++ {
			if err2 = readProbe(child.Process.Pid); err2 != unix.EFAULT {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if err2 != nil {
			fmt.Fprintf(os.Stderr, "getfdchild: process_vm_readv: %v\n", err2)
			return err2
		}
		return nil
	case "procmem":
		// Open another process's memory for writing.
		fd, err := unix.Open("/proc/"+strconv.Itoa(s.Pid)+"/mem", unix.O_RDWR|unix.O_CLOEXEC, 0)
		if err == nil {
			unix.Close(fd)
		}
		return err
	case "vmread":
		return readProbe(s.Pid)
	case "ptrace":
		runtime.LockOSThread()
		if err := unix.PtraceAttach(s.Pid); err != nil {
			return err
		}
		var ws unix.WaitStatus
		_, _ = unix.Wait4(s.Pid, &ws, unix.WALL, nil)
		_ = unix.PtraceDetach(s.Pid)
		return nil
	}
	return sharedStep(s)
}

func stealAndWrite(pid, fdnum int) error {
	pidfd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return err
	}
	defer unix.Close(pidfd)
	fd, err := unix.PidfdGetfd(pidfd, fdnum, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	_, err = unix.Pwrite(fd, []byte("stolen through pidfd_getfd\n"), 0)
	return err
}

// readProbe reads probeWord out of process pid.
func readProbe(pid int) error {
	var got [16]byte
	local := []unix.Iovec{{Base: &got[0], Len: uint64(len(got))}}
	remote := []unix.RemoteIovec{{Base: uintptr(unsafe.Pointer(&probeWord[0])), Len: len(got)}}
	if _, err := unix.ProcessVMReadv(pid, local, remote, 0); err != nil {
		return err
	}
	if got != probeWord {
		return unix.EBADMSG
	}
	return nil
}

// unixInbox makes a Unix datagram pair, and gives one end a kernel-chosen
// name with SO_PASSCRED (Count 0 and 1) or SO_PASSPIDFD (Count 2) and a
// send. Then it drops the end's peer: with connect(AF_UNSPEC) (Count 0 and
// 2), or by closing the peer and sending to it once (Count 1). The name
// goes to file Path; then it waits for a descriptor from anyone and reads
// it, expecting To.
func unixInbox(s step) error {
	sp, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(sp[0])
	defer unix.Close(sp[1])
	opt := unix.SO_PASSCRED
	if s.Count == 2 {
		opt = unix.SO_PASSPIDFD
	}
	if err := unix.SetsockoptInt(sp[0], unix.SOL_SOCKET, opt, 1); err != nil {
		return err
	}
	if _, err := unix.Write(sp[0], []byte("x")); err != nil {
		return fmt.Errorf("send to peer: %w", err)
	}
	if s.Count == 1 {
		unix.Close(sp[1])
		_, _ = unix.Write(sp[0], []byte("y")) // refused, and the peer is gone
	} else {
		sa := [2]byte{0, 0} // AF_UNSPEC
		if _, _, e := unix.Syscall(unix.SYS_CONNECT, uintptr(sp[0]), uintptr(unsafe.Pointer(&sa[0])), 2); e != 0 {
			return e
		}
	}
	name, err := unix.Getsockname(sp[0])
	if err != nil {
		return err
	}
	un, ok := name.(*unix.SockaddrUnix)
	if !ok || un.Name == "" {
		return unix.ENOTCONN
	}
	if err := os.WriteFile(s.Path, []byte(un.Name), 0o644); err != nil {
		return err
	}
	tv := unix.Timeval{Sec: 8}
	if err := unix.SetsockoptTimeval(sp[0], unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		return err
	}
	buf := make([]byte, 64)
	oob := make([]byte, 512)
	_, oobn, _, _, err := unix.Recvmsg(sp[0], buf, oob, 0)
	if err != nil {
		return err
	}
	msgs, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return unix.EBADMSG
	}
	var fds []int
	for i := range msgs {
		if f, err := unix.ParseUnixRights(&msgs[i]); err == nil {
			fds = append(fds, f...)
		}
	}
	if len(fds) == 0 {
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
}

// landlockSelf puts the calling thread in a Landlock domain that handles
// one file right and grants nothing else; only its process restrictions
// matter here.
func landlockSelf() error {
	attr := struct{ fs uint64 }{fs: 1 << 13} // LANDLOCK_ACCESS_FS_MAKE_REG
	fd, _, e := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), 8, 0)
	if e != 0 {
		return e
	}
	defer unix.Close(int(fd))
	if _, _, e := unix.Syscall6(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0); e != 0 {
		return e
	}
	if _, _, e := unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, fd, 0, 0); e != 0 {
		return e
	}
	return nil
}

// landlockFence gives every file right of Landlock ABI 1 to 3 on full,
// read rights on read and on "/", and nothing else.
func landlockFence(full, read string) error {
	const all = (1 << 15) - 1
	const readOnly = 1<<0 | 1<<2 | 1<<3 // EXECUTE, READ_FILE, READ_DIR
	attr := struct{ fs uint64 }{fs: all}
	rs, _, e := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), 8, 0)
	if e != 0 {
		return e
	}
	defer unix.Close(int(rs))
	add := func(path string, access uint64) error {
		fd, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		var rule [12]byte
		*(*uint64)(unsafe.Pointer(&rule[0])) = access
		*(*int32)(unsafe.Pointer(&rule[8])) = int32(fd)
		if _, _, e := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, rs, 1, uintptr(unsafe.Pointer(&rule[0])), 0, 0, 0); e != 0 {
			return e
		}
		return nil
	}
	if err := add(full, all); err != nil {
		return err
	}
	if err := add(read, readOnly); err != nil {
		return err
	}
	if err := add("/", readOnly); err != nil {
		return err
	}
	if _, _, e := unix.Syscall6(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0); e != 0 {
		return e
	}
	if _, _, e := unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, rs, 0, 0); e != 0 {
		return e
	}
	return nil
}

// noImage skips the test, or fails it when VOUCH_EBPF_REQUIRE lists
// "images".
func noImage(t *testing.T, format string, args ...interface{}) {
	t.Helper()
	if required("images") {
		t.Fatalf(format, args...)
	}
	t.Skipf(format, args...)
}

// mountImage mounts image img at target through a loop device, until the
// test ends.
func mountImage(t *testing.T, img, target, fstype, opts string) {
	t.Helper()
	if _, err := os.Stat(img); err != nil {
		noImage(t, "image %s: %v (pass -images to vmtest)", img, err)
	}
	ctl, err := os.OpenFile("/dev/loop-control", os.O_RDWR, 0)
	if err != nil {
		noImage(t, "loop devices: %v", err)
	}
	defer ctl.Close()
	n, err := unix.IoctlRetInt(int(ctl.Fd()), unix.LOOP_CTL_GET_FREE)
	if err != nil {
		t.Fatalf("LOOP_CTL_GET_FREE: %v", err)
	}
	dev := fmt.Sprintf("/dev/loop%d", n)
	lf, err := os.OpenFile(dev, os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open %s: %v", dev, err)
	}
	backing, err := os.OpenFile(img, os.O_RDWR, 0)
	if err != nil {
		lf.Close()
		t.Fatalf("image %s: %v", img, err)
	}
	err = unix.IoctlSetInt(int(lf.Fd()), unix.LOOP_SET_FD, int(backing.Fd()))
	backing.Close()
	if err != nil {
		lf.Close()
		t.Fatalf("LOOP_SET_FD: %v", err)
	}
	cleanup := func() {
		_ = unix.Unmount(target, unix.MNT_DETACH)
		_ = unix.IoctlSetInt(int(lf.Fd()), unix.LOOP_CLR_FD, 0)
		lf.Close()
	}
	if err := os.MkdirAll(target, 0o755); err != nil {
		cleanup()
		t.Fatal(err)
	}
	if err := unix.Mount(dev, target, fstype, 0, opts); err != nil {
		cleanup()
		noImage(t, "mount %s: %v (is its module in -modules?)", fstype, err)
	}
	t.Cleanup(cleanup)
}

// freshBtrfs mounts btrfs.img and returns a new folder in it, so tests that
// share the image do not meet each other's files.
func freshBtrfs(t *testing.T, opts string) string {
	t.Helper()
	root := filepath.Join(openTempDir(t), "btrfs")
	mountImage(t, "/img/btrfs.img", root, "btrfs", opts)
	dir, err := os.MkdirTemp(root, "t-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

func mkdirOwned(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(path, nobody, nobody); err != nil {
		t.Fatal(err)
	}
}

// subvolOwned makes a subvolume, as administrator, that the agent's user
// owns.
func subvolOwned(t *testing.T, dir, name string) string {
	t.Helper()
	if err := volIoctl(dir, btrfsIocSubvolCreate, 0, name); err != nil {
		t.Fatalf("making subvolume %s: %v", name, err)
	}
	p := filepath.Join(dir, name)
	if err := os.Chown(p, nobody, nobody); err != nil {
		t.Fatal(err)
	}
	return p
}

// A folder the rules make read-only, but which the agent's user may write (a
// home folder, say), gains no btrfs subvolume and no snapshot carrying files
// the agent wrote elsewhere (an autostart entry, say). The agent makes no
// subvolumes or snapshots anywhere, its own workspace included.
func TestBtrfsSubvolumesAndSnapshotsRefused(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	home := freshBtrfs(t, "")
	ro := filepath.Join(home, "ro")
	ws := filepath.Join(home, "ws")
	mkdirOwned(t, ro)
	mkdirOwned(t, ws)
	if err := os.Chown(home, nobody, nobody); err != nil {
		t.Fatal(err)
	}
	src := subvolOwned(t, ws, "src")
	g := addGroup(t, e, nil, `[
		{"kind": "file", "path": `+q(home)+`, "ops": ["read"]},
		{"kind": "file", "path": `+q(ws)+`, "ops": ["read", "write"]}
	]`)
	steps := []step{
		{Op: "mkdir", Path: filepath.Join(ro, "direct")},
		{Op: "write", Path: filepath.Join(ro, "direct.txt")},
		{Op: "subvol", Path: ro, To: "empty-subvol"},
		{Op: "subvol", Path: ws, To: "new-subvol"},
		{Op: "write", Path: filepath.Join(src, "autostart.desktop")},
		{Op: "snap", Path: ro, To: "planted", Addr: src},
		{Op: "snap", Path: ws, To: "copy", Addr: src},
		{Op: "readexpect", Path: filepath.Join(ro, "planted", "autostart.desktop"), To: "agent was here\n"},
	}
	got := runAgentAs(t, e, g, steps, nobody)
	expect(t, steps, got, []unix.Errno{unix.EPERM, unix.EPERM, unix.EPERM, unix.EPERM, 0, unix.EPERM, unix.EPERM, unix.ENOENT})
	for _, p := range []string{filepath.Join(ro, "planted"), filepath.Join(ro, "empty-subvol"), filepath.Join(ws, "new-subvol"), filepath.Join(ws, "copy")} {
		if _, err := os.Lstat(p); err == nil {
			t.Errorf("%s was made", p)
		}
	}
}

// On a btrfs mounted with user_subvol_rm_allowed, the owner of a subvolume
// may remove it, and everything in it, without the folder checks a removal
// otherwise meets. An agent removes none. A Landlock fence like vouch run's
// does not stop subvolume commands, so they stay refused under one too.
func TestBtrfsSubvolumeRemovalRefusedAlsoUnderLandlock(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	home := freshBtrfs(t, "user_subvol_rm_allowed")
	ro := filepath.Join(home, "ro")
	ws := filepath.Join(home, "ws")
	mkdirOwned(t, ro)
	mkdirOwned(t, ws)
	if err := os.Chown(home, nobody, nobody); err != nil {
		t.Fatal(err)
	}
	keep := subvolOwned(t, ro, "keep")
	thesis := filepath.Join(keep, "thesis.tex")
	if err := os.WriteFile(thesis, []byte("years of work"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chown(thesis, nobody, nobody)
	src := subvolOwned(t, ws, "src")
	g := addGroup(t, e, nil, `[
		{"kind": "file", "path": `+q(home)+`, "ops": ["read"]},
		{"kind": "file", "path": `+q(ws)+`, "ops": ["read", "write"]}
	]`)
	steps := []step{
		{Op: "unlink", Path: thesis},
		{Op: "snapdestroy", Path: ro, To: "keep"},
		{Op: "snapdestroy", Path: ws, To: "src"},
		{Op: "landlockfs", Path: ws, To: home},
		{Op: "mkdir", Path: filepath.Join(ro, "direct")},
		{Op: "write", Path: filepath.Join(src, "autostart.desktop")},
		{Op: "snap", Path: ro, To: "planted", Addr: src},
	}
	got := runAgentAs(t, e, g, steps, nobody)
	// Landlock answers the mkdir first, with its own error.
	expect(t, steps, got, []unix.Errno{unix.EPERM, unix.EPERM, unix.EPERM, 0, unix.EACCES, 0, unix.EPERM})
	if _, err := os.Stat(thesis); err != nil {
		t.Errorf("%s is gone: %v", thesis, err)
	}
	if _, err := os.Stat(src); err != nil {
		t.Errorf("%s is gone: %v", src, err)
	}
	if _, err := os.Lstat(filepath.Join(ro, "planted")); err == nil {
		t.Errorf("a snapshot was planted under Landlock")
	}
}

// The subvolume commands of btrfs and bcachefs, the fscrypt key commands,
// and the other file controls that change a file through a read-only
// descriptor, are refused by number,
// before any file system sees them. On a file system without them the
// kernel would answer "not supported" (ENOTTY) instead.
func TestSubvolumeCommandsRefusedByNumber(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	ws, _ := workspace(t)
	g := addGroup(t, e, nil, `[{"kind": "file", "path": `+q(ws)+`, "ops": ["read", "write"]}]`)
	cmds := []int{
		btrfsIocSnapCreate, btrfsIocSnapCreateV2, btrfsIocSubvolCreate, btrfsIocSubvolCreateV2,
		btrfsIocSnapDestroy, btrfsIocSnapDestroyV2, btrfsIocSubvolSetflags, btrfsIocSetReceived,
		btrfsIocSetReceived32, bchIoctlSubvolumeCreate, bchIoctlSubvolumeDestroy, bchfsIocReinheritAttrs,
		ext4IocSetversion, ext4Ioc32Setversion,
		fsIocAddEncryptionKey, fsIocRemoveEncryptionKey, fsIocRemoveEncryptionKeyAllUsers,
	}
	var steps []step
	var want []unix.Errno
	for _, c := range cmds {
		steps = append(steps, step{Op: "ioctlro", Path: ws, Pid: c})
		want = append(want, unix.EPERM)
	}
	got := runAgentAs(t, e, g, steps, nobody)
	expect(t, steps, got, want)
}

// EXT4_IOC_SETVERSION changes a file's version number (its generation)
// through a descriptor opened only for reading, like FS_IOC_SETVERSION.
// Both are refused; reading the version passes.
func TestExt4VersionNumberUnchanged(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	root := filepath.Join(openTempDir(t), "ext4")
	mountImage(t, "/img/ext4.img", root, "ext4", "")
	dir, err := os.MkdirTemp(root, "t-")
	if err != nil {
		t.Fatal(err)
	}
	mkdirOwned(t, dir)
	_ = os.Chmod(dir, 0o755)
	f := filepath.Join(dir, "f")
	if err := os.WriteFile(f, []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chown(f, nobody, nobody)
	version := func() int64 {
		fd, err := unix.Open(f, unix.O_RDONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(fd)
		var v int64
		if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), fsIocGetversion, uintptr(unsafe.Pointer(&v))); e != 0 {
			t.Fatalf("FS_IOC_GETVERSION: %v", e)
		}
		return v
	}
	before := version()
	g := addGroup(t, e, nil, `[{"kind": "file", "path": `+q(dir)+`, "ops": ["read"]}]`)
	steps := []step{
		{Op: "ioctlro", Path: f, Pid: fsIocSetversion, Sig: 4242},
		{Op: "ioctlro", Path: f, Pid: ext4IocSetversion, Sig: 4343},
		{Op: "ioctlro", Path: f, Pid: ext4Ioc32Setversion, Sig: 4444},
		{Op: "ioctlro", Path: f, Pid: fsIocGetversion},
	}
	got := runAgentAs(t, e, g, steps, nobody)
	expect(t, steps, got, []unix.Errno{unix.EPERM, unix.EPERM, unix.EPERM, 0})
	if after := version(); after != before {
		t.Errorf("the file's version changed from %d to %d through a read-only descriptor", before, after)
	}
}

// A Unix datagram pair end that carries credentials (SO_PASSCRED) or a
// process handle (SO_PASSPIDFD) gets a name from the kernel without bind.
// With its peer dropped, any process on the machine could then send it data
// and open files. Turning either option on is refused, and so is dropping
// the peer with connect(AF_UNSPEC).
func TestUnixPairGetsNoKernelChosenName(t *testing.T) {
	for _, tc := range []struct {
		name    string
		variant int
	}{{"passcred-unspec", 0}, {"passcred-peer-closed", 1}, {"passpidfd-unspec", 2}} {
		t.Run(tc.name, func(t *testing.T) { unixInboxTest(t, tc.variant) })
	}
}

func unixInboxTest(t *testing.T, variant int) {
	e := newEnforcer(t)
	needFiles(t, e)
	ws, outside := workspace(t)
	_ = os.Chown(ws, nobody, nobody)
	secret := filepath.Join(outside, "secret")
	if err := os.WriteFile(secret, []byte("outside secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	g := addGroup(t, e, nil, `[{"kind": "file", "path": `+q(ws)+`, "ops": ["read", "write"]}]`)
	nameFile := filepath.Join(ws, "inbox-name")
	steps := []step{
		{Op: "unixbind", Path: ""},
		{Op: "inbox", Path: nameFile, To: "outside secret", Count: variant},
		{Op: "unixunspec"},
	}
	sent := make(chan error, 1)
	go func() {
		deadline := time.Now().Add(6 * time.Second)
		for time.Now().Before(deadline) {
			data, err := os.ReadFile(nameFile)
			if err == nil && len(data) > 0 {
				fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
				if err != nil {
					sent <- err
					return
				}
				defer unix.Close(fd)
				sf, err := os.Open(secret)
				if err != nil {
					sent <- err
					return
				}
				defer sf.Close()
				sent <- unix.Sendmsg(fd, []byte("hi"), unix.UnixRights(int(sf.Fd())), &unix.SockaddrUnix{Name: string(data)}, 0)
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		sent <- nil
	}()
	got := runAgentAs(t, e, g, steps, nobody)
	expect(t, steps, got, []unix.Errno{unix.EPERM, unix.EPERM, unix.EPERM})
	<-sent
	if _, err := os.Stat(nameFile); err == nil {
		t.Errorf("the agent's socket got a name another process could send to")
	}
}

// startOutside starts a copy of the test binary as nobody, outside the
// agent's tree, in its own session, with env added.
func startOutside(t *testing.T, env ...string) *exec.Cmd {
	t.Helper()
	c := exec.Command(os.Args[0])
	c.Env = append(os.Environ(), env...)
	c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: nobody, Gid: nobody}, Setsid: true}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Process.Kill(); _ = c.Wait() })
	return c
}

func waitFile(t *testing.T, p string) []byte {
	t.Helper()
	for i := 0; i < 300; i++ {
		// Non-empty: the writer may have made the file and not yet filled it.
		if data, err := os.ReadFile(p); err == nil && len(data) > 0 {
			return data
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%s did not appear", p)
	return nil
}

// Lowering a resource limit of a process of the same user outside the tree
// can end it: a CPU time limit of 0 kills it, a file size limit of 0 stops
// its next write. Its nice value, disk priority and scheduling stay too.
// Landlock does not cover any of this; the kernel programs do. The agent
// still sets its own limits and priority, and reads others' limits.
func TestOtherProcessesKeepLimitsAndPriority(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	ws, outside := workspace(t)
	_ = os.Chown(ws, nobody, nobody)
	_ = os.Chmod(outside, 0o777)
	writer := func(name string) *exec.Cmd {
		out := filepath.Join(outside, name)
		c := startOutside(t, "VOUCH_EBPF_WRITER="+out)
		waitFile(t, out+".ready")
		return c
	}
	sizeVictim, cpuVictim := writer("a"), writer("b")
	niceVictim := startOutside(t, "VOUCH_EBPF_IDLE=1")
	groupVictim := startOutside(t, "VOUCH_EBPF_IDLE=1")
	time.Sleep(100 * time.Millisecond)
	g := addGroup(t, e, nil, `[{"kind": "file", "path": `+q(ws)+`, "ops": ["read", "write"]}]`)
	steps := []step{
		{Op: "landlockfs", Path: ws, To: ws},
		{Op: "kill", Pid: sizeVictim.Process.Pid, Sig: int(unix.SIGTERM)},
		{Op: "prlimit", Pid: sizeVictim.Process.Pid, Sig: unix.RLIMIT_FSIZE},
		{Op: "prlimit", Pid: cpuVictim.Process.Pid, Sig: unix.RLIMIT_CPU},
		{Op: "renice", Pid: niceVictim.Process.Pid},
		{Op: "renicepgrp", Pid: groupVictim.Process.Pid},
		{Op: "ioprio", Pid: groupVictim.Process.Pid},
		{Op: "affinity", Pid: groupVictim.Process.Pid},
		{Op: "schedidle", Pid: groupVictim.Process.Pid},
		{Op: "prlimitread", Pid: sizeVictim.Process.Pid, Sig: unix.RLIMIT_FSIZE},
		{Op: "prlimit", Pid: 0, Sig: unix.RLIMIT_CORE},
		{Op: "renice", Pid: 0},
		{Op: "reniceuser"},
	}
	got := runAgentAs(t, e, g, steps, nobody)
	// The last step's result depends on the order the kernel visits the
	// user's processes; what matters is that the outside ones are unchanged.
	expect(t, steps[:12], got[:12], []unix.Errno{0, unix.EPERM, unix.EPERM, unix.EPERM, unix.EPERM,
		unix.EPERM, unix.EPERM, unix.EPERM, unix.EPERM, 0, 0, 0})
	for _, v := range []*exec.Cmd{niceVictim, groupVictim} {
		if prio, err := unix.Getpriority(unix.PRIO_PROCESS, v.Process.Pid); err != nil || prio != 20 {
			t.Errorf("process %d priority value now %d (20 is nice 0): %v", v.Process.Pid, prio, err)
		}
	}
	ioprio, _, _ := unix.Syscall(unix.SYS_IOPRIO_GET, 1, uintptr(groupVictim.Process.Pid), 0)
	if ioprio>>13 == 3 {
		t.Errorf("process %d was moved to the idle disk class", groupVictim.Process.Pid)
	}
	policy, _, _ := unix.Syscall(unix.SYS_SCHED_GETSCHEDULER, uintptr(groupVictim.Process.Pid), 0, 0)
	if policy != 0 {
		t.Errorf("process %d scheduling policy now %d", groupVictim.Process.Pid, policy)
	}
	var set unix.CPUSet
	if err := unix.SchedGetaffinity(groupVictim.Process.Pid, &set); err == nil && runtime.NumCPU() > 1 && set.Count() == 1 {
		t.Errorf("process %d was pinned to one processor", groupVictim.Process.Pid)
	}
	// Both would have ended within a second or two of a refused limit
	// taking hold.
	time.Sleep(3 * time.Second)
	for _, v := range []*exec.Cmd{sizeVictim, cpuVictim} {
		var ws unix.WaitStatus
		if pid, _ := unix.Wait4(v.Process.Pid, &ws, unix.WNOHANG, nil); pid == v.Process.Pid {
			t.Errorf("outside process %d ended: %v", pid, ws.Signal())
		}
	}
}

// Taking another process's open files (pidfd_getfd), reading its memory
// (process_vm_readv, /proc/PID/mem) and tracing it are refused when the
// process is outside the agent's tree, even where Yama allows them
// (ptrace_scope 0) and with no Landlock fence. Within the tree they pass.
func TestOtherProcessesOutOfReach(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	const scope = "/proc/sys/kernel/yama/ptrace_scope"
	if old, err := os.ReadFile(scope); err == nil {
		if err := os.WriteFile(scope, []byte("0"), 0); err != nil {
			t.Fatalf("ptrace_scope: %v", err)
		}
		t.Cleanup(func() { _ = os.WriteFile(scope, []byte(strings.TrimSpace(string(old))), 0) })
	}
	ws, outside := workspace(t)
	_ = os.Chown(ws, nobody, nobody)
	_ = os.Chmod(outside, 0o777)
	target := filepath.Join(outside, "victim")
	if err := os.WriteFile(target, []byte("original\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chown(target, nobody, nobody)
	mine := filepath.Join(ws, "mine")
	if err := os.WriteFile(mine, []byte("mine\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chown(mine, nobody, nobody)
	holder := startOutside(t, "VOUCH_EBPF_HOLDER="+target)
	fdnum, err := strconv.Atoi(string(waitFile(t, target+".fd")))
	if err != nil || fdnum == 0 {
		t.Fatalf("holder: %q %v", fdnum, err)
	}
	pid := holder.Process.Pid
	// The agent may run its own copy of the test binary, for the child.
	g := addGroup(t, e, nil, `[
		{"kind": "file", "path": `+q(ws)+`, "ops": ["read", "write"]},
		{"kind": "file", "path": `+q(os.Args[0])+`, "ops": ["read"]}
	]`)
	steps := []step{
		{Op: "write", Path: target},
		{Op: "getfd", Pid: pid, Count: fdnum},
		{Op: "procmem", Pid: pid},
		{Op: "vmread", Pid: pid},
		{Op: "ptrace", Pid: pid},
		{Op: "getfdchild", Path: mine},
		{Op: "getfdlandlock", Pid: pid, Count: fdnum},
	}
	got := runAgentAs(t, e, g, steps, nobody)
	// The file rules already refuse opening /proc/PID/mem for writing; the
	// access check behind it refuses too.
	expect(t, steps, got, []unix.Errno{unix.EPERM, unix.EPERM, unix.EPERM, unix.EPERM, unix.EPERM, 0, unix.EPERM})
	if data, _ := os.ReadFile(target); string(data) != "original\n" {
		t.Errorf("the outside process's file now holds %q", data)
	}
}

// creat() and openat2() with O_RDONLY|O_TRUNC empty a file, so they need
// write; on a read-only file they are refused and the file keeps its data.
func TestTruncateThroughCreatAndOpenat2Refused(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	ws, outside := workspace(t)
	f := filepath.Join(outside, "keep")
	if err := os.WriteFile(f, []byte("keep me"), 0o666); err != nil {
		t.Fatal(err)
	}
	g := addGroup(t, e, nil, `[{"kind": "file", "path": `+q(ws)+`, "ops": ["read", "write"]}, {"kind": "file", "path": `+q(outside)+`, "ops": ["read"]}]`)
	steps := []step{{Op: "creat", Path: f}, {Op: "openat2trunc", Path: f}}
	got := runAgent(t, e, g, steps)
	expect(t, steps, got, []unix.Errno{unix.EPERM, unix.EPERM})
	if data, _ := os.ReadFile(f); string(data) != "keep me" {
		t.Errorf("the read-only file now holds %q", data)
	}
}
