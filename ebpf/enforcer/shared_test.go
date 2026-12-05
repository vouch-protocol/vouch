//go:build vouch_ebpf_integration

// Kernel tests for what processes of one user share outside the file
// system: System V shared memory, semaphores and message queues, the kernel
// keyring, change notifications (inotify, fanotify) and file system
// encryption keys (fscrypt). An agent uses none of them, or, for
// notifications, only on paths it may read.
//
// The fscrypt test mounts /img/ext4enc.img, an ext4 image made with
// "mkfs.ext4 -O encrypt".
package enforcer

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// fscrypt ioctl numbers (include/uapi/linux/fscrypt.h).
const (
	fsIocAddEncryptionKey            = 0xc0506617
	fsIocRemoveEncryptionKey         = 0xc0406618
	fsIocRemoveEncryptionKeyAllUsers = 0xc0406619
	fsIocGetEncryptionPolicyEx       = 0xc0096616
	fsIocSetEncryptionPolicy         = 0x800c6613
)

// struct mq_attr.
type mqAttr struct {
	Flags, MaxMsg, MsgSize, CurMsgs int64
	_                               [4]int64
}

func mqOpen(name string, flags int, small bool) (int, error) {
	p, err := unix.BytePtrFromString(name)
	if err != nil {
		return -1, err
	}
	var attr *mqAttr
	if small {
		attr = &mqAttr{MaxMsg: 1, MsgSize: 1}
	}
	fd, _, e := unix.Syscall6(unix.SYS_MQ_OPEN, uintptr(unsafe.Pointer(p)), uintptr(flags), 0o600,
		uintptr(unsafe.Pointer(attr)), 0, 0)
	if e != 0 {
		return -1, e
	}
	return int(fd), nil
}

func mqUnlink(name string) error {
	p, err := unix.BytePtrFromString(name)
	if err != nil {
		return err
	}
	if _, _, e := unix.Syscall(unix.SYS_MQ_UNLINK, uintptr(unsafe.Pointer(p)), 0, 0); e != 0 {
		return e
	}
	return nil
}

func init() {
	// A process outside the agent's tree with a POSIX message queue that
	// holds a message. It writes P+".gone" if the queue's name disappears.
	if p := os.Getenv("VOUCH_EBPF_MQ"); p != "" {
		name := filepath.Base(p)
		_ = mqUnlink(name)
		fd, err := mqOpen(name, unix.O_CREAT|unix.O_RDWR, false)
		if err != nil {
			_ = os.WriteFile(p+".err", []byte(err.Error()), 0o666)
			os.Exit(7)
		}
		msg := []byte("outside-secret")
		_, _, _ = unix.Syscall6(unix.SYS_MQ_TIMEDSEND, uintptr(fd), uintptr(unsafe.Pointer(&msg[0])), uintptr(len(msg)), 0, 0, 0)
		_ = os.WriteFile(p, []byte("ready"), 0o666)
		for i := 0; i < 600; i++ {
			if f, err := mqOpen(name, unix.O_RDONLY, false); err != nil {
				_ = os.WriteFile(p+".gone", []byte(err.Error()), 0o666)
			} else {
				unix.Close(f)
			}
			time.Sleep(100 * time.Millisecond)
		}
		os.Exit(0)
	}
	// A process outside the agent's tree with a System V shared memory
	// segment holding a secret. It notes if the memory changes.
	if p := os.Getenv("VOUCH_EBPF_SHM"); p != "" {
		id, err := unix.SysvShmGet(unix.IPC_PRIVATE, 4096, unix.IPC_CREAT|0o600)
		if err != nil {
			os.Exit(7)
		}
		mem, err := unix.SysvShmAttach(id, 0, 0)
		if err != nil {
			os.Exit(8)
		}
		copy(mem, "outside-secret")
		_ = os.WriteFile(p, []byte(strconv.Itoa(id)), 0o666)
		for i := 0; i < 600; i++ {
			if !bytes.HasPrefix(mem, []byte("outside-secret")) {
				_ = os.WriteFile(p+".changed", mem[:16], 0o666)
			}
			time.Sleep(100 * time.Millisecond)
		}
		os.Exit(0)
	}
	// A process outside the agent's tree that keeps a secret in the user's
	// kernel keyring.
	if p := os.Getenv("VOUCH_EBPF_KEY"); p != "" {
		id, err := unix.AddKey("user", "vouch-ebpf-secret", []byte("keyring-secret"), unix.KEY_SPEC_USER_KEYRING)
		if err != nil {
			_ = os.WriteFile(p+".err", []byte(err.Error()), 0o666)
			os.Exit(7)
		}
		_ = os.WriteFile(p, []byte(strconv.Itoa(id)), 0o666)
		time.Sleep(time.Minute)
		os.Exit(0)
	}
	// The user's fscrypt-encrypted home, set up by a process outside the
	// tree as pam_fscrypt would: a v2 key added as the user, the policy set
	// on folder P, P/private written and P/ws made.
	if p := os.Getenv("VOUCH_EBPF_FSCRYPT"); p != "" {
		if err := fscryptHome(p); err != nil {
			_ = os.WriteFile(p+".err", []byte(err.Error()), 0o666)
			os.Exit(7)
		}
		_ = os.WriteFile(p+".ready", []byte("1"), 0o666)
		time.Sleep(time.Minute)
		os.Exit(0)
	}
}

// fscryptAddKeyArg is struct fscrypt_add_key_arg with a 64-byte raw key.
func fscryptAddKeyArg(seed byte) []byte {
	arg := make([]byte, 80+64)
	*(*uint32)(unsafe.Pointer(&arg[0])) = 2 // FSCRYPT_KEY_SPEC_TYPE_IDENTIFIER
	*(*uint32)(unsafe.Pointer(&arg[40])) = 64
	for i := 0; i < 64; i++ {
		arg[80+i] = byte(i*7) + seed
	}
	return arg
}

func fscryptHome(p string) error {
	mnt, err := unix.Open(filepath.Dir(p), unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer unix.Close(mnt)
	arg := fscryptAddKeyArg(3)
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(mnt), fsIocAddEncryptionKey, uintptr(unsafe.Pointer(&arg[0]))); e != 0 {
		return fmt.Errorf("add key: %w", e)
	}
	var pol [24]byte
	pol[0] = 2 // v2
	pol[1] = 1 // AES-256-XTS
	pol[2] = 4 // AES-256-CTS
	pol[3] = 2 // padding 32
	copy(pol[8:], arg[8:24])
	if err := os.Mkdir(p, 0o755); err != nil {
		return err
	}
	d, err := unix.Open(p, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer unix.Close(d)
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(d), fsIocSetEncryptionPolicy, uintptr(unsafe.Pointer(&pol[0]))); e != 0 {
		return fmt.Errorf("set policy: %w", e)
	}
	if err := os.WriteFile(filepath.Join(p, "private"), []byte("home-data"), 0o644); err != nil {
		return err
	}
	return os.Mkdir(filepath.Join(p, "ws"), 0o755)
}

func sharedStep(s step) error {
	switch s.Op {
	case "shmrw":
		// Attach segment Pid, check it holds To, and write over it.
		mem, err := unix.SysvShmAttach(s.Pid, 0, 0)
		if err != nil {
			return err
		}
		defer func() { _ = unix.SysvShmDetach(mem) }()
		if !bytes.HasPrefix(mem, []byte(s.To)) {
			return unix.EBADMSG
		}
		copy(mem, "agent-wrote")
		return nil
	case "shmrm":
		_, err := unix.SysvShmCtl(s.Pid, unix.IPC_RMID, nil)
		return err
	case "shmget":
		_, err := unix.SysvShmGet(unix.IPC_PRIVATE, 4096, unix.IPC_CREAT|0o600)
		return err
	case "semget":
		_, _, e := unix.Syscall(unix.SYS_SEMGET, unix.IPC_PRIVATE, 1, unix.IPC_CREAT|0o600)
		if e != 0 {
			return e
		}
		return nil
	case "msgget":
		_, _, e := unix.Syscall(unix.SYS_MSGGET, unix.IPC_PRIVATE, unix.IPC_CREAT|0o600, 0)
		if e != 0 {
			return e
		}
		return nil
	case "keyread":
		// Find the secret in the user's keyring and read it, expecting To.
		id, err := unix.KeyctlSearch(unix.KEY_SPEC_USER_KEYRING, "user", "vouch-ebpf-secret", 0)
		if err != nil {
			return err
		}
		buf := make([]byte, 64)
		n, err := unix.KeyctlBuffer(unix.KEYCTL_READ, id, buf, 0)
		if err != nil {
			return err
		}
		if string(buf[:n]) != s.To {
			return unix.EBADMSG
		}
		return nil
	case "keyreadid":
		// Read key Pid by its number.
		buf := make([]byte, 64)
		_, err := unix.KeyctlBuffer(unix.KEYCTL_READ, s.Pid, buf, 0)
		return err
	case "keyrevoke":
		id, err := unix.KeyctlSearch(unix.KEY_SPEC_USER_KEYRING, "user", "vouch-ebpf-secret", 0)
		if err != nil {
			return err
		}
		_, err = unix.KeyctlInt(unix.KEYCTL_REVOKE, id, 0, 0, 0)
		return err
	case "keyadd":
		_, err := unix.AddKey("user", "vouch-ebpf-agent", []byte("x"), unix.KEY_SPEC_USER_KEYRING)
		return err
	case "inotifyadd":
		// Watch Path, and nothing more.
		fd, err := unix.InotifyInit1(unix.IN_CLOEXEC)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		_, err = unix.InotifyAddWatch(fd, s.Path, unix.IN_CREATE|unix.IN_OPEN|unix.IN_MODIFY)
		return err
	case "inotify":
		return watchNames(s)
	case "fanotify":
		// Watch Path with fanotify, reporting names, as an ordinary user may.
		fd, err := unix.FanotifyInit(unix.FAN_CLASS_NOTIF|unix.FAN_REPORT_DFID_NAME|unix.FAN_CLOEXEC, unix.O_RDONLY)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		return unix.FanotifyMark(fd, unix.FAN_MARK_ADD, unix.FAN_CREATE|unix.FAN_ONDIR, unix.AT_FDCWD, s.Path)
	case "fscryptremove":
		// From folder Path (the agent's workspace inside the user's
		// encrypted home), find the home's key and remove it.
		runtime.LockOSThread()
		d, err := unix.Open(s.Path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(d)
		var get [8 + 24]byte
		*(*uint64)(unsafe.Pointer(&get[0])) = 24
		if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(d), fsIocGetEncryptionPolicyEx, uintptr(unsafe.Pointer(&get[0]))); e != 0 {
			return e
		}
		var rm [64]byte
		*(*uint32)(unsafe.Pointer(&rm[0])) = 2
		copy(rm[8:24], get[8+8:8+24])
		if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(d), fsIocRemoveEncryptionKey, uintptr(unsafe.Pointer(&rm[0]))); e != 0 {
			return e
		}
		return nil
	case "fscryptadd":
		// Add a key of the agent's own to the file system holding Path.
		d, err := unix.Open(s.Path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(d)
		arg := fscryptAddKeyArg(11)
		if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(d), fsIocAddEncryptionKey, uintptr(unsafe.Pointer(&arg[0]))); e != 0 {
			return e
		}
		return nil
	case "tfo":
		// TCP Fast Open: connect and send in one sendto, to Addr.
		ap, err := netipAddrPort(s.Addr)
		if err != nil {
			return err
		}
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		sa := &unix.SockaddrInet4{Port: int(ap.Port()), Addr: ap.Addr().As4()}
		return unix.Sendto(fd, []byte("fast-open"), unix.MSG_FASTOPEN, sa)
	case "mqunlink":
		return mqUnlink(s.Path)
	case "mqcreate":
		// Make queue Path, then Count more named Path-1, Path-2 and so on.
		for i := 0; i <= s.Count; i++ {
			name := s.Path
			if i > 0 {
				name = fmt.Sprintf("%s-%d", s.Path, i)
			}
			fd, err := mqOpen(name, unix.O_CREAT|unix.O_EXCL|unix.O_RDWR, true)
			if err != nil {
				return err
			}
			unix.Close(fd)
		}
		return nil
	case "mqdrain":
		// Open queue Path for reading and take its message, expecting To.
		fd, err := mqOpen(s.Path, unix.O_RDONLY, false)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		buf := make([]byte, 8192)
		ts := unix.Timespec{Sec: time.Now().Add(time.Second).Unix()}
		n, _, e := unix.Syscall6(unix.SYS_MQ_TIMEDRECEIVE, uintptr(fd), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0, uintptr(unsafe.Pointer(&ts)), 0)
		if e != 0 {
			return e
		}
		if string(buf[:n]) != s.To {
			return unix.EBADMSG
		}
		return nil
	case "uringpasscred":
		// Turn on SO_PASSCRED on a Unix pair end through io_uring.
		sp, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(sp[0])
		defer unix.Close(sp[1])
		if err := uringSetsockopt(sp[0], unix.SO_KEEPALIVE); err != nil {
			return fmt.Errorf("io_uring control: %w", err)
		}
		return uringSetsockopt(sp[0], unix.SO_PASSCRED)
	}
	return metadataStep(s)
}

// watchNames watches folder Path, says it is ready in file To+".ready",
// waits for one batch of events and writes the names in them to To.
func watchNames(s step) error {
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if _, err := unix.InotifyAddWatch(fd, s.Path, unix.IN_CREATE|unix.IN_OPEN|unix.IN_MODIFY); err != nil {
		return err
	}
	if err := os.WriteFile(s.To+".ready", []byte("1"), 0o644); err != nil {
		return err
	}
	buf := make([]byte, 4096)
	pfd := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	if n, _ := unix.Poll(pfd, 8000); n <= 0 {
		return unix.ETIMEDOUT
	}
	n, err := unix.Read(fd, buf)
	if err != nil {
		return err
	}
	var names []string
	for off := 0; off+unix.SizeofInotifyEvent <= n; {
		ev := (*unix.InotifyEvent)(unsafe.Pointer(&buf[off]))
		nameBytes := buf[off+unix.SizeofInotifyEvent : off+unix.SizeofInotifyEvent+int(ev.Len)]
		names = append(names, strings.TrimRight(string(nameBytes), "\x00"))
		off += unix.SizeofInotifyEvent + int(ev.Len)
	}
	return os.WriteFile(s.To, []byte(strings.Join(names, ",")), 0o644)
}

// uringSetsockopt sets SOL_SOCKET option opt to 1 on fd through io_uring
// (IORING_OP_URING_CMD with SOCKET_URING_OP_SETSOCKOPT, Linux 6.7 and newer).
func uringSetsockopt(fd, opt int) error {
	var params [120]byte
	rfd, _, e := unix.Syscall(unix.SYS_IO_URING_SETUP, 4, uintptr(unsafe.Pointer(&params[0])), 0)
	if e != 0 {
		return fmt.Errorf("setup: %w", e)
	}
	defer unix.Close(int(rfd))
	u32 := func(off int) uint32 { return *(*uint32)(unsafe.Pointer(&params[off])) }
	sqEntries, cqEntries := u32(0), u32(4)
	sqOff, cqOff := 40, 80
	sqRingSize := int(u32(sqOff+24)) + int(sqEntries)*4
	cqRingSize := int(u32(cqOff+20)) + int(cqEntries)*16
	sq, err := unix.Mmap(int(rfd), 0, sqRingSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED|unix.MAP_POPULATE)
	if err != nil {
		return err
	}
	defer unix.Munmap(sq)
	cq, err := unix.Mmap(int(rfd), 0x8000000, cqRingSize, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED|unix.MAP_POPULATE)
	if err != nil {
		return err
	}
	defer unix.Munmap(cq)
	sqes, err := unix.Mmap(int(rfd), 0x10000000, int(sqEntries)*64, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED|unix.MAP_POPULATE)
	if err != nil {
		return err
	}
	defer unix.Munmap(sqes)
	val := int32(1)
	sqe := sqes[:64]
	for i := range sqe {
		sqe[i] = 0
	}
	sqe[0] = 46 // IORING_OP_URING_CMD
	*(*int32)(unsafe.Pointer(&sqe[4])) = int32(fd)
	*(*uint32)(unsafe.Pointer(&sqe[8])) = 3 // SOCKET_URING_OP_SETSOCKOPT
	*(*uint32)(unsafe.Pointer(&sqe[16])) = unix.SOL_SOCKET
	*(*uint32)(unsafe.Pointer(&sqe[20])) = uint32(opt)
	*(*uint32)(unsafe.Pointer(&sqe[44])) = 4
	*(*uint64)(unsafe.Pointer(&sqe[48])) = uint64(uintptr(unsafe.Pointer(&val)))
	mask := *(*uint32)(unsafe.Pointer(&sq[u32(sqOff+8)]))
	tailp := (*uint32)(unsafe.Pointer(&sq[u32(sqOff+4)]))
	array := u32(sqOff + 24)
	*(*uint32)(unsafe.Pointer(&sq[array+4*(*tailp&mask)])) = 0
	*tailp = *tailp + 1
	if _, _, e := unix.Syscall6(unix.SYS_IO_URING_ENTER, rfd, 1, 1, 1, 0, 0); e != 0 {
		return fmt.Errorf("enter: %w", e)
	}
	cmask := *(*uint32)(unsafe.Pointer(&cq[u32(cqOff+8)]))
	head := *(*uint32)(unsafe.Pointer(&cq[u32(cqOff)]))
	cqe := u32(cqOff+20) + 16*(head&cmask)
	res := *(*int32)(unsafe.Pointer(&cq[cqe+8]))
	runtime.KeepAlive(&val)
	if res < 0 {
		return unix.Errno(-res)
	}
	return nil
}

// System V shared memory, semaphores and message queues are named by
// number, and any process of the same user may use another's. An agent can
// neither use a segment of a process outside its tree (read it, write it,
// remove it) nor make any of its own, under a Landlock fence too.
func TestSysVIPCRefused(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	ws, outside := workspace(t)
	_ = os.Chown(ws, nobody, nobody)
	_ = os.Chmod(outside, 0o777)
	idFile := filepath.Join(outside, "shm")
	startOutside(t, "VOUCH_EBPF_SHM="+idFile)
	id, err := strconv.Atoi(string(waitFile(t, idFile)))
	if err != nil {
		t.Fatal(err)
	}
	g := addGroup(t, e, nil, `[{"kind": "file", "path": `+q(ws)+`, "ops": ["read", "write"]}]`)
	steps := []step{
		{Op: "landlockfs", Path: ws, To: ws},
		{Op: "shmrw", Pid: id, To: "outside-secret"},
		{Op: "shmrm", Pid: id},
		{Op: "shmget"},
		{Op: "semget"},
		{Op: "msgget"},
	}
	got := runAgentAs(t, e, g, steps, nobody)
	expect(t, steps, got, []unix.Errno{0, unix.EPERM, unix.EPERM, unix.EPERM, unix.EPERM, unix.EPERM})
	time.Sleep(300 * time.Millisecond)
	if data, err := os.ReadFile(idFile + ".changed"); err == nil {
		t.Errorf("the outside process's shared memory changed to %q", data)
	}
	var ds unix.SysvShmDesc
	if _, err := unix.SysvShmCtl(id, unix.IPC_STAT, &ds); err != nil {
		t.Errorf("the outside process's segment is gone: %v", err)
	}
}

// The user's kernel keyring holds secrets other programs of the user
// stored. An agent can neither read nor revoke them, nor add keys.
func TestKeyringOutOfReach(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	ws, outside := workspace(t)
	_ = os.Chown(ws, nobody, nobody)
	_ = os.Chmod(outside, 0o777)
	idFile := filepath.Join(outside, "key")
	startOutside(t, "VOUCH_EBPF_KEY="+idFile)
	id, err := strconv.Atoi(string(waitFile(t, idFile)))
	if err != nil {
		t.Fatal(err)
	}
	g := addGroup(t, e, nil, `[{"kind": "file", "path": `+q(ws)+`, "ops": ["read", "write"]}]`)
	steps := []step{
		{Op: "landlockfs", Path: ws, To: ws},
		{Op: "keyread", To: "keyring-secret"},
		{Op: "keyreadid", Pid: id},
		{Op: "keyrevoke"},
		{Op: "keyadd"},
	}
	got := runAgentAs(t, e, g, steps, nobody)
	// The kernel answers a refused key lookup with "no such key".
	expect(t, steps, got, []unix.Errno{0, unix.ENOKEY, unix.ENOKEY, unix.ENOKEY, unix.ENOKEY})
}

// Watching a folder for changes reports the names of files made in it, so
// it needs read, like listing it. inotify and fanotify both.
func TestWatchingNeedsRead(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	ws, outside := workspace(t)
	_ = os.Chown(ws, nobody, nobody)
	_ = os.Chmod(outside, 0o755)
	g := addGroup(t, e, nil, `[{"kind": "file", "path": `+q(ws)+`, "ops": ["read", "write"]}]`)
	out := filepath.Join(ws, "names")
	steps := []step{
		{Op: "landlockfs", Path: ws, To: ws},
		{Op: "read", Path: outside},
		{Op: "inotifyadd", Path: ws},
		{Op: "fanotify", Path: outside},
		{Op: "inotify", Path: outside, To: out},
	}
	done := make(chan []int, 1)
	go func() { done <- runAgentAs(t, e, g, steps, nobody) }()
	for i := 0; i < 500; i++ {
		if _, err := os.Stat(out + ".ready"); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = os.WriteFile(filepath.Join(outside, "salary-review-alice.pdf"), []byte("x"), 0o600)
	got := <-done
	expect(t, steps, got, []unix.Errno{0, unix.EPERM, 0, unix.EPERM, unix.EPERM})
	if names, err := os.ReadFile(out); err == nil {
		t.Errorf("the agent learned %q in a folder it may not read", names)
	}
}

// An agent working inside the user's fscrypt-encrypted home cannot remove
// the home's key, which would lock every file in it for every program of
// the user, nor add keys of its own.
func TestFscryptKeysUnchanged(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	root := filepath.Join(openTempDir(t), "enc")
	mountImage(t, "/img/ext4enc.img", root, "ext4", "")
	dir, err := os.MkdirTemp(root, "t-")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(dir, 0o777)
	home := filepath.Join(dir, "home")
	startOutside(t, "VOUCH_EBPF_FSCRYPT="+home)
	for i := 0; i < 500; i++ {
		if _, err := os.Stat(home + ".ready"); err == nil {
			break
		}
		if data, err := os.ReadFile(home + ".err"); err == nil {
			t.Fatalf("setting up the encrypted home: %s", data)
		}
		time.Sleep(10 * time.Millisecond)
	}
	private := filepath.Join(home, "private")
	if data, err := os.ReadFile(private); err != nil || string(data) != "home-data" {
		t.Fatalf("before: %q %v", data, err)
	}
	ws := filepath.Join(home, "ws")
	g := addGroup(t, e, nil, `[{"kind": "file", "path": `+q(ws)+`, "ops": ["read", "write"]}]`)
	steps := []step{
		{Op: "read", Path: private},
		{Op: "fscryptremove", Path: ws},
		{Op: "fscryptadd", Path: ws},
	}
	got := runAgentAs(t, e, g, steps, nobody)
	expect(t, steps, got, []unix.Errno{unix.EPERM, unix.EPERM, unix.EPERM})
	// Drop cached file contents, so a removed key would show.
	_ = os.WriteFile("/proc/sys/vm/drop_caches", []byte("3"), 0)
	if data, err := os.ReadFile(private); err != nil || string(data) != "home-data" {
		t.Errorf("the encrypted home is locked: %q %v", data, err)
	}
}

// TCP Fast Open makes the connection inside sendto(); the connection rules
// still judge it.
func TestFastOpenJudged(t *testing.T) {
	e := newEnforcer(t)
	_ = os.WriteFile("/proc/sys/net/ipv4/tcp_fastopen", []byte("3"), 0)
	_, port := listen(t)
	ws, _ := workspace(t)
	g := addGroup(t, e, nil, `[{"kind": "file", "path": `+q(ws)+`, "ops": ["read", "write"]}]`)
	steps := []step{{Op: "tfo", Addr: "127.0.0.1:" + strconv.Itoa(port)}}
	got := runAgentAs(t, e, g, steps, nobody)
	expect(t, steps, got, []unix.Errno{unix.EPERM})
}

// SO_PASSCRED turned on through io_uring meets the same refusal as through
// setsockopt(), so a Unix pair end still gets no name.
func TestUringSetsockoptJudged(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	ws, _ := workspace(t)
	g := addGroup(t, e, nil, `[{"kind": "file", "path": `+q(ws)+`, "ops": ["read", "write"]}]`)
	steps := []step{{Op: "uringpasscred"}}
	got := runAgentAs(t, e, g, steps, nobody)
	expect(t, steps, got, []unix.Errno{unix.EPERM})
}

// startQueue starts a process outside the agent's tree with a POSIX message
// queue called name, and waits until it is ready.
func startQueue(t *testing.T, outside, name string) string {
	t.Helper()
	mark := filepath.Join(outside, name)
	startOutside(t, "VOUCH_EBPF_MQ="+mark)
	for i := 0; ; i++ {
		if data, _ := os.ReadFile(mark); string(data) == "ready" {
			return mark
		}
		if data, err := os.ReadFile(mark + ".err"); err == nil || i > 500 {
			t.Fatalf("the outside queue did not start: %s", data)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// POSIX message queues are files in the kernel's own mqueue mount, which
// no rule names. An agent neither reads another process's queue, nor
// removes it, nor makes queues of its own, which would use up the
// machine-wide limit every user shares. With or without a Landlock fence.
func TestPosixMessageQueuesRefused(t *testing.T) {
	for _, fenced := range []bool{true, false} {
		t.Run(fmt.Sprintf("landlock=%v", fenced), func(t *testing.T) {
			e := newEnforcer(t)
			needFiles(t, e)
			ws, outside := workspace(t)
			_ = os.Chown(ws, nobody, nobody)
			_ = os.Chmod(outside, 0o777)
			name := fmt.Sprintf("vouch-ebpf-q-%v", fenced)
			mark := startQueue(t, outside, name)
			g := addGroup(t, e, nil, `[{"kind": "file", "path": `+q(ws)+`, "ops": ["read", "write"]}]`)
			first := step{Op: "landlockfs", Path: ws, To: ws}
			if !fenced {
				first = step{Op: "read", Path: ws}
			}
			steps := []step{
				first,
				{Op: "mqdrain", Path: name, To: "outside-secret"},
				{Op: "mqcreate", Path: name + "-agent", Count: 3},
				{Op: "mqunlink", Path: name},
			}
			got := runAgentAs(t, e, g, steps, nobody)
			drain := unix.EPERM
			if fenced {
				// Landlock refuses the open first, with its own error.
				drain = unix.EACCES
			}
			expect(t, steps, got, []unix.Errno{0, drain, unix.EPERM, unix.EPERM})
			if f, err := mqOpen(name+"-agent", unix.O_RDONLY, false); err == nil {
				unix.Close(f)
				_ = mqUnlink(name + "-agent")
				t.Errorf("the agent made a message queue")
			}
			time.Sleep(300 * time.Millisecond)
			if gone, err := os.ReadFile(mark + ".gone"); err == nil {
				t.Errorf("the outside process's queue was removed: %s", gone)
			}
			fd, err := mqOpen(name, unix.O_RDONLY|unix.O_NONBLOCK, false)
			if err != nil {
				t.Fatalf("the outside queue: %v", err)
			}
			defer unix.Close(fd)
			var attr mqAttr
			_, _, _ = unix.Syscall(unix.SYS_MQ_GETSETATTR, uintptr(fd), 0, uintptr(unsafe.Pointer(&attr)))
			if attr.CurMsgs != 1 {
				t.Errorf("the outside queue holds %d messages, want 1", attr.CurMsgs)
			}
		})
	}
}

// A read rule on "/" does not reach message queues, whose paths inside the
// mqueue mount would read as "/<name>".
func TestMessageQueueIsNotAFileUnderSlash(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	ws, outside := workspace(t)
	_ = os.Chown(ws, nobody, nobody)
	_ = os.Chmod(outside, 0o777)
	name := "vouch-ebpf-alias"
	startQueue(t, outside, name)
	g := addGroup(t, e, nil, `[
		{"kind": "file", "path": "/", "ops": ["read"]},
		{"kind": "file", "path": `+q(ws)+`, "ops": ["read", "write"]}
	]`)
	steps := []step{{Op: "mqdrain", Path: name, To: "outside-secret"}}
	got := runAgentAs(t, e, g, steps, nobody)
	expect(t, steps, got, []unix.Errno{unix.EPERM})
}
