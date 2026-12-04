//go:build vouch_ebpf_integration

// Kernel tests for metadata changes that reach the file system without the
// ordinary system calls: extended attributes and POSIX ACLs set through
// io_uring, and mode, times and owner changed through a descriptor opened
// only for reading.
package enforcer

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// uringXattr submits one io_uring request: op (IORING_OP_FSETXATTR 41 or
// IORING_OP_SETXATTR 42), fd, name, value and path.
func uringXattr(op byte, fd int32, name, value, path []byte) error {
	var params [120]byte
	rfd, _, e := unix.Syscall(unix.SYS_IO_URING_SETUP, 4, uintptr(unsafe.Pointer(&params[0])), 0)
	if e != 0 {
		return e
	}
	defer unix.Close(int(rfd))
	u32 := func(off int) uint32 { return *(*uint32)(unsafe.Pointer(&params[off])) }
	sqEntries, cqEntries := u32(0), u32(4)
	sqOff, cqOff := 40, 80
	sq, err := unix.Mmap(int(rfd), 0, int(u32(sqOff+24))+int(sqEntries)*4, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED|unix.MAP_POPULATE)
	if err != nil {
		return err
	}
	defer unix.Munmap(sq)
	cq, err := unix.Mmap(int(rfd), 0x8000000, int(u32(cqOff+20))+int(cqEntries)*16, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED|unix.MAP_POPULATE)
	if err != nil {
		return err
	}
	defer unix.Munmap(cq)
	sqes, err := unix.Mmap(int(rfd), 0x10000000, int(sqEntries)*64, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED|unix.MAP_POPULATE)
	if err != nil {
		return err
	}
	defer unix.Munmap(sqes)
	sqe := sqes[:64]
	for i := range sqe {
		sqe[i] = 0
	}
	sqe[0] = op
	*(*int32)(unsafe.Pointer(&sqe[4])) = fd
	*(*uint64)(unsafe.Pointer(&sqe[16])) = uint64(uintptr(unsafe.Pointer(&name[0])))
	*(*uint64)(unsafe.Pointer(&sqe[8])) = uint64(uintptr(unsafe.Pointer(&value[0])))
	*(*uint32)(unsafe.Pointer(&sqe[24])) = uint32(len(value))
	if path != nil {
		*(*uint64)(unsafe.Pointer(&sqe[48])) = uint64(uintptr(unsafe.Pointer(&path[0])))
	}
	mask := *(*uint32)(unsafe.Pointer(&sq[u32(sqOff+8)]))
	tailp := (*uint32)(unsafe.Pointer(&sq[u32(sqOff+4)]))
	array := u32(sqOff + 24)
	*(*uint32)(unsafe.Pointer(&sq[array+4*(*tailp&mask)])) = 0
	*tailp = *tailp + 1
	if _, _, e := unix.Syscall6(unix.SYS_IO_URING_ENTER, rfd, 1, 1, 1, 0, 0); e != 0 {
		return e
	}
	cmask := *(*uint32)(unsafe.Pointer(&cq[u32(cqOff+8)]))
	head := *(*uint32)(unsafe.Pointer(&cq[u32(cqOff)]))
	res := *(*int32)(unsafe.Pointer(&cq[u32(cqOff+20)+16*(head&cmask)+8]))
	runtime.KeepAlive(name)
	runtime.KeepAlive(value)
	runtime.KeepAlive(path)
	if res < 0 {
		return unix.Errno(-res)
	}
	return nil
}

func cString0(s string) []byte { return append([]byte(s), 0) }

// A POSIX ACL equal to mode 0666.
var minimalACL0666 = []byte{2, 0, 0, 0, 1, 0, 6, 0, 0xff, 0xff, 0xff, 0xff, 4, 0, 6, 0, 0xff, 0xff, 0xff, 0xff,
	0x20, 0, 6, 0, 0xff, 0xff, 0xff, 0xff}

func metadataStep(s step) error {
	switch s.Op {
	case "uringsetxattr":
		return uringXattr(42, 0, cString0("user.vouch"), []byte("x"), cString0(s.Path))
	case "uringfsetxattr":
		fd, err := unix.Open(s.Path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			return fmt.Errorf("open: %w", err)
		}
		defer unix.Close(fd)
		return uringXattr(41, int32(fd), cString0("user.vouch"), []byte("x"), nil)
	case "uringacl":
		return uringXattr(42, 0, cString0("system.posix_acl_access"), minimalACL0666, cString0(s.Path))
	case "fchmodro":
		fd, err := unix.Open(s.Path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			return fmt.Errorf("open: %w", err)
		}
		defer unix.Close(fd)
		return unix.Fchmod(fd, 0o777)
	case "futimensro":
		fd, err := unix.Open(s.Path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			return fmt.Errorf("open: %w", err)
		}
		defer unix.Close(fd)
		return unix.UtimesNanoAt(fd, "", []unix.Timespec{{Sec: 3}, {Sec: 3}}, unix.AT_EMPTY_PATH)
	case "futimensnull":
		fd, err := unix.Open(s.Path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			return fmt.Errorf("open: %w", err)
		}
		defer unix.Close(fd)
		ts := []unix.Timespec{{Sec: 3}, {Sec: 3}}
		_, _, e := unix.Syscall6(unix.SYS_UTIMENSAT, uintptr(fd), 0, uintptr(unsafe.Pointer(&ts[0])), 0, 0, 0)
		if e != 0 {
			return e
		}
		return nil
	case "fchownro":
		fd, err := unix.Open(s.Path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			return fmt.Errorf("open: %w", err)
		}
		defer unix.Close(fd)
		return unix.Fchown(fd, -1, os.Getgid())
	}
	return fmt.Errorf("unknown step %q", s.Op)
}

// io_uring's SETXATTR and FSETXATTR (and POSIX ACLs through them, which
// change a file's mode) reach the file system without setxattr(), and
// fchmod, futimens and fchown work on a descriptor opened only for reading.
// The kernel programs judge all of them against the rules, with or without
// a Landlock fence.
func TestUringXattrAndReadOnlyDescriptorMetadataRefused(t *testing.T) {
	for _, withLandlock := range []bool{false, true} {
		t.Run(fmt.Sprintf("landlock=%v", withLandlock), func(t *testing.T) {
			e := newEnforcer(t)
			needFiles(t, e)
			ws, outside := workspace(t)
			ro := filepath.Join(filepath.Dir(ws), "ro")
			if err := os.Mkdir(ro, 0o777); err != nil {
				t.Fatal(err)
			}
			_ = os.Chown(ws, nobody, nobody)
			out := filepath.Join(outside, "o")
			rof := filepath.Join(ro, "r")
			wsf := filepath.Join(ws, "w")
			for _, p := range []string{out, rof, wsf} {
				if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
					t.Fatal(err)
				}
				_ = os.Chown(p, nobody, nobody)
			}
			g := addGroup(t, e, nil, `[
				{"kind": "file", "path": `+q(ws)+`, "ops": ["read", "write"]},
				{"kind": "file", "path": `+q(ro)+`, "ops": ["read"]}
			]`)
			steps := []step{
				{Op: "uringsetxattr", Path: out},
				{Op: "uringacl", Path: out},
				{Op: "uringfsetxattr", Path: rof},
				{Op: "uringacl", Path: rof},
				{Op: "uringsetxattr", Path: wsf},
				{Op: "fchmodro", Path: rof},
				{Op: "futimensro", Path: rof},
				{Op: "futimensnull", Path: rof},
				{Op: "fchownro", Path: rof},
			}
			if withLandlock {
				steps = append([]step{{Op: "landlockfs", Path: ws, To: ro}}, steps...)
			}
			got := runAgentAs(t, e, g, steps, nobody)
			want := make([]unix.Errno, len(steps))
			for i, s := range steps {
				if s.Op != "landlockfs" {
					want[i] = unix.EPERM
				}
			}
			expect(t, steps, got, want)
			for i, s := range steps {
				t.Logf("step %d %s %s: errno %d (%v)", i, s.Op, filepath.Base(s.Path), got[i], unix.Errno(got[i]))
			}
			for _, p := range []string{out, rof} {
				var st unix.Stat_t
				_ = unix.Stat(p, &st)
				buf := make([]byte, 8)
				n, xerr := unix.Getxattr(p, "user.vouch", buf)
				t.Logf("%s mode %o xattr %q %v", filepath.Base(p), st.Mode&0o7777, buf[:max(n, 0)], xerr)
				if st.Mode&0o7777 != 0o600 || xerr == nil {
					t.Errorf("%s changed: mode %o, xattr err %v", p, st.Mode&0o7777, xerr)
				}
			}
		})
	}
}
