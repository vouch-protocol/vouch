// Command vmtest runs the enforcer's kernel tests inside a throwaway virtual
// machine, so they can load kernel programs as administrator without
// touching the machine they run on.
//
//	go run ./vmtest -kernel /path/to/vmlinuz [-qemu qemu-system-x86_64] [-lsm landlock,bpf] [-run Regexp]
//	                [-require files,network,protocols,images] [-modules DIR] [-images DIR]
//	                [-append "preempt=full"]
//
// It builds the test binary and a small init program, packs them into an
// initial RAM disk, boots the kernel under QEMU with "bpf" in the lsm= boot
// setting (plus anything in -append or $VMTEST_APPEND, such as preempt=full),
// and exits with the tests' exit code. It uses KVM when /dev/kvm is
// usable and plain emulation otherwise.
//
// -images (or $VMTEST_IMG) names a folder of file system images, such as
// btrfs.img and ext4.img, that the tests mount from /img inside the virtual
// machine. Their file system modules (btrfs and what it needs) go in
// -modules.
package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

func main() {
	kernel := flag.String("kernel", "", "kernel image to boot (required)")
	qemu := flag.String("qemu", "qemu-system-x86_64", "QEMU command (a path, or a wrapper script)")
	lsm := flag.String("lsm", "landlock,lockdown,yama,bpf", "the kernel's lsm= boot setting")
	run := flag.String("run", "", "only run tests matching this regular expression")
	timeout := flag.Duration("timeout", 20*time.Minute, "give up after this long")
	memory := flag.String("m", "1G", "guest memory")
	require := flag.String("require", "", "fail, rather than skip, when these features are missing (files,network,protocols,images)")
	modules := flag.String("modules", "", "folder of kernel modules (.ko or .ko.zst) to load first, such as sctp and can-raw")
	images := flag.String("images", os.Getenv("VMTEST_IMG"), "folder of file system images the tests mount from /img (default $VMTEST_IMG)")
	appendArgs := flag.String("append", os.Getenv("VMTEST_APPEND"), "more kernel boot settings, such as preempt=full (default $VMTEST_APPEND)")
	flag.Parse()
	if *kernel == "" {
		fmt.Fprintln(os.Stderr, "vmtest: -kernel is required")
		os.Exit(2)
	}
	code, err := runVM(*kernel, *qemu, *lsm, *run, *require, *memory, *modules, *images, *appendArgs, *timeout)
	if err != nil {
		fmt.Fprintln(os.Stderr, "vmtest:", err)
		os.Exit(2)
	}
	os.Exit(code)
}

func runVM(kernel, qemu, lsm, run, require, memory, modules, images, extra string, timeout time.Duration) (int, error) {
	work, err := os.MkdirTemp("", "vouch-vmtest-")
	if err != nil {
		return 0, err
	}
	defer os.RemoveAll(work)

	env := append(os.Environ(), "CGO_ENABLED=0")
	build := func(args ...string) error {
		cmd := exec.Command("go", args...)
		cmd.Env = env
		cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
		return cmd.Run()
	}
	testBin := filepath.Join(work, "enforcer.test")
	if err := build("test", "-c", "-tags", "vouch_ebpf_integration", "-o", testBin, "./enforcer"); err != nil {
		return 0, fmt.Errorf("building the tests: %w", err)
	}
	initBin := filepath.Join(work, "init")
	if err := build("build", "-o", initBin, "./vmtest/init"); err != nil {
		return 0, fmt.Errorf("building init: %w", err)
	}
	serveBin := filepath.Join(work, "serve.test")
	if err := build("test", "-c", "-tags", "vouch_ebpf_integration", "-o", serveBin, "./cmd/vouch-ebpf"); err != nil {
		return 0, fmt.Errorf("building the helper tests: %w", err)
	}
	helperBin := filepath.Join(work, "vouch-ebpf")
	if err := build("build", "-o", helperBin, "./cmd/vouch-ebpf"); err != nil {
		return 0, fmt.Errorf("building vouch-ebpf: %w", err)
	}

	var archive bytes.Buffer
	w := newCpio(&archive)
	for _, dir := range []string{"dev", "proc", "sys", "tmp", "etc", "bin"} {
		w.dir(dir)
	}
	w.charDevice("dev/console", 5, 1)
	w.charDevice("dev/null", 1, 3)
	for name, src := range map[string]string{"init": initBin, "enforcer.test": testBin, "serve.test": serveBin, "bin/vouch-ebpf": helperBin} {
		data, err := os.ReadFile(src)
		if err != nil {
			return 0, err
		}
		w.file(name, 0o755, data)
	}
	if modules != "" {
		// Kernel modules for protocols the tests try (SCTP, CAN). The init
		// program loads them before the tests run.
		w.dir("ko")
		entries, err := os.ReadDir(modules)
		if err != nil {
			return 0, fmt.Errorf("reading -modules: %w", err)
		}
		for _, ent := range entries {
			name := ent.Name()
			if !strings.HasSuffix(name, ".ko") && !strings.HasSuffix(name, ".ko.zst") {
				continue
			}
			data, err := os.ReadFile(filepath.Join(modules, name))
			if err != nil {
				return 0, err
			}
			w.file("ko/"+name, 0o644, data)
		}
	}
	if images != "" {
		// File system images (btrfs.img, ext4.img) the tests mount through
		// a loop device.
		w.dir("img")
		entries, err := os.ReadDir(images)
		if err != nil {
			return 0, fmt.Errorf("reading -images: %w", err)
		}
		for _, ent := range entries {
			name := ent.Name()
			if !strings.HasSuffix(name, ".img") {
				continue
			}
			data, err := os.ReadFile(filepath.Join(images, name))
			if err != nil {
				return 0, err
			}
			w.file("img/"+name, 0o644, data)
		}
	}
	w.file("etc/hosts", 0o644, []byte("127.0.0.1 localhost\n::1 localhost\n"))
	if err := w.close(); err != nil {
		return 0, err
	}
	initrd := filepath.Join(work, "initramfs.cpio")
	if err := os.WriteFile(initrd, archive.Bytes(), 0o644); err != nil {
		return 0, err
	}

	// Extra boot settings go first, so the ones below win where they meet.
	cmdline := append(strings.Fields(extra), "console=ttyS0", "rdinit=/init", "panic=-1", "lsm="+lsm, "quiet", "loglevel=3",
		"vouch.test=/enforcer.test", "vouch.test=/serve.test", "vouch.arg=-test.v", "vouch.arg=-test.count=1")
	if run != "" {
		cmdline = append(cmdline, "vouch.arg=-test.run="+run)
	}
	if require != "" {
		cmdline = append(cmdline, "vouch.env=VOUCH_EBPF_REQUIRE="+require)
	}
	args := strings.Fields(qemu)
	args = append(args, "-nographic", "-no-reboot", "-nic", "none", "-m", memory, "-smp", "2",
		"-kernel", kernel, "-initrd", initrd, "-append", strings.Join(cmdline, " "))
	if kvmUsable() {
		args = append(args, "-enable-kvm", "-cpu", "host")
	} else {
		args = append(args, "-cpu", "max")
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Stdin = nil
	out, err := cmd.StdoutPipe()
	if err != nil {
		return 0, err
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	code := -1
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		fmt.Println(line)
		if v, ok := strings.CutPrefix(line, "VOUCH-VMTEST-EXIT="); ok {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
				code = n
			}
		}
	}
	waitErr := cmd.Wait()
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return 0, fmt.Errorf("the virtual machine did not finish within %s", timeout)
	}
	if code < 0 {
		return 0, fmt.Errorf("the virtual machine stopped without reporting a result (%v)", waitErr)
	}
	return code, nil
}

func kvmUsable() bool {
	return unix.Access("/dev/kvm", unix.R_OK|unix.W_OK) == nil
}

// cpio writes a "newc" archive, the format the kernel unpacks as its initial
// RAM disk. Every entry belongs to root.
type cpio struct {
	w   io.Writer
	ino int
	err error
}

func newCpio(w io.Writer) *cpio { return &cpio{w: w, ino: 1} }

func (c *cpio) entry(name string, mode uint32, devMajor, devMinor int, data []byte) {
	if c.err != nil {
		return
	}
	nameBytes := len(name) + 1
	header := fmt.Sprintf("070701%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X",
		c.ino, mode, 0, 0, 1, 0, len(data), 0, 0, devMajor, devMinor, nameBytes, 0)
	c.ino++
	var buf bytes.Buffer
	buf.WriteString(header)
	buf.WriteString(name)
	buf.WriteByte(0)
	for buf.Len()%4 != 0 {
		buf.WriteByte(0)
	}
	buf.Write(data)
	for buf.Len()%4 != 0 {
		buf.WriteByte(0)
	}
	_, c.err = c.w.Write(buf.Bytes())
}

func (c *cpio) dir(name string)                         { c.entry(name, unix.S_IFDIR|0o755, 0, 0, nil) }
func (c *cpio) file(name string, perm uint32, d []byte) { c.entry(name, unix.S_IFREG|perm, 0, 0, d) }
func (c *cpio) charDevice(name string, major, minor int) {
	c.entry(name, unix.S_IFCHR|0o600, major, minor, nil)
}

func (c *cpio) close() error {
	c.entry("TRAILER!!!", 0, 0, 0, nil)
	return c.err
}
