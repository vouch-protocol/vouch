// Command init is the first process of the throwaway virtual machine that
// runs the enforcer's kernel tests. It mounts what the tests need, brings up
// the loopback interface, runs the test binary named on the kernel command
// line, prints its exit code, and powers the machine off.
package main

import (
	"fmt"
	"os"
	"os/exec"
	"strings"

	"golang.org/x/sys/unix"
)

func main() {
	code := run()
	fmt.Printf("\nVOUCH-VMTEST-EXIT=%d\n", code)
	unix.Sync()
	_ = unix.Reboot(unix.LINUX_REBOOT_CMD_POWER_OFF)
	select {}
}

func run() int {
	mounts := []struct{ source, target, fstype string }{
		{"proc", "/proc", "proc"},
		{"sysfs", "/sys", "sysfs"},
		{"devtmpfs", "/dev", "devtmpfs"},
		{"tmpfs", "/tmp", "tmpfs"},
		{"cgroup2", "/sys/fs/cgroup", "cgroup2"},
		{"securityfs", "/sys/kernel/security", "securityfs"},
		{"bpf", "/sys/fs/bpf", "bpf"},
		{"tracefs", "/sys/kernel/tracing", "tracefs"},
	}
	for _, m := range mounts {
		_ = os.MkdirAll(m.target, 0o755)
		if err := unix.Mount(m.source, m.target, m.fstype, 0, ""); err != nil {
			fmt.Printf("vmtest: mount %s: %v\n", m.target, err)
		}
	}
	if err := loopbackUp(); err != nil {
		fmt.Printf("vmtest: loopback: %v\n", err)
	}
	loadModules("/ko")
	cmdline, _ := os.ReadFile("/proc/cmdline")
	var tests, args []string
	env := []string{"PATH=/bin:/", "HOME=/tmp", "TMPDIR=/tmp", "VOUCH_EBPF_VM=1"}
	for _, field := range strings.Fields(string(cmdline)) {
		if v, ok := strings.CutPrefix(field, "vouch.test="); ok {
			tests = append(tests, v)
		}
		if v, ok := strings.CutPrefix(field, "vouch.arg="); ok {
			args = append(args, v)
		}
		if v, ok := strings.CutPrefix(field, "vouch.env="); ok {
			env = append(env, v)
		}
	}
	if lsm, err := os.ReadFile("/sys/kernel/security/lsm"); err == nil {
		fmt.Printf("vmtest: kernel %s, active security modules: %s\n", release(), strings.TrimSpace(string(lsm)))
	}
	if len(tests) == 0 {
		fmt.Println("vmtest: no vouch.test= on the kernel command line")
		return 2
	}
	code := 0
	for _, test := range tests {
		fmt.Printf("vmtest: running %s\n", test)
		cmd := exec.Command(test, args...)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		cmd.Dir = "/tmp"
		cmd.Env = env
		if err := cmd.Run(); err != nil {
			if exit, ok := err.(*exec.ExitError); ok {
				code = exit.ExitCode()
			} else {
				fmt.Printf("vmtest: %v\n", err)
				code = 2
			}
		}
	}
	return code
}

// loadModules loads every module in dir, retrying until a round loads
// nothing more, so modules load after the ones they depend on.
func loadModules(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	pending := map[string]bool{}
	for _, e := range entries {
		pending[e.Name()] = true
	}
	var loaded []string
	for progress := true; progress && len(pending) > 0; {
		progress = false
		for name := range pending {
			f, err := os.Open(dir + "/" + name)
			if err != nil {
				delete(pending, name)
				continue
			}
			flags := 0
			if strings.HasSuffix(name, ".zst") {
				flags = unix.MODULE_INIT_COMPRESSED_FILE
			}
			err = unix.FinitModule(int(f.Fd()), "", flags)
			f.Close()
			if err == nil || err == unix.EEXIST {
				delete(pending, name)
				loaded = append(loaded, name)
				progress = true
			}
		}
	}
	fmt.Printf("vmtest: modules loaded: %s\n", strings.Join(loaded, " "))
	for name := range pending {
		fmt.Printf("vmtest: module %s did not load\n", name)
	}
}

func release() string {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return "?"
	}
	return unix.ByteSliceToString(u.Release[:])
}

func loopbackUp() error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	ifr, err := unix.NewIfreq("lo")
	if err != nil {
		return err
	}
	if err := unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, ifr); err != nil {
		return err
	}
	ifr.SetUint16(ifr.Uint16() | unix.IFF_UP)
	return unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, ifr)
}
