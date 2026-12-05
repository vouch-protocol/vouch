package enforcer

import (
	"os"
	"path/filepath"
	"testing"
)

// The tree's limits never go above the lowest limit set on the launcher's
// cgroup or on any cgroup above it, and a path with ".." cannot climb out
// of the cgroup mount.
func TestTreeLimitsCappedAtLaunchersCgroup(t *testing.T) {
	mount := t.TempDir()
	write := func(rel, file, value string) {
		t.Helper()
		dir := filepath.Join(mount, rel)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, file), []byte(value+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("user.slice", "memory.max", "max")
	write("user.slice", "pids.max", "500")
	write("user.slice/user-1000.slice", "memory.max", "2147483648")
	write("user.slice/user-1000.slice", "pids.max", "max")
	write("user.slice/user-1000.slice/session-1.scope", "memory.max", "max")

	mem, pids := capLimits(mount, "/user.slice/user-1000.slice/session-1.scope", 1<<40, DefaultPidsMax)
	if mem != 2147483648 || pids != 500 {
		t.Fatalf("got memory %d and pids %d, want 2147483648 and 500", mem, pids)
	}

	// Lower defaults stay as they are.
	mem, pids = capLimits(mount, "/user.slice/user-1000.slice", 1<<20, 100)
	if mem != 1<<20 || pids != 100 {
		t.Fatalf("got memory %d and pids %d, want the defaults", mem, pids)
	}

	// No limits anywhere: the defaults.
	mem, pids = capLimits(mount, "/elsewhere", 1<<40, DefaultPidsMax)
	if mem != 1<<40 || pids != DefaultPidsMax {
		t.Fatalf("got memory %d and pids %d, want the defaults", mem, pids)
	}

	// ".." stays inside the mount: a limit outside it is never read.
	outside := filepath.Dir(mount)
	if err := os.WriteFile(filepath.Join(outside, "pids.max"), []byte("1\n"), 0o644); err == nil {
		defer os.Remove(filepath.Join(outside, "pids.max"))
	}
	_, pids = capLimits(mount, "/../../..", 1<<40, DefaultPidsMax)
	if pids != DefaultPidsMax {
		t.Fatalf("a limit outside the cgroup mount was read: pids %d", pids)
	}
}
