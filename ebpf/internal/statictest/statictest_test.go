package statictest

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// A binary built without cgo passes, and one linked to the C library is
// refused.
func TestCheck(t *testing.T) {
	dir := t.TempDir()
	build := func(name, cgo, source string) string {
		t.Helper()
		src := filepath.Join(dir, name+".go")
		if err := os.WriteFile(src, []byte(source), 0o644); err != nil {
			t.Fatal(err)
		}
		out := filepath.Join(dir, name)
		cmd := exec.Command("go", "build", "-o", out, src)
		cmd.Env = append(os.Environ(), "CGO_ENABLED="+cgo, "GOFLAGS=")
		if msg, err := cmd.CombinedOutput(); err != nil {
			t.Skipf("cannot build the %s program here: %v\n%s", name, err, msg)
		}
		return out
	}
	if err := check(build("static", "0", "package main\n\nfunc main() {}\n")); err != nil {
		t.Errorf("a static binary was refused: %v", err)
	}
	if err := check(build("dynamic", "1", "package main\n\nimport \"C\"\n\nfunc main() {}\n")); err == nil {
		t.Error("a binary linked to the C library was accepted")
	}
}
