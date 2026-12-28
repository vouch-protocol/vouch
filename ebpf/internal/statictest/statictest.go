// Package statictest checks how a kernel test binary was built.
package statictest

import (
	"debug/elf"
	"fmt"
	"os"
)

// Require stops the test run unless this binary is statically linked.
//
// The kernel tests start their own binary as the agent, with rules that list
// that one file. A binary that uses the C library also opens the dynamic
// loader and libc.so.6. The rules do not list those, so the enforcer refuses
// them, as it should, and tests fail for a reason that has nothing to do
// with what they check. A test that places the agent just after it starts
// fails only now and then: the libraries load before or after the rules
// apply.
func Require() {
	if err := check("/proc/self/exe"); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}

func check(path string) error {
	f, err := elf.Open(path)
	if err != nil {
		return fmt.Errorf("reading how the test binary was built: %w", err)
	}
	defer f.Close()
	for _, p := range f.Progs {
		if p.Type == elf.PT_INTERP {
			return fmt.Errorf("the kernel tests need a test binary that loads no shared libraries: build it with CGO_ENABLED=0")
		}
	}
	return nil
}
