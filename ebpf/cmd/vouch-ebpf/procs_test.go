package main

import (
	"fmt"
	"os"
	"os/exec"
	"time"
)

// The test binary doubles as the small processes the tests need, since the
// test virtual machine has no shell or sleep command:
//
//	VOUCH_TEST_PROC=sleep  waits a minute
//	VOUCH_TEST_PROC=spawn  starts a sleeping child, prints its id, waits
func init() {
	switch os.Getenv("VOUCH_TEST_PROC") {
	case "sleep":
		time.Sleep(time.Minute)
		os.Exit(0)
	case "spawn":
		child := exec.Command(os.Args[0])
		child.Env = append(os.Environ(), "VOUCH_TEST_PROC=sleep")
		if err := child.Start(); err != nil {
			os.Exit(3)
		}
		fmt.Println(child.Process.Pid)
		_ = child.Wait()
		os.Exit(0)
	}
}

// testProc starts the test binary as one of the processes above.
func testProc(kind string) *exec.Cmd {
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "VOUCH_TEST_PROC="+kind)
	return cmd
}
