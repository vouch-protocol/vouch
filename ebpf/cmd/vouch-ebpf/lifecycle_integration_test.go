//go:build vouch_ebpf_integration

// Tests for the helper as its own process: signals do not end it, closing
// its input always ends the agent's tree, and it moves only the launcher's
// own agent.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

type helperProc struct {
	cmd *exec.Cmd
	in  io.WriteCloser
	out *bufio.Reader
}

func startHelper(t *testing.T, request map[string]any) (*helperProc, map[string]any) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs administrator rights")
	}
	cmd := exec.Command("/bin/vouch-ebpf", "serve", "--events")
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Skipf("no helper binary: %v", err)
	}
	h := &helperProc{cmd: cmd, in: in, out: bufio.NewReader(out)}
	t.Cleanup(func() {
		_ = h.in.Close()
		_ = h.cmd.Process.Kill()
		_ = h.cmd.Wait()
	})
	line, _ := json.Marshal(request)
	if _, err := in.Write(append(line, '\n')); err != nil {
		t.Fatal(err)
	}
	return h, h.next(t)
}

// next returns the next reply that is not a decision.
func (h *helperProc) next(t *testing.T) map[string]any {
	t.Helper()
	for {
		line, err := h.out.ReadBytes('\n')
		if err != nil {
			t.Fatalf("reading the helper: %v", err)
		}
		var m map[string]any
		if err := json.Unmarshal(line, &m); err != nil {
			t.Fatalf("helper said %q", line)
		}
		if _, ok := m["event"]; !ok {
			return m
		}
	}
}

func ready(t *testing.T, status map[string]any) {
	t.Helper()
	if status["status"] != "ready" {
		if status["status"] == "off" && !required("network") {
			t.Skipf("kernel enforcement is off: %v", status["reason"])
		}
		t.Fatalf("helper status %v", status)
	}
}

// Interrupt, hang-up and terminate signals, as a terminal or sudo would send
// them, leave the helper and its rules in place. Only closing its input ends
// the session, and then the agent's tree ends with it.
func TestHelperOutlivesSignalsAndEndsTheTree(t *testing.T) {
	allowed, other := listen(t), listen(t)
	g := grantWith(fmt.Sprintf(`[{"kind": "connect", "host": "127.0.0.1", "port": %d}]`, allowed))
	h, status := startHelper(t, map[string]any{
		"launcher": os.Getpid(), "grants": []json.RawMessage{g}, "digests": []string{digestOf(t, g)},
	})
	ready(t, status)

	agent := exec.Command(os.Args[0])
	agent.Env = append(os.Environ(), fmt.Sprintf("VOUCH_EBPF_CONNECT=127.0.0.1:%d", other), "VOUCH_EBPF_LINGER=1")
	agentIn, _ := agent.StdinPipe()
	agentOut, _ := agent.StdoutPipe()
	if err := agent.Start(); err != nil {
		t.Fatal(err)
	}
	output := make(chan []byte, 1)
	exited := make(chan error, 1)
	go func() {
		data, _ := io.ReadAll(agentOut)
		output <- data
		exited <- agent.Wait()
	}()
	fmt.Fprintf(h.in, "{\"place\": %d}\n", agent.Process.Pid)
	if placed := h.next(t); placed["placed"] != float64(agent.Process.Pid) {
		t.Fatalf("place answered %v", placed)
	}
	// A second placement in the same session is refused.
	fmt.Fprintf(h.in, "{\"place\": %d}\n", agent.Process.Pid)
	if again := h.next(t); again["status"] != "error" {
		t.Fatalf("a second placement answered %v", again)
	}

	for _, sig := range []unix.Signal{unix.SIGTERM, unix.SIGINT, unix.SIGHUP, unix.SIGQUIT} {
		if err := h.cmd.Process.Signal(sig); err != nil {
			t.Fatalf("signal %v: %v", sig, err)
		}
	}
	time.Sleep(300 * time.Millisecond)
	if err := h.cmd.Process.Signal(unix.Signal(0)); err != nil {
		t.Fatalf("the helper did not outlive the signals: %v", err)
	}

	// The rules still hold: the agent's connection is refused.
	_, _ = agentIn.Write([]byte{1})
	var codes []int
	select {
	case data := <-output:
		if err := json.Unmarshal(data, &codes); err != nil {
			t.Fatalf("agent said %q", data)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the agent did not answer")
	}
	if len(codes) != 1 || codes[0] != int(unix.EPERM) {
		t.Fatalf("after the signals the agent's connection gave %v, want [%d]", codes, unix.EPERM)
	}

	// Closing the helper's input ends the tree, lingering agent included.
	_ = h.in.Close()
	if done := h.next(t); done["status"] != "done" {
		t.Fatalf("closing answered %v", done)
	}
	select {
	case err := <-exited:
		if err == nil || !strings.Contains(err.Error(), "killed") {
			t.Fatalf("the agent was not ended with the tree: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the agent outlived the helper's session")
	}
	_ = h.cmd.Wait()
}

// The helper refuses a launcher that did not start it, and places only a
// direct child of the launcher.
func TestHelperPlacesOnlyTheLaunchersChild(t *testing.T) {
	allowed := listen(t)
	g := grantWith(fmt.Sprintf(`[{"kind": "connect", "host": "127.0.0.1", "port": %d}]`, allowed))
	request := func(launcher int) map[string]any {
		return map[string]any{"launcher": launcher, "grants": []json.RawMessage{g}, "digests": []string{digestOf(t, g)}}
	}
	for _, launcher := range []int{0, 1} {
		_, status := startHelper(t, request(launcher))
		if status["status"] != "refused" {
			t.Fatalf("launcher %d answered %v", launcher, status)
		}
	}

	h, status := startHelper(t, request(os.Getpid()))
	ready(t, status)
	// A grandchild of the launcher, started by a child.
	sh := testProc("spawn")
	out, _ := sh.StdoutPipe()
	if err := sh.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sh.Process.Kill(); _ = sh.Wait() })
	var grandchild int
	if _, err := fmt.Fscan(out, &grandchild); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Kill(grandchild, unix.SIGKILL) })
	for _, pid := range []int{grandchild, h.cmd.Process.Pid, os.Getpid(), 1} {
		fmt.Fprintf(h.in, "{\"place\": %d}\n", pid)
		if reply := h.next(t); reply["status"] != "error" {
			t.Fatalf("placing process %d answered %v", pid, reply)
		}
	}
	// The child itself is accepted.
	fmt.Fprintf(h.in, "{\"place\": %d}\n", sh.Process.Pid)
	if reply := h.next(t); reply["placed"] != float64(sh.Process.Pid) {
		t.Fatalf("placing the launcher's child answered %v", reply)
	}
}

// The kernel never picks the helper when memory runs out, and the agent's
// tree has limits of its own, so an agent that uses up memory is stopped
// inside its tree and cannot get the helper ended.
func TestHelperSparedByOutOfMemoryAndTreeLimited(t *testing.T) {
	allowed := listen(t)
	g := grantWith(fmt.Sprintf(`[{"kind": "connect", "host": "127.0.0.1", "port": %d}]`, allowed))
	h, status := startHelper(t, map[string]any{
		"launcher": os.Getpid(), "grants": []json.RawMessage{g}, "digests": []string{digestOf(t, g)},
	})
	ready(t, status)
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/oom_score_adj", h.cmd.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(data)) != "-1000" {
		t.Fatalf("the helper's oom_score_adj is %s, want -1000", data)
	}
	limits, ok := status["limits"].(map[string]any)
	if !ok {
		t.Fatalf("the ready line has no limits: %v", status)
	}
	if mem, _ := limits["memoryMax"].(float64); mem <= 0 {
		t.Fatalf("no memory limit: %v", limits)
	}
	if pids, _ := limits["pidsMax"].(float64); pids <= 0 {
		t.Fatalf("no process limit: %v", limits)
	}
	// The launcher can end the whole tree at once: the ready line names the
	// root group's cgroup.kill, which the helper handed to its user.
	groups, _ := status["groups"].([]any)
	if len(groups) == 0 {
		t.Fatalf("the ready line has no groups: %v", status)
	}
	first, _ := groups[0].(map[string]any)
	root, _ := first["cgroup"].(string)
	kill := filepath.Join(root, "cgroup.kill")
	if _, err := os.Stat(kill); err == nil {
		if got, _ := status["killFile"].(string); got != kill {
			t.Fatalf("the ready line names kill file %q, want %q", got, kill)
		}
	}
}
