//go:build vouch_ebpf_integration

// Tests for the launcher protocol of `vouch-ebpf serve`. They load kernel
// programs, so they run as administrator in the throwaway virtual machine or
// on a disposable CI runner. Build them with CGO_ENABLED=0 (see
// internal/statictest).
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vouch-protocol/vouch/ebpf/internal/statictest"
	"github.com/vouch-protocol/vouch/ebpf/rules"
)

func TestMain(m *testing.M) {
	if addr := os.Getenv("VOUCH_EBPF_CONNECT"); addr != "" {
		// The agent: wait to be placed, then connect to each address and
		// print one errno per address.
		var b [1]byte
		_, _ = os.Stdin.Read(b[:])
		var codes []int
		for _, a := range strings.Split(addr, ",") {
			codes = append(codes, connectErrno(a))
		}
		data, _ := json.Marshal(codes)
		_, _ = os.Stdout.Write(data)
		if os.Getenv("VOUCH_EBPF_LINGER") == "1" {
			// Stay alive until something ends this process.
			_ = os.Stdout.Close()
			select {}
		}
		os.Exit(0)
	}
	statictest.Require()
	os.Exit(m.Run())
}

func connectErrno(addr string) int {
	conn, err := net.DialTimeout("tcp4", addr, 2*time.Second)
	if err == nil {
		conn.Close()
		return 0
	}
	var errno unix.Errno
	if errors.As(err, &errno) {
		return int(errno)
	}
	return -1
}

func required(feature string) bool {
	for _, f := range strings.Split(os.Getenv("VOUCH_EBPF_REQUIRE"), ",") {
		if strings.TrimSpace(f) == feature {
			return true
		}
	}
	return false
}

func listen(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

type served struct {
	in    io.WriteCloser
	out   *bufio.Reader
	done  chan int
	audit *os.File
}

func startServe(t *testing.T, request any) (*served, map[string]any) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs administrator rights")
	}
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	audit, err := os.CreateTemp(t.TempDir(), "audit")
	if err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Dup(int(audit.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	s := &served{in: inW, out: bufio.NewReader(outR), done: make(chan int, 1), audit: audit}
	go func() {
		s.done <- serve([]string{"--audit-fd", fmt.Sprint(fd)}, inR, outW)
		outW.Close()
	}()
	if m, ok := request.(map[string]any); ok {
		if _, named := m["launcher"]; !named {
			// The helper runs inside this process, which is its launcher.
			m["launcher"] = os.Getpid()
		}
	}
	line, _ := json.Marshal(request)
	if _, err := inW.Write(append(line, '\n')); err != nil {
		t.Fatal(err)
	}
	return s, s.next(t)
}

func (s *served) next(t *testing.T) map[string]any {
	t.Helper()
	line, err := s.out.ReadBytes('\n')
	if err != nil {
		t.Fatalf("reading the helper: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(line, &m); err != nil {
		t.Fatalf("helper said %q: %v", line, err)
	}
	return m
}

func grantWith(scope string) json.RawMessage {
	return json.RawMessage(`{"type": ["VerifiableCredential"], "credentialSubject": {"intent": {"action": "run", "kernelScope": ` + scope + `}}}`)
}

func digestOf(t *testing.T, g json.RawMessage) string {
	t.Helper()
	set, err := rules.CompileGrant(g)
	if err != nil {
		t.Fatal(err)
	}
	return set.Digest()
}

func TestServeEnforcesAndAudits(t *testing.T) {
	allowed, other := listen(t), listen(t)
	root := grantWith(fmt.Sprintf(`[{"kind": "connect", "host": "127.0.0.1", "port": %d}, {"kind": "connect", "host": "127.0.0.1", "port": %d}]`, allowed, other))
	leaf := grantWith(fmt.Sprintf(`[{"kind": "connect", "host": "127.0.0.1", "port": %d}]`, allowed))
	s, status := startServe(t, map[string]any{
		"grants":  []json.RawMessage{root, leaf},
		"digests": []string{digestOf(t, root), digestOf(t, leaf)},
	})
	if status["status"] != "ready" {
		if status["status"] == "off" && !required("network") {
			t.Skipf("kernel enforcement is off: %v", status["reason"])
		}
		t.Fatalf("helper status %v", status)
	}
	if status["network"] != "on" {
		t.Fatalf("network enforcement is %v", status["network"])
	}

	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), fmt.Sprintf("VOUCH_EBPF_CONNECT=127.0.0.1:%d,127.0.0.1:%d", allowed, other))
	stdin, _ := cmd.StdinPipe()
	var out strings.Builder
	cmd.Stdout = &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(s.in, "{\"place\": %d}\n", cmd.Process.Pid)
	if placed := s.next(t); placed["placed"] != float64(cmd.Process.Pid) {
		_ = cmd.Process.Kill()
		t.Fatalf("place answered %v", placed)
	}
	// A process the launcher did not start is never moved.
	fmt.Fprintf(s.in, "{\"place\": 1}\n")
	if refused := s.next(t); refused["status"] != "error" {
		t.Fatalf("placing process 1 answered %v", refused)
	}
	_, _ = stdin.Write([]byte{1})
	_ = stdin.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	var codes []int
	if err := json.Unmarshal([]byte(out.String()), &codes); err != nil {
		t.Fatalf("agent said %q", out.String())
	}
	// The root grant allows both ports; the leaf grant, where the agent
	// runs, allows only the first.
	if codes[0] != 0 || codes[1] != int(unix.EPERM) {
		t.Fatalf("connect results %v, want [0 %d]", codes, unix.EPERM)
	}

	s.in.Close()
	if done := s.next(t); done["status"] != "done" {
		t.Fatalf("closing answered %v", done)
	}
	if code := <-s.done; code != 0 {
		t.Fatalf("serve returned %d", code)
	}
	data, err := os.ReadFile(s.audit.Name())
	if err != nil {
		t.Fatal(err)
	}
	var allow, deny, summary bool
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var ev map[string]any
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("audit line %q is not JSON", line)
		}
		switch {
		case ev["type"] == "summary":
			summary = true
		case ev["decision"] == "allow" && ev["object"] == fmt.Sprintf("127.0.0.1:%d", allowed):
			allow = true
		case ev["decision"] == "deny" && ev["object"] == fmt.Sprintf("127.0.0.1:%d", other):
			deny = true
		}
	}
	if !allow || !deny || !summary {
		t.Fatalf("audit file is missing lines (allow %v, deny %v, summary %v):\n%s", allow, deny, summary, data)
	}
}

func TestServeRefusesTamperedDigest(t *testing.T) {
	g := grantWith(`[{"kind": "connect", "host": "127.0.0.1", "port": 9}]`)
	tampered := grantWith(`[{"kind": "connect", "host": "127.0.0.1", "port": 10}]`)
	s, status := startServe(t, map[string]any{
		"grants":  []json.RawMessage{tampered},
		"digests": []string{digestOf(t, g)},
	})
	if status["status"] != "refused" || !strings.Contains(fmt.Sprint(status["reason"]), "does not match") {
		t.Fatalf("a grant that does not match its digest answered %v", status)
	}
	s.in.Close()
	<-s.done
}

func TestServeRefusesWiderChild(t *testing.T) {
	root := grantWith(`[{"kind": "connect", "host": "127.0.0.1", "port": 9}]`)
	wider := grantWith(`[{"kind": "connect", "host": "127.0.0.1", "port": 9}, {"kind": "connect", "host": "127.0.0.1", "port": 10}]`)
	s, status := startServe(t, map[string]any{
		"grants":  []json.RawMessage{root, wider},
		"digests": []string{digestOf(t, root), digestOf(t, wider)},
	})
	if status["status"] != "refused" || !strings.Contains(fmt.Sprint(status["reason"]), "wider") {
		t.Fatalf("a wider child grant answered %v", status)
	}
	s.in.Close()
	<-s.done
}
