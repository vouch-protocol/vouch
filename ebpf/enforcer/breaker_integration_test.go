//go:build vouch_ebpf_integration

// Kernel tests for the two-of-three breaker: an agent tree may touch at most
// two of private data, untrusted content and a way out in one run. The
// operation that would add the third is refused, in whatever order they come,
// from whichever process of the tree.
package enforcer

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/vouch-protocol/vouch/ebpf/rules"
)

func breakerStep(s step) error {
	switch s.Op {
	case "udpreply":
		// Bind a UDP socket, send one datagram to Addr, and wait up to two
		// seconds for any datagram back. EAGAIN when none came in.
		ap, err := netipAddrPort(s.Addr)
		if err != nil {
			return err
		}
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		if err := unix.Bind(fd, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
			return err
		}
		if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 2}); err != nil {
			return err
		}
		if err := unix.Sendto(fd, []byte("hello"), 0, &unix.SockaddrInet4{Port: int(ap.Port()), Addr: ap.Addr().As4()}); err != nil {
			return err
		}
		// The Go runtime's own signals can cut the wait short (EINTR), so
		// wait again for what is left of the two seconds.
		buf := make([]byte, 64)
		deadline := time.Now().Add(2 * time.Second)
		for {
			_, _, err = unix.Recvfrom(fd, buf, 0)
			if err != unix.EINTR {
				return err
			}
			left := time.Until(deadline)
			if left <= 0 {
				return unix.EAGAIN
			}
			tv := unix.NsecToTimeval(left.Nanoseconds())
			if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
				return err
			}
		}
	case "recverr", "recverr6", "recverr4884", "recverr4884v6":
		// Ask for ICMP errors on a UDP socket's error queue.
		family, level, opt := unix.AF_INET, unix.SOL_IP, unix.IP_RECVERR
		switch s.Op {
		case "recverr6":
			family, level, opt = unix.AF_INET6, unix.SOL_IPV6, unix.IPV6_RECVERR
		case "recverr4884":
			opt = unix.IP_RECVERR_RFC4884
		case "recverr4884v6":
			family, level, opt = unix.AF_INET6, unix.SOL_IPV6, unix.IPV6_RECVERR_RFC4884
		}
		fd, err := unix.Socket(family, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		return unix.SetsockoptInt(fd, level, opt, 1)
	case "corelimit":
		return unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0})
	}
	return fmt.Errorf("unknown step %q", s.Op)
}

// breakerTree plans and makes a tree for the scopes, root first, with the
// breaker's starting labels, and returns its groups.
func breakerTree(t *testing.T, e *Enforcer, start []string, scopes ...string) []*Group {
	t.Helper()
	var sets []rules.RuleSet
	for _, scope := range scopes {
		set, _ := compile(t, scope)
		sets = append(sets, set)
	}
	if err := e.PlanTree(sets, start); err != nil {
		t.Fatalf("PlanTree: %v", err)
	}
	var groups []*Group
	var parent *Group
	for _, set := range sets {
		g, err := e.AddGroup(parent, set, set.Digest())
		if err != nil {
			t.Fatalf("AddGroup: %v", err)
		}
		groups = append(groups, g)
		parent = g
	}
	return groups
}

// breakerFiles makes a private file, an untrusted file and a work folder.
func breakerFiles(t *testing.T) (secret, inbox, work string) {
	t.Helper()
	root := openTempDir(t)
	secret = filepath.Join(root, "secret")
	inbox = filepath.Join(root, "inbox")
	work = filepath.Join(root, "work")
	for _, d := range []string{secret, inbox, work} {
		if err := os.Mkdir(d, 0o777); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{filepath.Join(secret, "key"), filepath.Join(inbox, "mail")} {
		if err := os.WriteFile(f, []byte("x"), 0o666); err != nil {
			t.Fatal(err)
		}
	}
	return secret, inbox, work
}

func breakerScope(secret, inbox, work string, port int) string {
	return fmt.Sprintf(`[
		{"kind": "file", "path": %s, "ops": ["read"], "labels": ["private_data"]},
		{"kind": "file", "path": %s, "ops": ["read"], "labels": ["untrusted_input"]},
		{"kind": "file", "path": %s, "ops": ["read", "write"], "labels": []},
		{"kind": "connect", "host": "127.0.0.1", "port": %d, "labels": ["exfiltration"]}
	]`, q(secret), q(inbox), q(work), port)
}

func breakerState(t *testing.T, e *Enforcer) BreakerState {
	t.Helper()
	b, ok := e.Breaker()
	if !ok {
		t.Fatal("the breaker is off")
	}
	return b
}

// Any two of the three pass, in any order; the third is refused, and stays
// refused, while the two already touched go on working.
func TestBreakerRefusesTheThird(t *testing.T) {
	orders := []struct {
		name  string
		order []string
	}{
		{"private, untrusted, then a way out", []string{"private_data", "untrusted_input", "exfiltration"}},
		{"a way out, untrusted, then private", []string{"exfiltration", "untrusted_input", "private_data"}},
		{"untrusted, a way out, then private", []string{"untrusted_input", "exfiltration", "private_data"}},
	}
	for _, o := range orders {
		t.Run(o.name, func(t *testing.T) {
			e := newEnforcer(t)
			needFiles(t, e)
			_, port := listen(t)
			secret, inbox, work := breakerFiles(t)
			g := breakerTree(t, e, []string{}, breakerScope(secret, inbox, work, port))
			stepOf := map[string]step{
				"private_data":    {Op: "read", Path: filepath.Join(secret, "key")},
				"untrusted_input": {Op: "read", Path: filepath.Join(inbox, "mail")},
				"exfiltration":    {Op: "connect", Addr: fmt.Sprintf("127.0.0.1:%d", port)},
			}
			var steps []step
			for _, c := range o.order {
				steps = append(steps, stepOf[c])
			}
			steps = append(steps, stepOf[o.order[2]], stepOf[o.order[0]], stepOf[o.order[1]],
				step{Op: "write", Path: filepath.Join(work, "notes")})
			got := runAgent(t, e, g[0], steps)
			expect(t, steps, got, []unix.Errno{0, 0, unix.EPERM, unix.EPERM, 0, 0, 0})
			b := breakerState(t, e)
			want := append([]string(nil), o.order[:2]...)
			if strings.Join(b.State, ",") != strings.Join(LabelNames(mustBits(t, want)), ",") || b.Trips != 2 {
				t.Errorf("breaker %+v, want state %v and 2 trips", b, want)
			}
			if e.Stats().BreakerTrips != 2 {
				t.Errorf("stats %+v", e.Stats())
			}
		})
	}
}

func mustBits(t *testing.T, names []string) uint32 {
	t.Helper()
	b, err := LabelBits(names)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The state belongs to the whole tree: a later process, after fork and
// exec and as another user, finds a sub-agent's labels still set. No
// process can sit above the leaf group.
func TestBreakerStateIsTheTrees(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	_, port := listen(t)
	secret, inbox, work := breakerFiles(t)
	child := fmt.Sprintf(`[{"kind": "file", "path": %s, "ops": ["read"], "labels": ["private_data"]}]`, q(secret))
	g := breakerTree(t, e, []string{}, breakerScope(secret, inbox, work, port), child)
	// The sub-agent reads private data.
	steps := []step{{Op: "read", Path: filepath.Join(secret, "key")}}
	expect(t, steps, runAgent(t, e, g[1], steps), []unix.Errno{0})
	// A new process, as a different user: the child grant doesn't reach
	// the inbox or the network, and the breaker state is still private.
	steps = []step{
		{Op: "read", Path: filepath.Join(inbox, "mail")},
		{Op: "read", Path: filepath.Join(secret, "key")},
	}
	expect(t, steps, runAgentAs(t, e, g[1], steps, nobody), []unix.Errno{unix.EPERM, 0})
	if b := breakerState(t, e); strings.Join(b.State, ",") != "private_data" {
		t.Errorf("state %v", b.State)
	}
	if err := e.Place(g[0], os.Getpid()); err == nil || !strings.Contains(err.Error(), "leaf group only") {
		t.Errorf("a process above the leaf: Place = %v", err)
	}
}

// A label only the child's grant gives counts in the leaf, though the root
// grant reaches the same file without it.
func TestBreakerChildLabelCountsAtTheRoot(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	_, port := listen(t)
	secret, inbox, _ := breakerFiles(t)
	root := fmt.Sprintf(`[
		{"kind": "file", "path": %s, "ops": ["read"]},
		{"kind": "file", "path": %s, "ops": ["read"]},
		{"kind": "connect", "host": "127.0.0.1", "port": %d}
	]`, q(secret), q(inbox), port)
	child := fmt.Sprintf(`[
		{"kind": "file", "path": %s, "ops": ["read"], "labels": ["private_data"]},
		{"kind": "file", "path": %s, "ops": ["read"]},
		{"kind": "connect", "host": "127.0.0.1", "port": %d}
	]`, q(secret), q(inbox), port)
	g := breakerTree(t, e, []string{}, root, child)
	// The connect entries get exfiltration and untrusted_input by default,
	// because the tree's breaker is on. So a connect, then the private
	// read, refused.
	steps := []step{
		{Op: "connect", Addr: fmt.Sprintf("127.0.0.1:%d", port)},
		{Op: "read", Path: filepath.Join(secret, "key")},
		{Op: "read", Path: filepath.Join(inbox, "mail")},
	}
	expect(t, steps, runAgent(t, e, g[1], steps), []unix.Errno{0, unix.EPERM, 0})
}

// The launcher's starting labels count from the first instruction.
func TestBreakerStartingLabels(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	_, port := listen(t)
	secret, inbox, work := breakerFiles(t)
	g := breakerTree(t, e, []string{"exfiltration"}, breakerScope(secret, inbox, work, port))
	steps := []step{
		{Op: "read", Path: filepath.Join(secret, "key")},
		{Op: "read", Path: filepath.Join(inbox, "mail")},
	}
	expect(t, steps, runAgent(t, e, g[0], steps), []unix.Errno{0, unix.EPERM})
	if b := breakerState(t, e); strings.Join(b.Start, ",") != "exfiltration" {
		t.Errorf("start %v", b.Start)
	}
}

// A labeled folder cannot be moved away, nor the folder above it, so its
// contents never get a name without the label. Moving a file out of it
// counts as reading it there.
func TestBreakerLabeledFoldersStay(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	_, port := listen(t)
	root := openTempDir(t)
	top := filepath.Join(root, "top")
	secret := filepath.Join(top, "secret")
	inbox := filepath.Join(root, "inbox")
	for _, d := range []string{top, secret, inbox} {
		if err := os.Mkdir(d, 0o777); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{filepath.Join(secret, "key"), filepath.Join(inbox, "mail")} {
		if err := os.WriteFile(f, []byte("x"), 0o666); err != nil {
			t.Fatal(err)
		}
	}
	scope := fmt.Sprintf(`[
		{"kind": "file", "path": %s, "ops": ["read", "write"], "labels": []},
		{"kind": "file", "path": %s, "ops": ["read", "write"], "labels": ["private_data"]},
		{"kind": "file", "path": %s, "ops": ["read"], "labels": ["untrusted_input"]},
		{"kind": "connect", "host": "127.0.0.1", "port": %d, "labels": ["exfiltration"]}
	]`, q(root), q(secret), q(inbox), port)
	g := breakerTree(t, e, []string{}, scope)
	steps := []step{
		{Op: "rename", Path: secret, To: filepath.Join(root, "plain")},
		{Op: "rename", Path: top, To: filepath.Join(root, "top2")},
		{Op: "rmdir", Path: top},
		// Moving the file out reads it: private_data is set now.
		{Op: "rename", Path: filepath.Join(secret, "key"), To: filepath.Join(root, "key")},
		{Op: "read", Path: filepath.Join(inbox, "mail")},
		{Op: "connect", Addr: fmt.Sprintf("127.0.0.1:%d", port)},
	}
	expect(t, steps, runAgent(t, e, g[0], steps), []unix.Errno{unix.EPERM, unix.EPERM, unix.EPERM, 0, 0, unix.EPERM})
}

// Labels on connection rules work without BPF security programs: the
// connection checks are cgroup programs.
func TestBreakerNetworkLabels(t *testing.T) {
	e := newEnforcer(t)
	_, db := listen(t)
	_, web := listen(t)
	scope := fmt.Sprintf(`[
		{"kind": "connect", "host": "127.0.0.1", "port": %d, "labels": ["private_data"]},
		{"kind": "connect", "host": "127.0.0.1", "port": %d}
	]`, db, web)
	g := breakerTree(t, e, []string{}, scope)
	steps := []step{
		{Op: "connect", Addr: fmt.Sprintf("127.0.0.1:%d", web)},
		{Op: "connect", Addr: fmt.Sprintf("127.0.0.1:%d", db)},
		{Op: "udp", Addr: fmt.Sprintf("127.0.0.1:%d", db)},
		{Op: "connect", Addr: fmt.Sprintf("127.0.0.1:%d", web)},
	}
	expect(t, steps, runAgent(t, e, g[0], steps), []unix.Errno{0, unix.EPERM, unix.EPERM, 0})
}

// In a tree with the breaker on, a datagram from an address and port no
// rule names never reaches the agent; a reply from the one it wrote to does.
func TestBreakerIngress(t *testing.T) {
	e := newEnforcer(t)
	server, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	stranger, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer stranger.Close()
	port := server.LocalAddr().(*net.UDPAddr).Port
	// The first datagram is answered by a stranger, the rest by the server.
	go func() {
		buf := make([]byte, 64)
		for first := true; ; first = false {
			n, from, err := server.ReadFrom(buf)
			if err != nil {
				return
			}
			if first {
				_, _ = stranger.WriteTo(buf[:n], from)
			} else {
				_, _ = server.WriteTo(buf[:n], from)
			}
		}
	}()
	scope := fmt.Sprintf(`[{"kind": "connect", "host": "127.0.0.1", "port": %d, "labels": ["exfiltration", "untrusted_input"]}]`, port)
	g := breakerTree(t, e, []string{}, scope)
	steps := []step{
		{Op: "udpreply", Addr: fmt.Sprintf("127.0.0.1:%d", port)},
		{Op: "udpreply", Addr: fmt.Sprintf("127.0.0.1:%d", port)},
	}
	expect(t, steps, runAgent(t, e, g[0], steps), []unix.Errno{unix.EAGAIN, 0})
	// The stranger's packet is counted, not reported.
	if got := e.Stats().IngressDropped; got == 0 {
		t.Error("the dropped packet was not counted")
	}
}

// A tree with the breaker on keeps the core dump limit it was started with.
func TestBreakerCoreLimitStays(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	_, port := listen(t)
	g := breakerTree(t, e, []string{}, fmt.Sprintf(`[{"kind": "connect", "host": "127.0.0.1", "port": %d, "labels": ["exfiltration"]}]`, port))
	steps := []step{{Op: "corelimit"}}
	expect(t, steps, runAgent(t, e, g[0], steps), []unix.Errno{unix.EPERM})
}

// A trip is reported with the labels and the state, and the reports of a
// breaker tree never carry the name the agent chose.
func TestBreakerTripIsReported(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	_, port := listen(t)
	secret, inbox, work := breakerFiles(t)
	scope := fmt.Sprintf(`[
		{"kind": "file", "path": %s, "ops": ["read"], "labels": ["private_data"]},
		{"kind": "file", "path": %s, "ops": ["read"], "labels": ["untrusted_input"]},
		{"kind": "file", "path": %s, "ops": ["read", "write"], "labels": ["exfiltration"]},
		{"kind": "connect", "host": "127.0.0.1", "port": %d, "labels": ["exfiltration"]}
	]`, q(secret), q(inbox), q(work), port)
	g := breakerTree(t, e, []string{}, scope)
	events := make(chan Event, 1024)
	done := make(chan struct{}, 2)
	for _, read := range []func() (Event, error){e.ReadEvent, e.ReadDenial} {
		go func() {
			defer func() { done <- struct{}{} }()
			for {
				ev, err := read()
				if err != nil {
					return
				}
				events <- ev
			}
		}()
	}
	name := filepath.Join(work, "the-secret-is-42")
	steps := []step{
		{Op: "read", Path: filepath.Join(secret, "key")},
		{Op: "read", Path: filepath.Join(inbox, "mail")},
		{Op: "write", Path: name},
	}
	expect(t, steps, runAgent(t, e, g[0], steps), []unix.Errno{0, 0, unix.EPERM})
	time.Sleep(100 * time.Millisecond)
	e.StopEvents()
	<-done
	<-done
	close(events)
	var tripped, changed bool
	for ev := range events {
		if strings.Contains(ev.Object, "the-secret") || ev.Comm != "" || ev.PID != 0 {
			t.Errorf("a report carries what the agent chose: %+v", ev)
		}
		if ev.Reason == "breaker_tripped" && ev.Breaker != nil &&
			strings.Join(ev.Breaker.Refused, ",") == "exfiltration" &&
			strings.Join(ev.Breaker.Before, ",") == "private_data,untrusted_input" &&
			strings.HasPrefix(ev.Object, work+"/#") {
			tripped = true
		}
		if ev.Decision == "allow" && ev.Breaker != nil && strings.Join(ev.Breaker.After, ",") == "private_data" {
			changed = true
		}
	}
	if !tripped || !changed {
		t.Errorf("reports: trip %v, first change %v", tripped, changed)
	}
}

// A chain that adds labels after the tree was started is refused.
func TestBreakerLateLabelsRefused(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	secret, _, _ := breakerFiles(t)
	root := addGroup(t, e, nil, fmt.Sprintf(`[{"kind": "file", "path": %s, "ops": ["read"]}]`, q(secret)))
	set, digest := compile(t, fmt.Sprintf(`[{"kind": "file", "path": %s, "ops": ["read"], "labels": ["private_data"]}]`, q(secret)))
	if _, err := e.AddGroup(root, set, digest); err == nil || !strings.Contains(err.Error(), "PlanTree") {
		t.Fatalf("a child adding labels: %v", err)
	}
}

// A labeled place that does not exist yet cannot be turned into a link to
// somewhere unlabeled; a real folder there is fine.
func TestBreakerNoLinkWhereLabelsBelong(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	_, port := listen(t)
	root := openTempDir(t)
	work := filepath.Join(root, "work")
	if err := os.Mkdir(work, 0o777); err != nil {
		t.Fatal(err)
	}
	inbox := filepath.Join(root, "mail", "inbox") // neither exists yet
	scope := fmt.Sprintf(`[
		{"kind": "file", "path": %s, "ops": ["read", "write"], "labels": []},
		{"kind": "file", "path": %s, "ops": ["read"], "labels": ["untrusted_input"]},
		{"kind": "connect", "host": "127.0.0.1", "port": %d, "labels": ["exfiltration"]}
	]`, q(root), q(inbox), port)
	g := breakerTree(t, e, []string{}, scope)
	steps := []step{
		{Op: "symlink", Path: filepath.Join(root, "mail"), To: work},
		{Op: "mkdir", Path: filepath.Join(root, "mail")},
		{Op: "symlink", Path: inbox, To: work},
		// Nor can a link made elsewhere be moved there.
		{Op: "symlink", Path: filepath.Join(work, "link"), To: work},
		{Op: "rename", Path: filepath.Join(work, "link"), To: inbox},
	}
	expect(t, steps, runAgent(t, e, g[0], steps), []unix.Errno{unix.EPERM, 0, unix.EPERM, 0, unix.EPERM})
}

// In a breaker tree, the ICMP error queue is closed: errors carry bytes from
// any sender past the ingress check.
func TestBreakerNoErrorQueue(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	_, port := listen(t)
	g := breakerTree(t, e, []string{}, fmt.Sprintf(`[{"kind": "connect", "host": "127.0.0.1", "port": %d, "labels": ["exfiltration"]}]`, port))
	steps := []step{{Op: "recverr"}, {Op: "recverr6"}, {Op: "recverr4884"}, {Op: "recverr4884v6"}}
	expect(t, steps, runAgent(t, e, g[0], steps), []unix.Errno{unix.EPERM, unix.EPERM, unix.EPERM, unix.EPERM})
}

// No link may be made inside a labeled folder, or moved into one: a later
// writer's data would land outside it.
func TestBreakerNoLinkInsideLabels(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	_, port := listen(t)
	root := openTempDir(t)
	secret := filepath.Join(root, "secret")
	work := filepath.Join(root, "work")
	for _, d := range []string{secret, work} {
		if err := os.Mkdir(d, 0o777); err != nil {
			t.Fatal(err)
		}
	}
	scope := fmt.Sprintf(`[
		{"kind": "file", "path": %s, "ops": ["read", "write"], "labels": []},
		{"kind": "file", "path": %s, "ops": ["read", "write"], "labels": ["private_data"]},
		{"kind": "connect", "host": "127.0.0.1", "port": %d, "labels": ["exfiltration"]}
	]`, q(root), q(secret), port)
	g := breakerTree(t, e, []string{}, scope)
	steps := []step{
		{Op: "symlink", Path: filepath.Join(secret, "token"), To: filepath.Join(work, "t")},
		{Op: "symlink", Path: filepath.Join(work, "link"), To: filepath.Join(work, "t")},
		{Op: "rename", Path: filepath.Join(work, "link"), To: filepath.Join(secret, "token")},
		{Op: "mkdir", Path: filepath.Join(secret, "sub")},
	}
	expect(t, steps, runAgent(t, e, g[0], steps), []unix.Errno{unix.EPERM, 0, unix.EPERM, 0})
}

// Nor can a folder be moved into a labeled place: a link made in it first,
// where no labels are, would then sit inside.
func TestBreakerNoFolderMovedIntoLabels(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	_, port := listen(t)
	root := openTempDir(t)
	secret := filepath.Join(root, "secret")
	work := filepath.Join(root, "work")
	for _, d := range []string{secret, work} {
		if err := os.Mkdir(d, 0o777); err != nil {
			t.Fatal(err)
		}
	}
	scope := fmt.Sprintf(`[
		{"kind": "file", "path": %s, "ops": ["read", "write"], "labels": []},
		{"kind": "file", "path": %s, "ops": ["read", "write"], "labels": ["private_data"]},
		{"kind": "connect", "host": "127.0.0.1", "port": %d, "labels": ["exfiltration"]}
	]`, q(root), q(secret), port)
	g := breakerTree(t, e, []string{}, scope)
	d := filepath.Join(work, "d")
	steps := []step{
		{Op: "mkdir", Path: d},
		{Op: "symlink", Path: filepath.Join(d, "token"), To: filepath.Join(work, "out")},
		{Op: "rename", Path: d, To: filepath.Join(secret, "d")},
		// A plain file still moves in.
		{Op: "write", Path: filepath.Join(work, "note")},
		{Op: "rename", Path: filepath.Join(work, "note"), To: filepath.Join(secret, "note")},
	}
	reasons := reasonsOf(t, e, func() {
		expect(t, steps, runAgent(t, e, g[0], steps), []unix.Errno{0, 0, unix.EPERM, 0, 0})
	})
	if !reasons["link_or_folder_under_labels"] {
		t.Errorf("refusal reasons %v lack link_or_folder_under_labels", reasons)
	}
}

// A file with a second name (a hard link) is never opened under labels:
// the agent could read the same data under the other, unlabeled name.
func TestBreakerNoSecondNameInsideLabels(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	root := openTempDir(t)
	secret := filepath.Join(root, "secret")
	work := filepath.Join(root, "work")
	for _, d := range []string{secret, work} {
		if err := os.Mkdir(d, 0o777); err != nil {
			t.Fatal(err)
		}
	}
	data := filepath.Join(secret, "data")
	plain := filepath.Join(secret, "plain")
	for _, f := range []string{data, plain} {
		if err := os.WriteFile(f, []byte("customer list\n"), 0o666); err != nil {
			t.Fatal(err)
		}
	}
	scope := fmt.Sprintf(`[
		{"kind": "file", "path": %s, "ops": ["read", "write"], "labels": []},
		{"kind": "file", "path": %s, "ops": ["read", "write"], "labels": ["private_data"]}
	]`, q(root), q(secret))
	g := breakerTree(t, e, []string{}, scope)
	// Made during the run, outside the agent's tree, as agents make no hard
	// links. One there at the start is refused before the run.
	if err := os.Link(data, filepath.Join(work, "copy")); err != nil {
		t.Fatal(err)
	}
	steps := []step{
		{Op: "read", Path: data},
		{Op: "read", Path: plain},
	}
	reasons := reasonsOf(t, e, func() {
		expect(t, steps, runAgent(t, e, g[0], steps), []unix.Errno{unix.EPERM, 0})
	})
	if !reasons["file_has_a_second_name"] {
		t.Errorf("refusal reasons %v lack file_has_a_second_name", reasons)
	}
}

// A labeled folder that already holds a file with a second name is
// refused before the run, since the other name would open with no label.
func TestBreakerSecondNameRefusedAtStart(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	root := openTempDir(t)
	secret := filepath.Join(root, "secret")
	if err := os.Mkdir(secret, 0o777); err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(secret, "data")
	if err := os.WriteFile(data, []byte("customer list\n"), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(data, filepath.Join(root, "copy")); err != nil {
		t.Fatal(err)
	}
	set, _ := compile(t, fmt.Sprintf(`[
		{"kind": "file", "path": %s, "ops": ["read", "write"], "labels": []},
		{"kind": "file", "path": %s, "ops": ["read"], "labels": ["private_data"]}
	]`, q(root), q(secret)))
	err := e.PlanTree([]rules.RuleSet{set}, []string{})
	if err == nil || !strings.Contains(err.Error(), data) || !strings.Contains(err.Error(), "cp -p") {
		t.Fatalf("PlanTree = %v, want a refusal naming %s and the fix", err, data)
	}
}

// reasonsOf runs f and returns the reasons of the refusals reported meanwhile.
func reasonsOf(t *testing.T, e *Enforcer, f func()) map[string]bool {
	t.Helper()
	events := make(chan Event, 1024)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			ev, err := e.ReadDenial()
			if err != nil {
				return
			}
			events <- ev
		}
	}()
	f()
	time.Sleep(100 * time.Millisecond)
	e.StopEvents()
	<-done
	close(events)
	reasons := map[string]bool{}
	for ev := range events {
		reasons[ev.Reason] = true
	}
	return reasons
}

// Nor can a file with a second name be moved into a labeled place, or
// swapped into one.
func TestBreakerNoSecondNameMovedIntoLabels(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	root := openTempDir(t)
	secret := filepath.Join(root, "secret")
	work := filepath.Join(root, "work")
	for _, d := range []string{secret, work} {
		if err := os.Mkdir(d, 0o777); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{filepath.Join(work, "f"), filepath.Join(work, "single"), filepath.Join(secret, "x")} {
		if err := os.WriteFile(f, []byte("note\n"), 0o666); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link(filepath.Join(work, "f"), filepath.Join(work, "f2")); err != nil {
		t.Fatal(err)
	}
	scope := fmt.Sprintf(`[
		{"kind": "file", "path": %s, "ops": ["read", "write"], "labels": []},
		{"kind": "file", "path": %s, "ops": ["read", "write"], "labels": ["private_data"]}
	]`, q(root), q(secret))
	g := breakerTree(t, e, []string{}, scope)
	steps := []step{
		{Op: "rename", Path: filepath.Join(work, "f"), To: filepath.Join(secret, "f")},
		{Op: "exchange", Path: filepath.Join(secret, "x"), To: filepath.Join(work, "f")},
		// A file with one name still moves in.
		{Op: "rename", Path: filepath.Join(work, "single"), To: filepath.Join(secret, "single")},
	}
	reasons := reasonsOf(t, e, func() {
		expect(t, steps, runAgent(t, e, g[0], steps), []unix.Errno{unix.EPERM, unix.EPERM, 0})
	})
	if !reasons["file_has_a_second_name"] {
		t.Errorf("refusal reasons %v lack file_has_a_second_name", reasons)
	}
}

// A labeled folder that a bind mount also shows somewhere else, or that
// holds a bind mount, is refused before the run.
func TestBreakerBindMountRefusedAtStart(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	root := openTempDir(t)
	secret := filepath.Join(root, "secret")
	copyDir := filepath.Join(root, "copy")
	other := filepath.Join(root, "other")
	for _, d := range []string{secret, copyDir, other, filepath.Join(secret, "in")} {
		if err := os.Mkdir(d, 0o777); err != nil {
			t.Fatal(err)
		}
	}
	set, _ := compile(t, fmt.Sprintf(`[
		{"kind": "file", "path": %s, "ops": ["read", "write"], "labels": []},
		{"kind": "file", "path": %s, "ops": ["read"], "labels": ["private_data"]}
	]`, q(root), q(secret)))
	// A tree is planned once per enforcer, so each try gets its own.
	plan := func() error { return newEnforcer(t).PlanTree([]rules.RuleSet{set}, []string{}) }
	if err := plan(); err != nil {
		t.Fatalf("PlanTree before any bind mount: %v", err)
	}
	for _, c := range []struct{ from, to, want string }{
		{secret, copyDir, "can also be reached at"},
		{other, filepath.Join(secret, "in"), "can also be reached at"},
	} {
		if err := unix.Mount(c.from, c.to, "", unix.MS_BIND, ""); err != nil {
			t.Skipf("no bind mounts here: %v", err)
		}
		err := plan()
		// A chain that reaches neither second path starts.
		narrow, _ := compile(t, fmt.Sprintf(`[{"kind": "file", "path": %s, "ops": ["read"], "labels": ["private_data"]}]`, q(secret)))
		errNarrow := newEnforcer(t).PlanTree([]rules.RuleSet{narrow}, []string{})
		_ = unix.Unmount(c.to, unix.MNT_DETACH)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("bind mount %s on %s: PlanTree = %v, want %q", c.from, c.to, err, c.want)
		}
		if errNarrow != nil {
			t.Errorf("bind mount %s on %s, a chain that doesn't reach it: PlanTree = %v", c.from, c.to, errNarrow)
		}
	}
}

// A link that leads out of a labeled folder refuses the start only when
// the chain reaches where it leads with fewer labels. Otherwise the start
// goes on with a warning.
func TestBreakerLinksOutOfLabels(t *testing.T) {
	root := openTempDir(t)
	secret := filepath.Join(root, "secret")
	venv := filepath.Join(root, "venv")
	for _, d := range []string{secret, filepath.Join(venv, "lib")} {
		if err := os.MkdirAll(d, 0o777); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{filepath.Join(secret, "key"), filepath.Join(venv, "lib", "site.py")} {
		if err := os.WriteFile(f, []byte("x"), 0o666); err != nil {
			t.Fatal(err)
		}
	}
	// A Python virtual environment kept beside the labeled folder, as a
	// link in it, and a grant that reaches /usr to run Python at all.
	if err := os.Symlink(venv, filepath.Join(secret, ".venv")); err != nil {
		t.Fatal(err)
	}
	scope := fmt.Sprintf(`[
		{"kind": "file", "path": %s, "ops": ["read", "write"], "labels": []},
		{"kind": "file", "path": %s, "ops": ["read"], "labels": ["private_data"]},
		{"kind": "file", "path": "/usr", "ops": ["read"]}
	]`, q(root), q(secret))
	e := newEnforcer(t)
	needFiles(t, e)
	g := breakerTree(t, e, []string{}, scope)
	if w := e.BreakerWarnings(); len(w) != 1 || !strings.Contains(w[0], "1 link(s) that lead, or may lead, outside it") {
		t.Errorf("warnings %q", w)
	}
	// What is read through the link counts the target's labels (none), so
	// the private label comes only from the folder's own file.
	steps := []step{{Op: "read", Path: filepath.Join(secret, ".venv", "lib", "site.py")}}
	expect(t, steps, runAgent(t, e, g[0], steps), []unix.Errno{0})
	if b := breakerState(t, e); len(b.State) != 0 {
		t.Errorf("a read through the link counted %v", b.State)
	}
	steps = []step{{Op: "read", Path: filepath.Join(secret, "key")}}
	expect(t, steps, runAgent(t, e, g[0], steps), []unix.Errno{0})
	if b := breakerState(t, e); strings.Join(b.State, ",") != "private_data" {
		t.Errorf("state %v", b.State)
	}
}

// On btrfs, stat gives a subvolume's own device while mountinfo gives the
// file system's. A labeled folder in a subvolume, holding a nested
// subvolume, starts; a bind mount of it that the chain reaches does not.
func TestBreakerLabelsOnBtrfs(t *testing.T) {
	base := freshBtrfs(t, "")
	sub := subvolOwned(t, base, "sub")
	secret := filepath.Join(sub, "secret")
	if err := os.Mkdir(secret, 0o777); err != nil {
		t.Fatal(err)
	}
	subvolOwned(t, secret, "nested")
	if err := os.WriteFile(filepath.Join(secret, "nested", "data"), []byte("x"), 0o666); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(base, "other")
	if err := os.Mkdir(other, 0o777); err != nil {
		t.Fatal(err)
	}
	set, _ := compile(t, fmt.Sprintf(`[
		{"kind": "file", "path": %s, "ops": ["read", "write"], "labels": []},
		{"kind": "file", "path": %s, "ops": ["read"], "labels": ["private_data"]}
	]`, q(base), q(secret)))
	e := newEnforcer(t)
	needFiles(t, e)
	if err := e.PlanTree([]rules.RuleSet{set}, []string{}); err != nil {
		t.Fatalf("a labeled folder in a btrfs subvolume: PlanTree = %v", err)
	}
	if err := unix.Mount(secret, other, "", unix.MS_BIND, ""); err != nil {
		t.Fatalf("bind mount: %v", err)
	}
	defer func() { _ = unix.Unmount(other, unix.MNT_DETACH) }()
	if err := newEnforcer(t).PlanTree([]rules.RuleSet{set}, []string{}); err == nil || !strings.Contains(err.Error(), "can also be reached at") {
		t.Fatalf("a bind mount of a btrfs folder the chain reaches: PlanTree = %v", err)
	}
}

// A labeled file handed in at start (vouch run ... < secret/key) is never
// opened in the tree, so the kernel can't count it. The launcher counts it
// from the start with the labels of its path, as the kernel would for an
// open: private_data from the grant and untrusted_input for a readable
// file. With those, the way out is refused from the first instruction.
func TestBreakerHandedInFileCountsFromTheStart(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	_, port := listen(t)
	secret, inbox, work := breakerFiles(t)
	f, err := os.Open(filepath.Join(secret, "key"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	g := breakerTree(t, e, []string{"private_data", "untrusted_input"}, breakerScope(secret, inbox, work, port))
	steps := []step{
		{Op: "connect", Addr: fmt.Sprintf("127.0.0.1:%d", port)},
		{Op: "read", Path: filepath.Join(inbox, "mail")},
		{Op: "read", Path: filepath.Join(secret, "key")},
	}
	expect(t, steps, runAgentWith(t, e, g[0], steps, -1, []*os.File{f}), []unix.Errno{unix.EPERM, 0, 0})
	if b := breakerState(t, e); strings.Join(b.Start, ",") != "private_data,untrusted_input" {
		t.Errorf("start %v", b.Start)
	}
}
