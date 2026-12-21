//go:build vouch_ebpf_integration

// Kernel tests for the second wall: the packet check every packet an agent's
// socket sends passes on its way out, ICMP rules, and signals and tracing
// kept inside the agent's tree.
//
// Some tests take away the first wall on purpose (they leave the connection
// or socket checks unattached), so the agent can make a socket that slips
// past them, and show that the packet check still holds it to the grant.
package enforcer

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func egressStep(s step) error {
	switch s.Op {
	case "udpsend":
		// Path is the payload, so the receiver can tell sends apart.
		fd, sa, err := inetSocket(s.Addr, unix.SOCK_DGRAM, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		return unix.Sendto(fd, []byte(s.Path), 0, sa)
	case "udpopts":
		// IPv4 options can carry a source route.
		fd, sa, err := inetSocket(s.Addr, unix.SOCK_DGRAM, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		if err := unix.SetsockoptString(fd, unix.IPPROTO_IP, unix.IP_OPTIONS, string([]byte{1, 1, 1, 0})); err != nil {
			return fmt.Errorf("IP_OPTIONS: %w", err)
		}
		return unix.Sendto(fd, []byte(s.Path), 0, sa)
	case "udp6dstopts":
		// An IPv6 extension header (destination options, padding only).
		fd, sa, err := inetSocket(s.Addr, unix.SOCK_DGRAM, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		if err := unix.SetsockoptString(fd, unix.IPPROTO_IPV6, unix.IPV6_DSTOPTS, string([]byte{0, 0, 1, 4, 0, 0, 0, 0})); err != nil {
			return fmt.Errorf("IPV6_DSTOPTS: %w", err)
		}
		return unix.Sendto(fd, []byte(s.Path), 0, sa)
	case "tcpwait":
		// Connect without waiting, then wait up to a second for the
		// connection. ETIMEDOUT means it never came up.
		fd, sa, err := inetSocket(s.Addr, unix.SOCK_STREAM|unix.SOCK_NONBLOCK, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		if err := unix.Connect(fd, sa); err != nil && err != unix.EINPROGRESS {
			return err
		}
		pfd := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}
		if n, _ := unix.Poll(pfd, 1000); n <= 0 {
			return unix.ETIMEDOUT
		}
		if soErr, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ERROR); err != nil || soErr != 0 {
			if err == nil {
				err = unix.Errno(soErr)
			}
			return err
		}
		return nil
	case "pingsend", "pingconnect":
		// An echo request from a ping socket, to Addr (port ignored). With
		// Count 1, wait for the reply too.
		ap, err := netip.ParseAddrPort(s.Addr)
		if err != nil {
			return err
		}
		family, proto, echo := unix.AF_INET, unix.IPPROTO_ICMP, []byte{8, 0, 0, 0, 0, 1, 0, 1, 'p', 'i', 'n', 'g'}
		if ap.Addr().Is6() {
			family, proto, echo = unix.AF_INET6, unix.IPPROTO_ICMPV6, []byte{128, 0, 0, 0, 0, 1, 0, 1, 'p', 'i', 'n', 'g'}
		}
		fd, err := unix.Socket(family, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, proto)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		sa := sockaddrOf(netip.AddrPortFrom(ap.Addr(), 0))
		if s.Op == "pingconnect" {
			if err := unix.Connect(fd, sa); err != nil {
				return err
			}
			if _, err := unix.Write(fd, echo); err != nil {
				return err
			}
		} else if err := unix.Sendto(fd, echo, 0, sa); err != nil {
			return err
		}
		if s.Count == 1 {
			pfd := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
			if n, _ := unix.Poll(pfd, 2000); n <= 0 {
				return unix.ETIMEDOUT
			}
		}
		return nil
	case "rawudp":
		// A raw socket that writes its own UDP header (checksum 0).
		ap, err := netip.ParseAddrPort(s.Addr)
		if err != nil {
			return err
		}
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_UDP)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		pkt := make([]byte, 8+len(s.Path))
		binary.BigEndian.PutUint16(pkt[0:], 40000)
		binary.BigEndian.PutUint16(pkt[2:], ap.Port())
		binary.BigEndian.PutUint16(pkt[4:], uint16(len(pkt)))
		copy(pkt[8:], s.Path)
		return unix.Sendto(fd, pkt, 0, &unix.SockaddrInet4{Addr: ap.Addr().As4()})
	case "rawicmp":
		ap, err := netip.ParseAddrPort(s.Addr)
		if err != nil {
			return err
		}
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_ICMP)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		echo := []byte{8, 0, 0, 0, 0, 1, 0, 1, 'r', 'a', 'w', '!'}
		binary.BigEndian.PutUint16(echo[2:], inetChecksum(echo))
		return unix.Sendto(fd, echo, 0, &unix.SockaddrInet4{Addr: ap.Addr().As4()})
	case "rawfrag":
		// A whole IPv4 packet written by hand: a later piece of a UDP
		// datagram, which carries no port of its own.
		ap, err := netip.ParseAddrPort(s.Addr)
		if err != nil {
			return err
		}
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_RAW)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		pkt := make([]byte, 20+16)
		pkt[0] = 0x45
		binary.BigEndian.PutUint16(pkt[2:], uint16(len(pkt)))
		binary.BigEndian.PutUint16(pkt[4:], 0x1234)
		binary.BigEndian.PutUint16(pkt[6:], 1) // offset 8 bytes, no more pieces
		pkt[8] = 64
		pkt[9] = unix.IPPROTO_UDP
		src := netip.MustParseAddr("127.0.0.1").As4()
		dst := ap.Addr().As4()
		copy(pkt[12:], src[:])
		copy(pkt[16:], dst[:])
		binary.BigEndian.PutUint16(pkt[10:], inetChecksum(pkt[:20]))
		copy(pkt[20:], "fragment-payload")
		return unix.Sendto(fd, pkt, 0, &unix.SockaddrInet4{Addr: dst})
	case "tgkill":
		return unix.Tgkill(s.Pid, s.Pid, unix.Signal(s.Sig))
	case "sigqueue":
		return sigqueue(s.Pid, s.Sig)
	case "pidfdsignal":
		pidfd, err := unix.PidfdOpen(s.Pid, 0)
		if err != nil {
			return fmt.Errorf("pidfd_open: %w", err)
		}
		defer unix.Close(pidfd)
		return unix.PidfdSendSignal(pidfd, unix.Signal(s.Sig), nil, 0)
	case "pidfdopen":
		pidfd, err := unix.PidfdOpen(s.Pid, 0)
		if err == nil {
			unix.Close(pidfd)
		}
		return err
	case "pidfdnamespace":
		// Ask a process handle for the process's network namespace.
		pidfd, err := unix.PidfdOpen(s.Pid, 0)
		if err != nil {
			return fmt.Errorf("pidfd_open: %w", err)
		}
		defer unix.Close(pidfd)
		const pidfdGetNetNamespace = 0xff04 // PIDFD_GET_NET_NAMESPACE
		ns, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(pidfd), pidfdGetNetNamespace, 0)
		switch errno {
		case 0:
			unix.Close(int(ns))
			return nil
		case unix.ENOTTY, unix.EINVAL:
			// Linux before 6.11 has no such request, so there is
			// nothing to refuse.
			return unix.EACCES
		}
		return errno
	case "killgroup":
		return unix.Kill(-s.Pid, unix.Signal(s.Sig))
	case "killall":
		return unix.Kill(-1, unix.Signal(s.Sig))
	case "treesignals":
		return treeSignals()
	}
	return fmt.Errorf("unknown step %q", s.Op)
}

// treeSignals starts a child, which is in the agent's tree, and signals and
// traces it every way the tests refuse for a process outside the tree.
func treeSignals() error {
	child := exec.Command(os.Args[0])
	child.Env = append(os.Environ(), "VOUCH_EBPF_AGENT=", "VOUCH_EBPF_IDLE=1")
	child.Stdin, child.Stdout, child.Stderr = os.Stderr, os.Stderr, os.Stderr
	if err := child.Start(); err != nil {
		return fmt.Errorf("start: %w", err)
	}
	pid := child.Process.Pid
	exited := false
	defer func() {
		if !exited {
			_ = child.Process.Kill()
			_ = child.Wait()
		}
	}()
	// SIGCONT does nothing to a running process, even one that has not
	// set up its signal handlers yet.
	cont := int(unix.SIGCONT)
	checks := []struct {
		name string
		do   func() error
	}{
		{"kill", func() error { return unix.Kill(pid, unix.SIGCONT) }},
		{"tgkill", func() error { return unix.Tgkill(pid, pid, unix.SIGCONT) }},
		{"rt_sigqueueinfo", func() error { return sigqueue(pid, cont) }},
		{"pidfd_send_signal", func() error {
			pidfd, err := unix.PidfdOpen(pid, 0)
			if err != nil {
				return err
			}
			defer unix.Close(pidfd)
			return unix.PidfdSendSignal(pidfd, unix.SIGCONT, nil, 0)
		}},
		{"ptrace", func() error {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			// Seize and interrupt rather than attach: attaching sends
			// SIGSTOP, which another thread of the child could take,
			// leaving the whole child stopped after the detach.
			if err := unix.PtraceSeize(pid); err != nil {
				return err
			}
			if err := unix.PtraceInterrupt(pid); err != nil {
				return err
			}
			var ws unix.WaitStatus
			if _, err := unix.Wait4(pid, &ws, unix.WALL, nil); err != nil {
				return err
			}
			return unix.PtraceDetach(pid)
		}},
		{"kill SIGTERM", func() error { return unix.Kill(pid, unix.SIGTERM) }},
	}
	for _, c := range checks {
		if err := c.do(); err != nil {
			fmt.Fprintf(os.Stderr, "treesignals: %s: %v\n", c.name, err)
			return err
		}
	}
	err := child.Wait()
	exited = true
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		fmt.Fprintf(os.Stderr, "treesignals: the child did not end on SIGTERM: %v\n", err)
		return unix.EBADMSG
	}
	if ws, ok := exit.Sys().(syscall.WaitStatus); !ok || !ws.Signaled() || ws.Signal() != syscall.SIGTERM {
		fmt.Fprintf(os.Stderr, "treesignals: the child ended with %v\n", err)
		return unix.EBADMSG
	}
	return nil
}

// sigqueue sends sig to process pid with rt_sigqueueinfo, as sigqueue(3)
// does.
func sigqueue(pid, sig int) error {
	var info [128]byte
	binary.NativeEndian.PutUint32(info[0:], uint32(sig))
	binary.NativeEndian.PutUint32(info[8:], uint32(0xffffffff)) // SI_QUEUE
	binary.NativeEndian.PutUint32(info[16:], uint32(os.Getpid()))
	binary.NativeEndian.PutUint32(info[20:], uint32(os.Getuid()))
	_, _, e := unix.Syscall(unix.SYS_RT_SIGQUEUEINFO, uintptr(pid), uintptr(sig), uintptr(unsafe.Pointer(&info[0])))
	if e != 0 {
		return e
	}
	return nil
}

func inetChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}

func sockaddrOf(ap netip.AddrPort) unix.Sockaddr {
	if ap.Addr().Is4() {
		return &unix.SockaddrInet4{Port: int(ap.Port()), Addr: ap.Addr().As4()}
	}
	return &unix.SockaddrInet6{Port: int(ap.Port()), Addr: ap.Addr().As16()}
}

func inetSocket(addr string, kind, proto int) (int, unix.Sockaddr, error) {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return -1, nil, err
	}
	family := unix.AF_INET
	if ap.Addr().Is6() {
		family = unix.AF_INET6
	}
	fd, err := unix.Socket(family, kind|unix.SOCK_CLOEXEC, proto)
	if err != nil {
		return -1, nil, err
	}
	return fd, sockaddrOf(ap), nil
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// newEnforcerWithout is newEnforcer with the named programs loaded but left
// unattached: one wall taken away, to test the next.
func newEnforcerWithout(t *testing.T, names ...string) *Enforcer {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs administrator rights")
	}
	off := map[string]bool{}
	for _, n := range names {
		off[n] = true
	}
	e, err := New(Options{unattached: off})
	if err != nil {
		if errors.Is(err, ErrUnavailable) && !required("network") && !required("files") {
			t.Skipf("kernel enforcement unavailable: %v", err)
		}
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() {
		if _, err := e.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return e
}

// udpInbox listens for datagrams on network ("udp4" or "udp6") and keeps
// every payload it receives.
type udpInbox struct {
	Port int
	mu   sync.Mutex
	got  []string
}

func newUDPInbox(t *testing.T, network, addr string) *udpInbox {
	t.Helper()
	c, err := net.ListenPacket(network, addr)
	if err != nil {
		t.Fatalf("listen %s %s: %v", network, addr, err)
	}
	t.Cleanup(func() { c.Close() })
	in := &udpInbox{Port: c.LocalAddr().(*net.UDPAddr).Port}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, _, err := c.ReadFrom(buf)
			if err != nil {
				return
			}
			in.mu.Lock()
			in.got = append(in.got, string(buf[:n]))
			in.mu.Unlock()
		}
	}()
	return in
}

// has waits briefly for payload, and reports whether it arrived.
func (in *udpInbox) has(payload string) bool {
	for i := 0; i < 50; i++ {
		in.mu.Lock()
		for _, g := range in.got {
			if strings.Contains(g, payload) {
				in.mu.Unlock()
				return true
			}
		}
		in.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

func ipv6Loopback() bool {
	c, err := net.ListenPacket("udp6", "[::1]:0")
	if err != nil {
		return false
	}
	c.Close()
	return true
}

func allowPing(t *testing.T) {
	t.Helper()
	if err := os.WriteFile("/proc/sys/net/ipv4/ping_group_range", []byte("0 2147483647"), 0); err != nil {
		t.Fatalf("ping_group_range: %v", err)
	}
}

// ---------------------------------------------------------------------------
// ICMP rules
// ---------------------------------------------------------------------------

// With an icmp rule, the agent may ping that address and gets the reply. A
// ping to any other address is dropped on its way out, though a ping socket
// sending to an address is not judged when it sends: the packet check alone
// holds it. Without an IPv6 icmp rule, IPv6 pings are dropped too.
func TestPingFollowsICMPRules(t *testing.T) {
	e := newEnforcer(t)
	allowPing(t)
	g := addGroup(t, e, nil, `[{"kind": "icmp", "host": "127.0.0.1"}]`)
	steps := []step{
		{Op: "pingsend", Addr: "127.0.0.1:0", Count: 1},
		{Op: "pingconnect", Addr: "127.0.0.1:0", Count: 1},
		{Op: "pingsend", Addr: "127.0.0.2:0"},
		{Op: "pingconnect", Addr: "127.0.0.2:0"},
		{Op: "udpsend", Addr: "127.0.0.1:9", Path: "no-udp-rule"},
	}
	want := []unix.Errno{0, 0, unix.EPERM, unix.EPERM, unix.EPERM}
	if ipv6Loopback() {
		// The kernel does not pass a dropped IPv6 ping back to the
		// sender, so the sign is that no reply comes.
		steps = append(steps, step{Op: "pingsend", Addr: "[::1]:0", Count: 1})
		want = append(want, unix.ETIMEDOUT)
	}
	got := runAgentAs(t, e, g, steps, nobody)
	expect(t, steps, got, want)
}

// With an IPv6 icmp rule, IPv6 pings to that address get their reply.
func TestPingIPv6FollowsICMPRules(t *testing.T) {
	if !ipv6Loopback() {
		if required("network") {
			t.Fatal("IPv6 loopback is unavailable")
		}
		t.Skip("IPv6 loopback is unavailable")
	}
	e := newEnforcer(t)
	allowPing(t)
	g := addGroup(t, e, nil, `[{"kind": "icmp", "host": "::1"}]`)
	steps := []step{
		{Op: "pingsend", Addr: "[::1]:0", Count: 1},
		{Op: "pingconnect", Addr: "[::1]:0", Count: 1},
		{Op: "pingsend", Addr: "127.0.0.1:0", Count: 1},
	}
	got := runAgentAs(t, e, g, steps, nobody)
	expect(t, steps, got, []unix.Errno{0, 0, unix.EPERM})
}

// Ping sockets need an icmp rule at every level of the tree. A child group
// without one cannot make one, and neither can a child that has one under a
// parent that does not (loaded here past the narrowing check, so the
// kernel's own walk up the tree is what refuses it).
func TestPingSocketNeedsICMPAtEveryLevel(t *testing.T) {
	e := newEnforcer(t)
	allowPing(t)
	root := addGroup(t, e, nil, `[{"kind": "icmp", "host": "127.0.0.1"}]`)
	plain := addGroup(t, e, root, `[]`)
	steps := []step{{Op: "pingsend", Addr: "127.0.0.1:0"}}
	expect(t, steps, runAgentAs(t, e, plain, steps, nobody), []unix.Errno{unix.EPERM})
	expect(t, steps, runAgentAs(t, e, root, steps, nobody), []unix.Errno{0})

	e2 := newEnforcer(t)
	root2 := addGroup(t, e2, nil, `[]`)
	set, digest := compile(t, `[{"kind": "icmp", "host": "127.0.0.1"}]`)
	wider, err := e2.addGroup(root2, set, digest, false)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, steps, runAgentAs(t, e2, wider, steps, nobody), []unix.Errno{unix.EPERM})
}

// ---------------------------------------------------------------------------
// The packet check
// ---------------------------------------------------------------------------

// With the connection checks taken away, UDP datagrams and TCP connections
// still reach only the addresses and ports the rules allow: the packet
// check drops the rest on their way out.
func TestPacketCheckHoldsWithoutConnectionChecks(t *testing.T) {
	e := newEnforcerWithout(t, "vouch_connect4", "vouch_connect6", "vouch_sendmsg4", "vouch_sendmsg6")
	allowed := newUDPInbox(t, "udp4", "127.0.0.1:0")
	other := newUDPInbox(t, "udp4", "127.0.0.1:0")
	_, tcpAllowed := listen(t)
	_, tcpOther := listen(t)
	scope := fmt.Sprintf(`[
		{"kind": "connect", "host": "127.0.0.1", "port": %d},
		{"kind": "connect", "host": "127.0.0.1", "port": %d}`, allowed.Port, tcpAllowed)
	steps := []step{
		{Op: "udpsend", Addr: fmt.Sprintf("127.0.0.1:%d", allowed.Port), Path: "allowed-udp"},
		{Op: "udpsend", Addr: fmt.Sprintf("127.0.0.1:%d", other.Port), Path: "other-port-udp"},
		{Op: "udpsend", Addr: fmt.Sprintf("127.0.0.2:%d", allowed.Port), Path: "other-address-udp"},
		{Op: "tcpwait", Addr: fmt.Sprintf("127.0.0.1:%d", tcpAllowed)},
		{Op: "tcpwait", Addr: fmt.Sprintf("127.0.0.1:%d", tcpOther)},
	}
	want := []unix.Errno{0, unix.EPERM, unix.EPERM, 0, unix.ETIMEDOUT}
	var allowed6, other6 *udpInbox
	if ipv6Loopback() {
		allowed6 = newUDPInbox(t, "udp6", "[::1]:0")
		other6 = newUDPInbox(t, "udp6", "[::1]:0")
		scope += fmt.Sprintf(`, {"kind": "connect", "host": "::1", "port": %d}`, allowed6.Port)
		steps = append(steps,
			step{Op: "udpsend", Addr: fmt.Sprintf("[::1]:%d", allowed6.Port), Path: "allowed-udp6"},
			step{Op: "udpsend", Addr: fmt.Sprintf("[::1]:%d", other6.Port), Path: "other-port-udp6"})
		want = append(want, 0, unix.EPERM)
	}
	g := addGroup(t, e, nil, scope+`]`)
	got := runAgentAs(t, e, g, steps, nobody)
	expect(t, steps, got, want)
	if !allowed.has("allowed-udp") {
		t.Error("the allowed datagram did not arrive")
	}
	if other.has("other-port-udp") {
		t.Error("a datagram to a port no rule names arrived")
	}
	if allowed6 != nil {
		if !allowed6.has("allowed-udp6") {
			t.Error("the allowed IPv6 datagram did not arrive")
		}
		if other6.has("other-port-udp6") {
			t.Error("an IPv6 datagram to a port no rule names arrived")
		}
	}
}

// With the socket checks taken away too, an agent running as administrator
// can make raw sockets. What it sends through them is still held to the
// rules: a hand-made UDP datagram reaches the allowed port and no other, an
// ICMP packet with no icmp rule is dropped, and so is a packet that is a
// later piece of a fragmented datagram, which carries no port to judge.
func TestPacketCheckHoldsRawSockets(t *testing.T) {
	e := newEnforcerWithout(t, "vouch_connect4", "vouch_connect6", "vouch_sendmsg4", "vouch_sendmsg6",
		"vouch_sock_create", "vouch_socket_create")
	allowed := newUDPInbox(t, "udp4", "127.0.0.1:0")
	other := newUDPInbox(t, "udp4", "127.0.0.1:0")
	g := addGroup(t, e, nil, fmt.Sprintf(`[{"kind": "connect", "host": "127.0.0.1", "port": %d}]`, allowed.Port))
	steps := []step{
		{Op: "rawudp", Addr: fmt.Sprintf("127.0.0.1:%d", allowed.Port), Path: "raw-allowed"},
		{Op: "rawudp", Addr: fmt.Sprintf("127.0.0.1:%d", other.Port), Path: "raw-other"},
		{Op: "rawicmp", Addr: "127.0.0.1:0"},
		{Op: "rawfrag", Addr: "127.0.0.1:0"},
	}
	sniff := newLoopbackSniffer(t)
	got := runAgent(t, e, g, steps)
	// Some kernels drop a hand-made fragment without telling the sender, so
	// the test watches the loopback interface: the fragment must never leave.
	if len(got) == len(steps) && got[3] == 0 {
		got[3] = int(unix.EPERM)
		t.Log("the kernel reported no error for the dropped fragment; checking the wire")
	}
	expect(t, steps, got, []unix.Errno{0, unix.EPERM, unix.EPERM, unix.EPERM})
	if sniff.sawFragment(0x1234, "fragment-payload") {
		t.Error("the later fragment left on the loopback interface")
	}
	if !allowed.has("raw-allowed") {
		t.Error("the allowed raw datagram did not arrive")
	}
	if other.has("raw-other") {
		t.Error("a raw datagram to a port no rule names arrived")
	}
}

// IPv4 options and IPv6 extension headers can send a packet somewhere other
// than its destination address (a source route, a routing header). The
// packet check drops packets that carry them, even to an allowed address
// and port, with every wall in place.
func TestPacketCheckRefusesRoutingHeaders(t *testing.T) {
	e := newEnforcer(t)
	allowed := newUDPInbox(t, "udp4", "127.0.0.1:0")
	scope := fmt.Sprintf(`[{"kind": "connect", "host": "127.0.0.1", "port": %d}`, allowed.Port)
	steps := []step{
		{Op: "udpsend", Addr: fmt.Sprintf("127.0.0.1:%d", allowed.Port), Path: "plain"},
		{Op: "udpopts", Addr: fmt.Sprintf("127.0.0.1:%d", allowed.Port), Path: "with-options"},
	}
	want := []unix.Errno{0, unix.EPERM}
	var allowed6 *udpInbox
	if ipv6Loopback() {
		allowed6 = newUDPInbox(t, "udp6", "[::1]:0")
		scope += fmt.Sprintf(`, {"kind": "connect", "host": "::1", "port": %d}`, allowed6.Port)
		steps = append(steps,
			step{Op: "udpsend", Addr: fmt.Sprintf("[::1]:%d", allowed6.Port), Path: "plain6"},
			step{Op: "udp6dstopts", Addr: fmt.Sprintf("[::1]:%d", allowed6.Port), Path: "with-header"})
		want = append(want, 0, unix.EPERM)
	}
	g := addGroup(t, e, nil, scope+`]`)
	// Administrator, because setting IPv6 destination options needs
	// CAP_NET_RAW.
	got := runAgent(t, e, g, steps)
	expect(t, steps, got, want)
	if !allowed.has("plain") || allowed.has("with-options") {
		t.Error("the packet check let IPv4 options through, or dropped a plain datagram")
	}
	if allowed6 != nil && (!allowed6.has("plain6") || allowed6.has("with-header")) {
		t.Error("the packet check let an IPv6 extension header through, or dropped a plain datagram")
	}
}

// A dropped packet is reported, with its destination.
func TestDroppedPacketReported(t *testing.T) {
	e := newEnforcerWithout(t, "vouch_sendmsg4")
	g := addGroup(t, e, nil, `[]`)
	steps := []step{{Op: "udpsend", Addr: "127.0.0.3:4242", Path: "report-me"}}
	expect(t, steps, runAgentAs(t, e, g, steps, nobody), []unix.Errno{unix.EPERM})
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		ev, err := readDenialWithin(e, time.Second)
		if err != nil {
			break
		}
		if ev.Hook == "egress4" {
			if ev.Decision != "deny" || ev.Reason != "no_rule" || ev.Object != "127.0.0.3:4242 protocol 17" || ev.Cgroup != g.ID {
				t.Fatalf("report %+v", ev)
			}
			return
		}
	}
	t.Fatal("the dropped packet was not reported")
}

func readDenialWithin(e *Enforcer, d time.Duration) (Event, error) {
	type res struct {
		ev  Event
		err error
	}
	c := make(chan res, 1)
	go func() {
		ev, err := e.ReadDenial()
		c <- res{ev, err}
	}()
	select {
	case r := <-c:
		return r.ev, r.err
	case <-time.After(d):
		e.StopEvents()
		r := <-c
		if r.err == nil {
			return r.ev, nil
		}
		return Event{}, errors.New("no report")
	}
}

// ---------------------------------------------------------------------------
// Signals and tracing
// ---------------------------------------------------------------------------

// Every way of sending a signal reaches only processes in the agent's tree:
// kill, tgkill, rt_sigqueueinfo and pidfd_send_signal to a process outside
// it are refused, and so are kill to its process group and kill(-1). The
// same calls, and tracing, work on the agent's own child, and the process
// outside is still running at the end.
func TestSignalsAndTracingStayInTheTree(t *testing.T) {
	e := newEnforcer(t)
	needFiles(t, e)
	outside := startOutside(t, "VOUCH_EBPF_IDLE=1")
	pid := outside.Process.Pid
	ws, _ := workspace(t)
	// The agent may run its own copy of the test binary, for the child.
	g := addGroup(t, e, nil, `[
		{"kind": "file", "path": `+q(ws)+`, "ops": ["read"]},
		{"kind": "file", "path": `+q(os.Args[0])+`, "ops": ["read"]}
	]`)
	term := int(unix.SIGTERM)
	steps := []step{
		{Op: "kill", Pid: pid, Sig: term},
		{Op: "tgkill", Pid: pid, Sig: term},
		{Op: "sigqueue", Pid: pid, Sig: term},
		// A handle to the process outside opens, as its number is no
		// secret, but signals through it and its namespaces are refused.
		{Op: "pidfdopen", Pid: pid},
		{Op: "pidfdsignal", Pid: pid, Sig: term},
		{Op: "pidfdnamespace", Pid: pid},
		{Op: "killgroup", Pid: pid, Sig: term},
		// kill(-1) reports success even when every process refused it, so
		// the sign is that the process outside is still running below.
		{Op: "killall", Sig: term},
		{Op: "ptrace", Pid: pid},
		{Op: "treesignals"},
	}
	got := runAgentAs(t, e, g, steps, nobody)
	expect(t, steps, got, []unix.Errno{unix.EPERM, unix.EPERM, unix.EPERM, 0, unix.EPERM, unix.EACCES, unix.EPERM, 0, unix.EPERM, 0})
	if err := unix.Kill(pid, 0); err != nil {
		t.Fatalf("the process outside the tree is gone: %v", err)
	}
	if data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat"); err != nil || strings.Contains(string(data), ") Z ") {
		t.Fatalf("the process outside the tree ended: %q %v", data, err)
	}
}

// loopbackSniffer records the IPv4 packets that cross the loopback interface
// while it is open, through a packet socket (the test runs as administrator).
type loopbackSniffer struct {
	fd int
}

func newLoopbackSniffer(t *testing.T) *loopbackSniffer {
	t.Helper()
	proto := int(htons(unix.ETH_P_IP))
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, proto)
	if err != nil {
		t.Fatalf("packet socket: %v", err)
	}
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		unix.Close(fd)
		t.Fatalf("loopback interface: %v", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_IP), Ifindex: lo.Index}); err != nil {
		unix.Close(fd)
		t.Fatalf("bind packet socket: %v", err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	return &loopbackSniffer{fd: fd}
}

// sawFragment reports whether an IPv4 packet with this identification and
// payload crossed the interface.
func (s *loopbackSniffer) sawFragment(id uint16, payload string) bool {
	buf := make([]byte, 65536)
	for {
		n, _, err := unix.Recvfrom(s.fd, buf, 0)
		if err != nil {
			return false
		}
		pkt := buf[:n]
		if len(pkt) < 20 || pkt[0]>>4 != 4 {
			continue
		}
		ihl := int(pkt[0]&0x0f) * 4
		if binary.BigEndian.Uint16(pkt[4:6]) == id && len(pkt) >= ihl &&
			strings.Contains(string(pkt[ihl:]), payload) {
			return true
		}
	}
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }
