// Command vouch-ebpf is the kernel enforcement helper for `vouch run`.
//
//	vouch-ebpf compile GRANT.json   print the rule set compiled from a grant, and its digest
//	vouch-ebpf probe                say what this machine can enforce
//	vouch-ebpf serve [--audit-fd N | --events]
//	                                keep an agent's cgroup tree under its grants (used by vouch run)
//
// serve speaks JSON lines on standard input and output. The first line from
// the launcher is {"launcher": PID, "grants": [...], "digests": [...]}: the
// launcher's own process id, the grant chain, root first, and the digest the
// launcher computed for each grant's rule set. The launcher must be this
// helper or one of its three nearest ancestors (sudo sits in between), and
// run as the user who started the helper. The helper compiles every grant
// again and refuses a digest that does not match, then refuses a grant whose
// rules are wider than the one before it. It answers with one status line:
//
//	{"status": "ready", ...}    the rules are loaded; place the agent next
//	{"status": "off", ...}      this machine cannot enforce; the reason says why
//	{"status": "refused", ...}  the grants or digests are wrong; do not run
//
// When any grant carries breaker labels, the request must also hold
// "breakerStart": the labels the agent's standard streams already give it
// (["exfiltration"] for an output that reaches another party, say), and every
// grant's writable file entries must state their labels. The ready line
// then says "breaker": "on", with "breakerWarnings" when the start checks
// found something to tell without refusing, and the done line gives the
// breaker's final state.
//
// After "ready" the launcher sends {"place": PID} for its agent process, which
// must be a direct child of the launcher running as the same user, and gets
// {"placed": PID} back. One agent is placed per session. When the launcher
// closes standard input, the helper ends whatever is left in the tree, writes
// the last decisions, answers {"status": "done", ...} and exits. Every kernel
// decision is written to the audit descriptor as one JSON line, or with
// --events on standard output as {"event": {...}}.
//
// The helper ignores interrupt, hang-up, terminate and quit signals: it
// stops only when standard input closes, and then always ends the agent's
// tree first. The kernel's out-of-memory killer never picks it, and the
// agent's tree has a memory limit and a limit on processes and threads of
// its own ("limits" in the ready line), no higher than those on the
// launcher's own cgroup. If it is killed outright anyway, the kernel drops
// its programs, so the launcher treats the end of the helper's output as
// the end of enforcement and stops the agent. For that, the ready line's
// "killFile" names the root group's cgroup.kill, which the helper made
// writable by the launcher's user, so the launcher can end the whole tree
// at once (absent on kernels before 5.14).
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"

	"github.com/vouch-protocol/vouch/ebpf/enforcer"
	"github.com/vouch-protocol/vouch/ebpf/rules"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "compile":
		os.Exit(compile(os.Args[2:]))
	case "probe":
		os.Exit(probe())
	case "serve":
		// Only the launcher ends a session, by closing standard input.
		// Signals from a terminal or from sudo passing them on are ignored,
		// and a session of its own keeps the terminal's signals away.
		signal.Ignore(unix.SIGINT, unix.SIGTERM, unix.SIGHUP, unix.SIGQUIT, unix.SIGPIPE,
			unix.SIGTSTP, unix.SIGTTIN, unix.SIGTTOU)
		_, _ = unix.Setsid()
		// The kernel never picks the helper when memory runs out: the agent
		// would run without its rules until the launcher noticed.
		_ = os.WriteFile("/proc/self/oom_score_adj", []byte("-1000"), 0)
		os.Exit(serve(os.Args[2:], os.Stdin, os.Stdout))
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: vouch-ebpf compile GRANT.json | probe | serve [--audit-fd N | --events] [--cgroup-parent DIR]")
	os.Exit(2)
}

// underSudo reports whether sudo started this process as administrator for
// another user, and that user's id.
func underSudo() (int, bool) {
	if os.Geteuid() != 0 {
		return 0, false
	}
	uid, err := strconv.Atoi(os.Getenv("SUDO_UID"))
	if err != nil {
		return 0, false
	}
	return uid, true
}

func compile(args []string) int {
	if len(args) != 1 {
		usage()
	}
	if _, ok := underSudo(); ok {
		// compile reads any file it is given, so it never runs with
		// borrowed administrator rights.
		fmt.Fprintln(os.Stderr, "vouch-ebpf: run compile without sudo")
		return 2
	}
	data, err := os.ReadFile(args[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, "vouch-ebpf:", err)
		return 1
	}
	set, err := rules.CompileGrant(data)
	if err != nil {
		fmt.Fprintln(os.Stderr, "vouch-ebpf:", err)
		return 1
	}
	out, _ := json.MarshalIndent(map[string]any{"ruleSet": set.Value(), "digest": set.Digest()}, "", "  ")
	fmt.Println(string(out))
	return 0
}

func probe() int {
	out, _ := json.MarshalIndent(enforcer.Probe(), "", "  ")
	fmt.Println(string(out))
	return 0
}

type request struct {
	Launcher     int               `json:"launcher"`
	Grants       []json.RawMessage `json:"grants"`
	Digests      []string          `json:"digests"`
	BreakerStart *[]string         `json:"breakerStart"`
}

type groupInfo struct {
	CgroupID uint64             `json:"cgroupId"`
	Cgroup   string             `json:"cgroup"`
	Digest   string             `json:"digest"`
	Bindings []enforcer.Binding `json:"bindings,omitempty"`
}

type session struct {
	out   io.Writer
	outMu sync.Mutex
}

func (s *session) reply(v any) {
	data, _ := json.Marshal(v)
	s.outMu.Lock()
	defer s.outMu.Unlock()
	_, _ = s.out.Write(append(data, '\n'))
}

func serve(args []string, in io.Reader, out io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	auditFD := fs.Int("audit-fd", -1, "write each decision as a JSON line to this descriptor")
	events := fs.Bool("events", false, "write each decision on standard output as {\"event\": ...}")
	cgroupParent := fs.String("cgroup-parent", "", "cgroup folder to make the agent's tree under")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	s := &session{out: out}
	if _, ok := underSudo(); ok && *cgroupParent != "" {
		s.reply(map[string]any{"status": "refused", "reason": "--cgroup-parent is not accepted through sudo"})
		return 1
	}
	var audit func(v any)
	if *auditFD >= 0 {
		f := os.NewFile(uintptr(*auditFD), "audit")
		audit = func(v any) { writeLine(f, v) }
	} else if *events {
		// Through standard output, for launchers that start the helper
		// through a wrapper (such as sudo) that closes other descriptors.
		audit = func(v any) { s.reply(map[string]any{"event": v}) }
	}

	lines := bufio.NewReader(in)
	first, err := lines.ReadBytes('\n')
	if err != nil && len(first) == 0 {
		s.reply(map[string]any{"status": "refused", "reason": "no request"})
		return 1
	}
	var req request
	if err := json.Unmarshal(first, &req); err != nil {
		s.reply(map[string]any{"status": "refused", "reason": "the request is not valid JSON"})
		return 1
	}
	sets, err := checkRequest(req)
	if err != nil {
		s.reply(map[string]any{"status": "refused", "reason": err.Error()})
		return 1
	}
	owner, err := checkLauncher(req.Launcher)
	if err != nil {
		s.reply(map[string]any{"status": "refused", "reason": err.Error()})
		return 1
	}

	e, err := enforcer.New(enforcer.Options{CgroupParent: *cgroupParent, LimitsFrom: req.Launcher})
	if err != nil {
		status := "refused"
		if errors.Is(err, enforcer.ErrUnavailable) {
			status = "off"
		}
		s.reply(map[string]any{"status": status, "reason": err.Error()})
		return 0
	}
	var start []string
	if req.BreakerStart != nil {
		start = *req.BreakerStart
	}
	if err := e.PlanTree(sets, start); err != nil {
		_, _ = e.Close()
		status := "refused"
		if errors.Is(err, enforcer.ErrUnavailable) {
			status = "off"
		}
		s.reply(map[string]any{"status": status, "reason": err.Error()})
		return 0
	}
	var groups []groupInfo
	var parent *enforcer.Group
	for i, set := range sets {
		g, err := e.AddGroup(parent, set, req.Digests[i])
		if err != nil {
			_, _ = e.Close()
			status := "refused"
			if errors.Is(err, enforcer.ErrUnavailable) {
				status = "off"
			}
			s.reply(map[string]any{"status": status, "reason": fmt.Sprintf("grant %d: %v", i+1, err)})
			return 0
		}
		groups = append(groups, groupInfo{CgroupID: g.ID, Cgroup: g.Path, Digest: g.Digest, Bindings: g.Bindings})
		parent = g
	}
	leaf := parent
	// The launcher can end the whole tree at once if this helper is lost.
	// Kernels before 5.14 have no cgroup.kill; the launcher then signals
	// the processes one by one.
	killFile, killErr := e.HandOverKill(owner)

	// Whatever happens from here on, the agent's tree ends before the
	// helper does.
	defer func() {
		if r := recover(); r != nil {
			_ = e.EndTree()
			_, _ = e.Close()
			panic(r)
		}
	}()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		pump(e.ReadEvent, audit)
	}()
	go func() {
		defer wg.Done()
		pump(e.ReadDenial, audit)
	}()

	support := e.Support()
	ready := map[string]any{
		"status":      "ready",
		"files":       onOff(support.Files),
		"filesReason": support.FilesReason,
		"network":     onOff(support.Network),
		"groups":      groups,
		"profile":     rules.ProfileID,
		"limits":      e.Limits(),
	}
	if killErr == nil {
		ready["killFile"] = killFile
	}
	if b, on := e.Breaker(); on {
		ready["breaker"] = "on"
		ready["breakerStart"] = b.Start
		if w := e.BreakerWarnings(); len(w) > 0 {
			ready["breakerWarnings"] = w
		}
	} else {
		ready["breaker"] = "off"
	}
	s.reply(ready)

	placed := false
	for {
		line, err := lines.ReadBytes('\n')
		if len(line) > 0 {
			var msg struct {
				Place int `json:"place"`
			}
			if json.Unmarshal(line, &msg) != nil || msg.Place <= 0 {
				s.reply(map[string]any{"status": "error", "reason": "unknown message"})
			} else if placed {
				s.reply(map[string]any{"status": "error", "reason": "the agent is already placed"})
			} else if err := placeChild(e, leaf, req.Launcher, owner, msg.Place); err != nil {
				s.reply(map[string]any{"status": "error", "reason": err.Error()})
			} else {
				placed = true
				s.reply(map[string]any{"placed": msg.Place})
			}
		}
		if err != nil {
			break
		}
	}

	endErr := e.EndTree()
	e.StopEvents()
	wg.Wait()
	breaker, breakerOn := e.Breaker()
	stats, closeErr := e.Close()
	closeErr = errors.Join(endErr, closeErr)
	done := map[string]any{"status": "done", "stats": stats}
	if breakerOn {
		done["breaker"] = breaker
	}
	if closeErr != nil {
		done["warning"] = closeErr.Error()
	}
	if audit != nil {
		summary := map[string]any{"type": "summary", "stats": stats}
		if breakerOn {
			summary["breaker"] = breaker
		}
		audit(summary)
	}
	s.reply(done)
	return 0
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

func pump(read func() (enforcer.Event, error), audit func(v any)) {
	for {
		ev, err := read()
		if err != nil {
			return
		}
		if audit != nil {
			audit(ev)
		}
	}
}

func writeLine(w io.Writer, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		return
	}
	_, _ = w.Write(append(data, '\n'))
}

// checkRequest compiles every grant again and checks each digest and each
// step down the chain before anything touches the kernel.
func checkRequest(req request) ([]rules.RuleSet, error) {
	if len(req.Grants) == 0 {
		return nil, errors.New("no grants")
	}
	if len(req.Grants) != len(req.Digests) {
		return nil, errors.New("one digest is needed for each grant")
	}
	if len(req.Grants) > enforcer.MaxDepth {
		return nil, fmt.Errorf("a grant chain may hold at most %d grants", enforcer.MaxDepth)
	}
	sets := make([]rules.RuleSet, len(req.Grants))
	// One grant with labels turns the breaker on for the whole chain, so
	// every grant is compiled knowing it.
	chainOn := false
	for _, raw := range req.Grants {
		if scope, err := rules.ScopeOf(raw); err == nil && rules.BreakerOn(scope) {
			chainOn = true
		}
	}
	for i, raw := range req.Grants {
		set, err := rules.CompileGrantIn(raw, chainOn)
		if err != nil {
			return nil, fmt.Errorf("grant %d: %w", i+1, err)
		}
		if err := set.Check(req.Digests[i]); err != nil {
			return nil, fmt.Errorf("grant %d: %w", i+1, err)
		}
		if i > 0 {
			if err := rules.CheckNarrower(set, sets[i-1]); err != nil {
				return nil, fmt.Errorf("grant %d is wider than grant %d: %w", i+1, i, err)
			}
		}
		sets[i] = set
	}
	on := false
	for _, set := range sets {
		on = on || set.Breaker
	}
	if on {
		if req.BreakerStart == nil {
			return nil, errors.New("the grants use the two-of-three breaker, and the request has no breakerStart")
		}
	}
	return sets, nil
}

// checkLauncher checks the launcher named in the request: it must be this
// helper or one of its three nearest ancestors (sudo, and the monitor
// process sudo may add, sit in between), and run as the user who started
// the helper. It returns that user's id.
func checkLauncher(launcher int) (int, error) {
	if launcher <= 1 {
		return 0, errors.New("the request does not name its launcher")
	}
	owner := os.Getuid()
	if uid, ok := underSudo(); ok {
		owner = uid
	}
	found := launcher == os.Getpid()
	ancestor := os.Getppid()
	for i := 0; i < 3 && !found && ancestor > 1; i++ {
		if ancestor == launcher {
			found = true
			break
		}
		next, err := parentOf(ancestor)
		if err != nil {
			break
		}
		ancestor = next
	}
	if !found {
		return 0, fmt.Errorf("process %d did not start this helper", launcher)
	}
	if err := checkOwner(launcher, owner); err != nil {
		return 0, fmt.Errorf("the launcher: %v", err)
	}
	return owner, nil
}

// checkOwner checks that every user id of a process (real, effective, saved
// and file system) is owner.
func checkOwner(pid, owner int) error {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		return err
	}
	for _, line := range strings.Split(string(data), "\n") {
		ids, ok := strings.CutPrefix(line, "Uid:")
		if !ok {
			continue
		}
		fields := strings.Fields(ids)
		if len(fields) != 4 {
			break
		}
		for _, f := range fields {
			if id, err := strconv.Atoi(f); err != nil || id != owner {
				return fmt.Errorf("process %d does not run as user %d", pid, owner)
			}
		}
		return nil
	}
	return fmt.Errorf("process %d: unreadable user ids", pid)
}

// placeChild moves the agent into the leaf group. The agent must be a direct
// child of the launcher, running as the launcher's user, and not this
// helper. A process handle (pidfd) taken before the checks pins the process:
// if it ends before the move is done, its number could be reused by another
// process, so the move is undone by ending the tree and an error returned.
func placeChild(e *enforcer.Enforcer, leaf *enforcer.Group, launcher, owner, pid int) error {
	if pid == os.Getpid() || pid <= 1 {
		return fmt.Errorf("process %d was not started by the launcher", pid)
	}
	pidfd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return fmt.Errorf("process %d: %v", pid, err)
	}
	defer unix.Close(pidfd)
	if err := checkChild(pid, launcher); err != nil {
		return err
	}
	if err := checkOwner(pid, owner); err != nil {
		return err
	}
	if err := alive(pidfd); err != nil {
		return fmt.Errorf("process %d: %v", pid, err)
	}
	if err := e.Place(leaf, pid); err != nil {
		return err
	}
	if err := alive(pidfd); err != nil {
		_ = e.EndTree()
		return fmt.Errorf("process %d ended while it was being placed", pid)
	}
	return nil
}

// checkChild accepts only a direct child of the launcher.
func checkChild(pid, launcher int) error {
	parent, err := parentOf(pid)
	if err != nil {
		return fmt.Errorf("process %d: %v", pid, err)
	}
	if parent != launcher {
		return fmt.Errorf("process %d was not started by the launcher", pid)
	}
	return nil
}

func alive(pidfd int) error {
	return unix.PidfdSendSignal(pidfd, 0, nil, 0)
}

func parentOf(pid int) (int, error) {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0, err
	}
	// The command name, in parentheses, may itself hold spaces or ")".
	text := string(data)
	end := strings.LastIndexByte(text, ')')
	if end < 0 {
		return 0, errors.New("unreadable process status")
	}
	fields := strings.Fields(text[end+1:])
	if len(fields) < 2 {
		return 0, errors.New("unreadable process status")
	}
	return strconv.Atoi(fields[1])
}
