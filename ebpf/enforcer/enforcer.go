// Package enforcer loads the Vouch Protocol kernel programs and keeps one
// agent's tree of control groups (cgroups) under the rules compiled from its
// grants.
//
// A typical run:
//
//	e, err := enforcer.New(enforcer.Options{})
//	root, err := e.AddGroup(nil, ruleSet, digest)   // refuses a wrong digest
//	child, err := e.AddGroup(root, childSet, childDigest) // refuses a wider child
//	err = e.Place(child, pid)                       // before the agent runs
//	...
//	stats, err := e.Close()                         // ends the tree, removes it
//
// File rules need the kernel to run BPF security programs (BPF LSM).
// Connection rules use cgroup programs, which every current kernel has. New
// loads what the machine supports; Support says which.
package enforcer

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"

	"github.com/vouch-protocol/vouch/ebpf/rules"
)

// ErrUnavailable wraps every failure that comes from the machine rather than
// from the rules: missing kernel features, or missing privileges. A launcher
// falls back to its other protections on this error.
var ErrUnavailable = errors.New("kernel enforcement is unavailable")

// Options configures New.
type Options struct {
	// CgroupParent is the cgroup folder under which the agent's tree is made.
	// It defaults to "vouch-run" under the cgroup v2 mount.
	CgroupParent string
	// Resolve looks up the addresses of a host name once, when rules load.
	// It defaults to the system resolver.
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	// FilesOff loads only the connection programs, even where file rules
	// could be enforced.
	FilesOff bool
	// LimitsFrom is the process id of the launcher. The tree's memory and
	// process limits are capped at the lowest ones set on that process's
	// cgroup and on every cgroup above it, so a tree made outside the
	// user's own session never gets more than the user had. 0 leaves the
	// defaults.
	LimitsFrom int

	// unattached names programs to load but leave unattached. Only the
	// package's own tests set it, to take away one wall and show that the
	// next one holds.
	unattached map[string]bool
}

// Group is one cgroup in the agent's tree, with the rules loaded for it.
type Group struct {
	Path     string
	ID       uint64
	Depth    int
	Digest   string
	Rules    rules.RuleSet
	Bindings []Binding
	parent   *Group
	// placed is set once a process is placed in the group.
	placed bool
}

// Parent returns the group above this one, or nil at the root.
func (g *Group) Parent() *Group { return g.parent }

// Enforcer holds the loaded programs and the agent's tree.
type Enforcer struct {
	support Support
	opts    Options

	maps       maps
	cgroupProg []cgroupProgram
	collect    *ebpf.Collection
	links      []link.Link
	reader     *ringbuf.Reader // allows
	denyReader *ringbuf.Reader // refusals

	base   string // folder made for this tree, under CgroupParent
	groups []*Group
	limits Limits
	plan   *treePlan // the breaker's view of the whole tree
	// hashKey keys the hashes that stand in for agent-chosen names in the
	// reports of a tree with the breaker on. It is never reported.
	hashKey [32]byte

	mu     sync.Mutex
	serial uint64
	closed bool
}

type maps struct {
	Events    *ebpf.Map
	Denials   *ebpf.Map
	FileRules *ebpf.Map
	Grants    *ebpf.Map
	Members   *ebpf.Map
	NetRules  *ebpf.Map
	Stats     *ebpf.Map
	Breakers  *ebpf.Map
}

type cgroupProgram struct {
	name   string
	attach ebpf.AttachType
	prog   *ebpf.Program
}

// The cgroup programs, attached to the root of the agent's tree. They run on
// every kernel with cgroup v2, BPF LSM or not. Every one must attach, or the
// tree is not made: vouch_egress, the packet check, is the second wall
// behind the connection checks, and a tree without it is refused.
var cgroupPrograms = []struct {
	name   string
	attach ebpf.AttachType
}{
	{"vouch_connect4", ebpf.AttachCGroupInet4Connect},
	{"vouch_connect6", ebpf.AttachCGroupInet6Connect},
	{"vouch_sendmsg4", ebpf.AttachCGroupUDP4Sendmsg},
	{"vouch_sendmsg6", ebpf.AttachCGroupUDP6Sendmsg},
	{"vouch_sock_create", ebpf.AttachCGroupInetSockCreate},
	{"vouch_egress", ebpf.AttachCGroupInetEgress},
	{"vouch_ingress", ebpf.AttachCGroupInetIngress},
}

// The security programs, loaded where the kernel runs BPF LSM. Every one of
// them is needed for file rules, except the optional ones: the two ACL hooks,
// which kernels before 6.2 do not have (they route ACL changes through the
// extended attribute hooks), and the hook for 32-bit ioctl calls, which
// kernels before 6.8 do not have (agents make no 32-bit calls under vouch
// run, whose system call filter refuses them), and the hook for
// file_setattr(), a system call that kernels before 6.17 do not have (vouch
// run's system call filter refuses it too). Exactly one of the two
// inode_setattr programs is kept, matching the running kernel's hook.
var lsmPrograms = []string{
	"vouch_file_open", "vouch_path_mknod", "vouch_path_mkdir", "vouch_path_rmdir",
	"vouch_path_unlink", "vouch_path_symlink", "vouch_path_link", "vouch_path_rename",
	"vouch_path_truncate", "vouch_path_chmod", "vouch_path_chown", "vouch_path_chroot",
	"vouch_userns_create", "vouch_inode_setxattr", "vouch_inode_removexattr",
	"vouch_task_kill", "vouch_socket_create", "vouch_socket_listen", "vouch_socket_bind",
	"vouch_socket_connect", "vouch_socket_sendmsg", "vouch_file_fcntl", "vouch_file_ioctl",
	"vouch_task_setnice", "vouch_task_setioprio", "vouch_task_setscheduler", "vouch_task_prlimit",
	"vouch_ptrace_access_check", "vouch_socket_setsockopt", "vouch_path_notify",
	"vouch_shm_alloc", "vouch_shm_associate", "vouch_shm_shmctl", "vouch_shm_shmat",
	"vouch_sem_alloc", "vouch_sem_associate", "vouch_sem_semctl", "vouch_sem_semop",
	"vouch_msg_queue_alloc", "vouch_msg_queue_associate", "vouch_msg_queue_msgctl",
	"vouch_msg_queue_msgsnd", "vouch_msg_queue_msgrcv", "vouch_key_permission",
	"vouch_inode_create", "vouch_inode_unlink", "vouch_task_setrlimit",
}

var optionalLSMPrograms = map[string]string{
	"vouch_inode_set_acl":      "inode_set_acl",
	"vouch_inode_remove_acl":   "inode_remove_acl",
	"vouch_file_ioctl_compat":  "file_ioctl_compat",
	"vouch_inode_file_setattr": "inode_file_setattr",
}

// The tracing programs that remember the path of a utimes() call.
var tracingPrograms = []struct {
	name   string
	attach ebpf.AttachType
}{
	{"vouch_utimes_enter", ebpf.AttachTraceFEntry},
	{"vouch_utimes_exit", ebpf.AttachTraceFExit},
}

func closeAll(items ...interface{ Close() error }) error {
	var errs []error
	for _, item := range items {
		// A nil *ebpf.Map or *ebpf.Program closes as a no-op.
		if err := item.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// lsmHookParams returns how many parameters a security hook takes on the
// running kernel, or 0 when the kernel has no such hook.
func lsmHookParams(kernel *btf.Spec, hook string) int {
	typ, err := kernel.AnyTypeByName("bpf_lsm_" + hook)
	if err != nil {
		return 0
	}
	fn, ok := typ.(*btf.Func)
	if !ok {
		return 0
	}
	proto, ok := fn.Type.(*btf.FuncProto)
	if !ok {
		return 0
	}
	return len(proto.Params)
}

// chooseFilePrograms trims the programs to the ones this kernel can run and
// returns the names of the security programs to attach.
func chooseFilePrograms(spec *ebpf.CollectionSpec) ([]string, error) {
	kernel, err := btf.LoadKernelSpec()
	if err != nil {
		return nil, fmt.Errorf("reading the kernel's type information: %w", err)
	}
	names := append([]string(nil), lsmPrograms...)
	switch lsmHookParams(kernel, "inode_setattr") {
	case 3:
		names = append(names, "vouch_inode_setattr3")
		delete(spec.Programs, "vouch_inode_setattr2")
	case 2:
		names = append(names, "vouch_inode_setattr2")
		delete(spec.Programs, "vouch_inode_setattr3")
	default:
		return nil, errors.New("the kernel's inode_setattr security hook has an unexpected form")
	}
	for prog, hook := range optionalLSMPrograms {
		if lsmHookParams(kernel, hook) > 0 {
			names = append(names, prog)
		} else {
			delete(spec.Programs, prog)
		}
	}
	return names, nil
}

// New loads the kernel programs this machine supports. It returns an error
// wrapping ErrUnavailable when nothing can be enforced here.
func New(opts Options) (*Enforcer, error) {
	support := Probe()
	if opts.FilesOff && support.Files {
		support.Files = false
		support.FilesReason = "file rules were turned off by the caller"
	}
	if !support.Network {
		return nil, fmt.Errorf("%w: %s", ErrUnavailable, support.Reason())
	}
	if opts.Resolve == nil {
		opts.Resolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	parent := opts.CgroupParent
	if parent == "" {
		parent = filepath.Join(support.CgroupMount, "vouch-run")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	spec, err := loadEnforcer()
	if err != nil {
		return nil, fmt.Errorf("reading the kernel programs: %w", err)
	}

	var lsmNames []string
	if support.Files {
		lsmNames, err = chooseFilePrograms(spec)
		if err != nil {
			support.Files = false
			support.FilesReason = err.Error()
		}
	}
	if !support.Files {
		// Only the cgroup programs, and the tables they use.
		keep := map[string]bool{}
		for _, c := range cgroupPrograms {
			keep[c.name] = true
		}
		for name := range spec.Programs {
			if !keep[name] {
				delete(spec.Programs, name)
			}
		}
		// The breaker's own LSM program goes with the others; its table
		// stays, for the connection and packet programs.
		delete(spec.Maps, "utimes_paths")
		delete(spec.Maps, "scratch_space")
	}

	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, fmt.Errorf("%w: the kernel refused the programs: %v", ErrUnavailable, verifierDetail(err))
	}
	e := &Enforcer{support: support, opts: opts, collect: coll}
	e.maps = maps{
		Events: coll.Maps["events"], Denials: coll.Maps["denials"], FileRules: coll.Maps["file_rules"],
		Grants: coll.Maps["grants"], Members: coll.Maps["members"], NetRules: coll.Maps["net_rules"],
		Stats: coll.Maps["stats"], Breakers: coll.Maps["breakers"],
	}
	if _, err := rand.Read(e.hashKey[:]); err != nil {
		e.closeLoaded()
		return nil, err
	}
	for _, c := range cgroupPrograms {
		if opts.unattached[c.name] {
			continue
		}
		e.cgroupProg = append(e.cgroupProg, cgroupProgram{name: c.name, attach: c.attach, prog: coll.Programs[c.name]})
	}
	if support.Files {
		for _, name := range lsmNames {
			if opts.unattached[name] {
				continue
			}
			l, err := link.AttachLSM(link.LSMOptions{Program: coll.Programs[name]})
			if err != nil {
				e.closeLoaded()
				return nil, fmt.Errorf("%w: attaching the security program %s: %v", ErrUnavailable, name, err)
			}
			e.links = append(e.links, l)
		}
		for _, t := range tracingPrograms {
			l, err := link.AttachTracing(link.TracingOptions{Program: coll.Programs[t.name], AttachType: t.attach})
			if err != nil {
				e.closeLoaded()
				return nil, fmt.Errorf("%w: attaching the tracing program %s: %v", ErrUnavailable, t.name, err)
			}
			e.links = append(e.links, l)
		}
	}

	if e.reader, err = ringbuf.NewReader(e.maps.Events); err == nil {
		e.denyReader, err = ringbuf.NewReader(e.maps.Denials)
	}
	if err != nil {
		e.closeLoaded()
		return nil, fmt.Errorf("%w: opening the event queues: %v", ErrUnavailable, err)
	}

	if err := os.MkdirAll(parent, 0o755); err != nil {
		e.closeLoaded()
		return nil, fmt.Errorf("%w: making %s: %v", ErrUnavailable, parent, err)
	}
	var suffix [6]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		e.closeLoaded()
		return nil, err
	}
	e.base = filepath.Join(parent, "tree-"+hex.EncodeToString(suffix[:]))
	if err := os.Mkdir(e.base, 0o755); err != nil {
		e.closeLoaded()
		return nil, fmt.Errorf("%w: making %s: %v", ErrUnavailable, e.base, err)
	}
	if err := enableControllers(support.CgroupMount, e.base); err != nil {
		e.limits = Limits{Reason: err.Error()}
	} else {
		mem, pids := memoryLimit(), DefaultPidsMax
		if opts.LimitsFrom > 0 {
			rel, err := processCgroup(opts.LimitsFrom)
			if err != nil {
				e.closeLoaded()
				_ = os.Remove(e.base)
				return nil, fmt.Errorf("%w: reading the launcher's cgroup: %v", ErrUnavailable, err)
			}
			mem, pids = capLimits(support.CgroupMount, rel, mem, pids)
		}
		e.limits = Limits{MemoryMax: mem, PidsMax: pids}
	}
	return e, nil
}

// processCgroup returns the cgroup v2 path of a process, relative to the
// cgroup mount.
func processCgroup(pid int) (string, error) {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cgroup")
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if rel, ok := strings.CutPrefix(line, "0::"); ok {
			return rel, nil
		}
	}
	return "", fmt.Errorf("process %d has no cgroup v2 entry", pid)
}

// capLimits lowers mem and pids to the lowest memory.max and pids.max set
// on the cgroup rel (relative to mount) and on every cgroup above it, up to
// the mount. A level without a limit ("max"), or without the file, leaves
// them as they are.
func capLimits(mount, rel string, mem uint64, pids int) (uint64, int) {
	mount = filepath.Clean(mount)
	// Cleaning against "/" keeps ".." from climbing out of the mount.
	dir := filepath.Join(mount, filepath.Clean("/"+rel))
	for {
		if v, ok := readLimit(filepath.Join(dir, "memory.max")); ok && v < mem {
			mem = v
		}
		if v, ok := readLimit(filepath.Join(dir, "pids.max")); ok && v < uint64(pids) {
			pids = int(v)
		}
		if dir == mount || !strings.HasPrefix(dir, mount+string(filepath.Separator)) {
			return mem, pids
		}
		dir = filepath.Dir(dir)
	}
}

// readLimit reads a cgroup limit file holding a number. False for "max",
// or when the file cannot be read.
func readLimit(path string) (uint64, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	v, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// Limits are the resource limits on the agent's tree. The tree sits outside
// the user's own session cgroup, so without them an agent could use up the
// machine's memory, and the kernel's out-of-memory killer would pick from
// every process on the machine.
type Limits struct {
	// MemoryMax is the tree's memory limit in bytes (memory.max): three
	// quarters of the machine's memory, or the launcher's own cgroup limit
	// where that is lower (see Options.LimitsFrom).
	MemoryMax uint64 `json:"memoryMax,omitempty"`
	// PidsMax caps the processes and threads in the tree (pids.max):
	// DefaultPidsMax, or the launcher's own cgroup limit where that is
	// lower.
	PidsMax int `json:"pidsMax,omitempty"`
	// Reason says why there are no limits, where the cgroup controllers
	// could not be turned on.
	Reason string `json:"reason,omitempty"`
}

// DefaultPidsMax is the tree's limit on processes and threads.
const DefaultPidsMax = 8192

// Limits returns the resource limits set on the agent's tree.
func (e *Enforcer) Limits() Limits { return e.limits }

// memoryLimit is three quarters of the machine's memory.
func memoryLimit() uint64 {
	var info unix.Sysinfo_t
	if err := unix.Sysinfo(&info); err != nil || info.Totalram == 0 {
		return 1 << 30
	}
	return uint64(info.Totalram) * uint64(info.Unit) / 4 * 3
}

// enableControllers turns on the memory and pids controllers from the cgroup
// mount down to dir, so dir's children can carry memory and process limits.
func enableControllers(mount, dir string) error {
	rel, err := filepath.Rel(mount, dir)
	if err != nil || strings.HasPrefix(rel, "..") {
		return fmt.Errorf("%s is not under the cgroup mount %s", dir, mount)
	}
	level := mount
	levels := []string{mount}
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		if part == "." || part == "" {
			continue
		}
		level = filepath.Join(level, part)
		levels = append(levels, level)
	}
	for _, l := range levels {
		if err := os.WriteFile(filepath.Join(l, "cgroup.subtree_control"), []byte("+memory +pids"), 0); err != nil {
			return fmt.Errorf("turning on the memory and pids controllers under %s: %v", l, err)
		}
	}
	return nil
}

// setLimits writes the tree's limits into its root group.
func (e *Enforcer) setLimits(path string) error {
	if e.limits.Reason != "" {
		return nil
	}
	if err := os.WriteFile(filepath.Join(path, "pids.max"), []byte(strconv.Itoa(e.limits.PidsMax)), 0); err != nil {
		return fmt.Errorf("setting the process limit: %w", err)
	}
	if err := os.WriteFile(filepath.Join(path, "memory.max"), []byte(strconv.FormatUint(e.limits.MemoryMax, 10)), 0); err != nil {
		return fmt.Errorf("setting the memory limit: %w", err)
	}
	return nil
}

func verifierDetail(err error) string {
	var ve *ebpf.VerifierError
	if errors.As(err, &ve) {
		return fmt.Sprintf("%+v", ve)
	}
	return err.Error()
}

func (e *Enforcer) closeLoaded() {
	for _, l := range e.links {
		_ = l.Close()
	}
	e.links = nil
	for _, r := range []*ringbuf.Reader{e.reader, e.denyReader} {
		if r != nil {
			_ = r.Close()
		}
	}
	if e.collect != nil {
		e.collect.Close()
	}
}

// Support reports what this enforcer enforces.
func (e *Enforcer) Support() Support { return e.support }

// Groups returns the groups made so far, root first.
func (e *Enforcer) Groups() []*Group { return append([]*Group(nil), e.groups...) }

func (e *Enforcer) nextSerial() uint64 {
	e.serial++
	return e.serial
}

// AddGroup makes a cgroup for a rule set and loads its rules.
//
// It refuses, before touching the kernel tables, a rule set that does not
// hash to digest, a child rule set that allows anything its parent does not,
// a tree deeper than MaxDepth, and a rule set that lets the agent write to
// the folders that control the enforcement. The first group must have no
// parent, and every later group must name one made before it.
func (e *Enforcer) AddGroup(parent *Group, set rules.RuleSet, digest string) (*Group, error) {
	return e.addGroup(parent, set, digest, true)
}

// addGroup is AddGroup. Tests pass narrowOnly false to load a wider child on
// purpose and show that the kernel's walk up the tree still refuses it.
func (e *Enforcer) addGroup(parent *Group, set rules.RuleSet, digest string, narrowOnly bool) (*Group, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil, errors.New("the enforcer is closed")
	}
	if err := set.Check(digest); err != nil {
		return nil, err
	}
	depth := 0
	dir := e.base
	if parent == nil {
		if len(e.groups) > 0 {
			return nil, errors.New("the tree already has a root group")
		}
	} else {
		if !e.owns(parent) {
			return nil, errors.New("the parent group does not belong to this tree")
		}
		if parent.placed && e.plan != nil && e.plan.on {
			return nil, errors.New("the breaker keeps processes in the leaf group only, and the parent group already holds processes")
		}
		if narrowOnly {
			if err := rules.CheckNarrower(set, parent.Rules); err != nil {
				return nil, fmt.Errorf("the child rule set is wider than its parent: %w", err)
			}
		}
		depth = parent.Depth + 1
		dir = parent.Path
	}
	if depth >= MaxDepth {
		return nil, fmt.Errorf("the tree would be deeper than %d levels", MaxDepth)
	}
	if err := checkProtected(set, []string{e.support.CgroupMount, "/sys/fs/bpf"}); err != nil {
		return nil, err
	}
	if err := e.planFor(parent, set); err != nil {
		return nil, err
	}
	bound := e.plan.bound
	bindings, err := e.bindInto(set, bound)
	if err != nil {
		return nil, err
	}

	path := filepath.Join(dir, "g"+strconv.Itoa(len(e.groups)))
	if parent == nil {
		path = filepath.Join(dir, "root")
	}
	if err := os.Mkdir(path, 0o755); err != nil {
		return nil, fmt.Errorf("making cgroup %s: %w", path, err)
	}
	id, err := cgroupID(path)
	if err != nil {
		_ = os.Remove(path)
		return nil, err
	}
	g := &Group{Path: path, ID: id, Depth: depth, Digest: digest, Rules: set, Bindings: bindings, parent: parent}
	if err := e.load(g, bound); err != nil {
		e.unload(g)
		_ = os.Remove(path)
		return nil, err
	}
	if parent == nil {
		if err := e.setLimits(path); err != nil {
			e.limits = Limits{Reason: err.Error()}
		}
		if err := e.attachCgroup(path); err != nil {
			e.unload(g)
			_ = os.Remove(path)
			return nil, err
		}
	}
	e.groups = append(e.groups, g)
	return g, nil
}

func (e *Enforcer) owns(g *Group) bool {
	for _, x := range e.groups {
		if x == g {
			return true
		}
	}
	return false
}

// load writes a group's rows into the kernel tables. The member row goes in
// last: until it is there, the group's processes are not treated as an
// agent, and no process is placed in the group before AddGroup returns.
func (e *Enforcer) load(g *Group, bound map[string][]netip.Addr) error {
	if e.support.Files {
		files, err := fileEntriesIn(g.ID, g.Rules, e.plan)
		if err != nil {
			return err
		}
		for _, f := range files {
			if err := e.maps.FileRules.Update(&f.Key, &f.Value, ebpf.UpdateNoExist); err != nil {
				return fmt.Errorf("loading a file rule: %w", err)
			}
		}
	}
	nets, err := netEntriesIn(g.ID, g.Rules, bound, e.plan)
	if err != nil {
		return err
	}
	for _, n := range nets {
		if err := e.maps.NetRules.Update(&n.Key, &n.Value, ebpf.UpdateNoExist); err != nil {
			return fmt.Errorf("loading a network rule: %w", err)
		}
	}
	for _, gr := range grantEntries(g.ID, g.Rules, e.nextSerial) {
		if err := e.maps.Grants.Update(&gr.Key, &gr.Value, ebpf.UpdateNoExist); err != nil {
			return fmt.Errorf("loading a one-use grant: %w", err)
		}
	}
	m := enforcerMember{Depth: uint32(g.Depth), Flags: memberFlags(g.Rules)}
	if g.parent != nil {
		m.Parent = g.parent.ID
	}
	if e.plan != nil && e.plan.on {
		// The breaker state goes in before the first labeled row can be
		// reached, which is when this member row goes in.
		root := g.ID
		if len(e.groups) > 0 {
			root = e.groups[0].ID
		}
		if err := e.writeSlot(root); err != nil {
			return err
		}
	}
	if err := e.maps.Members.Update(&g.ID, &m, ebpf.UpdateNoExist); err != nil {
		return fmt.Errorf("registering the group: %w", err)
	}
	return nil
}

// unload removes a group's rows: the member row first, so the group stops
// counting as an agent before its rules go.
func (e *Enforcer) unload(g *Group) {
	_ = e.maps.Members.Delete(&g.ID)
	if g.parent == nil {
		_ = e.maps.Breakers.Delete(&g.ID)
	}
	if files, err := fileEntriesIn(g.ID, g.Rules, e.plan); err == nil {
		for _, f := range files {
			_ = e.maps.FileRules.Delete(&f.Key)
		}
	}
	var key enforcerNetKey
	var value enforcerRuleValue
	var stale []enforcerNetKey
	it := e.maps.NetRules.Iterate()
	for it.Next(&key, &value) {
		if key.Cgroup == g.ID {
			stale = append(stale, key)
		}
	}
	for i := range stale {
		_ = e.maps.NetRules.Delete(&stale[i])
	}
	for i := range g.Rules.Rules {
		gk := enforcerGrantKey{Cgroup: g.ID, Rule: uint32(i)}
		_ = e.maps.Grants.Delete(&gk)
	}
}

func (e *Enforcer) attachCgroup(path string) error {
	for _, c := range e.cgroupProg {
		l, err := link.AttachCgroup(link.CgroupOptions{Path: path, Attach: c.attach, Program: c.prog})
		if err != nil {
			return fmt.Errorf("%w: attaching the cgroup program %s: %v", ErrUnavailable, c.name, err)
		}
		e.links = append(e.links, l)
	}
	return nil
}

// cgroupID returns the kernel's id for a cgroup: the inode number of its
// folder in the cgroup v2 file system.
func cgroupID(path string) (uint64, error) {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return 0, fmt.Errorf("reading the id of %s: %w", path, err)
	}
	return st.Ino, nil
}

// Place moves a process into a group. Call it before the process runs the
// agent's code, so the rules apply from its first instruction.
func (e *Enforcer) Place(g *Group, pid int) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || !e.owns(g) {
		return errors.New("the group does not belong to this tree")
	}
	if pid <= 0 {
		return errors.New("not a process id")
	}
	if err := e.checkLeaf(g); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(g.Path, "cgroup.procs"), []byte(strconv.Itoa(pid)), 0); err != nil {
		return err
	}
	g.placed = true
	return nil
}

// checkLeaf keeps a breaker tree's processes in its leaf: the group made
// from the last rule set of the planned chain, with no group below it. The
// start checks work out what the chain reaches as what every planned grant
// reaches at once, which is true only there.
func (e *Enforcer) checkLeaf(g *Group) error {
	if e.plan == nil || !e.plan.on {
		return nil
	}
	for _, x := range e.groups {
		if x.parent == g {
			return errors.New("the breaker keeps processes in the leaf group only, and this group has a group below it")
		}
	}
	have := map[string]bool{}
	for x := g; x != nil; x = x.parent {
		have[x.Rules.Digest()] = true
	}
	for d := range e.plan.digests {
		if !have[d] {
			return errors.New("the breaker keeps processes in the leaf group only, and the planned chain goes deeper than this group")
		}
	}
	return nil
}

// Stats counts the kernel's decisions. Allows and refusals are reported on
// separate queues, so a flood of one cannot push out the other; a decision
// that found its queue full is counted as unreported.
type Stats struct {
	Allowed           uint64 `json:"allowed"`
	Denied            uint64 `json:"denied"`
	Spent             uint64 `json:"grantsSpent"`
	UnreportedAllows  uint64 `json:"unreportedAllows"`
	UnreportedDenials uint64 `json:"unreportedDenials"`
	// BreakerTrips counts operations the two-of-three breaker refused.
	BreakerTrips uint64 `json:"breakerTrips"`
	// IngressDropped counts packets kept from a breaker tree. They are
	// counted only, so traffic from outside cannot crowd the denials out.
	IngressDropped uint64 `json:"ingressDropped"`
}

// Stats reads the decision counters.
func (e *Enforcer) Stats() Stats {
	read := func(i uint32) uint64 {
		var v uint64
		_ = e.maps.Stats.Lookup(&i, &v)
		return v
	}
	return Stats{UnreportedAllows: read(0), Denied: read(1), Allowed: read(2), Spent: read(3), UnreportedDenials: read(4), BreakerTrips: read(5), IngressDropped: read(6)}
}

// GrantLive reports whether a group's one-use grant for rule index i is
// still unspent.
func (e *Enforcer) GrantLive(g *Group, i int) bool {
	k := enforcerGrantKey{Cgroup: g.ID, Rule: uint32(i)}
	var v enforcerGrantValue
	if err := e.maps.Grants.Lookup(&k, &v); err != nil {
		return false
	}
	return v.Word&0xff != 0
}

// ReadEvent waits for the next allow decision from the kernel. After
// StopEvents it returns the decisions already queued and then
// ringbuf.ErrFlushed; after Close it returns ringbuf.ErrClosed.
func (e *Enforcer) ReadEvent() (Event, error) {
	return e.read(e.reader)
}

// ReadDenial is ReadEvent for refusals, which have a queue of their own.
func (e *Enforcer) ReadDenial() (Event, error) {
	return e.read(e.denyReader)
}

func (e *Enforcer) read(r *ringbuf.Reader) (Event, error) {
	rec, err := r.Read()
	if err != nil {
		return Event{}, err
	}
	var raw enforcerEvent
	if len(rec.RawSample) < binary.Size(raw) {
		return Event{}, errors.New("short event")
	}
	if _, err := binary.Decode(rec.RawSample, binary.NativeEndian, &raw); err != nil {
		return Event{}, err
	}
	return e.decode(raw), nil
}

// StopEvents wakes a waiting ReadEvent or ReadDenial, which then returns
// what is queued and ringbuf.ErrFlushed.
func (e *Enforcer) StopEvents() {
	_ = e.reader.Flush()
	_ = e.denyReader.Flush()
}

// HandOverKill gives user uid the right to write the root group's
// cgroup.kill, and only that file, and returns its path. The launcher can
// then end the whole tree at once if the helper is lost: the kernel ends
// every process in the tree, and any being forked meanwhile, so none can
// slip away by forking. The agent runs as the same user, but writing the
// file only ends its own tree. Kernels before 5.14 have no cgroup.kill;
// HandOverKill then returns an error and the launcher signals the
// processes one by one.
func (e *Enforcer) HandOverKill(uid int) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed || len(e.groups) == 0 {
		return "", errors.New("the tree has no root group")
	}
	kill := filepath.Join(e.groups[0].Path, "cgroup.kill")
	if err := os.Chown(kill, uid, -1); err != nil {
		return "", err
	}
	return kill, nil
}

// EndTree ends every process left in the tree and waits until the kernel
// reports it empty. Close does this too; calling EndTree first lets the
// caller read the last decisions before the tables go.
func (e *Enforcer) EndTree() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.groups) == 0 {
		return nil
	}
	return killTree(e.groups[0].Path)
}

// Close ends every process left in the tree, removes the tree's rows and
// cgroups, and unloads the programs. It returns the final counters.
func (e *Enforcer) Close() (Stats, error) {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return Stats{}, nil
	}
	e.closed = true
	e.mu.Unlock()

	var errs []error
	if len(e.groups) > 0 {
		if err := killTree(e.groups[0].Path); err != nil {
			errs = append(errs, err)
		}
	}
	stats := e.Stats()
	for i := len(e.groups) - 1; i >= 0; i-- {
		e.unload(e.groups[i])
	}
	for _, l := range e.links {
		if err := l.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	e.links = nil
	for i := len(e.groups) - 1; i >= 0; i-- {
		if err := os.Remove(e.groups[i].Path); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	if e.base != "" {
		if err := os.Remove(e.base); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	for _, r := range []*ringbuf.Reader{e.reader, e.denyReader} {
		if r != nil {
			errs = append(errs, r.Close())
		}
	}
	if e.collect != nil {
		e.collect.Close()
	}
	return stats, errors.Join(errs...)
}

// killTree ends every process in a cgroup and the cgroups beneath it, and
// waits until the kernel reports the tree empty.
func killTree(path string) error {
	kill := filepath.Join(path, "cgroup.kill")
	if err := os.WriteFile(kill, []byte("1"), 0); err != nil {
		// Kernels before 5.14 have no cgroup.kill: signal each process.
		if err := signalTree(path); err != nil {
			return err
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(filepath.Join(path, "cgroup.events"))
		if err != nil {
			return err
		}
		if strings.Contains(string(data), "populated 0") {
			return nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	return fmt.Errorf("processes are still running in %s", path)
}

func signalTree(path string) error {
	return filepath.WalkDir(path, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() != "cgroup.procs" {
			return err
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		for _, field := range strings.Fields(string(data)) {
			if pid, err := strconv.Atoi(field); err == nil {
				_ = unix.Kill(pid, unix.SIGKILL)
			}
		}
		return nil
	})
}
