package enforcer

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/vouch-protocol/vouch/ebpf/rules"
	"golang.org/x/sys/unix"
)

// planner is an enforcer with no kernel behind it, enough to build plans
// and rows.
func planner(files bool, resolve map[string][]netip.Addr) *Enforcer {
	return &Enforcer{
		support: Support{Files: files, FilesReason: "no BPF LSM here"},
		opts: Options{Resolve: func(_ context.Context, host string) ([]netip.Addr, error) {
			if a, ok := resolve[host]; ok {
				return a, nil
			}
			return nil, errors.New("no such host")
		}},
	}
}

func rowsByPrefix(rows []fileEntry) map[string]enforcerRuleValue {
	out := map[string]enforcerRuleValue{}
	for _, r := range rows {
		n := int(r.Key.Prefixlen/8) - 8
		out[string(r.Key.Data[8:8+n])] = r.Value
	}
	return out
}

func q2(s string) string { return `"` + s + `"` }

// A child grant labels a file the root grant reaches without a label. The
// root level's rows must carry the label too, or a process in the root
// group could read it uncounted.
func TestBreakerLabelsBelongToTheTree(t *testing.T) {
	dir := t.TempDir()
	ws, secret := filepath.Join(dir, "ws"), filepath.Join(dir, "ws", "secret")
	root := mustCompile(t, `[{"kind": "file", "path": `+q2(ws)+`, "ops": ["read"]}]`)
	child := mustCompile(t, `[{"kind": "file", "path": `+q2(secret)+`, "ops": ["read"], "labels": ["private_data"]}]`)
	e := planner(true, nil)
	if err := e.PlanTree([]rules.RuleSet{root, child}, []string{}); err != nil {
		t.Fatal(err)
	}
	if !e.plan.on {
		t.Fatal("the breaker is off")
	}
	rows, err := fileEntriesIn(1, root, e.plan)
	if err != nil {
		t.Fatal(err)
	}
	got := rowsByPrefix(rows)
	private := uint32(labelPrivateData << labelShift)
	if v := got[secret+"/"]; v.Flags&private == 0 || v.Ops != opRead {
		t.Errorf("root row under the labeled path: %+v", v)
	}
	if v := got[secret+"\x00"]; v.Flags&private == 0 || v.Flags&rulePinned == 0 || v.Ops != opRead {
		t.Errorf("root row for the labeled path: %+v", v)
	}
	if v := got[ws+"\x00"]; v.Flags&ruleGuarded == 0 || v.Flags&private != 0 {
		t.Errorf("the folder above is not guarded, or carries the label: %+v", v)
	}
	if v := got[ws+"/"]; v.Flags&private != 0 {
		t.Errorf("the folder's other contents carry the label: %+v", v)
	}
	// The extra rows change nothing about what is allowed.
	if v := got[secret+"/"]; v.Ops != set0(root, secret) {
		t.Errorf("ops changed: %+v", v)
	}
}

func set0(set rules.RuleSet, path string) uint32 {
	return answerValue(set, path).Ops
}

// Network labels go by the address a host is bound to, from every grant of
// the chain: an IP address with lowered labels gets the labels a host name
// bound to it carries.
func TestBreakerNetworkLabelsByAddress(t *testing.T) {
	dir := t.TempDir()
	addr := netip.MustParseAddr("203.0.113.5")
	root := mustCompile(t, `[
		{"kind": "connect", "host": "203.0.113.5", "port": 443, "labels": []},
		{"kind": "connect", "host": "api.example.com", "port": 443},
		{"kind": "file", "path": `+q2(dir)+`, "ops": ["read"], "labels": ["private_data"]}
	]`)
	child := mustCompile(t, `[{"kind": "connect", "host": "api.example.com", "port": 443}]`)
	e := planner(true, map[string][]netip.Addr{"api.example.com": {addr}})
	if err := e.PlanTree([]rules.RuleSet{root, child}, []string{}); err != nil {
		t.Fatal(err)
	}
	rows, err := netEntriesIn(1, root, e.plan.bound, e.plan)
	if err != nil {
		t.Fatal(err)
	}
	want := uint32((labelExfiltration | labelUntrustedInput) << labelShift)
	for _, r := range rows {
		if r.Value.Flags&want != want {
			t.Errorf("row %+v lacks exfiltration and untrusted_input", r)
		}
	}
}

func TestBreakerPlanRefusals(t *testing.T) {
	dir := t.TempDir()
	labeled := mustCompile(t, `[{"kind": "file", "path": `+q2(dir)+`, "ops": ["read"], "labels": ["private_data"]}]`)
	if err := planner(true, nil).PlanTree([]rules.RuleSet{labeled}, []string{"private_data", "untrusted_input", "exfiltration"}); err == nil {
		t.Error("a start with all three labels was accepted")
	}
	if err := planner(true, nil).PlanTree([]rules.RuleSet{labeled}, []string{"secret"}); err == nil {
		t.Error("an unknown start label was accepted")
	}
	err := planner(false, nil).PlanTree([]rules.RuleSet{labeled}, nil)
	if !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "BPF LSM") {
		t.Errorf("file labels without BPF LSM: %v", err)
	}
	// Network labels alone run without BPF LSM.
	net := mustCompile(t, `[{"kind": "connect", "host": "10.0.0.1", "port": 443, "labels": ["exfiltration"]}]`)
	if err := planner(false, nil).PlanTree([]rules.RuleSet{net}, nil); err != nil {
		t.Errorf("network labels without BPF LSM: %v", err)
	}
	// A labeled path on a file system that is not on the list.
	proc := mustCompile(t, `[{"kind": "file", "path": "/proc/1", "ops": ["read"], "labels": ["private_data"]}]`)
	if err := planner(true, nil).PlanTree([]rules.RuleSet{proc}, nil); err == nil || !strings.Contains(err.Error(), "file system") {
		t.Errorf("a labeled path on procfs: %v", err)
	}
	// A labeled path through a link, and a labeled file with two names.
	real := filepath.Join(dir, "real")
	if err := os.MkdirAll(real, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	linked := mustCompile(t, `[{"kind": "file", "path": `+q2(filepath.Join(dir, "link", "secret"))+`, "ops": ["read"], "labels": ["private_data"]}]`)
	if err := planner(true, nil).PlanTree([]rules.RuleSet{linked}, nil); err == nil || !strings.Contains(err.Error(), filepath.Join(real, "secret")) {
		t.Errorf("a labeled path through a link: %v", err)
	}
	file := filepath.Join(real, "key")
	if err := os.WriteFile(file, []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(file, filepath.Join(real, "key2")); err != nil {
		t.Fatal(err)
	}
	twoNames := mustCompile(t, `[{"kind": "file", "path": `+q2(file)+`, "ops": ["read"], "labels": ["private_data"]}]`)
	if err := planner(true, nil).PlanTree([]rules.RuleSet{twoNames}, nil); err == nil || !strings.Contains(err.Error(), "2 names") {
		t.Errorf("a labeled file with two names: %v", err)
	}
}

// Without a plan, a child that adds labels the root did not plan is
// refused; one that adds none is accepted.
func TestBreakerUnplannedChild(t *testing.T) {
	dir := t.TempDir()
	root := mustCompile(t, `[{"kind": "file", "path": `+q2(dir)+`, "ops": ["read"]}]`)
	e := planner(true, nil)
	if err := e.planFor(nil, root); err != nil {
		t.Fatal(err)
	}
	same := mustCompile(t, `[{"kind": "file", "path": `+q2(filepath.Join(dir, "a"))+`, "ops": ["read"]}]`)
	if err := e.planFor(&Group{}, same); err != nil {
		t.Errorf("a child without labels: %v", err)
	}
	adds := mustCompile(t, `[{"kind": "file", "path": `+q2(filepath.Join(dir, "a"))+`, "ops": ["read"], "labels": ["private_data"]}]`)
	if err := e.planFor(&Group{}, adds); err == nil {
		t.Error("a child adding labels without a plan was accepted")
	}
}

// The start checks work out reach as what every planned grant reaches at
// once, so a breaker tree's processes must sit in the leaf group only.
func TestBreakerKeepsProcessesInTheLeaf(t *testing.T) {
	dir := t.TempDir()
	top := mustCompile(t, `[{"kind": "file", "path": `+q2(dir)+`, "ops": ["read"], "labels": ["private_data"]}]`)
	mid := mustCompile(t, `[{"kind": "file", "path": `+q2(filepath.Join(dir, "a"))+`, "ops": ["read"], "labels": ["private_data"]}]`)
	leaf := mustCompile(t, `[{"kind": "file", "path": `+q2(filepath.Join(dir, "a", "b"))+`, "ops": ["read"], "labels": ["private_data"]}]`)
	e := planner(true, nil)
	if err := e.PlanTree([]rules.RuleSet{top, mid, leaf}, nil); err != nil {
		t.Fatal(err)
	}
	group := func(set rules.RuleSet, parent *Group) *Group {
		g := &Group{Path: t.TempDir(), Rules: set, parent: parent}
		e.groups = append(e.groups, g)
		return g
	}
	root := group(top, nil)
	middle := group(mid, root)
	if err := e.Place(root, os.Getpid()); err == nil || !strings.Contains(err.Error(), "group below it") {
		t.Errorf("a process placed above the leaf: %v", err)
	}
	if err := e.Place(middle, os.Getpid()); err == nil || !strings.Contains(err.Error(), "goes deeper") {
		t.Errorf("a process placed before the chain's last grant: %v", err)
	}
	last := group(leaf, middle)
	if err := e.Place(last, os.Getpid()); err != nil {
		t.Fatalf("the leaf: %v", err)
	}
	if _, err := e.addGroup(last, leaf, leaf.Digest(), true); err == nil || !strings.Contains(err.Error(), "already holds processes") {
		t.Errorf("a group below one that holds processes: %v", err)
	}
	// A tree without the breaker keeps placing processes anywhere.
	plain := planner(true, nil)
	open := mustCompile(t, `[{"kind": "file", "path": `+q2(dir)+`, "ops": ["read"]}]`)
	if err := plain.PlanTree([]rules.RuleSet{open}, nil); err != nil {
		t.Fatal(err)
	}
	r := &Group{Path: t.TempDir(), Rules: open}
	c := &Group{Path: t.TempDir(), Rules: open, parent: r}
	plain.groups = []*Group{r, c}
	if err := plain.Place(r, os.Getpid()); err != nil {
		t.Errorf("a tree without the breaker: %v", err)
	}
}

// Reports in a breaker tree name the rule's pattern and a keyed hash of the
// rest, never the name the agent chose.
func TestHidePath(t *testing.T) {
	set := mustCompile(t, `[{"kind": "file", "path": "/outbox", "ops": ["write"], "labels": ["exfiltration"]}]`)
	e := &Enforcer{}
	e.hashKey[0] = 1
	g := &Group{Rules: set}
	got := e.hidePath(g, 0, "/outbox/the-secret-is-42")
	if !strings.HasPrefix(got, "/outbox/#") || strings.Contains(got, "secret") || len(got) != len("/outbox/#")+32 {
		t.Errorf("hidden path %q", got)
	}
	if e.hidePath(g, 0, "/outbox") != "/outbox" {
		t.Error("the pattern itself was hidden")
	}
	if whole := e.hidePath(g, noRule, "/elsewhere/secret"); !strings.HasPrefix(whole, "#") || strings.Contains(whole, "secret") {
		t.Errorf("a path no rule covers: %q", whole)
	}
	other := &Enforcer{}
	other.hashKey[0] = 2
	if other.hidePath(g, 0, "/outbox/the-secret-is-42") == got {
		t.Error("two sessions give the same hash")
	}
}

func TestLabelBits(t *testing.T) {
	bits, err := LabelBits([]string{"untrusted_input", "private_data"})
	if err != nil || bits != labelPrivateData|labelUntrustedInput {
		t.Fatalf("%v %v", bits, err)
	}
	if names := LabelNames(labelAll); strings.Join(names, ",") != "exfiltration,private_data,untrusted_input" {
		t.Errorf("names %v", names)
	}
}

// In a breaker tree, values the agent chooses never reach a report as they
// are: an address no rule names is hashed, and numbers are left out.
func TestBreakerReportsHideAgentValues(t *testing.T) {
	e := &Enforcer{plan: &treePlan{on: true}}
	e.hashKey[0] = 3
	secret := netip.MustParseAddr("2001:db8:7365:6372:6574:2d69:732d:3432")
	refused := e.decode(enforcerEvent{Hook: 14, Denied: 1, Reason: 2, Ops: opConnect, Rule: noRule, Port: 4242, Addr: secret.As16(), Pid: 99, Comm: [16]int8{'x'}})
	if !strings.HasPrefix(refused.Object, "#") || strings.Contains(refused.Object, "2001") || refused.PID != 0 || refused.Comm != "" {
		t.Errorf("refused connect %+v", refused)
	}
	allowed := e.decode(enforcerEvent{Hook: 13, Ops: opConnect, Rule: 0, Port: 443, Addr: netip.MustParseAddr("10.0.0.1").As16()})
	if allowed.Object != "10.0.0.1:443" {
		t.Errorf("a rule's own address was hidden: %q", allowed.Object)
	}
	for _, hook := range []uint32{21, 29, 34, 35, 36, 37, 38, 40, 41, 42} {
		ev := e.decode(enforcerEvent{Hook: hook, Denied: 1, Reason: 2, Rule: noRule, Extra: [2]uint32{0x73656372, 0x6574}})
		if ev.Object != "" {
			t.Errorf("hook %d reports %q", hook, ev.Object)
		}
	}
}

// fakeReach is a one-grant chain of file rules with the given labels: a
// path is reached when some rule covers it, with the labels of every rule
// that does.
func fakeReach(rows map[string]uint32) (reachFunc, []string) {
	var paths []string
	for p := range rows {
		paths = append(paths, p)
	}
	return func(x string) (bool, uint32) {
		reached, labels := false, uint32(0)
		for p, l := range rows {
			if rules.Covers(p, x) {
				reached, labels = true, labels|l
			}
		}
		return reached, labels
	}, paths
}

// checkIn checks labeled, labeled private_data, under dir, which the chain
// reaches with no labels.
func checkIn(dir, labeled string, limit int) (folderCheck, error) {
	reach, paths := fakeReach(map[string]uint32{dir: 0, labeled: labelPrivateData})
	return checkLabeledFolder(labeled, limit, "/proc/self/mountinfo", reach, paths)
}

func TestCheckNoSecondNames(t *testing.T) {
	dir := t.TempDir()
	labeled := filepath.Join(dir, "secret")
	if err := os.MkdirAll(filepath.Join(labeled, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(labeled, "sub", "data")
	if err := os.WriteFile(data, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	// A link that stays inside is fine, and a missing path has nothing to check.
	if err := os.Symlink("sub/data", filepath.Join(labeled, "inside")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(data, filepath.Join(labeled, "absolute-inside")); err != nil {
		t.Fatal(err)
	}
	if got, err := checkIn(dir, labeled, 100); err != nil || len(got.warnings) != 0 {
		t.Fatalf("a folder without second names: %v %v", got.warnings, err)
	}
	if _, err := checkIn(dir, filepath.Join(dir, "none"), 100); err != nil {
		t.Fatalf("a missing path: %v", err)
	}
	if _, err := checkIn(dir, labeled, 2); err == nil || !strings.Contains(err.Error(), "too many to check") {
		t.Fatalf("a folder past the limit must be refused, got %v", err)
	}
	if err := os.Link(data, filepath.Join(dir, "other")); err != nil {
		t.Fatal(err)
	}
	_, err := checkIn(dir, labeled, 100)
	if err == nil {
		t.Fatal("a file with a second name was accepted")
	}
	for _, want := range []string{data, "1 file(s)", "2 names", "cp -p " + data} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("message %q lacks %q", err, want)
		}
	}
	// In a git clone the fix is a repack.
	objects := filepath.Join(labeled, "repo", ".git", "objects", "ab")
	if err := os.MkdirAll(objects, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "other")); err != nil {
		t.Fatal(err)
	}
	object := filepath.Join(objects, "cdef")
	if err := os.WriteFile(object, []byte("x"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(object, filepath.Join(dir, "shared")); err != nil {
		t.Fatal(err)
	}
	_, err = checkIn(dir, labeled, 100)
	if err == nil || !strings.Contains(err.Error(), "git -C "+filepath.Join(labeled, "repo")+" repack -a -d") {
		t.Fatalf("a shared git object should ask for a repack, got %v", err)
	}
	if got := shellQuote("it's here"); got != `'it'\''s here'` {
		t.Errorf("shellQuote = %s", got)
	}
}

func TestCheckLabeledFolderLinksOut(t *testing.T) {
	dir := t.TempDir()
	labeled := filepath.Join(dir, "secret")
	venv := filepath.Join(dir, "venv")
	for _, d := range []string{labeled, venv, filepath.Join(dir, "lib")} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(dir, "lib", "out")
	if err := os.WriteFile(out, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Links out, one through a link that stays inside, and one with a ".."
	// after a link, which goes up from where that link leads.
	if err := os.Symlink("../lib/out", filepath.Join(labeled, "token")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("token", filepath.Join(labeled, "again")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(venv, filepath.Join(labeled, ".venv")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "nowhere", "file"), filepath.Join(labeled, "later")); err != nil {
		t.Fatal(err)
	}
	odd := filepath.Join(labeled, "a\nb\x1b[31m")
	if err := os.Symlink(out, odd); err != nil {
		t.Fatal(err)
	}
	// Links that stay inside, or point to nothing yet inside, aren't named.
	if err := os.Mkdir(filepath.Join(labeled, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, to := range map[string]string{
		"inside": "sub",
		"dangle": "notyet/file",
		"back":   filepath.Join(labeled, "sub"),
		// A ".." in a part that doesn't exist yet may lead out later.
		"climb": "notyet/../../lib/out",
	} {
		if err := os.Symlink(to, filepath.Join(labeled, name)); err != nil {
			t.Fatal(err)
		}
	}
	// Links out are never refused, whatever the grant reaches beyond them:
	// the kernel judges the target with its own labels.
	for _, rows := range []map[string]uint32{
		{labeled: labelPrivateData},
		{labeled: labelPrivateData, filepath.Join(dir, "lib"): labelPrivateData},
		{dir: 0, labeled: labelPrivateData},
		{"/usr": 0, venv: 0, labeled: labelPrivateData | labelUntrustedInput},
	} {
		reach, paths := fakeReach(rows)
		got, err := checkLabeledFolder(labeled, 100, "/proc/self/mountinfo", reach, paths)
		if err != nil {
			t.Fatalf("links out must only warn (%v): %v", rows, err)
		}
		if len(got.warnings) != 1 || !strings.Contains(got.warnings[0], "6 link(s)") ||
			!strings.Contains(got.warnings[0], "and 3 more") || strings.ContainsAny(got.warnings[0], "\n\x1b") {
			t.Fatalf("warnings %q", got.warnings)
		}
		for _, name := range []string{"inside", "dangle", "back"} {
			if strings.Contains(got.warnings[0], strconv.Quote(filepath.Join(labeled, name))) {
				t.Errorf("%s stays inside, yet is named: %q", name, got.warnings[0])
			}
		}
	}
	// Each kind of way out is found.
	dirfd, err := unix.Open(labeled, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(dirfd)
	for _, name := range []string{"token", "again", ".venv", "later", "climb"} {
		if leaves, err := linkLeaves(dirfd, labeled, filepath.Join(labeled, name)); err != nil || !leaves {
			t.Errorf("%s: leaves %v, %v; want it counted as leading out", name, leaves, err)
		}
	}
	for _, name := range []string{"inside", "dangle", "back"} {
		if leaves, err := linkLeaves(dirfd, labeled, filepath.Join(labeled, name)); err != nil || leaves {
			t.Errorf("%s: leaves %v, %v; want it inside", name, leaves, err)
		}
	}
}

func TestResolveOut(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"a/b", "c"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// "up" leads to a/b, so up/.. is a, not dir.
	if err := os.Symlink(filepath.Join(dir, "a", "b"), filepath.Join(dir, "c", "up")); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "c", "l")
	if err := os.Symlink("up/../missing/file", link); err != nil {
		t.Fatal(err)
	}
	got, known, err := resolveOut(link)
	real, _ := filepath.EvalSymlinks(filepath.Join(dir, "a"))
	if err != nil || !known || got != filepath.Join(real, "missing", "file") {
		t.Fatalf("resolveOut = %q, %v, %v; want under %q", got, known, err, real)
	}
	// A ".." in the part that doesn't exist yet can't be known.
	link = filepath.Join(dir, "c", "m")
	if err := os.Symlink("up/missing/../../x", link); err != nil {
		t.Fatal(err)
	}
	if got, known, err := resolveOut(link); err != nil || known {
		t.Fatalf("resolveOut = %q, %v, %v; want unknown", got, known, err)
	}
}

func TestCheckLabeledFolderOtherMounts(t *testing.T) {
	dir := t.TempDir()
	labeled := filepath.Join(dir, "secret")
	if err := os.Mkdir(labeled, 0o755); err != nil {
		t.Fatal(err)
	}
	top, err := statxNoFollow(labeled)
	if err != nil {
		t.Fatal(err)
	}
	// mountinfo's own device, which for btrfs differs from what stat says.
	dev := "0:77"
	own := fmt.Sprintf("%d 1 %s / / rw - btrfs /dev/x rw\n", top.Mnt_id, dev)
	check := func(extra string, rows map[string]uint32) error {
		info := filepath.Join(dir, "mountinfo")
		if err := os.WriteFile(info, []byte(own+extra), 0o644); err != nil {
			t.Fatal(err)
		}
		reach, paths := fakeReach(rows)
		_, err := checkLabeledFolder(labeled, 100, info, reach, paths)
		return err
	}
	chain := map[string]uint32{labeled: labelPrivateData, "/mnt": 0}
	if err := check(fmt.Sprintf("%d 1 7:9 / /other rw - ext4 /dev/y rw\n", top.Mnt_id+1), chain); err != nil {
		t.Fatalf("another file system is fine: %v", err)
	}
	if err := check(fmt.Sprintf("%d 1 %s /elsewhere /mnt rw - btrfs /dev/x rw\n", top.Mnt_id+1, dev), chain); err != nil {
		t.Fatalf("another part of the file system is fine: %v", err)
	}
	// A bind mount of the folder, of a part of it, or of a folder above it,
	// at a path the chain reaches with no labels.
	for _, root := range []string{labeled, filepath.Join(labeled, "sub"), dir} {
		line := fmt.Sprintf("%d 1 %s %s /mnt/copy\\040here rw - btrfs /dev/x rw\n", top.Mnt_id+1, dev, root)
		err := check(line, chain)
		if err == nil || !strings.Contains(err.Error(), "can also be reached at") ||
			!strings.Contains(err.Error(), "Label a folder that has no second path") ||
			!strings.Contains(err.Error(), "As a last resort, unmount it with: umount '/mnt/copy here'") {
			t.Errorf("a bind mount of %s must be refused, got %v", root, err)
		}
		// Not reached by the chain, or reached with the same labels: fine.
		if err := check(line, map[string]uint32{labeled: labelPrivateData}); err != nil {
			t.Errorf("a bind mount of %s that the chain doesn't reach: %v", root, err)
		}
		same := map[string]uint32{labeled: labelPrivateData, "/mnt/copy here": labelPrivateData}
		if err := check(line, same); err != nil {
			t.Errorf("a bind mount of %s labeled the same: %v", root, err)
		}
	}
	// A bind of / elsewhere that no rule reaches.
	if err := check(fmt.Sprintf("%d 1 %s / /host rw - btrfs /dev/x rw\n", top.Mnt_id+1, dev), chain); err != nil {
		t.Fatalf("a bind of / the chain doesn't reach: %v", err)
	}
	// A folder whose own mount is missing is refused, never passed.
	reach, paths := fakeReach(chain)
	if _, err := checkLabeledFolder(labeled, 100, filepath.Join(dir, "none"), reach, paths); err == nil {
		t.Error("an unreadable mountinfo was accepted")
	}
	if err := check("", chain); err != nil {
		t.Fatalf("own line alone: %v", err)
	}
	info := filepath.Join(dir, "mountinfo")
	_ = os.WriteFile(info, []byte(fmt.Sprintf("%d 1 %s / / rw - btrfs /dev/x rw\n", top.Mnt_id+9, dev)), 0o644)
	if _, err := checkLabeledFolder(labeled, 100, info, reach, paths); err == nil || !strings.Contains(err.Error(), "not in mountinfo") {
		t.Errorf("a folder whose mount is not listed: %v", err)
	}
}
