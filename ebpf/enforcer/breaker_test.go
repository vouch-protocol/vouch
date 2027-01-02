package enforcer

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vouch-protocol/vouch/ebpf/rules"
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
	// A link out is not followed, and a missing path has nothing to check.
	if err := os.Symlink("/etc", filepath.Join(labeled, "etc")); err != nil {
		t.Fatal(err)
	}
	if err := checkNoSecondNames(labeled, 100); err != nil {
		t.Fatalf("a folder without second names: %v", err)
	}
	if err := checkNoSecondNames(filepath.Join(dir, "none"), 100); err != nil {
		t.Fatalf("a missing path: %v", err)
	}
	if err := checkNoSecondNames(labeled, 2); err == nil || !strings.Contains(err.Error(), "too many to check") {
		t.Fatalf("a folder past the limit must be refused, got %v", err)
	}
	if err := os.Link(data, filepath.Join(dir, "other")); err != nil {
		t.Fatal(err)
	}
	err := checkNoSecondNames(labeled, 100)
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
	err = checkNoSecondNames(labeled, 100)
	if err == nil || !strings.Contains(err.Error(), "git -C "+filepath.Join(labeled, "repo")+" repack -a -d") {
		t.Fatalf("a shared git object should ask for a repack, got %v", err)
	}
	if got := shellQuote("it's here"); got != `'it'\''s here'` {
		t.Errorf("shellQuote = %s", got)
	}
}
