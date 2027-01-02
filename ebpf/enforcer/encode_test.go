package enforcer

import (
	"encoding/binary"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/vouch-protocol/vouch/ebpf/rules"
)

func mustCompile(t *testing.T, scope string) rules.RuleSet {
	t.Helper()
	set, err := rules.CompileGrant([]byte(`{"credentialSubject": {"intent": {"kernelScope": ` + scope + `}}}`))
	if err != nil {
		t.Fatal(err)
	}
	return set
}

// The Go rows must have exactly the sizes the kernel tables were declared
// with in the C program.
func TestRowSizesMatchKernelTables(t *testing.T) {
	spec, err := loadEnforcer()
	if err != nil {
		t.Fatal(err)
	}
	check := func(name string, key, value any) {
		m := spec.Maps[name]
		if m == nil {
			t.Fatalf("no map %s", name)
		}
		if got := binary.Size(key); uint32(got) != m.KeySize {
			t.Errorf("%s key: Go %d bytes, kernel %d", name, got, m.KeySize)
		}
		if got := binary.Size(value); uint32(got) != m.ValueSize {
			t.Errorf("%s value: Go %d bytes, kernel %d", name, got, m.ValueSize)
		}
	}
	check("file_rules", enforcerPathKey{}, enforcerRuleValue{})
	check("net_rules", enforcerNetKey{}, enforcerRuleValue{})
	check("grants", enforcerGrantKey{}, enforcerGrantValue{})
	check("members", uint64(0), enforcerMember{})
	check("breakers", uint64(0), enforcerBreakerSlot{})
	if got := binary.Size(enforcerEvent{}); got != 344 {
		t.Errorf("event: %d bytes, want 344", got)
	}
}

func TestFileEntries(t *testing.T) {
	set := mustCompile(t, `[
		{"kind": "file", "path": "/", "ops": ["read"]},
		{"kind": "file", "path": "/srv", "ops": ["write"]},
		{"kind": "file", "path": "/srv/once", "ops": ["read"], "singleUse": true}
	]`)
	rows, err := fileEntries(42, set)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]enforcerRuleValue{
		"/":             {Ops: opRead, Grant: noRule, Rule: 0},
		"/srv/":         {Ops: opRead | opWrite, Grant: noRule, Rule: 1},
		"/srv\x00":      {Ops: opRead | opWrite, Flags: ruleGuarded, Grant: noRule, Rule: 1},
		"/srv/once/":    {Ops: opRead | opWrite, Flags: ruleSingleUse, Grant: 2, Rule: 2},
		"/srv/once\x00": {Ops: opRead | opWrite, Flags: ruleSingleUse, Grant: 2, Rule: 2},
	}
	if len(rows) != len(want) {
		t.Fatalf("%d rows, want %d", len(rows), len(want))
	}
	for _, r := range rows {
		if binary.NativeEndian.Uint64(r.Key.Data[:8]) != 42 {
			t.Fatal("the row does not carry the cgroup id first")
		}
		n := int(r.Key.Prefixlen/8) - 8
		prefix := string(r.Key.Data[8 : 8+n])
		w, ok := want[prefix]
		if !ok {
			t.Fatalf("unexpected row %q", prefix)
		}
		if r.Value != w {
			t.Errorf("row %q: %+v, want %+v", prefix, r.Value, w)
		}
	}
}

// Every folder above a single-use pattern gets a guarded row of its own,
// carrying the same answer the folder had without it.
func TestFileEntriesGuardFoldersAboveSingleUse(t *testing.T) {
	set := mustCompile(t, `[
		{"kind": "file", "path": "/ws", "ops": ["read", "write"]},
		{"kind": "file", "path": "/ws/sub/deploy.sh", "ops": ["write"], "singleUse": true}
	]`)
	rows, err := fileEntries(1, set)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]enforcerRuleValue{}
	for _, r := range rows {
		n := int(r.Key.Prefixlen/8) - 8
		got[string(r.Key.Data[8:8+n])] = r.Value
	}
	want := map[string]enforcerRuleValue{
		"/ws/":                  {Ops: opRead | opWrite, Grant: noRule, Rule: 0},
		"/ws\x00":               {Ops: opRead | opWrite, Flags: ruleGuarded, Grant: noRule, Rule: 0},
		"/ws/sub\x00":           {Ops: opRead | opWrite, Flags: ruleGuarded, Grant: noRule, Rule: 0},
		"/ws/sub/deploy.sh/":    {Ops: opRead | opWrite, Flags: ruleSingleUse, Grant: 1, Rule: 1},
		"/ws/sub/deploy.sh\x00": {Ops: opRead | opWrite, Flags: ruleSingleUse, Grant: 1, Rule: 1},
	}
	if len(got) != len(want) {
		t.Fatalf("rows %v, want %v", got, want)
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("row %q: %+v, want %+v", k, got[k], w)
		}
	}
	// A folder no rule covers is guarded with no operations at all.
	set = mustCompile(t, `[{"kind": "file", "path": "/a/b", "ops": ["read"], "singleUse": true}]`)
	rows, err = fileEntries(1, set)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		n := int(r.Key.Prefixlen/8) - 8
		if string(r.Key.Data[8:8+n]) == "/a\x00" {
			if r.Value != (enforcerRuleValue{Flags: ruleGuarded, Grant: noRule, Rule: noRule}) {
				t.Errorf("row /a: %+v", r.Value)
			}
			return
		}
	}
	t.Fatal("no guarded row for /a")
}

func TestFileEntryTooLong(t *testing.T) {
	set := rules.RuleSet{Profile: rules.ProfileID, Rules: []rules.Rule{
		{Kind: rules.KindFile, Path: "/" + strings.Repeat("a", 250), Ops: []string{"read"}},
	}}
	if _, err := fileEntries(1, set); err == nil {
		t.Fatal("a path longer than the kernel table holds was accepted")
	}
}

func TestNetEntries(t *testing.T) {
	set := mustCompile(t, `[
		{"kind": "connect", "host": "10.0.0.5", "port": 8080, "singleUse": true},
		{"kind": "connect", "host": "api.example.com", "port": 443}
	]`)
	bound := map[string][]netip.Addr{
		"10.0.0.5":        {netip.MustParseAddr("10.0.0.5")},
		"api.example.com": {netip.MustParseAddr("192.0.2.7"), netip.MustParseAddr("2001:db8::7")},
	}
	rows, err := netEntries(7, set, bound)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Fatalf("%d rows, want 3", len(rows))
	}
	v4 := rows[0]
	wantAddr := [16]byte{10: 0xff, 11: 0xff, 12: 10, 13: 0, 14: 0, 15: 5}
	if v4.Key.Addr != wantAddr || v4.Key.Port != 8080 || v4.Key.Cgroup != 7 {
		t.Errorf("IPv4 row %+v", v4.Key)
	}
	if v4.Value.Flags != ruleSingleUse || v4.Value.Grant != 0 {
		t.Errorf("single-use row %+v", v4.Value)
	}
	if rows[2].Key.Addr != netip.MustParseAddr("2001:db8::7").As16() || rows[2].Value.Grant != noRule {
		t.Errorf("IPv6 row %+v", rows[2])
	}
	if _, err := netEntries(7, set, map[string][]netip.Addr{}); err == nil {
		t.Fatal("a host with no addresses was accepted")
	}
}

// An icmp rule gets one row per address, marked as an ICMP row with no
// port, so the kernel never takes it for a TCP or UDP rule. A group with
// one is marked as allowed to make ping sockets; a group without is not.
func TestICMPEntries(t *testing.T) {
	set := mustCompile(t, `[
		{"kind": "connect", "host": "10.0.0.5", "port": 7},
		{"kind": "icmp", "host": "10.0.0.5"},
		{"kind": "icmp", "host": "gw.example.com"}
	]`)
	bound := map[string][]netip.Addr{
		"10.0.0.5":       {netip.MustParseAddr("10.0.0.5")},
		"gw.example.com": {netip.MustParseAddr("2001:db8::1")},
	}
	rows, err := netEntries(7, set, bound)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Fatalf("%d rows, want 3", len(rows))
	}
	if rows[0].Key.Kind != netPort || rows[0].Key.Port != 7 || rows[0].Value.Ops != opConnect {
		t.Errorf("connect row %+v %+v", rows[0].Key, rows[0].Value)
	}
	for _, r := range rows[1:] {
		if r.Key.Kind != netICMP || r.Key.Port != 0 || r.Value.Ops != opPing || r.Value.Flags != 0 || r.Value.Grant != noRule {
			t.Errorf("icmp row %+v %+v", r.Key, r.Value)
		}
	}
	if rows[0].Key.Addr != rows[1].Key.Addr || rows[0].Key == rows[1].Key {
		t.Error("the connect and icmp rows for one address must be different rows")
	}
	if rows[2].Key.Addr != netip.MustParseAddr("2001:db8::1").As16() || rows[2].Value.Rule != 2 {
		t.Errorf("IPv6 icmp row %+v %+v", rows[2].Key, rows[2].Value)
	}
	if memberFlags(set) != memberICMP {
		t.Error("a group with an icmp rule is not marked for ping sockets")
	}
	if memberFlags(mustCompile(t, `[{"kind": "connect", "host": "10.0.0.5", "port": 7}]`)) != 0 {
		t.Error("a group without an icmp rule is marked for ping sockets")
	}
}

// The packet check is one of the cgroup programs, so a tree is made only
// when it attaches.
func TestEgressProgramIsRequired(t *testing.T) {
	spec, err := loadEnforcer()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range cgroupPrograms {
		if c.name == "vouch_egress" {
			found = true
			p := spec.Programs[c.name]
			if p == nil || p.SectionName != "cgroup_skb/egress" {
				t.Fatalf("vouch_egress is not a cgroup packet program: %+v", p)
			}
		}
	}
	if !found {
		t.Fatal("vouch_egress is not attached with the other cgroup programs")
	}
}

func TestGrantEntries(t *testing.T) {
	set := mustCompile(t, `[
		{"kind": "connect", "host": "10.0.0.5", "port": 1, "singleUse": true},
		{"kind": "file", "path": "/a", "ops": ["read"]},
		{"kind": "file", "path": "/b", "ops": ["read"], "singleUse": true}
	]`)
	var serial uint64
	rows := grantEntries(9, set, func() uint64 { serial++; return serial })
	if len(rows) != 2 {
		t.Fatalf("%d grants, want 2", len(rows))
	}
	for i, r := range rows {
		if r.Value.Word&0xff != 1 || r.Value.Word>>8 != uint64(i+1) {
			t.Errorf("grant %d word %#x", i, r.Value.Word)
		}
		if r.Value.Cgroup != r.Key.Cgroup || r.Value.Rule != r.Key.Rule {
			t.Errorf("grant %d does not carry a copy of its key", i)
		}
	}
	if rows[0].Key.Rule != 0 || rows[1].Key.Rule != 2 {
		t.Errorf("grants for rules %d and %d, want 0 and 2", rows[0].Key.Rule, rows[1].Key.Rule)
	}
}

func TestCheckProtected(t *testing.T) {
	protected := []string{"/sys/fs/cgroup", "/sys/fs/bpf"}
	for scope, ok := range map[string]bool{
		`[{"kind": "file", "path": "/", "ops": ["write"]}]`:                   false,
		`[{"kind": "file", "path": "/sys", "ops": ["write"]}]`:                false,
		`[{"kind": "file", "path": "/sys/fs/cgroup/x", "ops": ["write"]}]`:    false,
		`[{"kind": "file", "path": "/sys/fs/bpf", "ops": ["read", "write"]}]`: false,
		`[{"kind": "file", "path": "/", "ops": ["read"]}]`:                    true,
		`[{"kind": "file", "path": "/sys/fs/cgroupx", "ops": ["write"]}]`:     true,
		`[{"kind": "file", "path": "/srv", "ops": ["write"]}]`:                true,
	} {
		err := checkProtected(mustCompile(t, scope), protected)
		if (err == nil) != ok {
			t.Errorf("%s: %v", scope, err)
		}
	}
}

func TestCgroup2Mount(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/mountinfo"
	content := "22 1 0:21 / /proc rw - proc proc rw\n" +
		"35 25 0:30 / /sys/fs/cgroup\\040v2 rw - cgroup2 cgroup2 rw\n"
	if err := writeFile(path, content); err != nil {
		t.Fatal(err)
	}
	got, err := cgroup2Mount(path)
	if err != nil || got != "/sys/fs/cgroup v2" {
		t.Fatalf("cgroup2Mount = %q, %v", got, err)
	}
}

func writeFile(path, content string) error { return os.WriteFile(path, []byte(content), 0o644) }

func TestBPFLSMActive(t *testing.T) {
	dir := t.TempDir()
	for content, want := range map[string]bool{
		"lockdown,capability,landlock,yama,apparmor\n": false,
		"capability,landlock,bpf\n":                    true,
		"bpfx,landlock":                                false,
	} {
		path := dir + "/lsm"
		if err := writeFile(path, content); err != nil {
			t.Fatal(err)
		}
		if got, err := bpfLSMActive(path); err != nil || got != want {
			t.Errorf("%q: %v %v", content, got, err)
		}
	}
	if _, err := bpfLSMActive(dir + "/missing"); err == nil {
		t.Error("a missing file was read as an answer")
	}
}

// A dropped packet reads as its destination and protocol in the audit file.
func TestDecodePacketEvents(t *testing.T) {
	e := &Enforcer{}
	udp := e.decode(enforcerEvent{
		Hook: 47, Denied: 1, Reason: 2, Ops: opConnect, Rule: noRule, Port: 53,
		Addr: netip.MustParseAddr("10.0.0.9").As16(), Extra: [2]uint32{17, netPort},
	})
	if udp.Hook != "egress4" || udp.Decision != "deny" || udp.Reason != "no_rule" || udp.Object != "10.0.0.9:53 protocol 17" {
		t.Errorf("UDP packet %+v", udp)
	}
	ping := e.decode(enforcerEvent{
		Hook: 48, Denied: 1, Reason: 13, Ops: opPing, Rule: noRule,
		Addr: netip.MustParseAddr("2001:db8::2").As16(), Extra: [2]uint32{58, netICMP},
	})
	if ping.Hook != "egress6" || ping.Reason != "packet_form_not_allowed" || ping.Object != "2001:db8::2 ping" ||
		len(ping.Ops) != 1 || ping.Ops[0] != "ping" {
		t.Errorf("ping packet %+v", ping)
	}
}
