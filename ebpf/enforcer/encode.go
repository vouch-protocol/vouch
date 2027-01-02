package enforcer

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"

	"github.com/vouch-protocol/vouch/ebpf/rules"
)

// These mirror the constants in ../bpf/enforcer.bpf.c.
const (
	opRead    = 1 << 0
	opWrite   = 1 << 1
	opConnect = 1 << 2
	opPing    = 1 << 3

	// What a network row is for: a port, or ICMP echo requests.
	netPort = 0
	netICMP = 1

	// memberICMP marks a group whose rules allow ICMP echo requests.
	memberICMP = 1 << 0

	ruleSingleUse = 1 << 0
	ruleGuarded   = 1 << 1

	noRule = 0xffffffff

	// pathBytes is how many bytes of a path the kernel side matches, the
	// terminating zero included.
	pathBytes = 248
	// MaxDepth is the deepest cgroup tree the kernel side walks.
	MaxDepth = 8
)

type fileEntry struct {
	Key   enforcerPathKey
	Value enforcerRuleValue
}

type netEntry struct {
	Key   enforcerNetKey
	Value enforcerRuleValue
}

type grantEntry struct {
	Key   enforcerGrantKey
	Value enforcerGrantValue
}

func opBits(ops []string) uint32 {
	var bits uint32
	for _, op := range ops {
		switch op {
		case rules.OpRead:
			bits |= opRead
		case rules.OpWrite:
			bits |= opWrite
		case rules.OpConnect:
			bits |= opConnect
		case rules.OpPing:
			bits |= opPing
		}
	}
	return bits
}

func pathKey(cgroup uint64, prefix string) (enforcerPathKey, error) {
	var k enforcerPathKey
	if len(prefix) > pathBytes-1 {
		return k, fmt.Errorf("path pattern %q is too long for the kernel table", prefix)
	}
	binary.NativeEndian.PutUint64(k.Data[:8], cgroup)
	copy(k.Data[8:], prefix)
	k.Prefixlen = uint32(8+len(prefix)) * 8
	return k, nil
}

// fileEntries returns the kernel table rows for a group's file rules.
//
// Each pattern P gets two rows: "P/" matches everything beneath it, and "P"
// followed by the terminating zero matches P itself. The root pattern "/"
// gets one row. The kernel finds the longest row that matches a path, so each
// row carries the answer at its pattern: the operations of every covering
// rule together, and the one-use grant of the most specific covering
// single-use rule. A path's answer equals the answer at the longest pattern
// above it, so this is exact.
//
// Every folder above a single-use pattern also gets a row for itself alone,
// with the same answer and the guarded flag. The kernel refuses to move or
// remove a guarded folder, because the single-use path beneath it would
// then have a name without the limit.
func fileEntries(cgroup uint64, set rules.RuleSet) ([]fileEntry, error) {
	return fileEntriesIn(cgroup, set, nil)
}

// fileEntriesIn is fileEntries for a tree with a breaker plan. Every pattern
// the plan labels, from any grant of the chain, gets its two rows at this
// level too, with this level's own answer there, so what the level allows
// does not change. Every row carries the labels of every planned pattern
// that covers it. A labeled pattern's own row is pinned (it is not moved
// away), and every folder above one is guarded, as for single use.
func fileEntriesIn(cgroup uint64, set rules.RuleSet, plan *treePlan) ([]fileEntry, error) {
	rows := map[string]enforcerRuleValue{}
	var order []string
	put := func(prefix string, v enforcerRuleValue) {
		if _, ok := rows[prefix]; !ok {
			order = append(order, prefix)
		}
		rows[prefix] = v
	}
	for i, r := range set.Rules {
		if r.Kind != rules.KindFile {
			continue
		}
		value := answerValue(set, r.Path)
		value.Rule = uint32(i)
		if r.Path == "/" {
			put("/", value)
			continue
		}
		put(r.Path+"/", value)
		put(r.Path+"\x00", value)
	}
	labeled := plan.labeledPatterns()
	for _, p := range labeled {
		if p == "/" {
			if _, ok := rows["/"]; !ok {
				put("/", answerValue(set, "/"))
			}
			continue
		}
		for _, key := range []string{p + "/", p + "\x00"} {
			if _, ok := rows[key]; !ok {
				put(key, answerValue(set, p))
			}
		}
	}
	var guardFor []string
	for _, r := range set.Rules {
		if r.Kind == rules.KindFile && r.SingleUse {
			guardFor = append(guardFor, r.Path)
		}
	}
	guardFor = append(guardFor, labeled...)
	for _, path := range guardFor {
		for _, folder := range strictAncestors(path) {
			key := folder + "\x00"
			value, ok := rows[key]
			if !ok {
				value = answerValue(set, folder)
			}
			value.Flags |= ruleGuarded
			put(key, value)
		}
	}
	for _, p := range labeled {
		if p == "/" {
			continue
		}
		v := rows[p+"\x00"]
		v.Flags |= rulePinned
		rows[p+"\x00"] = v
	}
	out := make([]fileEntry, 0, len(order))
	for _, p := range order {
		k, err := pathKey(cgroup, p)
		if err != nil {
			return nil, err
		}
		v := rows[p]
		path := strings.TrimSuffix(strings.TrimSuffix(p, "\x00"), "/")
		if path == "" {
			path = "/"
		}
		v.Flags |= plan.fileLabelsAt(path) << labelShift
		out = append(out, fileEntry{Key: k, Value: v})
	}
	return out, nil
}

// answerValue is the table value for the rule set's answer at a path. Its
// rule index is the most specific covering rule, or noRule.
func answerValue(set rules.RuleSet, path string) enforcerRuleValue {
	a := set.FileAnswer(path)
	var ops []string
	for op := range a.Ops {
		ops = append(ops, op)
	}
	value := enforcerRuleValue{Ops: opBits(ops), Grant: noRule, Rule: noRule}
	best := -1
	for i, r := range set.Rules {
		if r.Kind == rules.KindFile && rules.Covers(r.Path, path) && (best < 0 || len(r.Path) > len(set.Rules[best].Path)) {
			best = i
		}
	}
	if best >= 0 {
		value.Rule = uint32(best)
	}
	if a.SingleUse {
		value.Flags = ruleSingleUse
		value.Grant = uint32(a.Grant)
	}
	return value
}

// strictAncestors lists the folders above a path, not counting the root
// folder (which cannot be moved) or the path itself: "/a/b/c" gives "/a"
// and "/a/b".
func strictAncestors(path string) []string {
	var out []string
	for i := 1; i < len(path); i++ {
		if path[i] == '/' {
			out = append(out, path[:i])
		}
	}
	return out
}

// Binding records the addresses a connect or icmp rule's host was bound to
// when the rules were loaded. Kind is "icmp" for an icmp rule, which has no
// port, and empty for a connect rule.
type Binding struct {
	Kind      string   `json:"kind,omitempty"`
	Host      string   `json:"host"`
	Port      int      `json:"port,omitempty"`
	Addresses []string `json:"addresses"`
}

func netKey(cgroup uint64, addr netip.Addr, port int) enforcerNetKey {
	// As16 writes an IPv4 address as ::ffff:a.b.c.d, the form the kernel side
	// builds for an IPv4 destination.
	return enforcerNetKey{Cgroup: cgroup, Addr: addr.As16(), Port: uint16(port), Kind: netPort}
}

func icmpKey(cgroup uint64, addr netip.Addr) enforcerNetKey {
	return enforcerNetKey{Cgroup: cgroup, Addr: addr.As16(), Kind: netICMP}
}

// isNetKind reports whether rules of this kind name a host.
func isNetKind(kind string) bool { return kind == rules.KindConnect || kind == rules.KindICMP }

// memberFlags returns the member row flags for a group's rule set.
func memberFlags(set rules.RuleSet) uint32 {
	for _, r := range set.Rules {
		if r.Kind == rules.KindICMP {
			return memberICMP
		}
	}
	return 0
}

// netEntries returns the kernel table rows for a group's connect and icmp
// rules, using the addresses each host was bound to. The kernel looks these
// rows up when a connection is made or a datagram addressed, and again for
// every packet the agent's sockets send.
func netEntries(cgroup uint64, set rules.RuleSet, bound map[string][]netip.Addr) ([]netEntry, error) {
	return netEntriesIn(cgroup, set, bound, nil)
}

// netEntriesIn is netEntries for a tree with a breaker plan: every row
// carries the labels the plan gives its address, port and kind, from every
// grant of the chain and every host bound there.
func netEntriesIn(cgroup uint64, set rules.RuleSet, bound map[string][]netip.Addr, plan *treePlan) ([]netEntry, error) {
	var out []netEntry
	for i, r := range set.Rules {
		if !isNetKind(r.Kind) {
			continue
		}
		addrs, ok := bound[r.Host]
		if !ok || len(addrs) == 0 {
			return nil, fmt.Errorf("the host %q has no addresses", r.Host)
		}
		if r.Kind == rules.KindICMP {
			value := enforcerRuleValue{Ops: opPing, Grant: noRule, Rule: uint32(i)}
			for _, addr := range addrs {
				v := value
				v.Flags |= plan.netLabelsAt(netLabelKey{addr: addr, icmp: true}) << labelShift
				out = append(out, netEntry{Key: icmpKey(cgroup, addr), Value: v})
			}
			continue
		}
		value := enforcerRuleValue{Ops: opConnect, Grant: noRule, Rule: uint32(i)}
		if r.SingleUse {
			// Every address of the host spends the same grant.
			value.Flags = ruleSingleUse
			value.Grant = uint32(i)
		}
		for _, addr := range addrs {
			v := value
			v.Flags |= plan.netLabelsAt(netLabelKey{addr: addr, port: r.Port}) << labelShift
			out = append(out, netEntry{Key: netKey(cgroup, addr, r.Port), Value: v})
		}
	}
	return out, nil
}

// grantEntries returns one one-use grant per single-use rule. The use word
// holds a serial number no other grant has, shifted left by eight bits, and
// the remaining use count (one) in the low eight bits.
func grantEntries(cgroup uint64, set rules.RuleSet, nextSerial func() uint64) []grantEntry {
	var out []grantEntry
	for i, r := range set.Rules {
		if !r.SingleUse {
			continue
		}
		word := nextSerial()<<8 | 1
		out = append(out, grantEntry{
			Key:   enforcerGrantKey{Cgroup: cgroup, Rule: uint32(i)},
			Value: enforcerGrantValue{Cgroup: cgroup, Rule: uint32(i), Word: word},
		})
	}
	return out
}

// checkProtected refuses a rule set that would let the agent write to the
// folders that control groups or hold pinned kernel programs. Writing there
// could move the agent out of its group or change the rules.
func checkProtected(set rules.RuleSet, protected []string) error {
	for _, r := range set.Rules {
		if r.Kind != rules.KindFile {
			continue
		}
		writes := false
		for _, op := range r.Ops {
			if op == rules.OpWrite {
				writes = true
			}
		}
		if !writes {
			continue
		}
		for _, p := range protected {
			if r.Path == "/" || r.Path == p || strings.HasPrefix(p, r.Path+"/") || strings.HasPrefix(r.Path, p+"/") {
				return fmt.Errorf("the rule set lets the agent write to %s, which controls the enforcement itself", p)
			}
		}
	}
	return nil
}
