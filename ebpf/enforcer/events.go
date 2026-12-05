package enforcer

import (
	"bytes"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// Event is one decision the kernel reported, ready to write as a JSON line.
type Event struct {
	Type     string   `json:"type"`
	Time     string   `json:"time"`
	BootNs   uint64   `json:"bootNs"`
	BootID   string   `json:"bootId,omitempty"`
	Decision string   `json:"decision"`
	Reason   string   `json:"reason"`
	Hook     string   `json:"hook"`
	Ops      []string `json:"ops"`
	Object   string   `json:"object"`
	Cgroup   uint64   `json:"cgroupId"`
	RuleSet  string   `json:"ruleSet,omitempty"`
	Rule     *int     `json:"rule,omitempty"`
	PID      uint32   `json:"pid"`
	TID      uint32   `json:"tid"`
	Comm     string   `json:"comm"`
}

var hookNames = map[uint32]string{
	1: "file_open", 2: "create", 3: "mkdir", 4: "rmdir", 5: "unlink", 6: "symlink",
	7: "rename_from", 8: "rename_to", 9: "link", 10: "truncate", 11: "chmod", 12: "chown",
	13: "connect4", 14: "connect6", 15: "sendmsg4", 16: "sendmsg6",
	17: "socket_connect", 18: "socket_sendmsg", 19: "chroot", 20: "userns_create",
	21: "socket_create", 22: "sock_create", 23: "listen", 24: "setxattr", 25: "removexattr",
	26: "set_acl", 27: "remove_acl", 28: "utimes", 29: "kill", 30: "rename_whiteout",
	31: "connect_handed_in", 32: "sendmsg_handed_in", 33: "bind", 34: "fcntl", 35: "ioctl",
	36: "setnice", 37: "setioprio", 38: "setscheduler", 39: "prlimit", 40: "ptrace", 41: "setsockopt",
	42: "sysv_ipc", 43: "key", 44: "notify", 45: "file_setattr", 46: "mqueue",
	47: "egress4", 48: "egress6",
}

var reasonNames = map[uint32]string{
	0: "rule", 1: "one_use_grant_spent", 2: "no_rule", 3: "operation_not_allowed",
	4: "one_use_grant_already_used", 5: "path_unreadable_or_too_long", 6: "tree_broken_or_too_deep",
	7: "no_room_to_report", 8: "never_allowed_for_an_agent", 9: "socket_family_not_allowed",
	10: "path_holds_a_single_use_path", 11: "socket_kind_not_allowed", 12: "process_outside_the_agent_tree",
	13: "packet_form_not_allowed",
}

func cString(b []int8) string {
	raw := make([]byte, len(b))
	for i, c := range b {
		raw[i] = byte(c)
	}
	if i := bytes.IndexByte(raw, 0); i >= 0 {
		raw = raw[:i]
	}
	return string(raw)
}

func opNames(bits uint32) []string {
	var out []string
	if bits&opRead != 0 {
		out = append(out, "read")
	}
	if bits&opWrite != 0 {
		out = append(out, "write")
	}
	if bits&opConnect != 0 {
		out = append(out, "connect")
	}
	if bits&opPing != 0 {
		out = append(out, "ping")
	}
	return out
}

func (e *Enforcer) decode(raw enforcerEvent) Event {
	ev := Event{
		Type:     "decision",
		BootNs:   raw.BootNs,
		BootID:   bootID(),
		Time:     wallTime(raw.BootNs).UTC().Format(time.RFC3339Nano),
		Decision: "allow",
		Reason:   reasonNames[raw.Reason],
		Hook:     hookNames[raw.Hook],
		Ops:      opNames(raw.Ops),
		Cgroup:   raw.Cgroup,
		PID:      raw.Pid,
		TID:      raw.Tid,
		Comm:     cString(raw.Comm[:]),
	}
	if raw.Denied != 0 {
		ev.Decision = "deny"
	}
	if ev.Reason == "" {
		ev.Reason = "unknown_" + strconv.Itoa(int(raw.Reason))
	}
	switch raw.Hook {
	case 13, 14, 15, 16, 31, 32:
		addr := netip.AddrFrom16(raw.Addr).Unmap()
		ev.Object = netip.AddrPortFrom(addr, raw.Port).String()
	case 47, 48:
		// A packet: its destination, and the IP protocol it carries.
		addr := netip.AddrFrom16(raw.Addr).Unmap()
		if raw.Extra[1] == netICMP {
			ev.Object = addr.String() + " ping"
		} else if raw.Extra[0] == 6 || raw.Extra[0] == 17 {
			ev.Object = netip.AddrPortFrom(addr, raw.Port).String() + " protocol " + strconv.Itoa(int(raw.Extra[0]))
		} else {
			ev.Object = addr.String() + " protocol " + strconv.Itoa(int(raw.Extra[0]))
		}
	case 34, 35:
		ev.Object = "command 0x" + strconv.FormatUint(uint64(raw.Extra[0]), 16) + " argument 0x" +
			strconv.FormatUint(uint64(raw.Extra[1]), 16)
	case 17, 18, 33:
		ev.Object = "family " + strconv.Itoa(int(raw.Family))
	case 21, 22:
		ev.Object = "family " + strconv.Itoa(int(raw.Family)) + " type " + strconv.Itoa(int(raw.Extra[0])) +
			" protocol " + strconv.Itoa(int(raw.Extra[1]))
	case 29:
		ev.Object = "pid " + strconv.Itoa(int(raw.Extra[0])) + " signal " + strconv.Itoa(int(raw.Extra[1]))
	case 36:
		ev.Object = "pid " + strconv.Itoa(int(raw.Extra[0])) + " nice " + strconv.Itoa(int(int32(raw.Extra[1])))
	case 37:
		ev.Object = "pid " + strconv.Itoa(int(raw.Extra[0])) + " io priority 0x" + strconv.FormatUint(uint64(raw.Extra[1]), 16)
	case 38:
		ev.Object = "pid " + strconv.Itoa(int(raw.Extra[0]))
	case 40:
		ev.Object = "pid " + strconv.Itoa(int(raw.Extra[0])) + " access 0x" + strconv.FormatUint(uint64(raw.Extra[1]), 16)
	case 41:
		ev.Object = "family " + strconv.Itoa(int(raw.Family)) + " level " + strconv.Itoa(int(raw.Extra[0])) +
			" option " + strconv.Itoa(int(raw.Extra[1]))
	case 42:
		ev.Object = "operation " + strconv.Itoa(int(raw.Extra[0])) + " command " + strconv.Itoa(int(int32(raw.Extra[1])))
	case 43:
		ev.Object = "permission " + strconv.Itoa(int(raw.Extra[0]))
	case 19, 20, 23, 24, 25, 26, 27, 30, 39, 45, 46:
		ev.Object = ""
	default:
		ev.Object = cString(raw.Path[:])
	}
	e.mu.Lock()
	groups := e.groups
	e.mu.Unlock()
	for _, g := range groups {
		if g.ID == raw.Cgroup {
			ev.RuleSet = g.Digest
		}
	}
	if raw.Rule != noRule {
		r := int(raw.Rule)
		ev.Rule = &r
	}
	return ev
}

var bootID = sync.OnceValue(func() string {
	data, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
})

// wallTime turns a reading of the kernel's boot clock into the ordinary date
// and time.
func wallTime(bootNs uint64) time.Time {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return time.Now()
	}
	now := time.Now()
	sinceEvent := time.Duration(ts.Nano() - int64(bootNs))
	return now.Add(-sinceEvent)
}
