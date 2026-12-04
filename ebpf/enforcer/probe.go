package enforcer

import (
	"bufio"
	"errors"
	"os"
	"strconv"
	"strings"
)

// Support says which parts of the enforcer this machine can run, and why
// not when it cannot.
type Support struct {
	// Files is true when the kernel runs BPF security programs (BPF LSM), so
	// file rules can be enforced.
	Files       bool   `json:"files"`
	FilesReason string `json:"filesReason,omitempty"`
	// Network is true when cgroup programs can judge outbound connections.
	Network       bool   `json:"network"`
	NetworkReason string `json:"networkReason,omitempty"`
	// CgroupMount is where the cgroup v2 hierarchy is mounted.
	CgroupMount string `json:"cgroupMount,omitempty"`
}

// Any reports whether any enforcement can run.
func (s Support) Any() bool { return s.Files || s.Network }

// Reason is a plain sentence saying why nothing can run.
func (s Support) Reason() string {
	if s.NetworkReason != "" {
		return s.NetworkReason
	}
	return s.FilesReason
}

const (
	capNetAdmin = 12
	capSysAdmin = 21
	capPerfmon  = 38
	capBPF      = 39
)

// Probe checks this machine without changing anything.
func Probe() Support {
	var s Support
	mount, err := cgroup2Mount("/proc/self/mountinfo")
	if err != nil {
		s.NetworkReason = "the cgroup v2 hierarchy is not mounted"
		s.FilesReason = s.NetworkReason
		return s
	}
	s.CgroupMount = mount
	if missing := missingCapabilities(); len(missing) > 0 {
		s.NetworkReason = "loading kernel programs needs administrator rights (missing " + strings.Join(missing, ", ") + ")"
		s.FilesReason = s.NetworkReason
		return s
	}
	s.Network = true
	active, err := bpfLSMActive("/sys/kernel/security/lsm")
	switch {
	case err != nil:
		s.FilesReason = "cannot tell whether the kernel runs BPF security programs: " + err.Error()
	case !active:
		s.FilesReason = "the kernel does not run BPF security programs (\"bpf\" is not in the lsm= boot setting)"
	default:
		s.Files = true
	}
	return s
}

// cgroup2Mount finds the cgroup v2 mount point in a mountinfo file.
func cgroup2Mount(mountinfo string) (string, error) {
	f, err := os.Open(mountinfo)
	if err != nil {
		return "", err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		// ... mount-point ... - fstype source options
		for i, field := range fields {
			if field == "-" && i+1 < len(fields) && fields[i+1] == "cgroup2" && len(fields) > 4 {
				return unescapeMount(fields[4]), nil
			}
		}
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	return "", errors.New("no cgroup2 mount")
}

func unescapeMount(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func bpfLSMActive(path string) (bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	for _, name := range strings.Split(strings.TrimSpace(string(data)), ",") {
		if name == "bpf" {
			return true, nil
		}
	}
	return false, nil
}

// missingCapabilities lists the capabilities this process lacks among those
// the enforcer needs. Administrator (euid 0) holds them all.
func missingCapabilities() []string {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return []string{"cannot read /proc/self/status"}
	}
	var eff uint64
	found := false
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "CapEff:") {
			v, err := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "CapEff:")), 16, 64)
			if err == nil {
				eff, found = v, true
			}
		}
	}
	if !found {
		return []string{"cannot read the capability set"}
	}
	var missing []string
	need := []struct {
		bit  uint
		name string
	}{{capSysAdmin, "CAP_SYS_ADMIN"}, {capNetAdmin, "CAP_NET_ADMIN"}, {capBPF, "CAP_BPF"}, {capPerfmon, "CAP_PERFMON"}}
	for _, c := range need {
		if eff&(1<<c.bit) == 0 {
			missing = append(missing, c.name)
		}
	}
	// Kernels older than 5.8 have no CAP_BPF or CAP_PERFMON; CAP_SYS_ADMIN
	// covers both there.
	if eff&(1<<capSysAdmin) != 0 && len(missing) > 0 {
		var rest []string
		for _, m := range missing {
			if m != "CAP_BPF" && m != "CAP_PERFMON" {
				rest = append(rest, m)
			}
		}
		missing = rest
	}
	return missing
}
