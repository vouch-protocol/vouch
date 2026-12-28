//go:build !windows

package policy

import (
	"bufio"
	"os"
	"os/user"
	"strconv"
	"strings"
	"syscall"
)

func openPolicy(file string) (*os.File, error) {
	return os.OpenFile(file, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
}

// othersCanWrite reports whether a user other than the file's owner (and
// root) can change it. Group write is harmless only on the owner's own
// private group.
func othersCanWrite(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return true
	}
	if ownedByAnother(info) {
		return true
	}
	mode := info.Mode().Perm()
	if mode&0o002 != 0 {
		return true
	}
	if mode&0o020 != 0 {
		owner, err := user.LookupId(strconv.FormatUint(uint64(st.Uid), 10))
		if err != nil || owner.Gid != strconv.FormatUint(uint64(st.Gid), 10) {
			return true
		}
		return groupHasOthers(st.Gid, owner.Username) || primaryGroupOfOthers(st.Gid, st.Uid)
	}
	return false
}

// primaryGroupOfOthers reports whether a user other than the owner has gid
// as their primary group (such a user can write without being listed in
// /etc/group). An unreadable /etc/passwd counts as yes.
func primaryGroupOfOthers(gid, ownerUID uint32) bool {
	f, err := os.Open("/etc/passwd")
	if err != nil {
		return true
	}
	defer f.Close()
	scan := bufio.NewScanner(f)
	wantGid := strconv.FormatUint(uint64(gid), 10)
	ownerID := strconv.FormatUint(uint64(ownerUID), 10)
	for scan.Scan() {
		parts := strings.Split(scan.Text(), ":")
		if len(parts) >= 4 && parts[3] == wantGid && parts[2] != ownerID {
			return true
		}
	}
	return scan.Err() != nil
}

func groupHasOthers(gid uint32, me string) bool {
	f, err := os.Open("/etc/group")
	if err != nil {
		return true
	}
	defer f.Close()
	scan := bufio.NewScanner(f)
	want := strconv.FormatUint(uint64(gid), 10)
	for scan.Scan() {
		parts := strings.Split(scan.Text(), ":")
		if len(parts) < 4 || parts[2] != want {
			continue
		}
		for _, m := range strings.Split(parts[3], ",") {
			if m != "" && m != me {
				return true
			}
		}
		return false
	}
	// The group cannot be resolved, so nobody can say who is in it.
	return true
}

// OthersCanWrite reports whether a user other than the file's owner (and
// root) can change it, by the rule the policy file is held to. The sidecar
// holds its private key file to the same rule.
func OthersCanWrite(info os.FileInfo) bool { return othersCanWrite(info) }

// ownedByAnother reports whether the file belongs to a user other than this
// one and root.
func ownedByAnother(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid != uint32(os.Geteuid()) && st.Uid != 0
}
