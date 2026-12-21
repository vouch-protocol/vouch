//go:build !windows

package main

import (
	"os"
	"syscall"

	"github.com/vouch-protocol/vouch/go-sidecar/policy"
)

// currentUID is the user private files must belong to (tests replace it).
var currentUID = os.Geteuid

// ownerUID is the owner of the file info describes.
func ownerUID(info os.FileInfo) (uint32, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Uid, true
}

// linkOwnerAllowed reports whether a link owned by uid may lead to a
// private file: one of this user's own, or one root made.
func linkOwnerAllowed(uid uint32) bool {
	return uid == 0 || uid == uint32(currentUID())
}

// checkLinkOwner refuses a link owned by anyone but this user or root.
func checkLinkOwner(info os.FileInfo) error {
	if uid, ok := ownerUID(info); !ok || !linkOwnerAllowed(uid) {
		return &privateFileError{problem: privateFileLinkNotOwned}
	}
	return nil
}

// checkOpenedPrivateFile checks an open private file by its descriptor's
// fstat: a regular file, owned by this user, that grants its group and
// other users nothing (0600 or 0400). One others may change is said so
// first, since someone else could swap in their own key. Root may hand a
// program its key too, as Kubernetes does: a file of root's that its group
// may read, and nobody else (0640 or less). That holds for a program that
// runs as root as well, since many containers do.
func checkOpenedPrivateFile(info os.FileInfo) error {
	if !info.Mode().IsRegular() {
		return &privateFileError{problem: privateFileNotRegular}
	}
	perm := info.Mode().Perm()
	uid, ok := ownerUID(info)
	if ok && uid == 0 {
		if perm&0o037 != 0 {
			return &privateFileError{problem: privateFileFromRoot}
		}
		return nil
	}
	if !ok || uid != uint32(currentUID()) {
		return &privateFileError{problem: privateFileNotOwned}
	}
	if perm&0o022 != 0 || policy.OthersCanWrite(info) {
		return &privateFileError{problem: privateFileWritable}
	}
	if perm&0o077 != 0 {
		return &privateFileError{problem: privateFileReadable}
	}
	return nil
}
