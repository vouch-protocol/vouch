//go:build !windows

package policy

import "testing"

// A user whose primary group is the file's group can write it, listed in
// /etc/group or not; a group nobody resolves counts as shared.
func TestGroupWriteCountsPrimaryGroupsAndUnknownGroups(t *testing.T) {
	if !primaryGroupOfOthers(0, 4000000001) {
		t.Error("root's primary group 0 was not counted for another owner")
	}
	if primaryGroupOfOthers(4000000000, 4000000001) {
		t.Error("a gid nobody has was counted")
	}
	if !groupHasOthers(4000000000, "nobody-here") {
		t.Error("a group that cannot be resolved was taken as private")
	}
}
