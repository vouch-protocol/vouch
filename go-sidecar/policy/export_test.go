package policy

import "testing"

// SetMountInfo has the list look for mounted files in file, for one test.
func SetMountInfo(t *testing.T, file string) {
	before := mountInfo
	mountInfo = file
	t.Cleanup(func() { mountInfo = before })
}
