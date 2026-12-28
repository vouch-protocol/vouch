//go:build windows

package policy

import "os"

func openPolicy(file string) (*os.File, error) { return os.Open(file) }

func othersCanWrite(os.FileInfo) bool { return false }

func ownedByAnother(os.FileInfo) bool { return false }

// OthersCanWrite reports whether a user other than the file's owner can
// change it. On Windows the mode bits do not hold the access rules.
func OthersCanWrite(info os.FileInfo) bool { return othersCanWrite(info) }
