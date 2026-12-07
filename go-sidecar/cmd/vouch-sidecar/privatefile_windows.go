//go:build windows

package main

import "os"

// checkLinkOwner has nothing to check on Windows, where the reader refuses
// what is not a regular file by its own checks.
func checkLinkOwner(os.FileInfo) error { return nil }

// checkOpenedPrivateFile checks only that the open file is a regular file
// on Windows, where the mode bits do not hold the access rules.
func checkOpenedPrivateFile(info os.FileInfo) error {
	if !info.Mode().IsRegular() {
		return &privateFileError{problem: privateFileNotRegular}
	}
	return nil
}
