//go:build !windows

package main

import "errors"

// readWindowsCredential is only reachable on Windows.
func readWindowsCredential(string, string) (string, error) {
	return "", errors.New("the Windows Credential Manager is only on Windows")
}
