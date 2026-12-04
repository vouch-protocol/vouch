//go:build windows

package policy

import "os"

func openPolicy(file string) (*os.File, error) { return os.Open(file) }

func othersCanWrite(os.FileInfo) bool { return false }
