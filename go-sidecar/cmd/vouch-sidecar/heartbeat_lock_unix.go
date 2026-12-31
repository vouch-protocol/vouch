//go:build !windows

package main

import (
	"os"
	"syscall"
)

// tryLockFile takes an exclusive lock on f without waiting (flock, as the
// Python reference takes it). The system drops it when the process ends.
func tryLockFile(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}

func unlockFile(f *os.File) {
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}

// syncFolder syncs a folder, so a file moved into it stays after a crash.
func syncFolder(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
}
