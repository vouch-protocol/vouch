// Package readfile reads a file that its owner may be writing at the moment.
package readfile

import (
	"bytes"
	"errors"
	"io"
	"os"
	"syscall"
)

// Regular is what the file at path holds, at most limit + 1 bytes of it. A pipe
// would keep the caller waiting, and a device never ends: it is opened without
// waiting, then looked at.
func Regular(path string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("it is not a file")
	}
	return settled(func() ([]byte, error) { return io.ReadAll(io.NewSectionReader(f, 0, limit+1)) })
}

// settled is what read gives once it gives the same twice: the owner of a file
// may be writing it at this moment.
func settled(read func() ([]byte, error)) ([]byte, error) {
	text, err := read()
	for i := 0; i < 50 && err == nil; i++ {
		var again []byte
		if again, err = read(); bytes.Equal(again, text) {
			break
		}
		text = again
	}
	return text, err
}
