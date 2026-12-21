package main

import (
	"os"
	"path/filepath"
	"syscall"
)

// privateFileProblem is why a private file (a key file, a keystore identity
// or the sidecar token) is not used.
type privateFileProblem int

const (
	privateFileReadable privateFileProblem = iota + 1
	privateFileWritable
	privateFileNotOwned
	privateFileFromRoot
	privateFileLinkNotOwned
	privateFileNotRegular
)

// privateFileError refuses a private file. Its text is the key file's; the
// token reader words it for the token.
type privateFileError struct{ problem privateFileProblem }

const (
	keyFileNotOwned = "the key file is owned by another user, so it is not used"
	keyFileFromRoot = "the key file belongs to root and its permissions are too open, so it is not used; give it to " +
		"the user that runs this program (chown) and run chmod 600 on it, or in Kubernetes set " +
		"defaultMode: 0440 on the Secret and fsGroup on the pod"
	keyFileLinkNotOwned = "the link to the key file is owned by another user, so it is not used"
)

func (e *privateFileError) Error() string {
	switch e.problem {
	case privateFileReadable:
		return keyFileReadable
	case privateFileWritable:
		return keyFileWritable
	case privateFileNotOwned:
		return keyFileNotOwned
	case privateFileFromRoot:
		return keyFileFromRoot
	case privateFileLinkNotOwned:
		return keyFileLinkNotOwned
	}
	return "the key file is not a regular file"
}

// resolvePrivateLinks follows path while it is a link and returns the path
// of the file it leads to. Every link on the way must be owned by this user
// or by root, since whoever owns a link can point it at another file. The
// file itself is then opened without following links and checked on the
// open descriptor (checkOpenedPrivateFile).
func resolvePrivateLinks(path string) (string, error) {
	current := path
	for hops := 0; ; hops++ {
		info, err := os.Lstat(current)
		if err != nil {
			return "", err
		}
		if info.Mode()&os.ModeSymlink == 0 {
			break
		}
		if hops >= maxLinkHops {
			return "", &os.PathError{Op: "open", Path: path, Err: syscall.ELOOP}
		}
		if err := checkLinkOwner(info); err != nil {
			return "", err
		}
		dest, err := os.Readlink(current)
		if err != nil {
			return "", err
		}
		if !filepath.IsAbs(dest) {
			dest = filepath.Join(filepath.Dir(current), dest)
		}
		current = dest
	}
	return filepath.EvalSymlinks(current)
}
