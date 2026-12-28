package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unicode"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/paths"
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
	keyFileNotOwned = "the key file belongs to another user, so it is not used; it must belong to you"
	keyFileFromRoot = "the key file belongs to root and its permissions are too open, so it is not used; give it to " +
		"the user that runs this program (chown) and run chmod 600 on it, or in Kubernetes set " +
		"defaultMode: 0440 on the Secret and fsGroup on the pod"
	keyFileLinkNotOwned = "the key file is reached through a link that belongs to another user, so it is not used"
)

// aboutIdentity is the refusal said of the saved identity at path. Its path
// may be shown: nobody typed it, so it cannot be a key.
func (e *privateFileError) aboutIdentity(path string) string {
	said := strings.Replace(e.Error(), "the key file", "the identity file "+path, 1)
	return strings.Replace(said, "make it private with chmod 600", "run chmod 600 "+shellQuote(path), 1)
}

// shellQuote is a file name as a POSIX shell reads it.
func shellQuote(text string) string {
	plain := func(r rune) bool {
		return r < 128 && (unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune("_@%+=:,./-", r))
	}
	if text != "" && strings.IndexFunc(text, func(r rune) bool { return !plain(r) }) < 0 {
		return text
	}
	return "'" + strings.ReplaceAll(text, "'", `'"'"'`) + "'"
}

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
		if hops >= paths.MaxLinkHops {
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
			// Joined as text: filepath.Join would take "a/.." out before a
			// link is followed, and lead to another file.
			folder, _ := filepath.Split(current)
			dest = folder + dest
		}
		current = dest
	}
	return filepath.EvalSymlinks(current)
}
