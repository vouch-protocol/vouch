// Package paths names files as the system reads their paths: a link is followed
// before the ".." after it. With current a link to /srv/app/release,
// current/../policy.json is /srv/app/policy.json. filepath.Clean, Join, Dir and
// Abs work on the text alone, so they would name the file next to the link. (On
// Windows the system works on the text alone too, and so does this package.)
package paths

import (
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

const textAlone = runtime.GOOS == "windows"

// ExpandHome is path with a leading ~ read the way Python's os.path.expanduser
// reads it: ~ and ~/ are the home folder, ~name/ is that user's home folder,
// and a user that is not known leaves the path as it is. What follows the home
// folder stays inside it: ~//key is the home folder's key. It is an error only
// when the home folder of the user this runs as cannot be found.
func ExpandHome(path string) (string, error) {
	if !strings.HasPrefix(path, "~") {
		return path, nil
	}
	between := "/"
	if textAlone {
		between = "/\\"
	}
	name, rest := path[1:], ""
	if at := strings.IndexAny(name, between); at >= 0 {
		name, rest = name[:at], strings.TrimLeft(name[at:], between)
	}
	var home string
	if name != "" {
		someone, err := user.Lookup(name)
		if err != nil || someone.HomeDir == "" {
			return path, nil
		}
		home = someone.HomeDir
	} else {
		var err error
		if home, err = os.UserHomeDir(); err != nil {
			return path, err
		}
	}
	if rest == "" {
		return home, nil
	}
	return Join(home, rest), nil
}

// Join is name in the folder dir, with nothing taken out of either.
func Join(dir, name string) string {
	if textAlone {
		return filepath.Join(dir, name)
	}
	return posixJoin(dir, name)
}

// AsWritten is path from the root, for a file that is read again later. A ".." after
// a folder stays, so when that folder is a link and leads elsewhere, so does this.
func AsWritten(path string) string {
	if textAlone {
		if full, err := filepath.Abs(path); err == nil {
			return full
		}
		return filepath.Clean(path)
	}
	parts := slices.DeleteFunc(strings.Split(path, "/"), func(part string) bool { return part == "" || part == "." })
	if filepath.IsAbs(path) {
		return "/" + strings.Join(parts, "/")
	}
	// os.Getwd may give the folder by a link a shell took to reach it ($PWD).
	// Its real path is what Python's os.getcwd and Node's process.cwd give, and
	// it stays the same folder when that link is later pointed elsewhere.
	here, err := os.Getwd()
	if err != nil {
		return path
	}
	if here, err = filepath.EvalSymlinks(here); err != nil {
		return path
	}
	for len(parts) > 0 && parts[0] == ".." {
		here, parts = filepath.Dir(here), parts[1:]
	}
	if len(parts) == 0 {
		return here
	}
	return posixJoin(here, strings.Join(parts, "/"))
}

// AsFound is the same file by a path from the root with no ".." in it, for what a
// person reads, for a setting, and to find what lies next to it. It is what
// filepath.Abs gives whenever that names the same file.
//
// It names the file a link leads to now. When the link is later pointed
// elsewhere, this still names the old file, so for a file read again later use
// AsWritten.
//
// A path through a folder that is not there keeps its "..": the system finds
// nothing at it, and must not find another file instead.
func AsFound(path string) string {
	whole := AsWritten(path)
	if textAlone || !goesUp(whole) {
		return whole
	}
	folder, name := posixSplit(whole)
	if name == ".." {
		folder, name = whole, ""
	}
	if info, err := os.Stat(folder); err != nil || !info.IsDir() {
		return whole
	}
	short, real := filepath.Clean(whole), Real(folder)
	there := short
	if name != "" {
		there = filepath.Dir(short)
	}
	if Real(there) == real {
		return short
	}
	return filepath.Join(real, name)
}

func goesUp(path string) bool { return slices.Contains(strings.Split(path, "/"), "..") }

// Real finds a path's real path the way Python's os.path.realpath
// does (posixpath._joinrealpath): component by component, each link followed
// before the ".." after it applies, parts that do not exist kept as written,
// and a loop of links left as written from the link where it starts. hops
// bounds the links followed in all.
func Real(path string) string {
	path = AsWritten(path)
	if textAlone {
		if real, err := filepath.EvalSymlinks(path); err == nil {
			return real
		}
		if folder := filepath.Dir(path); folder != path {
			return filepath.Join(Real(folder), filepath.Base(path))
		}
		return path
	}
	hops := 0
	found, _ := joinRealpath("", path, map[string]*string{}, &hops)
	return filepath.Clean(found)
}

// MaxLinkHops bounds the links followed to one file.
const MaxLinkHops = 255

func joinRealpath(path, rest string, seen map[string]*string, hops *int) (string, bool) {
	if strings.HasPrefix(rest, "/") {
		rest = rest[1:]
		path = "/"
	}
	for rest != "" {
		var name string
		name, rest, _ = strings.Cut(rest, "/")
		if name == "" || name == "." {
			continue
		}
		if name == ".." {
			if path != "" {
				var tail string
				path, tail = posixSplit(path)
				if tail == ".." {
					path = posixJoin(posixJoin(path, ".."), "..")
				}
			} else {
				path = ".."
			}
			continue
		}
		next := posixJoin(path, name)
		info, err := os.Lstat(next)
		if err != nil || info.Mode()&os.ModeSymlink == 0 {
			path = next
			continue
		}
		if known, ok := seen[next]; ok {
			if known != nil {
				path = *known
				continue
			}
			return posixJoin(next, rest), false // a loop
		}
		*hops++
		target, err := os.Readlink(next)
		if err != nil || *hops > MaxLinkHops {
			return posixJoin(next, rest), false
		}
		seen[next] = nil
		resolved, ok := joinRealpath(path, target, seen, hops)
		if !ok {
			return posixJoin(resolved, rest), false
		}
		path = resolved
		seen[next] = &resolved
	}
	return path, true
}

// posixJoin and posixSplit are posixpath.join and posixpath.split.
func posixJoin(a, b string) string {
	if strings.HasPrefix(b, "/") {
		return b
	}
	if a == "" || strings.HasSuffix(a, "/") {
		return a + b
	}
	return a + "/" + b
}

func posixSplit(p string) (head, tail string) {
	at := strings.LastIndex(p, "/") + 1
	head, tail = p[:at], p[at:]
	if strings.Trim(head, "/") != "" {
		head = strings.TrimRight(head, "/")
	}
	return head, tail
}
