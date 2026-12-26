package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/paths"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// DefaultRevokedList is the list's name when the policy does not say.
const DefaultRevokedList = "vouch-revoked.json"

// RevokedList is the file of agents and grants a server has revoked for
// itself. "vouch revoke" (from the Python package) writes it, next to the
// server's policy or where checks.revokedList says. It is read again on every
// use, so a change counts from the next call on.
//
// What a usable list is, and what it refuses, is decided in the Rust core
// (core/vouch-core/src/revoked_list.rs), the same for every SDK. No list means
// nothing is revoked, until there has been one: once the policy names it, or
// this process has read it, a list that is gone refuses every call. A list
// that cannot be read, or is damaged, does the same.
type RevokedList struct {
	policyFile string
	named      string
	folder     string
	knownAs    []string
}

// revokedSeen holds the lists this process has read and the policies they were
// read for, revokedTold what the log was last told about each list, and
// revokedGood the text of each that was last found good.
var revokedSeen, revokedTold, revokedGood sync.Map

var mountInfo = "/proc/self/mountinfo"

// RevokedList is the policy's own list, or nil for a policy that was built in
// code and names no list: it has no folder to look in.
func (p *Policy) RevokedList() *RevokedList {
	if p == nil {
		return nil
	}
	l := &RevokedList{named: p.RevokedListFile}
	if p.file != "" {
		l.policyFile = p.file
	} else if p.Source != "" && !strings.HasPrefix(p.Source, "<") {
		l.policyFile = paths.AsWritten(p.Source)
	} else if l.named == "" {
		return nil
	}
	// The real folder, as Python and TypeScript name it: it stays the same
	// folder when a link the shell took to reach it is pointed elsewhere.
	l.folder = paths.AsWritten(".")
	l.knownAs = knownAs(l.policyFile)
	return l
}

// knownAs is the names the policy is remembered by, worked out once, however
// its path is written. One is its path from the root as written, with any ".."
// kept: it stays the same when a link in it is pointed elsewhere. The other
// takes a ".." after a link as the system takes it, so two different files
// never share a name. Neither is opened.
func knownAs(policyFile string) []string {
	if policyFile == "" {
		return nil
	}
	return []string{paths.AsWritten(policyFile), paths.AsFound(policyFile)}
}

// Path is where the list is. The policy's folder is the one of the file a link
// leads to, so the command and the server always mean one place.
func (l *RevokedList) Path() string {
	name := l.named
	if name == "" {
		name = DefaultRevokedList
	}
	if filepath.IsAbs(name) {
		return paths.AsFound(name)
	}
	folder := l.folder
	if l.policyFile != "" {
		// Also when the policy file itself is gone: the folder it was in counts.
		folder = filepath.Dir(paths.Real(l.policyFile))
	}
	return paths.AsFound(paths.Join(folder, name))
}

// Place says where the list is, for Guard.Revoke and Guard.Unrevoke: the
// policy's file when there is one (the list is found from it), else the
// whole path of the list the policy names.
func (l *RevokedList) Place() (policyFile, list string) {
	if l == nil {
		return "", ""
	}
	if l.policyFile != "" {
		return l.policyFile, ""
	}
	if filepath.IsAbs(l.named) {
		return "", l.named
	}
	return "", paths.Join(l.folder, l.named)
}

// Read returns the list's text, and whether there is a list. It is an error
// when there was one and it is gone, when it cannot be read, or when it is
// damaged; the log says so, once.
func (l *RevokedList) Read() (text string, listed bool, err error) {
	text, listed, err = l.checked()
	path, problem := l.Path(), ""
	if err != nil {
		problem = err.Error()
	}
	if told, known := revokedTold.Swap(path, problem); problem != "" && (!known || told != problem) {
		log.Printf("Vouch Protocol: %s", problem)
	}
	return text, listed, err
}

// checked is read, and an error for a list that is damaged. A text is checked
// once.
func (l *RevokedList) checked() (text string, listed bool, err error) {
	text, listed, err = l.read()
	if err != nil || !listed {
		return text, listed, err
	}
	path := l.Path()
	if good, known := revokedGood.Load(path); known && good == text {
		return text, true, nil
	}
	if _, _, err := signer.RevokedMatch(text); err != nil {
		return "", true, newError(fmt.Sprintf("%s: the revoked list cannot be used: %v", path, err))
	}
	revokedGood.Store(path, text)
	return text, true, nil
}

func (l *RevokedList) read() (text string, listed bool, err error) {
	path := l.Path()
	raw, err := readOwnFile(path, "revoked list")
	if errors.Is(err, os.ErrNotExist) {
		// The policy counts too: a link may now lead to another folder.
		_, seen := revokedSeen.Load(path)
		for _, name := range l.knownAs {
			if _, known := revokedSeen.Load(name); known {
				seen = true
			}
		}
		_, link := os.Lstat(path)
		if l.named == "" && !seen && link != nil {
			return "", false, nil
		}
		return "", true, newError(path + ": the revoked list is not there, so every call is refused. Put the file " +
			"back. In a container, mount the folder it is in, at the same path. If there never was one, start it: " +
			"vouch revoke --new-list")
	}
	if err != nil {
		return "", true, err
	}
	revokedSeen.Store(path, true)
	for _, name := range l.knownAs {
		revokedSeen.Store(name, true)
	}
	if !utf8.Valid(raw) {
		return "", true, newError(path + ": the revoked list is not UTF-8 text")
	}
	return string(raw), true, nil
}

// Refuses says why the list refuses one of the credentials, by an agent or a
// grant it names, in words for a person; "" when it refuses none of them. A
// list that cannot be used refuses them all.
func (l *RevokedList) Refuses(credentials ...map[string]any) string {
	if l == nil {
		return ""
	}
	text, listed, err := l.Read()
	if err == nil && !listed {
		return ""
	}
	found := signer.RevokedListUnavailable
	if err == nil {
		found, _, err = signer.RevokedMatch(text, credentials...)
	}
	if err != nil {
		return "this server's revoked list cannot be used"
	}
	switch found {
	case "":
		return ""
	case signer.RevokedAgent:
		return "this server revoked the agent, or one above it"
	case signer.RevokedGrant:
		return "this server revoked the grant"
	}
	return "this server's revoked list cannot be used"
}

// Check is an error when the list cannot be used, for a start. The log says
// when "vouch revoke" would not reach this server.
func (l *RevokedList) Check() error {
	if l == nil {
		return nil
	}
	l.sayMountedAlone()
	text, listed, err := l.checked()
	if err != nil || !listed {
		return err
	}
	l.sayStillThere(text)
	return nil
}

// sayStillThere says in the log that the list next to the policy stops someone
// this server lets in: the policy names another list, and only that one counts.
func (l *RevokedList) sayStillThere(text string) {
	if l.named == "" || l.policyFile == "" {
		return
	}
	other := &RevokedList{policyFile: l.policyFile, folder: l.folder, knownAs: l.knownAs}
	there, err := os.Stat(other.Path())
	if err != nil {
		return
	}
	if ours, err := os.Stat(l.Path()); err == nil && os.SameFile(ours, there) {
		return
	}
	theirs, _, err := other.read()
	if err == nil {
		_, _, err = signer.RevokedMatch(theirs)
	}
	if err != nil {
		log.Printf("Vouch Protocol: the policy names another list, but: %v", err)
		return
	}
	known := map[string]bool{}
	for _, name := range namesIn(text) {
		known[name] = true
	}
	missed := 0
	for _, name := range namesIn(theirs) {
		if !known[name] {
			missed++
		}
	}
	who := fmt.Sprintf("%d agents or grants", missed)
	if missed == 1 {
		who = "one agent or grant"
	}
	if missed > 0 {
		log.Printf("Vouch Protocol: %s stops %s that this server lets in, because the policy names another list (%s). "+
			"To stop them here too: vouch revoke --new-list. To let one in for good: vouch revoke --undo DID",
			other.Path(), who, l.Path())
	}
}

// namesIn is what a list that was checked names.
func namesIn(text string) []string {
	var list struct {
		Revoked []struct{ DID, Grant string }
	}
	_ = json.Unmarshal([]byte(text), &list)
	out := make([]string, 0, len(list.Revoked))
	for _, entry := range list.Revoked {
		out = append(out, entry.DID+entry.Grant)
	}
	return out
}

// sayMountedAlone says in the log that a container has the policy or its list
// and not the folder it is in: a new version of such a file never arrives.
func (l *RevokedList) sayMountedAlone() {
	raw, err := os.ReadFile(mountInfo)
	if err != nil {
		return // not Linux
	}
	files := []string{l.Path()}
	if l.policyFile != "" && !filepath.IsAbs(l.named) {
		files = append(files, l.policyFile)
	}
	for _, file := range files {
		if real, err := filepath.EvalSymlinks(file); err == nil {
			file = real
		}
		at := strings.NewReplacer(`\`, `\134`, " ", `\040`, "\t", `\011`, "\n", `\012`).Replace(file)
		for _, line := range strings.Split(string(raw), "\n") {
			if parts := strings.Split(line, " "); len(parts) > 4 && parts[4] == at {
				log.Printf("Vouch Protocol: %s is mounted by itself, so this server does not see what `vouch revoke` "+
					"changes outside this container. Mount the folder it is in: -v \"$PWD:/policy:ro\" "+
					"-e VOUCH_POLICY=/policy/vouch-policy.json", file)
				return
			}
		}
	}
}
