package policy

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unicode/utf8"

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
}

// revokedSeen holds the lists this process has read, and revokedTold what the
// log was last told about each.
var revokedSeen, revokedTold sync.Map

// RevokedList is the policy's own list, or nil for a policy that was built in
// code and names no list: it has no folder to look in.
func (p *Policy) RevokedList() *RevokedList {
	if p == nil {
		return nil
	}
	l := &RevokedList{named: p.RevokedListFile}
	if p.Source != "" && !strings.HasPrefix(p.Source, "<") {
		l.policyFile = p.Source
		if full, err := filepath.Abs(p.Source); err == nil {
			l.policyFile = full
		}
	} else if l.named == "" {
		return nil
	}
	l.folder, _ = os.Getwd()
	return l
}

// Path is where the list is. The policy's folder is the one of the file a link
// leads to, so the command and the server always mean one place.
func (l *RevokedList) Path() string {
	name := l.named
	if name == "" {
		name = DefaultRevokedList
	}
	if filepath.IsAbs(name) {
		return filepath.Clean(name)
	}
	folder := l.folder
	if l.policyFile != "" {
		folder = filepath.Dir(l.policyFile)
		if real, err := filepath.EvalSymlinks(l.policyFile); err == nil {
			folder = filepath.Dir(real)
		} else if real, err := filepath.EvalSymlinks(folder); err == nil {
			// The policy file itself is gone: the folder it was in counts.
			folder = real
		}
	}
	return filepath.Join(folder, name)
}

// Read returns the list's text, and whether there is a list. It is an error
// when there was one and it is gone, or when it cannot be read; the log says
// so, once.
func (l *RevokedList) Read() (text string, listed bool, err error) {
	text, listed, err = l.read()
	path, problem := l.Path(), ""
	if err != nil {
		problem = err.Error()
	}
	if told, known := revokedTold.Swap(path, problem); problem != "" && (!known || told != problem) {
		log.Printf("Vouch Protocol: %s", problem)
	}
	return text, listed, err
}

func (l *RevokedList) read() (text string, listed bool, err error) {
	path := l.Path()
	raw, err := readOwnFile(path, "revoked list")
	if errors.Is(err, os.ErrNotExist) {
		_, seen := revokedSeen.Load(path)
		_, link := os.Lstat(path)
		if l.named == "" && !seen && link != nil {
			return "", false, nil
		}
		return "", true, newError(path + ": the revoked list is gone, so every call is refused. Put the file " +
			"back. To start with an empty list, take checks.revokedList out of the policy and start the server again")
	}
	if err != nil {
		return "", true, err
	}
	revokedSeen.Store(path, true)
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

// Check is an error when the list cannot be used, for a start.
func (l *RevokedList) Check() error {
	if l == nil {
		return nil
	}
	text, listed, err := l.read()
	if err != nil || !listed {
		return err
	}
	if _, _, err := signer.RevokedMatch(text); err != nil {
		return newError(fmt.Sprintf("%s: the revoked list cannot be used: %v", l.Path(), err))
	}
	return nil
}
