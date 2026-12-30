package signer

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
)

// Stopping an agent, or one grant, at this server from code, and letting it
// in again (new in sidecar 1.0.0). The terminal does the same: `vouch revoke`.
//
// The change goes to the server's revoked list, the file next to its policy
// or the one checks.revokedList names, through the Rust core's writer: the
// same folder locks as `vouch revoke`, the new list put in place in one step,
// and a list another user may change refused. Every guard reads the list
// again for each call, so a change counts from the next call on, in every
// process.
//
//	p, _ := policy.Load("vouch-policy.json")
//	g, _ := p.Guard()
//	done, err := g.Revoke("did:key:z6Mk...") // stop this agent
//	fmt.Println(done.Message)
//	g.Unrevoke("did:key:z6Mk...") // let it in again
//
// Only the server's owner makes these calls: no sidecar route reaches them.
// Status-list slots, which the computer that gave a grant publishes, stay
// with the terminal command `vouch revoke` on that computer. These calls
// change this server's list only.

// RevokeResult is what a call to revoke, or to let in again, came to.
type RevokeResult struct {
	// Stopped is the agent's DID, or the grant ("the grant from A to B").
	Stopped string
	// Path is the revoked list. Nil when nothing had to be done: a grant
	// that ended already.
	Path *string
	// Changed says whether the list now differs.
	Changed bool
	// Undo is the call that undoes this one. Nil when nothing was done.
	Undo *string
	// Message is what the terminal says.
	Message string
	// Entry is the list's entry for it.
	Entry map[string]any
}

// String is the message.
func (r RevokeResult) String() string { return r.Message }

// RevokeError is a request to revoke, or to let in again, that cannot be
// done. Its text is the reason, word for word. errors.Is(err,
// ErrGuardPolicy) holds for it.
type RevokeError struct{ Text string }

func (e *RevokeError) Error() string { return e.Text }

// Is makes a RevokeError an ErrGuardPolicy.
func (e *RevokeError) Is(target error) bool { return target == ErrGuardPolicy }

// GrantFile is the path of a file that holds a grant, or a grant chain:
// g.Revoke(signer.GrantFile("grant.json")). Text given as a string is never
// read as a file: it is always a DID, a web address or a grant's digest.
type GrantFile string

// revokedListPlace is a revoked list that says where it is
// (policy.RevokedList): the policy's file, or else the list's own file.
type revokedListPlace interface {
	Place() (policyFile, list string)
}

// Revoke stops an agent, or one grant, at this server, from its next call on.
//
// what is the agent's DID (it stops the agent and everything under it), or a
// grant: its JSON value (a map, a chain, or its JSON text), or its file as a
// GrantFile (it stops that grant and every grant made from it). A grant must
// hold its issuer's signature, checked with the keys the policy pins or the
// DID itself.
//
// It is an error when the policy was given in code and names no list, when
// what names no agent or grant, or when the list cannot be read or changed.
// The list is then as it was.
func (g *Guard) Revoke(what any) (RevokeResult, error) {
	return g.revokedListCall("revoke", what)
}

// Unrevoke lets an agent or a grant in again, from its next call on: what
// Revoke was given, or the grant's digest that Revoked shows. Something that
// is not on the list is no error: Changed is false.
func (g *Guard) Unrevoke(what any) (RevokeResult, error) {
	return g.revokedListCall("unrevoke", what)
}

// Revoked is what this server has revoked: one entry for each agent ("did")
// or grant ("grant"), as `vouch revoke` lists it.
func (g *Guard) Revoked() ([]map[string]any, error) {
	request := g.revokedPlace()
	request["fn"] = "revoked"
	return revokedEntries(request)
}

func (g *Guard) revokedListCall(name string, what any) (RevokeResult, error) {
	request := g.revokedPlace()
	if err := putWhat(request, what); err != nil {
		return RevokeResult{}, err
	}
	request["fn"] = name
	request["undoCall"] = "g.Unrevoke({})"
	request["redoCall"] = "g.Revoke({})"
	return revocation(request)
}

// revokedPlace is the policy's file, or the list a policy written in code
// names. Neither: the policy is in memory, and the core says so.
func (g *Guard) revokedPlace() map[string]any {
	request := map[string]any{"policy": nil, "list": nil}
	place, ok := g.policy.Revoked.(revokedListPlace)
	if !ok {
		return request
	}
	policyFile, list := place.Place()
	if policyFile != "" {
		request["policy"] = policyFile
	} else if list != "" {
		request["list"] = list
	}
	return request
}

// Revoke is Guard.Revoke for a script with no guard: the server of the
// policy in policyFile.
func Revoke(what any, policyFile string) (RevokeResult, error) {
	return scriptCall("revoke", what, policyFile)
}

// Unrevoke is Guard.Unrevoke for a script with no guard.
func Unrevoke(what any, policyFile string) (RevokeResult, error) {
	return scriptCall("unrevoke", what, policyFile)
}

// Revoked is Guard.Revoked for a script with no guard.
func Revoked(policyFile string) ([]map[string]any, error) {
	if err := namedPolicy(policyFile); err != nil {
		return nil, err
	}
	return revokedEntries(map[string]any{"fn": "revoked", "policy": policyFile})
}

func scriptCall(name string, what any, policyFile string) (RevokeResult, error) {
	if err := namedPolicy(policyFile); err != nil {
		return RevokeResult{}, err
	}
	shown, _ := core.Marshal(policyFile)
	request := map[string]any{
		"fn": name, "policy": policyFile,
		"undoCall": fmt.Sprintf("signer.Unrevoke({}, %s)", shown),
		"redoCall": fmt.Sprintf("signer.Revoke({}, %s)", shown),
	}
	if err := putWhat(request, what); err != nil {
		return RevokeResult{}, err
	}
	return revocation(request)
}

func namedPolicy(policyFile string) error {
	if strings.TrimSpace(policyFile) == "" {
		return &RevokeError{Text: `give the server's policy file, for example "vouch-policy.json"`}
	}
	return nil
}

// putWhat puts what in the request: a GrantFile as "grantFile", the rest as
// "what".
func putWhat(request map[string]any, what any) error {
	switch file := what.(type) {
	case GrantFile:
		request["grantFile"] = string(file)
		return nil
	case *GrantFile:
		if file != nil {
			request["grantFile"] = string(*file)
			return nil
		}
	}
	value, err := revokeWhat(what)
	if err != nil {
		return err
	}
	request["what"] = value
	return nil
}

// revokeWhat is what to send for what: text that starts like JSON is a
// grant's JSON text, and goes as the grant itself.
func revokeWhat(what any) (any, error) {
	text, ok := what.(string)
	if !ok {
		return what, nil
	}
	trimmed := strings.TrimSpace(text)
	if !strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[") {
		return text, nil
	}
	// Sent as written, so the numbers in it, and the grant's digest, stay
	// the same.
	if !json.Valid([]byte(trimmed)) {
		return nil, &RevokeError{Text: "that text starts like a grant, but it is not JSON"}
	}
	return json.RawMessage(trimmed), nil
}

// revokedListFile asks the core, and turns a refusal into a RevokeError.
func revokedListFile(request map[string]any, out any) error {
	answer, err := core.RevokedListFile(request)
	if err != nil {
		return err
	}
	var refused struct {
		Error *string `json:"error"`
	}
	if err := core.Into(answer, &refused); err != nil {
		return err
	}
	if refused.Error != nil {
		return &RevokeError{Text: *refused.Error}
	}
	return core.Into(answer, out)
}

func revocation(request map[string]any) (RevokeResult, error) {
	var out struct {
		Stopped string         `json:"stopped"`
		Path    *string        `json:"path"`
		Changed bool           `json:"changed"`
		Undo    *string        `json:"undo"`
		Message string         `json:"message"`
		Entry   map[string]any `json:"entry"`
	}
	if err := revokedListFile(request, &out); err != nil {
		return RevokeResult{}, err
	}
	if out.Entry == nil {
		out.Entry = map[string]any{}
	}
	return RevokeResult{
		Stopped: out.Stopped, Path: out.Path, Changed: out.Changed,
		Undo: out.Undo, Message: out.Message, Entry: out.Entry,
	}, nil
}

func revokedEntries(request map[string]any) ([]map[string]any, error) {
	var out struct {
		Entries []map[string]any `json:"entries"`
	}
	if err := revokedListFile(request, &out); err != nil {
		return nil, err
	}
	if out.Entries == nil {
		return []map[string]any{}, nil
	}
	return out.Entries, nil
}
