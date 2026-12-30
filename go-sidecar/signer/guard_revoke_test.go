package signer_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
	"github.com/vouch-protocol/vouch/go-sidecar/policy"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// Stopping an agent or a grant from code: Guard.Revoke, Unrevoke and
// Revoked, and the same calls for a script with no guard. The list's bytes
// are in test-vectors/revoked-list-edit, the same in every SDK.

const inMemory = "This guard's policy is in memory, so it has no revoked list. Give the policy as a file, " +
	"or name a list with checks.revokedList."

type revokeCase struct {
	Name     string          `json:"name"`
	List     *string         `json:"list"`
	ListMode string          `json:"listMode"`
	ListLink string          `json:"listLink"`
	What     json.RawMessage `json:"what"`
	Entry    map[string]any  `json:"entry"`
	Policy   string          `json:"policy"`
	Undo     bool            `json:"undo"`
	New      bool            `json:"new"`
	// Set up a grant's file, given as a file (GrantFile) or its path as
	// text (TextFile), and the folder's mode.
	Grant      json.RawMessage `json:"grant"`
	GrantFile  string          `json:"grantFile"`
	TextFile   string          `json:"textFile"`
	FolderMode string          `json:"folderMode"`
	Expect     struct {
		Changed bool    `json:"changed"`
		List    *string `json:"list"`
		Policy  string  `json:"policy"`
		Error   *string `json:"error"`
	} `json:"expect"`
}

type revokeVector struct {
	Now   string       `json:"now"`
	Cases []revokeCase `json:"cases"`
}

func loadRevokeVector(t *testing.T) revokeVector {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "revoked-list-edit", "vector.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v revokeVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Cases) < 20 {
		t.Fatalf("only %d cases", len(v.Cases))
	}
	return v
}

func writeMode(t *testing.T, path, text string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil { // past the umask
		t.Fatal(err)
	}
}

// setUpRevokeCase makes the case's folder, as the vector's README says.
func setUpRevokeCase(t *testing.T, c revokeCase) (policyFile, list string) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	policyFile = filepath.Join(dir, "vouch-policy.json")
	writeMode(t, policyFile, c.Policy, 0o600)
	list = filepath.Join(dir, "vouch-revoked.json")
	switch c.ListLink {
	case "nowhere":
		if err := os.Symlink(filepath.Join(dir, "gone.json"), list); err != nil {
			t.Fatal(err)
		}
	case "file":
		writeMode(t, filepath.Join(dir, "real-list.json"), *c.List, 0o600)
		if err := os.Symlink("real-list.json", list); err != nil {
			t.Fatal(err)
		}
	default:
		if c.List != nil {
			mode := uint64(0o600)
			if c.ListMode != "" {
				mode, _ = strconv.ParseUint(c.ListMode, 8, 32)
			}
			writeMode(t, list, *c.List, os.FileMode(mode))
		}
	}
	for _, name := range []string{c.GrantFile, c.TextFile} {
		if name != "" {
			writeMode(t, filepath.Join(dir, name), string(c.Grant), 0o600)
		}
	}
	return policyFile, list
}

func readOrNil(path string) *string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	text := string(raw)
	return &text
}

func show(s *string) string {
	if s == nil {
		return "<none>"
	}
	return strconv.Quote(*s)
}

func TestRevokedListEditVector(t *testing.T) {
	v := loadRevokeVector(t)
	words := map[string]string{
		"gone": "is not there", "link": "leads nowhere", "others": "can be changed by other users",
		"folder": "other users can change files in this folder", "text": "as a path",
		"unconfirmed": "could not be confirmed as its issuer signed it",
	}
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			policyFile, list := setUpRevokeCase(t, c)
			name := "revoke"
			if c.Undo {
				name = "unrevoke"
			}
			request := map[string]any{"fn": name, "policy": policyFile, "new": c.New, "now": v.Now}
			dir := filepath.Dir(policyFile)
			switch {
			case c.GrantFile != "":
				request["grantFile"] = filepath.Join(dir, c.GrantFile)
			case c.TextFile != "":
				request["what"] = filepath.Join(dir, c.TextFile)
			default:
				request["what"] = c.What
			}
			if c.FolderMode != "" {
				mode, _ := strconv.ParseUint(c.FolderMode, 8, 32)
				if err := os.Chmod(dir, os.FileMode(mode)); err != nil {
					t.Fatal(err)
				}
			}
			answer, err := core.RevokedListFile(request)
			if c.FolderMode != "" {
				_ = os.Chmod(dir, 0o700)
			}
			if err != nil {
				t.Fatal(err)
			}
			var got struct {
				Error   *string        `json:"error"`
				Changed bool           `json:"changed"`
				Entry   map[string]any `json:"entry"`
			}
			if err := json.Unmarshal(answer, &got); err != nil {
				t.Fatal(err)
			}
			if c.Expect.Error != nil {
				if got.Error == nil || !strings.Contains(*got.Error, words[*c.Expect.Error]) {
					t.Fatalf("want a refusal with %q, got %s", words[*c.Expect.Error], answer)
				}
			} else {
				if got.Error != nil {
					t.Fatalf("refused: %s", *got.Error)
				}
				if got.Changed != c.Expect.Changed {
					t.Fatalf("changed %v, want %v", got.Changed, c.Expect.Changed)
				}
				want, _ := json.Marshal(c.Entry)
				have, _ := json.Marshal(got.Entry)
				if string(want) != string(have) {
					t.Fatalf("entry %s, want %s", have, want)
				}
			}
			if after := readOrNil(list); show(after) != show(c.Expect.List) {
				t.Fatalf("list %s, want %s", show(after), show(c.Expect.List))
			}
			if after := readOrNil(policyFile); show(after) != strconv.Quote(c.Expect.Policy) {
				t.Fatalf("policy %s, want %q", show(after), c.Expect.Policy)
			}
		})
	}
}

// -- a guard -------------------------------------------------------------

func revokeParty(t *testing.T) *signer.Signer {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	did, err := signer.DIDKeyFromEd25519(pub)
	if err != nil {
		t.Fatal(err)
	}
	s, err := signer.New(signer.Config{DID: did, Ed25519Seed: key.Seed(), DefaultExpirySeconds: 60, MLDSAPrivateKey: signer.MLDSATestKey(t)})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

type revokeServer struct {
	t          *testing.T
	dir        string
	policyFile string
	agent      *signer.Signer
}

// newRevokeServer writes a policy that trusts one agent, with checks as
// given (nil: none), in a folder of its own.
func newRevokeServer(t *testing.T, checks map[string]any) *revokeServer {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := &revokeServer{t: t, dir: dir, policyFile: filepath.Join(dir, "vouch-policy.json"), agent: revokeParty(t)}
	doc := map[string]any{
		"version": 1, "target": "files",
		"trust": map[string]any{"issuers": []any{s.agent.DID()}},
		"rules": []any{map[string]any{"did": s.agent.DID(), "allow": []any{map[string]any{"action": "read", "resource": "reports/**"}}}},
		// The agent here signs with its Ed25519 key alone; the core reads
		// this file itself when it confirms a grant before revoking it.
		"credential": map[string]any{"requirePostQuantum": false},
	}
	if checks != nil {
		doc["checks"] = checks
	}
	raw, _ := json.MarshalIndent(doc, "", "  ")
	writeMode(t, s.policyFile, string(raw)+"\n", 0o600)
	return s
}

func (s *revokeServer) guard() *signer.Guard {
	s.t.Helper()
	p, err := policy.Load(s.policyFile)
	if err != nil {
		s.t.Fatal(err)
	}
	g, err := p.Guard(signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)), signer.WithGuardLog(nil))
	if err != nil {
		s.t.Fatal(err)
	}
	return g
}

func (s *revokeServer) ask(g *signer.Guard) string {
	s.t.Helper()
	signed, err := s.agent.Sign(signer.SignOptions{Intent: map[string]any{"action": "read", "target": "files", "resource": "reports/q3"}})
	if err != nil {
		s.t.Fatal(err)
	}
	d := g.Check(signed, signer.GuardCall{Action: "read", Resource: "reports/q3"})
	if d.Allowed {
		return "allowed"
	}
	return d.Reason
}

// mustRevoke is the result of a call that must work: mustRevoke(t)(g.Revoke(did)).
func mustRevoke(t *testing.T) func(signer.RevokeResult, error) signer.RevokeResult {
	return func(r signer.RevokeResult, err error) signer.RevokeResult {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
}

func TestAGuardStopsAnAgentFromItsNextCallAndLetsItInAgain(t *testing.T) {
	s := newRevokeServer(t, nil)
	g := s.guard()
	did := s.agent.DID()
	if got := s.ask(g); got != "allowed" {
		t.Fatal(got)
	}
	done := mustRevoke(t)(g.Revoke(did))
	if !done.Changed || done.Stopped != did || done.Path == nil {
		t.Fatalf("%+v", done)
	}
	if want := fmt.Sprintf("g.Unrevoke(%q)", did); done.Undo == nil || *done.Undo != want {
		t.Fatalf("undo %v, want %s", done.Undo, want)
	}
	if !strings.HasPrefix(done.Message, "Revoked: "+did) || done.String() != done.Message {
		t.Fatal(done.Message)
	}
	if done.Entry["did"] != did {
		t.Fatalf("entry %v", done.Entry)
	}
	if got := s.ask(g); got != signer.GuardReasonRevoked {
		t.Fatalf("got %q", got)
	}
	// A guard made afterwards, as in a second process, refuses too.
	if got := s.ask(s.guard()); got != signer.GuardReasonRevoked {
		t.Fatalf("a new guard: %q", got)
	}
	// The first list made the policy name it.
	if raw, _ := os.ReadFile(s.policyFile); !strings.Contains(string(raw), `"revokedList": "vouch-revoked.json"`) {
		t.Fatalf("policy: %s", raw)
	}
	entries, err := g.Revoked()
	if err != nil || len(entries) != 1 || entries[0]["did"] != did {
		t.Fatalf("%v %v", entries, err)
	}
	again := mustRevoke(t)(g.Unrevoke(did))
	if !again.Changed || again.Undo == nil || *again.Undo != fmt.Sprintf("g.Revoke(%q)", did) {
		t.Fatalf("%+v", again)
	}
	if got := s.ask(g); got != "allowed" {
		t.Fatal(got)
	}
	if mustRevoke(t)(g.Unrevoke(did)).Changed {
		t.Fatal("an agent not on the list was taken off it")
	}

	// A script with no guard.
	script := mustRevoke(t)(signer.Revoke(did, s.policyFile))
	if want := fmt.Sprintf("signer.Unrevoke(%q, %q)", did, s.policyFile); script.Undo == nil || *script.Undo != want {
		t.Fatalf("undo %v, want %s", script.Undo, want)
	}
	if got := s.ask(g); got != signer.GuardReasonRevoked {
		t.Fatal(got)
	}
	listed, err := signer.Revoked(s.policyFile)
	if err != nil || len(listed) != 1 {
		t.Fatal(listed, err)
	}
	if !mustRevoke(t)(signer.Unrevoke(did, s.policyFile)).Changed {
		t.Fatal("not taken off")
	}
	if _, err := signer.Revoked(""); err == nil {
		t.Fatal("no policy file named")
	}
}

func TestAGrantIsStoppedByItsValueItsTextOrItsFile(t *testing.T) {
	s := newRevokeServer(t, map[string]any{"revokedList": "vouch-revoked.json"})
	writeMode(t, filepath.Join(s.dir, "vouch-revoked.json"), "{\"version\": 1, \"revoked\": []}\n", 0o600)
	g := s.guard()
	other := revokeParty(t)
	grant, err := s.agent.Sign(signer.SignOptions{ValidSeconds: 600, Intent: map[string]any{
		"action": "read", "target": "files", "resource": "reports", "delegatee": other.DID(),
	}})
	if err != nil {
		t.Fatal(err)
	}
	byValue := mustRevoke(t)(g.Revoke(grant))
	digest, _ := byValue.Entry["grant"].(string)
	if !byValue.Changed || !strings.HasPrefix(digest, "uEi") || !strings.HasPrefix(byValue.Stopped, "the grant from ") {
		t.Fatalf("%+v", byValue)
	}
	text, _ := json.Marshal(grant)
	if r := mustRevoke(t)(g.Revoke("  " + string(text))); r.Changed || r.Entry["grant"] != digest {
		t.Fatalf("by its text: %+v", r)
	}
	file := filepath.Join(s.dir, "grant.json")
	writeMode(t, file, string(text), 0o600)
	if r := mustRevoke(t)(g.Revoke(signer.GrantFile(file))); r.Changed || r.Entry["grant"] != digest {
		t.Fatalf("by its file: %+v", r)
	}
	if r := mustRevoke(t)(g.Unrevoke(digest)); !r.Changed {
		t.Fatalf("by its digest: %+v", r)
	}
	if _, err := g.Revoke("{not json"); err == nil || !strings.Contains(err.Error(), "not JSON") {
		t.Fatal(err)
	}
	list := filepath.Join(s.dir, "vouch-revoked.json")
	before := readOrNil(list)
	// A file's path given as text is no file.
	if _, err := g.Revoke(file); err == nil || !strings.Contains(err.Error(), "as a path") {
		t.Fatalf("a path as text: %v", err)
	}
	// A grant changed after it was signed is another grant.
	changed := map[string]any{}
	for k, v := range grant {
		changed[k] = v
	}
	changed["validUntil"] = "2099-01-01T00:00:00Z"
	_, err = g.Revoke(changed)
	if err == nil || !strings.Contains(err.Error(), "nothing was revoked, because that grant could not be confirmed as its issuer signed it") {
		t.Fatalf("a changed grant: %v", err)
	}
	if !strings.Contains(err.Error(), "To stop the agent it names: g.Revoke(") {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(changed)
	writeMode(t, file, string(raw), 0o600)
	if _, err := g.Revoke(signer.GrantFile(file)); err == nil || !strings.Contains(err.Error(), "the grant in "+file+" could not be confirmed") {
		t.Fatalf("a changed grant's file: %v", err)
	}
	if show(readOrNil(list)) != show(before) {
		t.Fatal("a refusal changed the list")
	}
}

func TestTextIsNeverAFile(t *testing.T) {
	s := newRevokeServer(t, map[string]any{"revokedList": "vouch-revoked.json"})
	writeMode(t, filepath.Join(s.dir, "vouch-revoked.json"), "{\"version\": 1, \"revoked\": []}\n", 0o600)
	g := s.guard()
	// In the working folder, a file named like the agent's DID holds another grant.
	other := revokeParty(t)
	grant, err := other.Sign(signer.SignOptions{ValidSeconds: 600, Intent: map[string]any{
		"action": "read", "target": "files", "resource": "reports", "delegatee": s.agent.DID(),
	}})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(grant)
	t.Chdir(s.dir)
	writeMode(t, s.agent.DID(), string(raw), 0o600)
	r := mustRevoke(t)(g.Revoke(s.agent.DID()))
	if !r.Changed || r.Entry["did"] != s.agent.DID() || r.Entry["grant"] != nil {
		t.Fatalf("%+v", r)
	}
	if got := s.ask(g); got != signer.GuardReasonRevoked {
		t.Fatal(got)
	}
}

func TestAPolicyInMemoryHasNoRevokedList(t *testing.T) {
	g, err := signer.NewGuard(signer.GuardPolicy{
		AllowAnyIssuer: true,
		Rules:          func(did, action, target, resource string) (bool, string, string, string) { return true, "", "", "" },
	}, signer.WithGuardLog(nil))
	if err != nil {
		t.Fatal(err)
	}
	_, err = g.Revoke("did:web:example.com")
	if err == nil || err.Error() != inMemory {
		t.Fatalf("got %v", err)
	}
	var refused *signer.RevokeError
	if !errors.As(err, &refused) || !errors.Is(err, signer.ErrGuardPolicy) {
		t.Fatalf("%T", err)
	}
	if _, err := g.Unrevoke("did:web:example.com"); err == nil || err.Error() != inMemory {
		t.Fatal(err)
	}
	if _, err := g.Revoked(); err == nil || err.Error() != inMemory {
		t.Fatal(err)
	}
	// A policy written in code that names no list.
	agent := revokeParty(t)
	doc := map[string]any{
		"version": 1, "target": "files", "trust": map[string]any{"issuers": []any{agent.DID()}},
		"rules": []any{map[string]any{"did": agent.DID(), "allow": []any{map[string]any{"action": "read", "resource": "reports/**"}}}},
	}
	raw, _ := json.Marshal(doc)
	p, err := policy.Parse(raw, "<memory>", os.Getenv)
	if err != nil {
		t.Fatal(err)
	}
	pg, err := p.Guard(signer.WithGuardLog(nil))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Revoke(agent.DID()); err == nil || err.Error() != inMemory {
		t.Fatal(err)
	}
}

func TestAPolicyInMemoryThatNamesAListChangesThatList(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	list := filepath.Join(dir, "stopped.json")
	writeMode(t, list, "{\"version\": 1, \"revoked\": []}\n", 0o600)
	agent := revokeParty(t)
	doc := map[string]any{
		"version": 1, "target": "files", "trust": map[string]any{"issuers": []any{agent.DID()}},
		"checks": map[string]any{"revokedList": list},
		"rules":  []any{map[string]any{"did": agent.DID(), "allow": []any{map[string]any{"action": "read", "resource": "reports/**"}}}},
	}
	raw, _ := json.Marshal(doc)
	p, err := policy.Parse(raw, "<memory>", os.Getenv)
	if err != nil {
		t.Fatal(err)
	}
	g, err := p.Guard(signer.WithGuardLog(nil))
	if err != nil {
		t.Fatal(err)
	}
	done := mustRevoke(t)(g.Revoke(agent.DID()))
	if !done.Changed || done.Path == nil || *done.Path != list {
		t.Fatalf("%+v", done)
	}
	if raw, _ := os.ReadFile(list); !strings.Contains(string(raw), agent.DID()) {
		t.Fatalf("list: %s", raw)
	}
}

func TestWhatNamesNoAgentOrGrantChangesNothing(t *testing.T) {
	s := newRevokeServer(t, map[string]any{"revokedList": "vouch-revoked.json"})
	list := filepath.Join(s.dir, "vouch-revoked.json")
	before := "{\"version\": 1, \"revoked\": []}\n"
	writeMode(t, list, before, 0o600)
	g := s.guard()
	notes := filepath.Join(s.dir, "notes.json")
	writeMode(t, notes, `{"hello": 1}`, 0o600)
	for _, c := range []struct {
		what  any
		words string
	}{
		{"", "not a DID or a domain name"},
		{"   ", "not a DID or a domain name"},
		{"did:key:zNotAKey", "is not a whole did:key"},
		{"did:FOO:x", "cannot go on the revoked list"},
		{42, "give an agent's DID"},
		{map[string]any{"issuer": "did:key:a"}, "that grant holds no grant"},
		{signer.GrantFile(notes), "notes.json holds no grant"},
		{notes, "as a path"},
		{"example.com", "as a path"},
	} {
		_, err := g.Revoke(c.what)
		if err == nil || !strings.Contains(err.Error(), c.words) {
			t.Fatalf("%v: %v", c.what, err)
		}
		if after := readOrNil(list); show(after) != strconv.Quote(before) {
			t.Fatalf("%v changed the list", c.what)
		}
	}
	// Undo of something not on the list: no error, nothing changed.
	r := mustRevoke(t)(g.Unrevoke("did:web:nobody.example"))
	if r.Changed || !strings.HasPrefix(r.Message, "Not on the list") {
		t.Fatalf("%+v", r)
	}
}

func TestALinkThatLeadsNowhereIsRefused(t *testing.T) {
	s := newRevokeServer(t, map[string]any{"revokedList": "vouch-revoked.json"})
	list := filepath.Join(s.dir, "vouch-revoked.json")
	if err := os.Symlink(filepath.Join(s.dir, "gone.json"), list); err != nil {
		t.Fatal(err)
	}
	_, err := signer.Revoke("did:web:agent.example", s.policyFile)
	if err == nil || !strings.Contains(err.Error(), "leads nowhere") {
		t.Fatal(err)
	}
	if _, err := signer.Revoked(s.policyFile); err == nil || !strings.Contains(err.Error(), "leads nowhere") {
		t.Fatal(err)
	}
}

func TestTwoWritersAtOnceLoseNoEntry(t *testing.T) {
	s := newRevokeServer(t, map[string]any{"revokedList": "vouch-revoked.json"})
	list := filepath.Join(s.dir, "vouch-revoked.json")
	writeMode(t, list, "{\"version\": 1, \"revoked\": []}\n", 0o600)
	g := s.guard()
	var wg sync.WaitGroup
	failed := make(chan error, 24)
	for n := 0; n < 12; n++ {
		wg.Add(2)
		did := fmt.Sprintf("did:web:agent%d.example", n)
		go func() {
			defer wg.Done()
			if _, err := g.Revoke(did); err != nil {
				failed <- err
			}
		}()
		go func() {
			defer wg.Done()
			if _, err := signer.Revoke(did+"2", s.policyFile); err != nil {
				failed <- err
			}
		}()
	}
	wg.Wait()
	close(failed)
	for err := range failed {
		t.Fatal(err)
	}
	entries, err := g.Revoked()
	if err != nil || len(entries) != 24 {
		t.Fatalf("%d entries, %v", len(entries), err)
	}
}

func TestAPolicyWithNoListYetIsMadeToNameIt(t *testing.T) {
	s := newRevokeServer(t, nil)
	r := mustRevoke(t)(signer.Revoke("did:web:agent.example", s.policyFile))
	if !r.Changed || !strings.Contains(r.Message, "This made a new revoked list") {
		t.Fatalf("%+v", r)
	}
	p, err := policy.Load(s.policyFile)
	if err != nil {
		t.Fatal(err)
	}
	if p.RevokedListFile != "vouch-revoked.json" {
		t.Fatalf("checks.revokedList is %q", p.RevokedListFile)
	}
}

func TestAFolderThisUserMayNotChange(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may write anywhere")
	}
	s := newRevokeServer(t, map[string]any{"revokedList": "vouch-revoked.json"})
	list := filepath.Join(s.dir, "vouch-revoked.json")
	before := "{\"version\": 1, \"revoked\": []}\n"
	writeMode(t, list, before, 0o600)
	if err := os.Chmod(s.dir, 0o555); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(s.dir, 0o755)
	_, err := signer.Revoke("did:web:agent.example", s.policyFile)
	if want := "cannot change " + s.dir + ": Permission denied"; err == nil || err.Error() != want {
		t.Fatalf("got %v, want %s", err, want)
	}
	if after := readOrNil(list); show(after) != strconv.Quote(before) {
		t.Fatal("the list changed")
	}
}

// No sidecar route, and no file but this package's own, reaches the calls
// that change a server's revoked list: only the server's owner makes them.
func TestNoRouteReachesRevoke(t *testing.T) {
	root := ".."
	allowed := map[string]bool{
		filepath.Join("signer", "guard_revoke.go"):   true,
		filepath.Join("internal", "core", "core.go"): true,
	}
	files := 0
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		files++
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			name := ""
			switch node := n.(type) {
			case *ast.SelectorExpr: // core.RevokedListFile
				if x, ok := node.X.(*ast.Ident); ok && x.Name == "core" && node.Sel.Name == "RevokedListFile" {
					name = "core.RevokedListFile"
				}
			case *ast.FuncDecl: // the binding itself
				if node.Name.Name == "RevokedListFile" && node.Recv == nil {
					name = "func RevokedListFile"
				}
			case *ast.Ident:
				if node.Name == "revokedListFile" || node.Name == "revokedListCall" {
					name = node.Name
				}
			}
			if name != "" && !allowed[rel] {
				t.Errorf("%s mentions %s", rel, name)
			}
			return true
		})
		if allowed[rel] {
			return nil
		}
		raw, _ := os.ReadFile(path)
		for _, call := range []string{"signer.Revoke(", "signer.Unrevoke(", "signer.Revoked(", ".Unrevoke(", ".Revoked()"} {
			if strings.Contains(string(raw), call) {
				t.Errorf("%s calls %s", rel, call)
			}
		}
		if strings.HasPrefix(rel, filepath.Join("cmd", "vouch-sidecar")) && strings.Contains(string(raw), ".Revoke(") {
			t.Errorf("%s calls .Revoke(", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 50 {
		t.Fatalf("only %d files looked at", files)
	}
	// The sidecar's routes, as its OpenAPI document lists them.
	raw, err := os.ReadFile(filepath.Join(root, "openapi.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Paths map[string]any `json:"paths"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for route := range doc.Paths {
		if strings.Contains(strings.ToLower(route), "revok") {
			t.Errorf("the sidecar serves %s", route)
		}
	}
}
