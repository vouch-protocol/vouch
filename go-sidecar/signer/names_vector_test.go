package signer

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

// test-vectors/names/names.json: one name for one thing in every Vouch
// Protocol SDK. These tests hold the Go names to it.
//
//   - Every Go name the vector lists is declared here, and so is the earlier
//     spelling it names.
//   - For every Go name with an earlier spelling, the two give the same
//     answer for a good and for a bad input.
//   - A call that gives both spellings is refused with the vector's text.
//   - An empty list of trusted roots trusts nobody.
//   - The signatures a call makes are checked by name: Ed25519, ML-DSA-44
//     and SLH-DSA.

// namesEntry is one place a shared name lives in one language.
type namesEntry struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	Of      string `json:"of"`
	Old     string `json:"old"`
	Already bool   `json:"already"`
}

// namesVector is the part of names.json the Go tests read.
type namesVector struct {
	BothGiven map[string]string `json:"bothGiven"`
	Linked    []struct {
		Row    int          `json:"row"`
		Shared string       `json:"shared"`
		Go     []namesEntry `json:"go"`
	} `json:"linked"`
	Apart []struct {
		Row   int      `json:"row"`
		Names []string `json:"names"`
	} `json:"apart"`
	NotAdded struct {
		Go []struct {
			Name string `json:"name"`
		} `json:"go"`
	} `json:"notAdded"`
}

func loadNamesVector(t *testing.T) namesVector {
	t.Helper()
	var v namesVector
	if err := json.Unmarshal(readVector(t, "names", "names.json"), &v); err != nil {
		t.Fatalf("parse names.json: %v", err)
	}
	if len(v.Linked) == 0 || len(v.Apart) == 0 {
		t.Fatal("names.json has an empty section")
	}
	return v
}

// trustedRootTwice is the vector's refusal for a trusted root named under
// both spellings, in Go's spelling of the two names.
func trustedRootTwice(t *testing.T, v namesVector, newName, oldName string) string {
	t.Helper()
	text := v.BothGiven["trustedRoot"]
	if !strings.Contains(text, "trusted_root or trusted_roots") {
		t.Fatalf("names.json bothGiven.trustedRoot changed: %q", text)
	}
	return strings.NewReplacer("trusted_roots", oldName, "trusted_root", newName).Replace(text)
}

// givenTwice is the vector's refusal for any other pair of spellings.
func givenTwice(t *testing.T, v namesVector, newName, oldName string) string {
	t.Helper()
	text := v.BothGiven["other"]
	if !strings.Contains(text, "<new>") || !strings.Contains(text, "<old>") {
		t.Fatalf("names.json bothGiven.other changed: %q", text)
	}
	return strings.NewReplacer("<new>", newName, "<old>", oldName).Replace(text)
}

// goDecls is what this package declares, read from its source files.
type goDecls struct {
	funcs   map[string]bool
	methods map[string]map[string]bool // receiver type -> method names
	types   map[string]bool
	alias   map[string]string          // alias -> the type it names
	fields  map[string]map[string]bool // struct type -> field names
	values  map[string]bool            // constants and variables
}

func readGoDecls(t *testing.T) goDecls {
	t.Helper()
	d := goDecls{
		funcs: map[string]bool{}, methods: map[string]map[string]bool{}, types: map[string]bool{},
		alias: map[string]string{}, fields: map[string]map[string]bool{}, values: map[string]bool{},
	}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	files := 0
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		files++
		for _, decl := range file.Decls {
			switch decl := decl.(type) {
			case *ast.FuncDecl:
				if decl.Recv == nil {
					d.funcs[decl.Name.Name] = true
					continue
				}
				recv := decl.Recv.List[0].Type
				if star, ok := recv.(*ast.StarExpr); ok {
					recv = star.X
				}
				if ident, ok := recv.(*ast.Ident); ok {
					if d.methods[ident.Name] == nil {
						d.methods[ident.Name] = map[string]bool{}
					}
					d.methods[ident.Name][decl.Name.Name] = true
				}
			case *ast.GenDecl:
				for _, spec := range decl.Specs {
					switch spec := spec.(type) {
					case *ast.TypeSpec:
						d.types[spec.Name.Name] = true
						if ident, ok := spec.Type.(*ast.Ident); ok && spec.Assign.IsValid() {
							d.alias[spec.Name.Name] = ident.Name
						}
						if st, ok := spec.Type.(*ast.StructType); ok {
							names := map[string]bool{}
							for _, field := range st.Fields.List {
								for _, n := range field.Names {
									names[n.Name] = true
								}
							}
							d.fields[spec.Name.Name] = names
						}
					case *ast.ValueSpec:
						for _, n := range spec.Names {
							d.values[n.Name] = true
						}
					}
				}
			}
		}
	}
	if files == 0 {
		t.Fatal("no Go source file was read")
	}
	return d
}

// named follows a type alias to the type it names.
func (d goDecls) named(typeName string) string {
	for hops := 0; hops < 8; hops++ {
		target, isAlias := d.alias[typeName]
		if !isAlias {
			break
		}
		typeName = target
	}
	return typeName
}

// has reports whether name is declared as the kind of thing entry says.
func (d goDecls) has(entry namesEntry, name string) bool {
	switch entry.Kind {
	case "call":
		if entry.Of == "" {
			return d.funcs[name]
		}
		return d.methods[d.named(entry.Of)][name]
	case "option", "field":
		return d.fields[d.named(entry.Of)][name]
	case "type":
		return d.types[name]
	case "constant":
		return d.values[name]
	}
	return false
}

// anywhere reports whether name is declared at all: a function, a type, a
// constant, a variable, a method or a struct field.
func (d goDecls) anywhere(name string) bool {
	if d.funcs[name] || d.types[name] || d.values[name] {
		return true
	}
	for _, names := range d.methods {
		if names[name] {
			return true
		}
	}
	for _, names := range d.fields {
		if names[name] {
			return true
		}
	}
	return false
}

// Every Go name the vector lists is declared, exported, and of the kind the
// vector says. The earlier spelling is still declared beside it. A name the
// vector leaves out on purpose is not declared, and the look-alike names it
// keeps apart are all still there.
func TestNamesVectorGoNamesAreDeclared(t *testing.T) {
	v := loadNamesVector(t)
	d := readGoDecls(t)
	listed := 0
	for _, row := range v.Linked {
		for _, entry := range row.Go {
			listed++
			where := fmt.Sprintf("row %d (%s): %s %s", row.Row, row.Shared, entry.Kind, entry.Name)
			if entry.Of != "" {
				where += " of " + entry.Of
			}
			if !ast.IsExported(entry.Name) {
				t.Errorf("%s is not exported", where)
			}
			if !d.has(entry, entry.Name) {
				t.Errorf("%s is not declared", where)
			}
			if entry.Old == "" {
				if !entry.Already {
					t.Errorf("%s names no earlier spelling and is not marked already", where)
				}
				continue
			}
			if !d.has(entry, entry.Old) {
				t.Errorf("%s: the earlier spelling %s is gone", where, entry.Old)
			}
			if entry.Kind == "type" && d.alias[entry.Name] != entry.Old {
				t.Errorf("%s is not the type %s under a second name", where, entry.Old)
			}
		}
	}
	if listed < 10 {
		t.Fatalf("the vector lists %d Go names", listed)
	}
	for _, left := range v.NotAdded.Go {
		if d.anywhere(left.Name) {
			t.Errorf("%s is declared, and the vector leaves it out on purpose", left.Name)
		}
	}
	if len(v.NotAdded.Go) == 0 {
		t.Error("the vector lists no Go name that is left out on purpose")
	}
	kept := 0
	for _, row := range v.Apart {
		for _, name := range row.Names {
			// "go Name" is a name of this package; "go time.Time" is not.
			words := strings.Fields(name)
			if len(words) != 2 || words[0] != "go" || strings.Contains(words[1], ".") {
				continue
			}
			kept++
			if !d.anywhere(words[1]) {
				t.Errorf("apart row %d: %s is gone", row.Row, words[1])
			}
		}
	}
	if kept < 8 {
		t.Fatalf("the vector keeps %d Go names apart", kept)
	}
}

// goNameChecks holds one check for every Go name of the vector that has an
// earlier spelling: "<row> <name>".
var goNameChecks = map[string]func(*testing.T, namesVector){
	"1 WithTrustedRoot":                     checkWithTrustedRoot,
	"2 TrustedRoot":                         checkFleetTrustedRoot,
	"3 PinnedKeys":                          checkPinnedKeys,
	"4 BuildAgentIdentityCredential":        checkBuildAgentIdentityCredential,
	"4 BuildAgentIdentityCredentialOptions": checkBuildAgentIdentityCredentialOptions,
	"6 SignPostQuantum":                     checkSignPostQuantum,
	"17 BuildProofSetOptions":               checkBuildProofSetOptions,
}

// The earlier and the shared spelling give the same answer. The vector says
// which pairs there are; a pair with no check here fails, and so does a check
// for a pair the vector no longer lists.
func TestNamesVectorOldAndNewAgree(t *testing.T) {
	v := loadNamesVector(t)
	ran := map[string]bool{}
	for _, row := range v.Linked {
		for _, entry := range row.Go {
			if entry.Old == "" {
				continue
			}
			key := fmt.Sprintf("%d %s", row.Row, entry.Name)
			check, ok := goNameChecks[key]
			if !ok {
				t.Errorf("%s (earlier %s) has no check", key, entry.Old)
				continue
			}
			ran[key] = true
			t.Run(strings.ReplaceAll(key, " ", "_"), func(t *testing.T) { check(t, v) })
		}
	}
	var unlisted []string
	for key := range goNameChecks {
		if !ran[key] {
			unlisted = append(unlisted, key)
		}
	}
	sort.Strings(unlisted)
	if len(unlisted) > 0 {
		t.Errorf("checks for names the vector does not list: %v", unlisted)
	}
}

// ---------------------------------------------------------------------------
// Row 1: WithTrustedRoot and WithTrustedRoots
// ---------------------------------------------------------------------------

// verifyAnswer is everything VerifyWithOutcome said, in a form two calls can
// be compared by.
type verifyAnswer struct {
	Valid  bool
	Reason string
	Code   string
	Err    string
	Issuer string
}

func verifyAnswerOf(cred map[string]any, opts ...VerifyOption) verifyAnswer {
	outcome, err := VerifyWithOutcome(cred, opts...)
	answer := verifyAnswer{Valid: outcome.Valid, Reason: outcome.Reason, Code: outcome.Code}
	if err != nil {
		answer.Err = err.Error()
	}
	if outcome.Passport != nil {
		answer.Issuer = outcome.Passport.Issuer
	}
	return answer
}

// grantAndAction signs a grant from root to agent and an action under it.
func grantAndAction(t *testing.T, root, agent *Signer) (grant, action map[string]any) {
	t.Helper()
	grant, err := root.Sign(SignOptions{Intent: map[string]any{
		"action": "read", "target": "calendar", "resource": "https://api.example.com/calendar",
		"delegatee": agent.DID(),
	}})
	if err != nil {
		t.Fatalf("sign the grant: %v", err)
	}
	action, err = agent.Sign(SignOptions{
		Action: "read", Target: "calendar", Resource: "https://api.example.com/calendar/7",
		ParentCredential: grant,
	})
	if err != nil {
		t.Fatalf("sign the action: %v", err)
	}
	return grant, action
}

func checkWithTrustedRoot(t *testing.T, v namesVector) {
	root, agent, other := didKeySigner(t), didKeySigner(t), didKeySigner(t)
	_, action := grantAndAction(t, root, agent)
	plain, err := agent.Sign(SignOptions{Intent: validIntent()})
	if err != nil {
		t.Fatal(err)
	}
	tampered := deepCopy(t, action)
	tampered["credentialSubject"].(map[string]any)["intent"].(map[string]any)["resource"] = "https://api.example.com/calendar/8"

	// A did:web root, named by its bare domain, with its key handed over.
	webRoot, _ := webSigner(t, "did:web:root.example")
	_, webAction := grantAndAction(t, webRoot, agent)
	webKeys := WithChainKeys(map[string]ed25519.PublicKey{webRoot.DID(): webRoot.PublicKeyEd25519()})
	wrongWebKeys := WithChainKeys(map[string]ed25519.PublicKey{webRoot.DID(): other.PublicKeyEd25519()})

	off := WithoutReplayStore()
	cases := []struct {
		name  string
		cred  map[string]any
		dids  []string
		extra []VerifyOption
		valid bool
	}{
		{"the root is trusted", action, []string{root.DID()}, nil, true},
		{"the root is one of two", action, []string{other.DID(), root.DID()}, nil, true},
		{"a bare domain names its did:web", webAction, []string{"root.example"}, []VerifyOption{webKeys}, true},
		{"the full did:web", webAction, []string{webRoot.DID()}, []VerifyOption{webKeys}, true},
		{"the root itself, no chain", plain, []string{agent.DID()}, nil, true},
		{"another root", action, []string{other.DID()}, nil, false},
		{"an empty list trusts nobody", action, nil, nil, false},
		{"an empty list, no chain", plain, nil, nil, false},
		{"a changed credential", tampered, []string{root.DID()}, nil, false},
		{"the wrong key for the issuer", action, []string{root.DID()}, []VerifyOption{WithPublicKey(other.PublicKeyEd25519())}, false},
		{"the wrong key for the root", webAction, []string{"root.example"}, []VerifyOption{wrongWebKeys}, false},
		{"not a DID and not a domain", action, []string{"not a root!"}, nil, false},
		{"a DID of an unknown shape beside the root", action, []string{root.DID(), "did:web:"}, nil, false},
		{"no credential", nil, []string{root.DID()}, nil, false},
	}
	for _, c := range cases {
		opts := append([]VerifyOption{off}, c.extra...)
		shared := verifyAnswerOf(c.cred, append(opts, WithTrustedRoot(c.dids...))...)
		earlier := verifyAnswerOf(c.cred, append(opts, WithTrustedRoots(c.dids...))...)
		if shared != earlier {
			t.Errorf("%s: WithTrustedRoot said %+v, WithTrustedRoots said %+v", c.name, shared, earlier)
		}
		if shared.Valid != c.valid {
			t.Errorf("%s: valid=%v, want %v (%+v)", c.name, shared.Valid, c.valid, shared)
		}
		if shared.Err == errTrustedRootTwice.Error() {
			t.Errorf("%s: one spelling was refused as two", c.name)
		}
	}

	// The DIDs of several uses add up, under either spelling.
	for name, opts := range map[string][]VerifyOption{
		"WithTrustedRoot":  {off, WithTrustedRoot(other.DID()), WithTrustedRoot(root.DID())},
		"WithTrustedRoots": {off, WithTrustedRoots(other.DID()), WithTrustedRoots(root.DID())},
	} {
		if got := verifyAnswerOf(action, opts...); !got.Valid {
			t.Errorf("%s twice: %+v", name, got)
		}
	}
	// Either spelling goes with WithTrustedRootKeys.
	keys := WithTrustedRootKeys(map[string]ed25519.PublicKey{webRoot.DID(): webRoot.PublicKeyEd25519()})
	for name, opt := range map[string]VerifyOption{
		"WithTrustedRoot": WithTrustedRoot(other.DID()), "WithTrustedRoots": WithTrustedRoots(other.DID()),
	} {
		if got := verifyAnswerOf(webAction, off, opt, keys); !got.Valid {
			t.Errorf("%s with WithTrustedRootKeys: %+v", name, got)
		}
		if got := verifyAnswerOf(webAction, off, keys, opt); !got.Valid {
			t.Errorf("WithTrustedRootKeys with %s: %+v", name, got)
		}
	}

	// With no trusted root named at all, a credential with a chain is refused.
	if ok, _, err := VerifyWith(action, off); ok || !errors.Is(err, ErrChainRootsRequired) {
		t.Errorf("no trusted root: ok=%v err=%v", ok, err)
	}
	// Naming nobody is stricter than naming nothing: the issuer then needs a
	// chain. Both spellings agree on it (above), and on the reason.
	if got := verifyAnswerOf(plain, off, WithTrustedRoot()); got.Valid || got.Reason == "" {
		t.Errorf("an empty list, no chain: %+v", got)
	}
	if got := verifyAnswerOf(plain, off, WithoutPinnedDidKey()); !got.Valid {
		t.Errorf("the same credential with no roots named: %+v", got)
	}

	// Both spellings in one call are refused with the vector's text, before
	// the credential is read and whatever else the call says.
	want := trustedRootTwice(t, v, "WithTrustedRoot", "WithTrustedRoots")
	if errTrustedRootTwice.Error() != want {
		t.Fatalf("the refusal reads %q, the vector says %q", errTrustedRootTwice.Error(), want)
	}
	twice := map[string][]VerifyOption{
		"shared first":            {off, WithTrustedRoot(root.DID()), WithTrustedRoots(root.DID())},
		"earlier first":           {off, WithTrustedRoots(root.DID()), WithTrustedRoot(root.DID())},
		"both empty":              {off, WithTrustedRoot(), WithTrustedRoots()},
		"one empty":               {off, WithTrustedRoot(root.DID()), WithTrustedRoots()},
		"three uses":              {off, WithTrustedRoot(root.DID()), WithTrustedRoot(root.DID()), WithTrustedRoots(other.DID())},
		"with root keys":          {off, keys, WithTrustedRoots(root.DID()), WithTrustedRoot(root.DID())},
		"after a bad root":        {off, WithTrustedRoot("not a root!"), WithTrustedRoots(root.DID())},
		"after a bad depth":       {off, WithMaxDepth(-1), WithTrustedRoot(root.DID()), WithTrustedRoots(root.DID())},
		"before a bad depth":      {off, WithTrustedRoot(root.DID()), WithTrustedRoots(root.DID()), WithMaxDepth(-1)},
		"before a bad window":     {off, WithTrustedRoots(root.DID()), WithTrustedRoot(root.DID()), WithMaxReplayWindow(0)},
		"with a bad clock skew":   {off, WithClockSkew(999), WithTrustedRoot(root.DID()), WithTrustedRoots(root.DID())},
		"with a time that is not": {off, WithNow("yesterday"), WithTrustedRoot(root.DID()), WithTrustedRoots(root.DID())},
	}
	for name, opts := range twice {
		for label, cred := range map[string]map[string]any{"a good credential": action, "a changed credential": tampered, "no credential": nil} {
			got := verifyAnswerOf(cred, opts...)
			if got.Valid || got.Err != want || got.Reason != "" || got.Issuer != "" {
				t.Errorf("%s, %s: %+v", name, label, got)
			}
		}
		for label, call := range map[string]func() (bool, *CredentialPassport, error){
			"VerifyWith": func() (bool, *CredentialPassport, error) { return VerifyWith(action, opts...) },
			"VerifyWithReason": func() (bool, *CredentialPassport, error) {
				ok, passport, _, err := VerifyWithReason(action, opts...)
				return ok, passport, err
			},
		} {
			if ok, passport, err := call(); ok || passport != nil || !errors.Is(err, errTrustedRootTwice) {
				t.Errorf("%s, %s: ok=%v err=%v", name, label, ok, err)
			}
		}
	}
	// A refused call uses nothing up: the credential still verifies once
	// afterwards, and only once.
	store := NewMemoryReplayStore(0)
	if got := verifyAnswerOf(action, WithReplayStore(store), WithTrustedRoot(root.DID()), WithTrustedRoots(root.DID())); got.Err != want {
		t.Fatalf("both spellings with a replay store: %+v", got)
	}
	if store.Len() != 0 {
		t.Fatal("a refused call marked the credential as used")
	}
	if got := verifyAnswerOf(action, WithReplayStore(store), WithTrustedRoot(root.DID())); !got.Valid {
		t.Fatalf("first use: %+v", got)
	}
	again := verifyAnswerOf(action, WithReplayStore(store), WithTrustedRoot(root.DID()))
	earlierStore := NewMemoryReplayStore(0)
	verifyAnswerOf(action, WithReplayStore(earlierStore), WithTrustedRoots(root.DID()))
	earlierAgain := verifyAnswerOf(action, WithReplayStore(earlierStore), WithTrustedRoots(root.DID()))
	if again.Valid || again.Err != ErrCredentialAlreadyUsed.Error() || again != earlierAgain {
		t.Fatalf("second use: %+v, under the earlier spelling %+v", again, earlierAgain)
	}
}

// ---------------------------------------------------------------------------
// Row 2: VerifyDelegatedChainOptions.TrustedRoot and TrustedRoots
// ---------------------------------------------------------------------------

func checkFleetTrustedRoot(t *testing.T, v namesVector) {
	root, device, rootDID, deviceDID := rootAndDeviceSigners(t)
	grant, action := signedChain(t, root, device, deviceDID)
	other := didKeySigner(t)
	tampered := deepCopy(t, action)
	tampered["credentialSubject"].(map[string]any)["intent"].(map[string]any)["resource"] = "https://api.bank/invoices/evil"
	chain := []map[string]any{grant, action}

	good := map[string][]byte{rootDID: root.PublicKeyEd25519()}
	// summary is a result in a form two calls can be compared by.
	type summary struct {
		OK                           bool
		Reason, Code, Limit, RootDID string
		LeafIssuer                   string
	}
	run := func(credentials []map[string]any, opts VerifyDelegatedChainOptions) summary {
		opts.WithoutReplay = true
		r := VerifyDelegatedChain(credentials, opts)
		s := summary{OK: r.OK, Reason: r.Reason, Code: r.Code, Limit: r.Limit, RootDID: r.RootDID}
		if r.Leaf != nil {
			s.LeafIssuer = r.Leaf.Issuer
		}
		return s
	}
	cases := []struct {
		name        string
		credentials []map[string]any
		roots       map[string][]byte
		ok          bool
	}{
		{"the root and its key", chain, good, true},
		{"the root beside another", chain, map[string][]byte{rootDID: root.PublicKeyEd25519(), other.DID(): other.PublicKeyEd25519()}, true},
		{"an empty map trusts nobody", chain, map[string][]byte{}, false},
		{"another root", chain, map[string][]byte{other.DID(): other.PublicKeyEd25519()}, false},
		{"the root with the wrong key", chain, map[string][]byte{rootDID: other.PublicKeyEd25519()}, false},
		{"the root with a key of the wrong length", chain, map[string][]byte{rootDID: root.PublicKeyEd25519()[:31]}, false},
		{"the root with no key", chain, map[string][]byte{rootDID: nil}, false},
		{"a changed action", []map[string]any{grant, tampered}, good, false},
		{"the grant left out", []map[string]any{action}, good, false},
		{"the action shown as the root", []map[string]any{action, grant}, good, false},
		{"no credentials", nil, good, false},
		{"a credential that is nil", []map[string]any{grant, nil}, good, false},
	}
	for _, c := range cases {
		shared := run(c.credentials, VerifyDelegatedChainOptions{TrustedRoot: c.roots})
		earlier := run(c.credentials, VerifyDelegatedChainOptions{TrustedRoots: c.roots})
		if shared != earlier {
			t.Errorf("%s: TrustedRoot said %+v, TrustedRoots said %+v", c.name, shared, earlier)
		}
		if shared.OK != c.ok {
			t.Errorf("%s: ok=%v, want %v (%+v)", c.name, shared.OK, c.ok, shared)
		}
		if shared.Reason == reasonFleetRootTwice {
			t.Errorf("%s: one spelling was refused as two", c.name)
		}
	}
	// Nothing named at all trusts nobody too.
	if got := run(chain, VerifyDelegatedChainOptions{}); got.OK {
		t.Errorf("no trusted root: %+v", got)
	}
	if got := run(chain, VerifyDelegatedChainOptions{TrustedRoot: good}); got.RootDID != rootDID || got.LeafIssuer != deviceDID {
		t.Errorf("the accepted chain: %+v", got)
	}

	// Both spellings in one call are refused with the vector's text, before
	// a credential is read.
	want := trustedRootTwice(t, v, "TrustedRoot", "TrustedRoots")
	if reasonFleetRootTwice != want {
		t.Fatalf("the refusal reads %q, the vector says %q", reasonFleetRootTwice, want)
	}
	empty := map[string][]byte{}
	for name, opts := range map[string]VerifyDelegatedChainOptions{
		"the same map twice": {TrustedRoot: good, TrustedRoots: good},
		"two maps":           {TrustedRoot: good, TrustedRoots: map[string][]byte{other.DID(): other.PublicKeyEd25519()}},
		"both empty":         {TrustedRoot: empty, TrustedRoots: empty},
		"the shared empty":   {TrustedRoot: empty, TrustedRoots: good},
		"the earlier empty":  {TrustedRoot: good, TrustedRoots: empty},
		"a bad clock skew":   {TrustedRoot: good, TrustedRoots: good, ClockSkewSeconds: 999},
	} {
		for label, credentials := range map[string][]map[string]any{
			"a good chain": chain, "a changed chain": {grant, tampered}, "no chain": nil, "a nil credential": {nil},
		} {
			got := run(credentials, opts)
			if got.OK || got.Reason != want || got.RootDID != "" || got.LeafIssuer != "" {
				t.Errorf("%s, %s: %+v", name, label, got)
			}
		}
	}
	// A refused call uses nothing up, and replay is the same under both
	// spellings: the leaf passes once.
	store := NewMemoryReplayStore(0)
	if r := VerifyDelegatedChain(chain, VerifyDelegatedChainOptions{TrustedRoot: good, TrustedRoots: good, ReplayStore: store}); r.OK || store.Len() != 0 {
		t.Fatalf("both spellings with a replay store: ok=%v, %d remembered", r.OK, store.Len())
	}
	earlierStore := NewMemoryReplayStore(0)
	first := VerifyDelegatedChain(chain, VerifyDelegatedChainOptions{TrustedRoot: good, ReplayStore: store})
	second := VerifyDelegatedChain(chain, VerifyDelegatedChainOptions{TrustedRoot: good, ReplayStore: store})
	earlierFirst := VerifyDelegatedChain(chain, VerifyDelegatedChainOptions{TrustedRoots: good, ReplayStore: earlierStore})
	earlierSecond := VerifyDelegatedChain(chain, VerifyDelegatedChainOptions{TrustedRoots: good, ReplayStore: earlierStore})
	if !first.OK || !earlierFirst.OK {
		t.Fatalf("first use: %q, %q", first.Reason, earlierFirst.Reason)
	}
	if second.OK || second.Reason != ErrCredentialAlreadyUsed.Error() || second.Reason != earlierSecond.Reason || second.Code != earlierSecond.Code {
		t.Fatalf("second use: ok=%v %q (%s), under the earlier spelling %q (%s)", second.OK, second.Reason, second.Code, earlierSecond.Reason, earlierSecond.Code)
	}
}

// ---------------------------------------------------------------------------
// Row 3: VerifyIdentityChainOptions.PinnedKeys and TrustedRoots
// ---------------------------------------------------------------------------

func checkPinnedKeys(t *testing.T, v namesVector) {
	root, agent, other := didKeySigner(t), didKeySigner(t), didKeySigner(t)
	// The issuer is a did:web, so its key has to be one the verifier holds.
	issuer, _ := webSigner(t, "did:web:issuer.example")
	rec, err := BuildRecognizedIssuer(root, RecognizedIssuerOptions{IssuerDID: issuer.DID()})
	if err != nil {
		t.Fatal(err)
	}
	ident, err := BuildAgentIdentityCredential(issuer, BuildAgentIdentityCredentialOptions{
		SubjectDID: agent.DID(), Attributes: map[string]any{"owner": "Acme"},
	})
	if err != nil {
		t.Fatal(err)
	}
	tampered := deepCopy(t, ident)
	tampered["credentialSubject"].(map[string]any)["identity"].(map[string]any)["owner"] = "Someone Else"
	action, err := agent.Sign(SignOptions{Action: "buy", Target: "store", Resource: "https://store.example/item/1"})
	if err != nil {
		t.Fatal(err)
	}
	// An action the agent signed under a grant from the issuer: its own
	// chain would have to start at the issuer.
	_, chained := grantAndAction(t, issuer, agent)

	good := map[string]ed25519.PublicKey{issuer.DID(): issuer.PublicKeyEd25519()}
	base := func(identity, actionCred map[string]any, trustedRoot string) VerifyIdentityChainOptions {
		return VerifyIdentityChainOptions{
			RequiredAction: ActionIssueAgentIdentity, IdentityCredential: identity,
			RecognizedIssuerCredential: rec, TrustedRoot: trustedRoot,
			ActionCredential: actionCred, WithoutReplay: true,
		}
	}
	// plainResult drops the passport's pointer so two results compare.
	plainResult := func(r IdentityChainResult) string {
		actionIssuer := ""
		if r.Action != nil {
			actionIssuer = r.Action.Issuer
		}
		attributes, _ := json.Marshal(r.Attributes)
		return fmt.Sprintf("ok=%v reason=%q agent=%s issuer=%s root=%s attributes=%s action=%s",
			r.Ok, r.Reason, r.AgentDID, r.IssuerDID, r.RootDID, attributes, actionIssuer)
	}
	cases := []struct {
		name        string
		identity    map[string]any
		action      map[string]any
		trustedRoot string
		keys        map[string]ed25519.PublicKey
		ok          bool
	}{
		{"the issuer's key is held", ident, nil, root.DID(), good, true},
		{"with the agent's action", ident, action, root.DID(), good, true},
		{"a key for someone else too", ident, nil, root.DID(), map[string]ed25519.PublicKey{issuer.DID(): issuer.PublicKeyEd25519(), other.DID(): other.PublicKeyEd25519()}, true},
		{"an empty map holds no key", ident, nil, root.DID(), map[string]ed25519.PublicKey{}, false},
		{"a key for someone else only", ident, nil, root.DID(), map[string]ed25519.PublicKey{other.DID(): other.PublicKeyEd25519()}, false},
		{"the wrong key for the issuer", ident, nil, root.DID(), map[string]ed25519.PublicKey{issuer.DID(): other.PublicKeyEd25519()}, false},
		{"a key of the wrong length", ident, nil, root.DID(), map[string]ed25519.PublicKey{issuer.DID(): issuer.PublicKeyEd25519()[:31]}, false},
		{"a changed identity", tampered, nil, root.DID(), good, false},
		{"another root", ident, nil, other.DID(), good, false},
		{"the issuer named as the root", ident, nil, issuer.DID(), good, false},
		{"no root", ident, nil, "", good, false},
		{"an action from someone else", ident, mustSign(t, other, SignOptions{Action: "buy", Target: "store", Resource: "https://store.example/item/1"}), root.DID(), good, false},
		{"an action whose own chain starts at the issuer", ident, chained, root.DID(), good, false},
	}
	for _, c := range cases {
		sharedOpts := base(c.identity, c.action, c.trustedRoot)
		sharedOpts.PinnedKeys = c.keys
		earlierOpts := base(c.identity, c.action, c.trustedRoot)
		earlierOpts.TrustedRoots = c.keys
		shared, earlier := VerifyIdentityChain(sharedOpts), VerifyIdentityChain(earlierOpts)
		if plainResult(shared) != plainResult(earlier) {
			t.Errorf("%s: PinnedKeys said %s, TrustedRoots said %s", c.name, plainResult(shared), plainResult(earlier))
		}
		if shared.Ok != c.ok {
			t.Errorf("%s: ok=%v, want %v (%s)", c.name, shared.Ok, c.ok, plainResult(shared))
		}
		if shared.Reason == reasonPinnedKeysTwice {
			t.Errorf("%s: one spelling was refused as two", c.name)
		}
	}
	// With no key held the did:web issuer cannot be checked.
	if r := VerifyIdentityChain(base(ident, nil, root.DID())); r.Ok {
		t.Error("the chain passed with no key for its did:web issuer")
	}
	// A held key says which key checks a DID. It does not make the DID the
	// root, and the root is still required.
	rootOnly := base(ident, nil, "")
	rootOnly.PinnedKeys = map[string]ed25519.PublicKey{root.DID(): root.PublicKeyEd25519(), issuer.DID(): issuer.PublicKeyEd25519()}
	if r := VerifyIdentityChain(rootOnly); r.Ok || r.Reason != "no_trusted_root" {
		t.Errorf("held keys and no root: %s", plainResult(r))
	}

	// The key map under both spellings is refused with the vector's text,
	// before a credential is read. TrustedRoot is a different thing, so it
	// goes with either spelling (every accepted case above gives both).
	want := givenTwice(t, v, "PinnedKeys", "TrustedRoots")
	if reasonPinnedKeysTwice != want {
		t.Fatalf("the refusal reads %q, the vector says %q", reasonPinnedKeysTwice, want)
	}
	empty := map[string]ed25519.PublicKey{}
	for name, keys := range map[string][2]map[string]ed25519.PublicKey{
		"the same map twice": {good, good},
		"two maps":           {good, {other.DID(): other.PublicKeyEd25519()}},
		"both empty":         {empty, empty},
		"the shared empty":   {empty, good},
		"the earlier empty":  {good, empty},
	} {
		for label, opts := range map[string]VerifyIdentityChainOptions{
			"a good chain":        base(ident, action, root.DID()),
			"a changed identity":  base(tampered, nil, root.DID()),
			"no root":             base(ident, nil, ""),
			"no credentials":      {RequiredAction: ActionIssueAgentIdentity, TrustedRoot: root.DID()},
			"a bad clock skew":    {RequiredAction: ActionIssueAgentIdentity, IdentityCredential: ident, RecognizedIssuerCredential: rec, TrustedRoot: root.DID(), ClockSkewSeconds: ClockSkew(999)},
			"nothing else at all": {},
		} {
			opts.PinnedKeys, opts.TrustedRoots = keys[0], keys[1]
			r := VerifyIdentityChain(opts)
			if r.Ok || r.Reason != want || r.AgentDID != "" || r.Action != nil {
				t.Errorf("%s, %s: %s", name, label, plainResult(r))
			}
		}
	}
	// A refused call uses nothing up, and replay is the same under both
	// spellings: the action passes once.
	store, earlierStore := NewMemoryReplayStore(0), NewMemoryReplayStore(0)
	refused := base(ident, action, root.DID())
	refused.WithoutReplay, refused.ReplayStore = false, store
	refused.PinnedKeys, refused.TrustedRoots = good, good
	if r := VerifyIdentityChain(refused); r.Ok || store.Len() != 0 {
		t.Fatalf("both spellings with a replay store: ok=%v, %d remembered", r.Ok, store.Len())
	}
	sharedOpts := base(ident, action, root.DID())
	sharedOpts.WithoutReplay, sharedOpts.ReplayStore, sharedOpts.PinnedKeys = false, store, good
	earlierOpts := base(ident, action, root.DID())
	earlierOpts.WithoutReplay, earlierOpts.ReplayStore, earlierOpts.TrustedRoots = false, earlierStore, good
	if first, earlierFirst := VerifyIdentityChain(sharedOpts), VerifyIdentityChain(earlierOpts); !first.Ok || !earlierFirst.Ok {
		t.Fatalf("first use: %q, %q", first.Reason, earlierFirst.Reason)
	}
	second, earlierSecond := VerifyIdentityChain(sharedOpts), VerifyIdentityChain(earlierOpts)
	if second.Ok || second.Reason != ErrCredentialAlreadyUsed.Error() || plainResult(second) != plainResult(earlierSecond) {
		t.Fatalf("second use: %s, under the earlier spelling %s", plainResult(second), plainResult(earlierSecond))
	}
}

// ---------------------------------------------------------------------------
// Row 4: BuildAgentIdentityCredential and BuildAgentIdentity
// ---------------------------------------------------------------------------

// suitesIn lists the cryptosuites of a credential's proofs, in order: one
// name for a single proof, one for each member of a proof set.
func suitesIn(t *testing.T, cred map[string]any) []string {
	t.Helper()
	var proofs []any
	switch proof := cred["proof"].(type) {
	case map[string]any:
		proofs = []any{proof}
	case []any:
		proofs = proof
	default:
		t.Fatalf("the proof is a %T", cred["proof"])
	}
	out := make([]string, len(proofs))
	for i, p := range proofs {
		out[i], _ = p.(map[string]any)["cryptosuite"].(string)
	}
	return out
}

// Signature names, as the vector's signatures section spells them.
var (
	onlyEd25519    = []string{CryptosuiteEddsaJcs2022}
	ed25519AndML   = []string{CryptosuiteEddsaJcs2022, CryptosuiteMLDSA44Jcs2024}
	ed25519AndSLH  = []string{CryptosuiteEddsaJcs2022, CryptosuiteSLHDSA128Jcs2024}
	allThreeSuites = []string{CryptosuiteEddsaJcs2022, CryptosuiteMLDSA44Jcs2024, CryptosuiteSLHDSA128Jcs2024}
)

// slhSigner is a signer that holds all three keys: Ed25519, ML-DSA-44 and
// SLH-DSA.
func slhSigner(t *testing.T, did string, seedByte byte) *Signer {
	t.Helper()
	_, secret, err := GenerateSLHDSA128KeyPair()
	if err != nil {
		t.Fatal(err)
	}
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = seedByte
	}
	if did == "" {
		did, err = DIDKeyFromEd25519(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
		if err != nil {
			t.Fatal(err)
		}
	}
	s, err := New(Config{MLDSA44PrivateKey: testMLDSA44(), DID: did, Ed25519Seed: seed, SLHDSA128SecretKey: secret, DefaultExpirySeconds: 300})
	if err != nil {
		t.Fatal(err)
	}
	if !s.HasSLHDSA128Key() || s.PublicKeyMLDSA44() == nil {
		t.Fatal("the signer does not hold all three keys")
	}
	return s
}

func checkBuildAgentIdentityCredential(t *testing.T, _ namesVector) {
	vec := loadRootOfTrustVector(t)
	root, issuer, agent := fixedSigner(t, 0x01), fixedSigner(t, 0x02), fixedSigner(t, 0x03)
	fixed := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	opts := AgentIdentityOptions{
		SubjectDID:   agent.DID(),
		Attributes:   map[string]any{"owner": "Acme", "model": "gpt-x", "capabilityClass": "shopping"},
		ValidSeconds: 100 * 365 * 24 * 3600,
		ValidFrom:    fixed,
		Created:      fixed,
		CredentialID: "urn:uuid:33333333-3333-3333-3333-333333333333",
	}
	shared, err := BuildAgentIdentityCredential(issuer, opts)
	if err != nil {
		t.Fatal(err)
	}
	earlier, err := BuildAgentIdentity(issuer, opts)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(shared, earlier) {
		t.Fatalf("the two names built different credentials:\n%v\n%v", shared, earlier)
	}
	// The same bytes every SDK signs for these inputs.
	if got, want := proofValue(t, shared), proofValue(t, vec.AgentIdentity); got != want {
		t.Fatalf("proofValue %s, the shared vector has %s", got, want)
	}
	if types, _ := shared["type"].([]any); len(types) != 2 || types[1] != AgentIdentityType {
		t.Fatalf("type %v", shared["type"])
	}
	// One signature, the Ed25519 one.
	if got := suitesIn(t, shared); !reflect.DeepEqual(got, onlyEd25519) {
		t.Fatalf("signatures %v", got)
	}
	if _, single := shared["proof"].(map[string]any); !single {
		t.Fatal("the proof is a set")
	}

	chain := func(identity map[string]any, trustedRoot string) IdentityChainResult {
		return VerifyIdentityChain(VerifyIdentityChainOptions{
			RequiredAction: ActionIssueAgentIdentity, IdentityCredential: identity,
			RecognizedIssuerCredential: vec.RecognizedIssuer, RootCredential: vec.RootOfTrust, TrustedRoot: trustedRoot,
		})
	}
	if r := chain(shared, root.DID()); !r.Ok || r.AgentDID != agent.DID() || r.IssuerDID != issuer.DID() {
		t.Fatalf("the chain: ok=%v reason=%q", r.Ok, r.Reason)
	}
	// A changed attribute, another root, and an issuer nobody recognized.
	changed := deepCopy(t, shared)
	changed["credentialSubject"].(map[string]any)["identity"].(map[string]any)["owner"] = "Someone Else"
	if r := chain(changed, root.DID()); r.Ok || r.Reason != "identity_proof_invalid" {
		t.Fatalf("a changed attribute: ok=%v reason=%q", r.Ok, r.Reason)
	}
	if r := chain(shared, agent.DID()); r.Ok {
		t.Fatal("another root was accepted")
	}
	stranger := fixedSigner(t, 0x09)
	fromStranger, err := BuildAgentIdentityCredential(stranger, opts)
	if err != nil {
		t.Fatal(err)
	}
	fromStrangerEarlier, err := BuildAgentIdentity(stranger, opts)
	if err != nil {
		t.Fatal(err)
	}
	if r, e := chain(fromStranger, root.DID()), chain(fromStrangerEarlier, root.DID()); r.Ok || r.Reason != e.Reason {
		t.Fatalf("an issuer nobody recognized: ok=%v reason=%q, under the earlier name %q", r.Ok, r.Reason, e.Reason)
	}

	// With no lifetime named it lasts one year.
	defaulted, err := BuildAgentIdentityCredential(issuer, AgentIdentityOptions{
		SubjectDID: agent.DID(), Attributes: map[string]any{"owner": "Acme"}, ValidFrom: fixed, Created: fixed,
	})
	if err != nil {
		t.Fatal(err)
	}
	if defaulted["validFrom"] != "2026-01-01T00:00:00Z" || defaulted["validUntil"] != "2027-01-01T00:00:00Z" {
		t.Fatalf("the default lifetime: %v to %v", defaulted["validFrom"], defaulted["validUntil"])
	}

	// A signer that holds ML-DSA-44 and SLH-DSA keys still makes the one
	// Ed25519 signature, under both names.
	rich := slhSigner(t, "", 0x21)
	for name, build := range map[string]func(*Signer, AgentIdentityOptions) (map[string]any, error){
		"BuildAgentIdentityCredential": BuildAgentIdentityCredential, "BuildAgentIdentity": BuildAgentIdentity,
	} {
		cred, err := build(rich, opts)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := suitesIn(t, cred); !reflect.DeepEqual(got, onlyEd25519) {
			t.Fatalf("%s with all three keys made %v", name, got)
		}
	}

	// A bad request is refused the same way under both names.
	bad := map[string]AgentIdentityOptions{
		"no subject":             {Attributes: map[string]any{"owner": "Acme"}},
		"no attributes":          {SubjectDID: agent.DID()},
		"empty attributes":       {SubjectDID: agent.DID(), Attributes: map[string]any{}},
		"the issuer as subject":  {SubjectDID: issuer.DID(), Attributes: map[string]any{"owner": "Acme"}},
		"a negative lifetime":    {SubjectDID: agent.DID(), Attributes: map[string]any{"owner": "Acme"}, ValidSeconds: -1},
		"text that is not UTF-8": {SubjectDID: agent.DID(), Attributes: map[string]any{"owner": "\xff"}},
	}
	for name, badOpts := range bad {
		_, sharedErr := BuildAgentIdentityCredential(issuer, badOpts)
		_, earlierErr := BuildAgentIdentity(issuer, badOpts)
		if sharedErr == nil || earlierErr == nil {
			t.Errorf("%s was accepted: %v, %v", name, sharedErr, earlierErr)
			continue
		}
		if sharedErr.Error() != earlierErr.Error() {
			t.Errorf("%s: %q under the shared name, %q under the earlier one", name, sharedErr, earlierErr)
		}
	}
}

func checkBuildAgentIdentityCredentialOptions(t *testing.T, _ namesVector) {
	if reflect.TypeOf(BuildAgentIdentityCredentialOptions{}) != reflect.TypeOf(AgentIdentityOptions{}) {
		t.Fatal("the two names are two types")
	}
	// A value written under either name goes to either call.
	var shared BuildAgentIdentityCredentialOptions = AgentIdentityOptions{SubjectDID: "did:web:agent.example"}
	var earlier AgentIdentityOptions = BuildAgentIdentityCredentialOptions{SubjectDID: "did:web:agent.example"}
	if !reflect.DeepEqual(shared, earlier) {
		t.Fatal("the same options differ by name")
	}
	issuer := didKeySigner(t)
	shared.Attributes = map[string]any{"owner": "Acme"}
	if _, err := BuildAgentIdentity(issuer, shared); err != nil {
		t.Fatalf("the shared options in the earlier call: %v", err)
	}
	var build func(*Signer, AgentIdentityOptions) (map[string]any, error) = BuildAgentIdentityCredential
	if _, err := build(issuer, AgentIdentityOptions{}); err == nil {
		t.Fatal("empty options were accepted")
	}
}

// ---------------------------------------------------------------------------
// Row 6: SignPostQuantum and SignHybrid
// ---------------------------------------------------------------------------

func checkSignPostQuantum(t *testing.T, _ namesVector) {
	plain, _ := webSigner(t, "did:web:plain.example")        // Ed25519 and ML-DSA-44
	rich := slhSigner(t, "did:web:three-keys.example", 0x31) // and SLH-DSA
	other := didKeySigner(t)
	names := map[string]func(*Signer, SignOptions) (map[string]any, error){
		"SignPostQuantum": (*Signer).SignPostQuantum,
		"SignHybrid":      (*Signer).SignHybrid,
	}
	verify := func(s *Signer, cred map[string]any, opts ...VerifyOption) verifyAnswer {
		return verifyAnswerOf(cred, append(opts, WithPublicKey(s.PublicKeyEd25519()), WithoutReplayStore())...)
	}
	keysOf := func(s *Signer, suites []string) []VerifyOption {
		var opts []VerifyOption
		for _, suite := range suites {
			switch suite {
			case CryptosuiteMLDSA44Jcs2024:
				opts = append(opts, WithMLDSA44PublicKey(s.PublicKeyMLDSA44()))
			case CryptosuiteSLHDSA128Jcs2024:
				opts = append(opts, WithSLHDSA128PublicKey(s.PublicKeySLHDSA128()))
			}
		}
		return opts
	}

	// Which signatures each call makes, by name.
	made := []struct {
		name   string
		signer *Signer
		suites []string
		want   []string
	}{
		{"no SLH-DSA key", plain, nil, ed25519AndML},
		{"no SLH-DSA key, ML-DSA-44 named", plain, []string{CryptosuiteMLDSA44Jcs2024}, ed25519AndML},
		{"an SLH-DSA key", rich, nil, allThreeSuites},
		{"an SLH-DSA key, SLH-DSA named", rich, []string{CryptosuiteSLHDSA128Jcs2024}, ed25519AndSLH},
		{"an SLH-DSA key, ML-DSA-44 named", rich, []string{CryptosuiteMLDSA44Jcs2024}, ed25519AndML},
		{"an SLH-DSA key, both named", rich, []string{CryptosuiteSLHDSA128Jcs2024, CryptosuiteMLDSA44Jcs2024}, allThreeSuites},
	}
	var three map[string]any
	for _, c := range made {
		answers := map[string]verifyAnswer{}
		for name, sign := range names {
			cred, err := sign(c.signer, SignOptions{Intent: validIntent(), PostQuantumSuites: c.suites})
			if err != nil {
				t.Fatalf("%s, %s: %v", c.name, name, err)
			}
			if got := suitesIn(t, cred); !reflect.DeepEqual(got, c.want) {
				t.Errorf("%s, %s made %v, want %v", c.name, name, got, c.want)
			}
			answers[name] = verify(c.signer, cred, keysOf(c.signer, c.want)...)
			if name == "SignPostQuantum" && len(c.want) == 3 && c.suites == nil {
				three = cred
			}
		}
		if answers["SignPostQuantum"] != answers["SignHybrid"] || !answers["SignPostQuantum"].Valid {
			t.Errorf("%s: %+v under the shared name, %+v under the earlier one", c.name, answers["SignPostQuantum"], answers["SignHybrid"])
		}
	}
	// Sign, beside them, makes the one Ed25519 signature whatever keys are held.
	single, err := rich.Sign(SignOptions{Intent: validIntent()})
	if err != nil {
		t.Fatal(err)
	}
	if got := suitesIn(t, single); !reflect.DeepEqual(got, onlyEd25519) {
		t.Fatalf("Sign with all three keys made %v", got)
	}

	// A bad request is refused the same way under both names.
	backend, err := NewBackend(other.DID(), other.PublicKeyEd25519(), func([]byte) []byte { return nil }, 300)
	if err != nil {
		t.Fatal(err)
	}
	bad := []struct {
		name   string
		signer *Signer
		opts   SignOptions
	}{
		{"an empty list of suites", rich, SignOptions{Intent: validIntent(), PostQuantumSuites: []string{}}},
		{"a suite named twice", rich, SignOptions{Intent: validIntent(), PostQuantumSuites: []string{CryptosuiteMLDSA44Jcs2024, CryptosuiteMLDSA44Jcs2024}}},
		{"the Ed25519 suite named", rich, SignOptions{Intent: validIntent(), PostQuantumSuites: []string{CryptosuiteEddsaJcs2022}}},
		{"an unknown suite", rich, SignOptions{Intent: validIntent(), PostQuantumSuites: []string{"x"}}},
		{"SLH-DSA named with no such key", plain, SignOptions{Intent: validIntent(), PostQuantumSuites: []string{CryptosuiteSLHDSA128Jcs2024}}},
		{"no intent", rich, SignOptions{}},
		{"an intent with no resource", plain, SignOptions{Action: "read", Target: "calendar"}},
		{"a negative lifetime", plain, SignOptions{Intent: validIntent(), ValidSeconds: -5}},
		{"a parent and a parent chain", plain, SignOptions{Intent: validIntent(), ParentCredential: map[string]any{}, ParentChain: []map[string]any{}}},
		{"a signer with no key in this process", backend, SignOptions{Intent: validIntent()}},
	}
	for _, c := range bad {
		_, sharedErr := c.signer.SignPostQuantum(c.opts)
		_, earlierErr := c.signer.SignHybrid(c.opts)
		if sharedErr == nil || earlierErr == nil {
			t.Errorf("%s was accepted: %v, %v", c.name, sharedErr, earlierErr)
			continue
		}
		if sharedErr.Error() != earlierErr.Error() {
			t.Errorf("%s: %q under the shared name, %q under the earlier one", c.name, sharedErr, earlierErr)
		}
	}

	// What a verifier needs from a credential SignPostQuantum made with all
	// three signatures.
	if three == nil {
		t.Fatal("no credential with three signatures was made")
	}
	bothKeys := keysOf(rich, allThreeSuites)
	if got := verify(rich, three, bothKeys...); !got.Valid {
		t.Fatalf("all three signatures: %+v", got)
	}
	// Changed after signing.
	changed := deepCopy(t, three)
	changed["credentialSubject"].(map[string]any)["intent"].(map[string]any)["action"] = "write"
	if got := verify(rich, changed, bothKeys...); got.Valid || got.Reason != "the signature does not verify" {
		t.Fatalf("a changed credential: %+v", got)
	}
	// The wrong key for each signature in turn.
	otherThree := slhSigner(t, "", 0x32)
	wrongKeys := map[string][]VerifyOption{
		"Ed25519":   {WithPublicKey(other.PublicKeyEd25519()), WithMLDSA44PublicKey(rich.PublicKeyMLDSA44()), WithSLHDSA128PublicKey(rich.PublicKeySLHDSA128())},
		"ML-DSA-44": {WithPublicKey(rich.PublicKeyEd25519()), WithMLDSA44PublicKey(otherThree.PublicKeyMLDSA44()), WithSLHDSA128PublicKey(rich.PublicKeySLHDSA128())},
		"SLH-DSA":   {WithPublicKey(rich.PublicKeyEd25519()), WithMLDSA44PublicKey(rich.PublicKeyMLDSA44()), WithSLHDSA128PublicKey(otherThree.PublicKeySLHDSA128())},
	}
	for name, opts := range wrongKeys {
		if got := verifyAnswerOf(three, append(opts, WithoutReplayStore())...); got.Valid {
			t.Errorf("the wrong %s key was accepted: %+v", name, got)
		}
	}
	// A signature taken off while its key is handed over.
	for name, keep := range map[string][]int{"SLH-DSA": {0, 1}, "ML-DSA-44": {0, 2}, "both post-quantum": {0}} {
		stripped := deepCopy(t, three)
		proofs := stripped["proof"].([]any)
		var left []any
		for _, i := range keep {
			left = append(left, proofs[i])
		}
		stripped["proof"] = left
		if len(left) == 1 {
			stripped["proof"] = left[0]
		}
		if got := verify(rich, stripped, bothKeys...); got.Valid {
			t.Errorf("%s taken off was accepted: %+v", name, got)
		}
	}
	// A key that is not handed over leaves its signature unchecked, so the
	// credential is refused.
	if got := verify(rich, three, WithMLDSA44PublicKey(rich.PublicKeyMLDSA44())); got.Valid {
		t.Errorf("no SLH-DSA key was needed: %+v", got)
	}
	if got := verify(rich, three); got.Valid || got.Err != ErrMissingMLDSA44Key.Error() {
		t.Errorf("no post-quantum key was needed: %+v", got)
	}
	// Verify and VerifyCredential take no SLH-DSA key, so a credential that
	// carries that signature does not pass them.
	if ok, _, _ := Verify(three, rich.PublicKeyEd25519(), 30, rich.PublicKeyMLDSA44()); ok {
		t.Error("Verify passed a credential with an SLH-DSA signature it has no key for")
	}
	if ok, _, _ := VerifyCredential(three, rich.PublicKeyEd25519(), formatISO8601(time.Now()), 30, rich.PublicKeyMLDSA44()); ok {
		t.Error("VerifyCredential passed a credential with an SLH-DSA signature it has no key for")
	}
	// A key handed over makes its signature required: the credential with
	// the one Ed25519 signature is then refused.
	if got := verify(rich, single); !got.Valid {
		t.Fatalf("the Ed25519 signature alone: %+v", got)
	}
	for name, opt := range map[string]VerifyOption{
		"ML-DSA-44": WithMLDSA44PublicKey(rich.PublicKeyMLDSA44()),
		"SLH-DSA":   WithSLHDSA128PublicKey(rich.PublicKeySLHDSA128()),
	} {
		if got := verify(rich, single, opt); got.Valid {
			t.Errorf("the %s key was handed over and its signature was not needed: %+v", name, got)
		}
	}
	// Shown twice.
	store := NewMemoryReplayStore(0)
	replayOpts := append([]VerifyOption{WithPublicKey(rich.PublicKeyEd25519()), WithReplayStore(store)}, bothKeys...)
	if got := verifyAnswerOf(three, replayOpts...); !got.Valid {
		t.Fatalf("first use: %+v", got)
	}
	if got := verifyAnswerOf(three, replayOpts...); got.Valid || got.Err != ErrCredentialAlreadyUsed.Error() {
		t.Fatalf("second use: %+v", got)
	}
}

// ---------------------------------------------------------------------------
// Row 17: BuildProofSetOptions and BuildDualProofOptions
// ---------------------------------------------------------------------------

func checkBuildProofSetOptions(t *testing.T, _ namesVector) {
	if reflect.TypeOf(BuildProofSetOptions{}) != reflect.TypeOf(BuildDualProofOptions{}) {
		t.Fatal("the two names are two types")
	}
	// The calls take either name: these lines compile only when they are one type.
	var _ func(map[string]any, BuildDualProofOptions) ([]any, error) = BuildProofSet
	var _ func(map[string]any, BuildProofSetOptions) ([]any, error) = BuildDualProof
	var _ func(map[string]any, BuildDualProofOptions) (map[string]any, error) = SignProofSet
	var _ func(map[string]any, BuildProofSetOptions) (map[string]any, error) = SignDual

	s := slhSigner(t, "did:web:proof-set.example", 0x41)
	other := slhSigner(t, "", 0x42)
	unsigned, err := s.Sign(SignOptions{Intent: validIntent()})
	if err != nil {
		t.Fatal(err)
	}
	unsigned = unsecuredDocument(unsigned)
	created := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ed := ed25519.NewKeyFromSeed(repeatedSeed(0x41))
	withKeys := func(ml, slh bool) BuildProofSetOptions {
		opts := BuildProofSetOptions{
			Ed25519PrivateKey: ed, Ed25519VerificationMethod: s.VerificationMethodID(), Created: created,
		}
		if ml {
			opts.MLDSA44PrivateKey = s.mldsa44Private
		}
		if slh {
			opts.SLHDSA128SecretKey = s.slhdsa128Secret
		}
		return opts
	}
	// One signature for each key given, by name, under both option names.
	for _, c := range []struct {
		name    string
		ml, slh bool
		want    []string
	}{
		{"the ML-DSA-44 key", true, false, ed25519AndML},
		{"the SLH-DSA key", false, true, ed25519AndSLH},
		{"both keys", true, true, allThreeSuites},
	} {
		shared := withKeys(c.ml, c.slh)
		var earlier BuildDualProofOptions = shared
		a, err := SignProofSet(unsigned, shared)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		b, err := SignProofSet(unsigned, earlier)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		for label, cred := range map[string]map[string]any{"BuildProofSetOptions": a, "BuildDualProofOptions": b} {
			if got := suitesIn(t, cred); !reflect.DeepEqual(got, c.want) {
				t.Errorf("%s, %s made %v, want %v", c.name, label, got, c.want)
			}
			var mlKey = s.PublicKeyMLDSA44()
			if !c.ml {
				mlKey = nil
			}
			var slhKey []byte
			if c.slh {
				slhKey = s.PublicKeySLHDSA128()
			}
			if ok, err := VerifyProofSet(cred, s.PublicKeyEd25519(), mlKey, slhKey); !ok || err != nil {
				t.Errorf("%s, %s: the set does not verify: %v", c.name, label, err)
			}
			// The wrong Ed25519 key, and a changed document.
			if ok, _ := VerifyProofSet(cred, other.PublicKeyEd25519(), mlKey, slhKey); ok {
				t.Errorf("%s, %s: the wrong Ed25519 key was accepted", c.name, label)
			}
			changed := deepCopy(t, cred)
			changed["credentialSubject"].(map[string]any)["intent"].(map[string]any)["action"] = "write"
			if ok, _ := VerifyProofSet(changed, s.PublicKeyEd25519(), mlKey, slhKey); ok {
				t.Errorf("%s, %s: a changed document was accepted", c.name, label)
			}
		}
		// The Ed25519 signature has no random part: the same bytes under both names.
		if pa, pb := a["proof"].([]any)[0], b["proof"].([]any)[0]; !reflect.DeepEqual(pa, pb) {
			t.Errorf("%s: the Ed25519 proofs differ by option name", c.name)
		}
		// SignDual and BuildDualProof take the shared name too. They need
		// the ML-DSA-44 key, and add SLH-DSA when its key is given.
		dual, err := SignDual(unsigned, shared)
		if c.ml {
			if err != nil || !reflect.DeepEqual(suitesIn(t, dual), c.want) {
				t.Errorf("%s: SignDual made %v (%v)", c.name, dual["proof"], err)
			}
		} else if err == nil {
			t.Errorf("%s: SignDual made a set with no ML-DSA-44 key", c.name)
		}
	}
	// A bad request is refused the same way under both names.
	for name, edit := range map[string]func(*BuildProofSetOptions){
		"no post-quantum key":              func(o *BuildProofSetOptions) { o.MLDSA44PrivateKey = nil },
		"no Ed25519 key":                   func(o *BuildProofSetOptions) { o.Ed25519PrivateKey = nil },
		"no Ed25519 key name":              func(o *BuildProofSetOptions) { o.Ed25519VerificationMethod = "" },
		"an SLH-DSA key that is too short": func(o *BuildProofSetOptions) { o.SLHDSA128SecretKey = []byte{1, 2, 3} },
	} {
		shared := withKeys(true, false)
		edit(&shared)
		var earlier BuildDualProofOptions = shared
		_, sharedErr := BuildProofSet(unsigned, shared)
		_, earlierErr := BuildProofSet(unsigned, earlier)
		if sharedErr == nil || earlierErr == nil {
			t.Errorf("%s was accepted: %v, %v", name, sharedErr, earlierErr)
			continue
		}
		if sharedErr.Error() != earlierErr.Error() {
			t.Errorf("%s: %q under the shared name, %q under the earlier one", name, sharedErr, earlierErr)
		}
	}
}

func repeatedSeed(b byte) []byte {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = b
	}
	return seed
}

// ---------------------------------------------------------------------------
// Names the vector keeps apart
// ---------------------------------------------------------------------------

// The vector's apart row 2: AttachHybridProof always makes two signatures
// (Ed25519 and ML-DSA-44), never SLH-DSA. Its match for the other SDKs'
// proof set is AttachProofSet, which makes what SignPostQuantum makes.
func TestNamesVectorAttachHybridProofStaysApart(t *testing.T) {
	v := loadNamesVector(t)
	listed := false
	for _, row := range v.Apart {
		for _, name := range row.Names {
			listed = listed || name == "go AttachHybridProof"
		}
	}
	if !listed {
		t.Fatal("the vector no longer keeps AttachHybridProof apart")
	}
	plain, _ := webSigner(t, "did:web:plain.example")
	rich := slhSigner(t, "did:web:three-keys.example", 0x51)
	for _, c := range []struct {
		name          string
		signer        *Signer
		hybrid, asSet []string
	}{
		{"no SLH-DSA key", plain, ed25519AndML, ed25519AndML},
		{"an SLH-DSA key", rich, ed25519AndML, allThreeSuites},
	} {
		base, err := c.signer.Sign(SignOptions{Intent: validIntent()})
		if err != nil {
			t.Fatal(err)
		}
		hybrid, err := c.signer.AttachHybridProof(unsecuredDocument(base))
		if err != nil {
			t.Fatal(err)
		}
		if got := suitesIn(t, hybrid); !reflect.DeepEqual(got, c.hybrid) {
			t.Errorf("%s: AttachHybridProof made %v, want %v", c.name, got, c.hybrid)
		}
		set, err := c.signer.AttachProofSet(unsecuredDocument(base))
		if err != nil {
			t.Fatal(err)
		}
		if got := suitesIn(t, set); !reflect.DeepEqual(got, c.asSet) {
			t.Errorf("%s: AttachProofSet made %v, want %v", c.name, got, c.asSet)
		}
		signed, err := c.signer.SignPostQuantum(SignOptions{Intent: validIntent()})
		if err != nil {
			t.Fatal(err)
		}
		if got := suitesIn(t, signed); !reflect.DeepEqual(got, c.asSet) {
			t.Errorf("%s: SignPostQuantum made %v, AttachProofSet made %v", c.name, got, c.asSet)
		}
		// AttachProof, beside them, makes the one Ed25519 signature.
		one, err := c.signer.AttachProof(unsecuredDocument(base))
		if err != nil {
			t.Fatal(err)
		}
		if got := suitesIn(t, one); !reflect.DeepEqual(got, onlyEd25519) {
			t.Errorf("%s: AttachProof made %v", c.name, got)
		}
	}
}
