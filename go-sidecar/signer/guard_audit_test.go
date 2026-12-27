package signer_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
	"github.com/vouch-protocol/vouch/go-sidecar/policy"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// The guard's audit trail: one entry for each decision, written before the
// answer goes back. What an entry holds and where the trail is come from the
// Rust core, the same in every SDK (test-vectors/guard-audit).

const auditTrail = "vouch-audit.jsonl"

// auditServer is a policy file that trusts one agent, in a folder of its own.
type auditServer struct {
	t          *testing.T
	dir        string
	policyFile string
	agent      *signer.Signer
}

func newAuditServer(t *testing.T, audit any) *auditServer {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s := &auditServer{t: t, dir: dir, policyFile: filepath.Join(dir, "vouch-policy.json"), agent: revokeParty(t)}
	doc := map[string]any{
		"version": 1, "target": "files",
		"trust": map[string]any{"issuers": []any{s.agent.DID()}},
		"rules": []any{map[string]any{"did": s.agent.DID(), "allow": []any{
			map[string]any{"action": "read", "resource": "reports/**"},
			map[string]any{"action": "pay", "resource": "**"},
		}}},
	}
	if audit != nil {
		doc["audit"] = audit
	}
	raw, _ := json.MarshalIndent(doc, "", "  ")
	writeMode(t, s.policyFile, string(raw)+"\n", 0o600)
	return s
}

func (s *auditServer) guard(opts ...signer.GuardOption) (*signer.Guard, error) {
	s.t.Helper()
	p, err := policy.Load(s.policyFile)
	if err != nil {
		s.t.Fatal(err)
	}
	return p.Guard(append([]signer.GuardOption{signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)), signer.WithGuardLog(nil)}, opts...)...)
}

func (s *auditServer) mustGuard(opts ...signer.GuardOption) *signer.Guard {
	s.t.Helper()
	g, err := s.guard(opts...)
	if err != nil {
		s.t.Fatal(err)
	}
	return g
}

func (s *auditServer) signed(action, resource string) map[string]any {
	s.t.Helper()
	signed, err := s.agent.Sign(signer.SignOptions{Intent: map[string]any{"action": action, "target": "files", "resource": resource}})
	if err != nil {
		s.t.Fatal(err)
	}
	return signed
}

func (s *auditServer) read(g *signer.Guard) signer.GuardDecision {
	return g.Check(s.signed("read", "reports/q3"), signer.GuardCall{Action: "read", Resource: "reports/q3"})
}

// entries reads a trail, and checks that every line is chained to the one
// before.
func entries(t *testing.T, path string) []map[string]any {
	t.Helper()
	if _, err := signer.OpenAuditTrail(path, "", ""); err != nil {
		t.Fatalf("the trail does not verify: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if line == "" {
			continue
		}
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("a line is not JSON: %q", line)
		}
		out = append(out, entry)
	}
	return out
}

// said catches what the standard logger says while run runs.
func said(run func()) string {
	var out bytes.Buffer
	before, flags := log.Writer(), log.Flags()
	log.SetOutput(&out)
	log.SetFlags(0)
	defer func() { log.SetOutput(before); log.SetFlags(flags) }()
	run()
	return out.String()
}

func notRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may write a folder that is read-only")
	}
}

func TestEveryDecisionIsRecordedNextToThePolicyByDefault(t *testing.T) {
	s := newAuditServer(t, nil)
	var g *signer.Guard
	words := said(func() { g = s.mustGuard() })
	path := filepath.Join(s.dir, auditTrail)
	if g.AuditPath() != path {
		t.Fatalf("AuditPath is %q, want %q", g.AuditPath(), path)
	}
	if !strings.Contains(words, "Vouch Protocol records every decision in "+path) {
		t.Fatalf("the start did not say where it records: %q", words)
	}
	if d := s.read(g); !d.Allowed {
		t.Fatalf("refused: %s", d.Reason)
	}
	if d := g.Check(nil, signer.GuardCall{Action: "read", Resource: "reports/q3"}); d.Allowed {
		t.Fatal("a call with no credential was allowed")
	}
	got := entries(t, path)
	if len(got) != 2 {
		t.Fatalf("%d entries, want 2", len(got))
	}
	if got[0]["decision"] != "allowed" || got[0]["actor"] != s.agent.DID() || got[0]["action"] != "read" || got[0]["resource"] != "reports/q3" {
		t.Fatalf("first entry: %v", got[0])
	}
	meta, _ := got[1]["metadata"].(map[string]any)
	if got[1]["decision"] != "denied" || meta["reason"] != signer.GuardReasonNoCredential || meta["verified"] != false {
		t.Fatalf("second entry: %v", got[1])
	}
	first, _ := got[0]["metadata"].(map[string]any)
	if id, _ := first["policyId"].(string); !strings.HasPrefix(id, "sha256:") || id != meta["policyId"] {
		t.Fatalf("policy ids: %v and %v", first["policyId"], meta["policyId"])
	}
	// Once for each file in this process.
	if again := said(func() { s.mustGuard() }); strings.Contains(again, "records every decision") {
		t.Fatalf("said again: %q", again)
	}
}

// A policy written in code records in the current folder, and the same rules
// read from a file have the same policy id as the core gives them.
func TestRulesInCodeRecordInTheCurrentFolderUnderTheCoresPolicyID(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	agent := revokeParty(t)
	g, err := policy.NewRules(policy.WithTarget("files"), policy.WithIssuers(agent.DID())).
		Allow("read", "reports/**", policy.ForDID(agent.DID())).
		Guard(signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)), signer.WithGuardLog(nil))
	if err != nil {
		t.Fatal(err)
	}
	if g.AuditPath() != filepath.Join(dir, auditTrail) {
		t.Fatalf("AuditPath is %q", g.AuditPath())
	}
	g.Check(nil, signer.GuardCall{Action: "read", Resource: "reports/q3"})
	got := entries(t, g.AuditPath())
	meta, _ := got[0]["metadata"].(map[string]any)
	rules, err := policy.NewRules(policy.WithTarget("files"), policy.WithIssuers(agent.DID())).
		Allow("read", "reports/**", policy.ForDID(agent.DID())).MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	place, err := core.GuardAudit(map[string]any{"fn": "place", "policy": string(rules), "folder": dir, "given": nil})
	if err != nil {
		t.Fatal(err)
	}
	var want struct {
		PolicyID string `json:"policyId"`
	}
	_ = json.Unmarshal(place, &want)
	if want.PolicyID == "" || meta["policyId"] != want.PolicyID {
		t.Fatalf("policy id %v, the core gives %q", meta["policyId"], want.PolicyID)
	}
}

func TestADefaultPlaceThatCannotBeWrittenWarnsAndKeepsServing(t *testing.T) {
	notRoot(t)
	s := newAuditServer(t, nil)
	if err := os.Chmod(s.dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(s.dir, 0o700)
	var g *signer.Guard
	words := said(func() { g = s.mustGuard() })
	if !strings.Contains(words, "Vouch Protocol cannot record decisions in "+filepath.Join(s.dir, auditTrail)) ||
		!strings.Contains(words, `"audit": false`) {
		t.Fatalf("no warning with the fix: %q", words)
	}
	if d := s.read(g); !d.Allowed {
		t.Fatalf("a guard that cannot record stopped serving: %s", d.Reason)
	}
}

func TestANamedFileThatCannotBeWrittenStopsTheStart(t *testing.T) {
	notRoot(t)
	s := newAuditServer(t, nil)
	locked := filepath.Join(s.dir, "locked")
	if err := os.Mkdir(locked, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(locked, 0o700)
	_, err := s.guard(signer.WithAudit(signer.Audit{File: "locked/audit.jsonl"}))
	if !errors.Is(err, signer.ErrGuardPolicy) || !strings.Contains(err.Error(), "cannot record decisions in "+filepath.Join(locked, "audit.jsonl")) {
		t.Fatalf("got %v", err)
	}
	// Named in the policy: the same.
	named := newAuditServer(t, map[string]any{"file": filepath.Join(locked, "a.jsonl")})
	if _, err := named.guard(); !errors.Is(err, signer.ErrGuardPolicy) || !strings.Contains(err.Error(), "cannot record decisions") {
		t.Fatalf("named in the policy: %v", err)
	}
}

func TestRequiredRefusesACallWhoseEntryIsNotWritten(t *testing.T) {
	notRoot(t)
	s := newAuditServer(t, map[string]any{"required": true})
	if err := os.Chmod(s.dir, 0o500); err != nil {
		t.Fatal(err)
	}
	g := s.mustGuard()
	d := s.read(g)
	os.Chmod(s.dir, 0o700)
	if d.Allowed || d.Reason != signer.GuardReasonAuditNotWritten || d.Detail != "" || d.Code != "" ||
		!strings.Contains(d.Help, "audit trail") {
		t.Fatalf("got %+v", d)
	}
	// Once the folder can be written again, calls go through.
	if d := s.read(g); !d.Allowed {
		t.Fatalf("refused after the folder was fixed: %s", d.Reason)
	}
	got := entries(t, filepath.Join(s.dir, auditTrail))
	if len(got) != 1 || got[0]["decision"] != "allowed" {
		t.Fatalf("entries: %v", got)
	}
	// Required in code, with the default place.
	s2 := newAuditServer(t, nil)
	os.Chmod(s2.dir, 0o500)
	g2 := s2.mustGuard(signer.WithAudit(signer.Audit{Required: true}))
	d2 := s2.read(g2)
	os.Chmod(s2.dir, 0o700)
	if d2.Allowed || d2.Reason != signer.GuardReasonAuditNotWritten {
		t.Fatalf("required in code: %+v", d2)
	}
}

func TestAnEntryNeverHoldsTheArgumentsOrTheCredential(t *testing.T) {
	s := newAuditServer(t, nil)
	g := s.mustGuard()
	const secret = "4111-1111-1111-1111"
	args := map[string]any{"card": secret, "amount": 5}
	resource, err := signer.CallResource(args, "")
	if err != nil {
		t.Fatal(err)
	}
	cred := s.signed("pay", resource)
	params, _ := json.Marshal(map[string]any{"name": "pay", "arguments": args, "_meta": map[string]any{signer.CredentialMetaKey: cred}})
	if d := g.CheckToolCall(params, signer.ToolCallOptions{}); !d.Allowed {
		t.Fatalf("refused: %s %s", d.Reason, d.Detail)
	}
	// Refused too: the same credential again.
	g.CheckToolCall(params, signer.ToolCallOptions{})
	// With a template, the resource it made is shown.
	report, _ := json.Marshal(map[string]any{"name": "read", "arguments": map[string]any{"name": "q3", "token": secret}})
	g.CheckToolCall(report, signer.ToolCallOptions{Resource: "reports/{name}"})
	raw, err := os.ReadFile(filepath.Join(s.dir, auditTrail))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	credText, _ := json.Marshal(cred)
	proof, _ := cred["proof"].(map[string]any)
	proofValue, _ := proof["proofValue"].(string)
	if strings.Contains(text, secret) || strings.Contains(text, resource) || strings.Contains(text, string(credText)) ||
		(proofValue != "" && strings.Contains(text, proofValue)) {
		t.Fatalf("the trail holds a secret: %s", text)
	}
	got := entries(t, filepath.Join(s.dir, auditTrail))
	if len(got) != 3 {
		t.Fatalf("%d entries", len(got))
	}
	for _, e := range got[:2] {
		if _, has := e["resource"]; has || e["action"] != "pay" {
			t.Fatalf("a tool call with no template: %v", e)
		}
	}
	if got[2]["resource"] != "reports/q3" {
		t.Fatalf("the template's resource: %v", got[2])
	}
}

func TestALongTemplateResourceIsLeftOutOfTheTrail(t *testing.T) {
	s := newAuditServer(t, nil)
	g := s.mustGuard()
	body := strings.Repeat("b", 200)
	params, _ := json.Marshal(map[string]any{"name": "note", "arguments": map[string]any{"body": body}})
	g.CheckToolCall(params, signer.ToolCallOptions{Resource: "notes/{body}"})
	short, _ := json.Marshal(map[string]any{"name": "note", "arguments": map[string]any{"body": "hi"}})
	g.CheckToolCall(short, signer.ToolCallOptions{Resource: "notes/{body}"})
	got := entries(t, filepath.Join(s.dir, auditTrail))
	if len(got) != 2 {
		t.Fatalf("%d entries", len(got))
	}
	if _, has := got[0]["resource"]; has {
		t.Fatalf("a resource over 128 characters is shown: %v", got[0])
	}
	if got[1]["resource"] != "notes/hi" {
		t.Fatalf("a short one is shown: %v", got[1])
	}
}

func TestAResourceIsShownAsTheSharedVectorSays(t *testing.T) {
	var vector struct {
		Shown []struct {
			Resource string `json:"resource"`
			Shown    bool   `json:"shown"`
		} `json:"shown"`
	}
	if err := json.Unmarshal(readVector(t, "guard-audit", "vector.json"), &vector); err != nil {
		t.Fatal(err)
	}
	if len(vector.Shown) < 10 {
		t.Fatalf("%d cases", len(vector.Shown))
	}
	for _, c := range vector.Shown {
		if got := signer.ShownResource(c.Resource); got != c.Shown {
			t.Errorf("%q: shown %v, the vector says %v", c.Resource, got, c.Shown)
		}
	}
}

func TestATemplateResourceInAnyLanguageIsShown(t *testing.T) {
	s := newAuditServer(t, nil)
	g := s.mustGuard()
	params, _ := json.Marshal(map[string]any{"name": "note", "arguments": map[string]any{"body": "café"}})
	g.CheckToolCall(params, signer.ToolCallOptions{Resource: "notes/{body}"})
	got := entries(t, filepath.Join(s.dir, auditTrail))
	if len(got) != 1 || got[0]["resource"] != "notes/café" {
		t.Fatalf("the entry: %v", got)
	}
}

func TestALinkPlantedAtTheTrailIsNeverFollowed(t *testing.T) {
	s := newAuditServer(t, nil)
	elsewhere := filepath.Join(t.TempDir(), "elsewhere.jsonl")
	writeMode(t, elsewhere, "", 0o600)
	if err := os.Symlink(elsewhere, filepath.Join(s.dir, auditTrail)); err != nil {
		t.Fatal(err)
	}
	var g *signer.Guard
	said(func() { g = s.mustGuard() })
	s.read(g)
	if raw, _ := os.ReadFile(elsewhere); len(raw) != 0 {
		t.Fatalf("the link was followed: %q", raw)
	}
	// Named on purpose, the guard does not start.
	if _, err := s.guard(signer.WithAudit(signer.Audit{File: auditTrail})); !errors.Is(err, signer.ErrGuardPolicy) {
		t.Fatalf("a link named on purpose: %v", err)
	}
}

func TestAFileOthersCanWriteIsRefusedWhenNamed(t *testing.T) {
	s := newAuditServer(t, nil)
	shared := filepath.Join(s.dir, "shared.jsonl")
	writeMode(t, shared, "", 0o600)
	if err := os.Chmod(shared, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := s.guard(signer.WithAudit(signer.Audit{File: "shared.jsonl"})); !errors.Is(err, signer.ErrGuardPolicy) {
		t.Fatalf("a file others can write: %v", err)
	}
	if raw, _ := os.ReadFile(shared); len(raw) != 0 {
		t.Fatalf("written: %q", raw)
	}
}

func TestAuditOffRecordsNothing(t *testing.T) {
	inPolicy := newAuditServer(t, false)
	g := inPolicy.mustGuard()
	inPolicy.read(g)
	if g.AuditPath() != "" {
		t.Fatalf("AuditPath %q", g.AuditPath())
	}
	inCode := newAuditServer(t, map[string]any{"required": true})
	g = inCode.mustGuard(signer.WithAudit(signer.Audit{Off: true}))
	inCode.read(g)
	if g.AuditPath() != "" {
		t.Fatalf("AuditPath %q", g.AuditPath())
	}
	for _, dir := range []string{inPolicy.dir, inCode.dir} {
		if _, err := os.Lstat(filepath.Join(dir, auditTrail)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("a trail was made in %s", dir)
		}
	}
	// Off with a file or required is a mistake.
	if _, err := inCode.guard(signer.WithAudit(signer.Audit{Off: true, Required: true})); !errors.Is(err, signer.ErrGuardPolicy) {
		t.Fatalf("off and required: %v", err)
	}
}

// The code wins over the policy: a file named in code, relative to the
// policy's folder.
func TestTheSettingInCodeWinsOverThePolicy(t *testing.T) {
	s := newAuditServer(t, false)
	g := s.mustGuard(signer.WithAudit(signer.Audit{File: "logs/audit.jsonl"}))
	want := filepath.Join(s.dir, "logs", "audit.jsonl")
	if g.AuditPath() != want {
		t.Fatalf("AuditPath %q, want %q", g.AuditPath(), want)
	}
	s.read(g)
	if got := entries(t, want); len(got) != 1 {
		t.Fatalf("%d entries", len(got))
	}
}

func TestTwoGuardsWritingAtOnceLoseNothing(t *testing.T) {
	s := newAuditServer(t, nil)
	guards := []*signer.Guard{s.mustGuard(), s.mustGuard()}
	const each = 25
	var wg sync.WaitGroup
	for _, g := range guards {
		for i := 0; i < each; i++ {
			wg.Add(1)
			go func(g *signer.Guard) {
				defer wg.Done()
				g.Check(nil, signer.GuardCall{Action: "read", Resource: "reports/q3"})
			}(g)
		}
	}
	wg.Wait()
	if got := entries(t, filepath.Join(s.dir, auditTrail)); len(got) != 2*each {
		t.Fatalf("%d entries, want %d", len(got), 2*each)
	}
}

func TestThePolicyReadsItsAuditMember(t *testing.T) {
	read := func(audit string) (*policy.Policy, error) {
		return policy.Parse([]byte(`{"version": 1, "audit": `+audit+`}`), "test", func(string) string { return "" })
	}
	good := map[string]policy.AuditPolicy{
		`false`:                            {Off: true, Written: true},
		`true`:                             {Written: true},
		`null`:                             {},
		`{}`:                               {Written: true},
		`{"file": "a/b.jsonl"}`:            {File: "a/b.jsonl", Written: true},
		`{"required": true}`:               {Required: true, Written: true},
		`{"file": "x", "required": false}`: {File: "x", Written: true},
	}
	for text, want := range good {
		p, err := read(text)
		if err != nil || p.Audit != want {
			t.Errorf("%s: %+v, %v", text, p, err)
		}
	}
	bad := map[string]string{
		`7`:                `/audit: must be false, true, or an object with "file" and "required"`,
		`"yes"`:            `/audit: must be false, true, or an object with "file" and "required"`,
		`{"file": ""}`:     `/audit/file: must be a non-empty string`,
		`{"file": 1}`:      `/audit/file: must be a non-empty string`,
		`{"file": "a\nb"}`: `/audit/file: must be at most 4096 characters, with no control characters`,
		`{"file": "` + strings.Repeat("a", 4097) + `"}`: `/audit/file: must be at most 4096 characters, with no control characters`,
		`{"required": 1}`: `/audit/required: must be a boolean`,
		`{"x": 1}`:        `/audit: unknown key "x"`,
	}
	for text, want := range bad {
		if _, err := read(text); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%.40s: %v, want %q", text, err, want)
		}
	}
}

// -- the shared vector: test-vectors/guard-audit --------------------------------

type auditVector struct {
	Entries []struct {
		Name     string         `json:"name"`
		Now      string         `json:"now"`
		PolicyID string         `json:"policyId"`
		Call     map[string]any `json:"call"`
		Decision map[string]any `json:"decision"`
		Entry    map[string]any `json:"entry"`
		Line     string         `json:"line"`
	} `json:"entries"`
	Places []struct {
		Name       string  `json:"name"`
		Policy     string  `json:"policy"`
		PolicyFile *string `json:"policyFile"`
		Folder     string  `json:"folder"`
		Given      any     `json:"given"`
		Path       *string `json:"path"`
		Required   bool    `json:"required"`
		Named      bool    `json:"named"`
		PolicyID   *string `json:"policyId"`
	} `json:"places"`
}

func loadAuditVector(t *testing.T) auditVector {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "guard-audit", "vector.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v auditVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Entries) == 0 || len(v.Places) == 0 {
		t.Fatal("the vector has no cases")
	}
	return v
}

func TestGuardAuditVectorEntries(t *testing.T) {
	for _, c := range loadAuditVector(t).Entries {
		request := map[string]any{"now": c.Now, "policyId": c.PolicyID, "call": c.Call, "decision": c.Decision}
		request["fn"] = "entry"
		raw, err := core.GuardAudit(request)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		var got struct {
			Entry map[string]any `json:"entry"`
		}
		_ = json.Unmarshal(raw, &got)
		a, _ := json.Marshal(got.Entry)
		b, _ := json.Marshal(c.Entry)
		if !bytes.Equal(a, b) {
			t.Errorf("%s: entry %s, want %s", c.Name, a, b)
		}
		path := filepath.Join(t.TempDir(), auditTrail)
		writeMode(t, path, "", 0o600)
		request["fn"], request["path"] = "record", path
		if raw, err := core.GuardAudit(request); err != nil || !strings.Contains(string(raw), `"written":true`) {
			t.Fatalf("%s: %s %v", c.Name, raw, err)
		}
		if written, _ := os.ReadFile(path); string(written) != c.Line+"\n" {
			t.Errorf("%s: wrote %q, want %q", c.Name, written, c.Line+"\n")
		}
	}
}

func TestGuardAuditVectorPlaces(t *testing.T) {
	for _, c := range loadAuditVector(t).Places {
		raw, err := core.GuardAudit(map[string]any{"fn": "place", "policy": c.Policy, "policyFile": c.PolicyFile, "folder": c.Folder, "given": c.Given})
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		var got struct {
			Path     *string `json:"path"`
			Required bool    `json:"required"`
			Named    bool    `json:"named"`
			PolicyID *string `json:"policyId"`
		}
		_ = json.Unmarshal(raw, &got)
		if show(got.Path) != show(c.Path) || got.Required != c.Required || got.Named != c.Named || show(got.PolicyID) != show(c.PolicyID) {
			t.Errorf("%s: got %s", c.Name, raw)
		}
		// The Go reader takes every policy of the vector, and hands the
		// guard the same text, so the policy id is the core's.
		p, err := policy.Parse([]byte(c.Policy), "<vector>", func(string) string { return "" })
		if err != nil {
			t.Errorf("%s: the Go reader refuses it: %v", c.Name, err)
			continue
		}
		if p.GuardPolicy().PolicyText != c.Policy {
			t.Errorf("%s: the guard is handed other text", c.Name)
		}
	}
}
