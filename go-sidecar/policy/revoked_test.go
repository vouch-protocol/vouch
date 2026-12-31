package policy_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/policy"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// A server's own revoked list ("vouch revoke"). What a list refuses is in
// test-vectors/revoked-list; here, that a guard reads the file again for each
// call and never leaves it out.

type revokedWorld struct {
	t                      *testing.T
	folder, policyFile     string
	company, agent, helper *signer.Signer
	grant                  map[string]any
}

func party(t *testing.T) *signer.Signer {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	did, err := signer.DIDKeyFromEd25519(pub)
	if err != nil {
		t.Fatal(err)
	}
	s, err := signer.New(signer.Config{DID: did, Ed25519Seed: key.Seed(), DefaultExpirySeconds: 60})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func newRevokedWorld(t *testing.T) *revokedWorld {
	t.Helper()
	folder, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	w := &revokedWorld{t: t, folder: folder, company: party(t), agent: party(t), helper: party(t)}
	w.policyFile = filepath.Join(folder, "vouch-policy.json")
	w.writePolicy(nil)
	w.grant = w.give(w.company, w.agent)
	return w
}

func (w *revokedWorld) document(checks map[string]any) []byte {
	doc := map[string]any{
		"version": 1, "target": "files",
		"trust": map[string]any{"roots": []any{w.company.DID()}},
		"rules": []any{map[string]any{"did": "*", "allow": []any{map[string]any{"action": "read", "resource": "reports/**"}}}},
	}
	if checks != nil {
		doc["checks"] = checks
	}
	raw, _ := json.Marshal(doc)
	return raw
}

func (w *revokedWorld) put(path string, raw []byte) {
	w.t.Helper()
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		w.t.Fatal(err)
	}
}

func (w *revokedWorld) writePolicy(checks map[string]any) { w.put(w.policyFile, w.document(checks)) }

func (w *revokedWorld) list() string { return filepath.Join(w.folder, "vouch-revoked.json") }

func (w *revokedWorld) revoke(entries ...map[string]any) {
	held := []any{}
	for _, e := range entries {
		held = append(held, e)
	}
	raw, _ := json.Marshal(map[string]any{"version": 1, "revoked": held})
	w.put(w.list(), raw)
}

func (w *revokedWorld) give(from, to *signer.Signer) map[string]any {
	w.t.Helper()
	signed, err := from.Sign(signer.SignOptions{ValidSeconds: 600, Intent: map[string]any{
		"action": "read", "target": "files", "resource": "reports", "delegatee": to.DID(),
	}})
	if err != nil {
		w.t.Fatal(err)
	}
	return signed
}

func (w *revokedWorld) call(grant map[string]any) map[string]any {
	w.t.Helper()
	signed, err := w.agent.Sign(signer.SignOptions{
		Intent:      map[string]any{"action": "read", "target": "files", "resource": "reports/q3"},
		ParentChain: []map[string]any{grant},
	})
	if err != nil {
		w.t.Fatal(err)
	}
	return signed
}

func (w *revokedWorld) guard(options ...signer.GuardOption) (*signer.Guard, error) {
	p, err := policy.Load(w.policyFile)
	if err != nil {
		w.t.Fatal(err)
	}
	return guardOf(p, options...)
}

func guardOf(p *policy.Policy, options ...signer.GuardOption) (*signer.Guard, error) {
	base := []signer.GuardOption{signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)), signer.WithGuardLog(nil)}
	return p.Guard(append(base, options...)...)
}

func (w *revokedWorld) ask(g *signer.Guard, signed map[string]any) string {
	d := g.Check(signed, signer.GuardCall{Action: "read", Resource: "reports/q3"})
	if d.Allowed {
		return "allowed"
	}
	return d.Reason + ": " + d.Detail
}

const (
	saidAgent    = "credential revoked: this server revoked the agent, or one above it"
	saidGrant    = "grant revoked: this server revoked it"
	saidUnusable = "revocation status unavailable: this server's revoked list cannot be used"
)

func must(t *testing.T, g *signer.Guard, err error) *signer.Guard {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func TestAVitalsThatWasRevokedVouchesForNobody(t *testing.T) {
	w := newRevokedWorld(t)
	first, second := party(t), party(t)
	var doc map[string]any
	if err := json.Unmarshal(w.document(nil), &doc); err != nil {
		t.Fatal(err)
	}
	doc["heartbeat"] = map[string]any{"vitals": []any{first.DID(), second.DID()}}
	doc["freshness"] = map[string]any{"tiers": map[string]any{"sensitive": map[string]any{"requireSession": true}}}
	raw, _ := json.Marshal(doc)
	w.put(w.policyFile, raw)
	g, err := w.guard()
	must(t, g, err)
	expect := func(vitals *signer.Signer, want string) {
		t.Helper()
		from := time.Now().Add(-time.Second).UTC()
		livePass, err := vitals.AttachProof(map[string]any{
			"@context":          []any{"https://www.w3.org/ns/credentials/v2"},
			"type":              []any{"VerifiableCredential", "LivePass"},
			"issuer":            vitals.DID(),
			"validFrom":         from.Format(time.RFC3339),
			"validUntil":        from.Add(5 * time.Minute).Format(time.RFC3339),
			"credentialSubject": map[string]any{"id": w.agent.DID(), "initialTrust": 1.0, "decayLambda": 0.0001},
		})
		if err != nil {
			t.Fatal(err)
		}
		d := g.Check(w.call(w.grant), signer.GuardCall{Action: "read", Resource: "reports/q3", Tier: "sensitive", LivePass: livePass})
		if d.Allowed != (want == "") || (want != "" && d.Reason != want) {
			t.Fatalf("got %+v, want %q", d, want)
		}
	}
	expect(first, "")
	w.revoke(map[string]any{"did": first.DID()})
	expect(first, signer.GuardReasonNoSession)
	expect(second, "")
	w.revoke()
	expect(first, "")
}

func TestARevokedAgentOrGrantIsRefusedFromTheNextCallOn(t *testing.T) {
	w := newRevokedWorld(t)
	g, err := w.guard()
	must(t, g, err)
	expect := func(want string, grant map[string]any) {
		t.Helper()
		if got := w.ask(g, w.call(grant)); got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
	expect("allowed", w.grant)
	w.revoke(map[string]any{"did": w.agent.DID()})
	expect(saidAgent, w.grant)
	w.revoke(map[string]any{"did": w.company.DID()})
	expect(saidAgent, w.grant)
	bare := map[string]any{} // the grant without its proof is what the list holds
	for k, v := range w.grant {
		if k != "proof" {
			bare[k] = v
		}
	}
	digest, err := signer.GrantDigest(bare)
	if err != nil {
		t.Fatal(err)
	}
	w.revoke(map[string]any{"grant": digest})
	expect(saidGrant, w.grant)
	expect("allowed", w.give(w.company, w.agent))
	w.revoke(map[string]any{"did": w.helper.DID()})
	expect("allowed", w.grant)

	// A refused call is not used up.
	signed := w.call(w.grant)
	w.revoke(map[string]any{"did": w.agent.DID()})
	if got := w.ask(g, signed); got != saidAgent {
		t.Fatal(got)
	}
	w.revoke()
	if got := w.ask(g, signed); got != "allowed" {
		t.Fatal(got)
	}
	if got := w.ask(g, signed); !strings.HasPrefix(got, "credential already used") {
		t.Fatal(got)
	}
}

func TestARevokedListThatIsGoneRefusesEveryCall(t *testing.T) {
	w := newRevokedWorld(t)
	var said bytes.Buffer
	log.SetOutput(&said)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	g, err := w.guard()
	must(t, g, err)
	w.revoke()
	if got := w.ask(g, w.call(w.grant)); got != "allowed" {
		t.Fatal(got)
	}
	if err := os.Remove(w.list()); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if got := w.ask(g, w.call(w.grant)); got != saidUnusable {
			t.Fatal(got)
		}
	}
	// The log says which file and what to do, once.
	if strings.Count(said.String(), w.list()+": the revoked list is not there, so every call is refused. Put the file back") != 1 {
		t.Fatal(said.String())
	}
	// A policy that names a list needs it at the start.
	w.writePolicy(map[string]any{"revokedList": "ours.json"})
	if _, err := w.guard(); err == nil || !strings.Contains(err.Error(), "vouch revoke --new-list") {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"version": 1, "revoked": []any{map[string]any{"did": w.agent.DID()}}})
	w.put(filepath.Join(w.folder, "ours.json"), raw)
	g, err = w.guard()
	if got := w.ask(must(t, g, err), w.call(w.grant)); got != saidAgent {
		t.Fatal(got)
	}
}

// Release folders behind a link: the new one has the policy, and no list.
func TestALinkThatLeadsToAnotherFolderLetsNobodyInAgain(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links of POSIX")
	}
	w := newRevokedWorld(t)
	first, second, current := filepath.Join(w.folder, "1"), filepath.Join(w.folder, "2"), filepath.Join(w.folder, "current")
	for _, release := range []string{first, second} {
		if err := os.Mkdir(release, 0o700); err != nil {
			t.Fatal(err)
		}
		w.put(filepath.Join(release, "vouch-policy.json"), w.document(nil))
	}
	link := func(to string) {
		t.Helper()
		_ = os.Remove(current)
		if err := os.Symlink(to, current); err != nil {
			t.Fatal(err)
		}
	}
	link(first)
	w.policyFile = filepath.Join(current, "vouch-policy.json")
	g, err := w.guard()
	must(t, g, err)
	w.folder = first
	w.revoke(map[string]any{"did": w.agent.DID()})
	if got := w.ask(g, w.call(w.grant)); got != saidAgent {
		t.Fatal(got)
	}
	link(second)
	if got := w.ask(g, w.call(w.grant)); got != saidUnusable {
		t.Fatal(got)
	}
}

func TestAProgramMayGoToAnotherFolder(t *testing.T) {
	w := newRevokedWorld(t)
	t.Chdir(w.folder)
	p, err := policy.Load("vouch-policy.json")
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	w.revoke(map[string]any{"did": w.agent.DID()})
	g, err := p.Guard()
	if got := w.ask(must(t, g, err), w.call(w.grant)); got != saidAgent {
		t.Fatal(got)
	}
}

// The policy names another list, and the one beside it stops somebody.
func TestAListThatNoLongerCountsIsNeverLeftBehindUnsaid(t *testing.T) {
	w := newRevokedWorld(t)
	var said bytes.Buffer
	log.SetOutput(&said)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	start := func() string {
		t.Helper()
		said.Reset()
		// Only what is said about the list: the audit trail is off.
		g, err := w.guard(signer.WithAudit(signer.Audit{Off: true}))
		must(t, g, err)
		return said.String()
	}
	w.revoke(map[string]any{"did": w.agent.DID()})
	ours := filepath.Join(w.folder, "ours.json")
	w.put(ours, []byte(`{"version":1,"revoked":[]}`))
	w.writePolicy(map[string]any{"revokedList": "ours.json"})
	got := start()
	if !strings.Contains(got, w.list()+" stops one agent or grant that this server lets in") ||
		!strings.Contains(got, "vouch revoke --new-list") {
		t.Fatal(got)
	}
	w.put(ours, []byte(`{"version":1,"revoked":[{"did":"`+w.agent.DID()+`"},{"did":"did:web:other.example"}]}`))
	if got := start(); got != "" {
		t.Fatal(got)
	}
	w.put(w.list(), []byte(`{}`))
	if got := start(); !strings.Contains(got, "the policy names another list, but") {
		t.Fatal(got)
	}
}

// A container that has the policy file and not its folder never sees a change.
func TestAFileThatIsMountedByItself(t *testing.T) {
	w := newRevokedWorld(t)
	mounts := filepath.Join(w.folder, "mountinfo")
	policy.SetMountInfo(t, mounts)
	var said bytes.Buffer
	log.SetOutput(&said)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	start := func(at ...string) string {
		t.Helper()
		said.Reset()
		var raw strings.Builder
		for _, one := range at {
			raw.WriteString("36 35 98:0 /a " + one + " rw,noatime master:1 - ext4 /dev/sda1 rw\n")
		}
		w.put(mounts, []byte(raw.String()+"junk\n"))
		// Only what is said about the mounts: the audit trail is off.
		g, err := w.guard(signer.WithAudit(signer.Audit{Off: true}))
		must(t, g, err)
		return said.String()
	}
	if got := start("/", w.folder); got != "" {
		t.Fatal(got)
	}
	if got := start(w.policyFile); !strings.Contains(got, w.policyFile+" is mounted by itself") {
		t.Fatal(got)
	}
	// A list with a place of its own is not beside the policy.
	lists := filepath.Join(w.folder, "our lists")
	if err := os.Mkdir(lists, 0o700); err != nil {
		t.Fatal(err)
	}
	list := filepath.Join(lists, "ours.json")
	w.put(list, []byte(`{"version":1,"revoked":[]}`))
	w.writePolicy(map[string]any{"revokedList": list})
	if got := start(w.policyFile); got != "" {
		t.Fatal(got)
	}
	if got := start(strings.ReplaceAll(list, " ", `\040`)); !strings.Contains(got, list+" is mounted by itself") {
		t.Fatal(got)
	}
}

func TestARevokedListThatCannotBeUsedRefusesEveryCallAndStopsAStart(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links and permissions of POSIX")
	}
	w := newRevokedWorld(t)
	g, err := w.guard()
	must(t, g, err)
	var said bytes.Buffer
	log.SetOutput(&said)
	defer log.SetOutput(os.Stderr)
	for name, broken := range map[string]func() error{
		"text":  func() error { return os.WriteFile(w.list(), []byte("x"), 0o600) },
		"entry": func() error { return os.WriteFile(w.list(), []byte(`{"version":1,"revoked":[{"tool":"x"}]}`), 0o600) },
		"big": func() error {
			return os.WriteFile(w.list(), []byte(`{"version":1,"revoked":[]}`+strings.Repeat(" ", 1<<20)), 0o600)
		},
		"not text": func() error { return os.WriteFile(w.list(), []byte{0xff, 0xfe}, 0o600) },
		"folder":   func() error { return os.Mkdir(w.list(), 0o700) },
		"link":     func() error { return os.Symlink("nowhere", w.list()) },
		"open": func() error {
			w.revoke()
			return os.Chmod(w.list(), 0o666)
		},
	} {
		if err := os.RemoveAll(w.list()); err != nil {
			t.Fatal(err)
		}
		if err := broken(); err != nil {
			t.Fatal(err)
		}
		said.Reset()
		for range 2 {
			if got := w.ask(g, w.call(w.grant)); got != saidUnusable {
				t.Errorf("%s: %s", name, got)
			}
		}
		// The log names the file, once.
		if got := strings.Count(said.String(), "Vouch Protocol: "+w.list()); got != 1 {
			t.Errorf("%s: said %d times: %s", name, got, said.String())
		}
		if _, err := w.guard(); err == nil {
			t.Errorf("%s: the guard started", name)
		}
	}
}

func TestAPolicyBuiltInCodeHasNoListUnlessItNamesOne(t *testing.T) {
	w := newRevokedWorld(t)
	// A policy built in code records in the working folder: a temporary one.
	t.Chdir(t.TempDir())
	w.revoke(map[string]any{"did": w.agent.DID()})
	for want, checks := range map[string]map[string]any{"allowed": nil, saidAgent: {"revokedList": w.list()}} {
		p, err := policy.Parse(w.document(checks), "<code>", func(string) string { return "" })
		if err != nil {
			t.Fatal(err)
		}
		g, err := guardOf(p)
		if got := w.ask(must(t, g, err), w.call(w.grant)); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	if runtime.GOOS == "windows" {
		return
	}
	// A linked policy uses the list beside the real file.
	linked := filepath.Join(t.TempDir(), "vouch-policy.json")
	if err := os.Symlink(w.policyFile, linked); err != nil {
		t.Fatal(err)
	}
	w.policyFile = linked
	g, err := w.guard()
	if got := w.ask(must(t, g, err), w.call(w.grant)); got != saidAgent {
		t.Fatal(got)
	}
}
