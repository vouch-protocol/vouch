package policy

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// Grants that name the post-quantum keys of the agent they are for, and
// callers a server names itself, through a whole guard. The shared vector is
// test-vectors/delegatee-keys.

type guardVectorCase struct {
	Name          string         `json:"name"`
	Policy        map[string]any `json:"policy"`
	StoreID       string         `json:"storeId"`
	Now           string         `json:"now"`
	Action        string         `json:"action"`
	Arguments     map[string]any `json:"arguments"`
	CallersByName []string       `json:"callersByName"`
	Credential    map[string]any `json:"credential"`
	// Documents is what the fetch of each DID's document gives, when it is there.
	Documents map[string]json.RawMessage `json:"documents"`
	// Bodies is the text a server sent in place of a document.
	Bodies map[string]string `json:"bodies"`
	// Logs is the same for the log of a did:webvh DID. Null: the fetch failed.
	Logs   map[string]*string `json:"logs"`
	Expect struct {
		Allowed    bool    `json:"allowed"`
		Reason     *string `json:"reason"`
		KeyNamedBy *string `json:"keyNamedBy"`
	} `json:"expect"`
}

// fetch reads the answer at url as a fetcher does: no object is an error.
func (g guardVectorCase) fetch(url string) (doc map[string]any, err error) {
	for did, answer := range g.Documents {
		if at, _ := signer.DIDWebDocumentURL(did); at == url {
			err = json.Unmarshal(answer, &doc)
			return doc, err
		}
	}
	for did, body := range g.Bodies {
		if at, _ := signer.DIDWebDocumentURL(did); at == url {
			err = json.Unmarshal([]byte(body), &doc)
			return doc, err
		}
	}
	return nil, errors.New("no such document")
}

func (g guardVectorCase) fetchLog(url string) ([]byte, error) {
	for did, text := range g.Logs {
		if at, _ := signer.DIDWebVHLogURL(did); at == url && text != nil {
			return []byte(*text), nil
		}
	}
	return nil, errors.New("offline")
}

func parsed(t *testing.T, document map[string]any) *Policy {
	t.Helper()
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	p, err := Parse(raw, "<test>", func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func guardFrom(t *testing.T, document map[string]any, options ...signer.GuardOption) *signer.Guard {
	t.Helper()
	options = append([]signer.GuardOption{signer.WithGuardLog(nil), signer.WithAudit(signer.Audit{Off: true})}, options...)
	guard, err := signer.NewGuard(parsed(t, document).GuardPolicy(), options...)
	if err != nil {
		t.Fatal(err)
	}
	return guard
}

// Most of these are under a job card, where the core answers without the
// names: a guard that forgets to send them allows a call that must be refused.
func TestKeysInGrantsVectorGuards(t *testing.T) {
	realPQDefaults(t)
	var vector struct {
		Guards []guardVectorCase `json:"guards"`
	}
	readSharedVector(t, &vector, "delegatee-keys", "vector.json")
	if len(vector.Guards) == 0 {
		t.Fatal("the vector has no guards")
	}
	for _, given := range vector.Guards {
		t.Run(given.Name, func(t *testing.T) {
			at, err := time.Parse(time.RFC3339, given.Now)
			if err != nil {
				t.Fatal(err)
			}
			store, err := signer.NewMemoryJobStore(given.StoreID)
			if err != nil {
				t.Fatal(err)
			}
			options := []signer.GuardOption{signer.WithGuardJobStore(store),
				signer.WithGuardClock(func() time.Time { return at })}
			if given.Documents != nil || given.Bodies != nil {
				options = append(options, signer.WithGuardDIDDocumentFetcher(given.fetch))
			}
			if given.Logs != nil {
				options = append(options, signer.WithGuardDIDLogFetcher(given.fetchLog))
			}
			guard := guardFrom(t, given.Policy, options...)
			d := guard.CheckCall(
				map[string]any{"action": given.Action, "arguments": given.Arguments, "credential": given.Credential},
				signer.CheckCallOptions{CallersByName: given.CallersByName},
			)
			if d.Allowed != given.Expect.Allowed {
				t.Fatalf("got %+v, want allowed %v", d, given.Expect.Allowed)
			}
			if !d.Allowed {
				if given.Expect.Reason == nil || d.Reason != *given.Expect.Reason {
					t.Errorf("reason: got %q, want %v", d.Reason, given.Expect.Reason)
				}
				return
			}
			by := ""
			if given.Expect.KeyNamedBy != nil {
				by = *given.Expect.KeyNamedBy
			}
			if d.Passport.KeyNamedBy != by {
				t.Errorf("key named by %q, want %q", d.Passport.KeyNamedBy, by)
			}
		})
	}
}

// The note of a refusal says that the DID is deactivated.
func TestADeactivatedDIDIsNamedInTheNote(t *testing.T) {
	realPQDefaults(t)
	var vector struct {
		Guards []guardVectorCase `json:"guards"`
	}
	readSharedVector(t, &vector, "delegatee-keys", "vector.json")
	seen := 0
	for _, given := range vector.Guards {
		if !strings.Contains(given.Name, "deactivated") {
			continue
		}
		seen++
		at, err := time.Parse(time.RFC3339, given.Now)
		if err != nil {
			t.Fatal(err)
		}
		store, err := signer.NewMemoryJobStore(given.StoreID)
		if err != nil {
			t.Fatal(err)
		}
		guard := guardFrom(t, given.Policy, signer.WithGuardJobStore(store),
			signer.WithGuardClock(func() time.Time { return at }), signer.WithGuardDIDLogFetcher(given.fetchLog))
		d := guard.CheckCall(map[string]any{"action": given.Action, "arguments": given.Arguments, "credential": given.Credential},
			signer.CheckCallOptions{CallersByName: given.CallersByName})
		if d.Allowed || !strings.Contains(d.Note, "did_deactivated") {
			t.Errorf("%s: %+v", given.Name, d)
		}
	}
	if seen != 4 {
		t.Errorf("%d entries, want 4", seen)
	}
}

func TestKeysInGrantsVectorWebhooks(t *testing.T) {
	realPQDefaults(t)
	var vector struct {
		Webhooks []struct {
			Name     string         `json:"name"`
			Policy   map[string]any `json:"policy"`
			Now      string         `json:"now"`
			Resource string         `json:"resource"`
			Roles    struct {
				DIDRoles map[string]string `json:"didRoles"`
			} `json:"roles"`
			Headers [][2]string `json:"headers"`
			Expect  struct {
				Allowed bool   `json:"allowed"`
				Role    string `json:"role"`
			} `json:"expect"`
		} `json:"webhooks"`
	}
	readSharedVector(t, &vector, "delegatee-keys", "vector.json")
	if len(vector.Webhooks) == 0 {
		t.Fatal("the vector has no webhooks")
	}
	for _, given := range vector.Webhooks {
		t.Run(given.Name, func(t *testing.T) {
			at, err := time.Parse(time.RFC3339, given.Now)
			if err != nil {
				t.Fatal(err)
			}
			guard := guardFrom(t, given.Policy, signer.WithGuardClock(func() time.Time { return at }))
			hook, err := signer.NewHasuraWebhook(guard, signer.HasuraOptions{
				Resource: given.Resource, Roles: signer.RoleMapping{DIDRoles: given.Roles.DIDRoles},
			})
			if err != nil {
				t.Fatal(err)
			}
			headers := http.Header{}
			for _, line := range given.Headers {
				headers.Add(line[0], line[1])
			}
			allowed, session := hook.Authenticate(headers)
			if allowed != given.Expect.Allowed || session["X-Hasura-Role"] != given.Expect.Role {
				t.Errorf("got %v %v, want %+v", allowed, session, given.Expect)
			}
		})
	}
}

// party is an agent and the seed of its Ed25519 key.
type party struct {
	*signer.AgentIdentity
	seed []byte
}

func newParty(t *testing.T) party {
	t.Helper()
	seed := make([]byte, 32)
	copy(seed, []byte(t.Name()))
	seed[31] = nextSeed()
	_, key, err := signer.GenerateMLDSAKey("")
	if err != nil {
		t.Fatal(err)
	}
	did, err := signer.DIDKeyFromEd25519(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	one, err := signer.LoadAgentIdentity(signer.Config{DID: did, Ed25519Seed: seed, MLDSAPrivateKey: key})
	if err != nil {
		t.Fatal(err)
	}
	return party{one, seed}
}

var seeds byte

func nextSeed() byte { seeds++; return seeds }

func (p party) line(t *testing.T) string {
	t.Helper()
	line, err := p.AgentLine()
	if err != nil {
		t.Fatal(err)
	}
	return line
}

// forged is the party's name and Ed25519 key with another ML-DSA key. Its line
// is the one that lends it that key.
func (p party) forged(t *testing.T) party {
	t.Helper()
	_, key, err := signer.GenerateMLDSAKey("")
	if err != nil {
		t.Fatal(err)
	}
	one, err := signer.LoadAgentIdentity(signer.Config{DID: p.DID(), Ed25519Seed: p.seed, MLDSAPrivateKey: key})
	if err != nil {
		t.Fatal(err)
	}
	return party{one, p.seed}
}

func (p party) pin(t *testing.T, both bool) map[string]any {
	t.Helper()
	ed, err := p.Signer().PublicKeyMultikey()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]any{"ed25519": ed}
	if both {
		if out["mldsa"], err = p.Signer().PublicKeyMLDSAMultikey(); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

func (p party) grant(t *testing.T, to string, under []map[string]any) []map[string]any {
	t.Helper()
	chain, err := p.Delegate(signer.DelegateOptions{
		Action: "read", Target: "acme", Resource: "docs", To: to, ParentChain: under, ValidSeconds: 600,
	})
	if err != nil {
		t.Fatal(err)
	}
	return chain
}

func (p party) act(t *testing.T, under []map[string]any) map[string]any {
	t.Helper()
	call, err := p.Sign(signer.SignOptions{
		Intent: map[string]any{"action": "read", "target": "acme", "resource": "docs/q3"}, ParentChain: under,
	})
	if err != nil {
		t.Fatal(err)
	}
	return call
}

// actWithAnotherKey is the party's call, signed again with its Ed25519 key and
// an ML-DSA key its grant does not name. The signer itself refuses to do this.
func (p party) actWithAnotherKey(t *testing.T, under []map[string]any) map[string]any {
	t.Helper()
	_, key, err := signer.GenerateMLDSAKey("")
	if err != nil {
		t.Fatal(err)
	}
	call := p.act(t, under)
	first := call["proof"].([]any)[0].(map[string]any)
	call, err = signer.SignDual(call, signer.BuildProofSetOptions{
		Ed25519PrivateKey: ed25519.NewKeyFromSeed(p.seed), MLDSAPrivateKey: key,
		Ed25519VerificationMethod: first["verificationMethod"].(string),
	})
	if err != nil {
		t.Fatal(err)
	}
	return call
}

var readDocs = signer.GuardCall{Action: "read", Resource: "docs/q3"}

func block(did, tier string) map[string]any {
	entry := map[string]any{"action": "*", "resource": "**"}
	if tier != "" {
		entry["tier"] = tier
	}
	return map[string]any{"did": did, "allow": []any{entry}}
}

// trusting is a policy that trusts one company, with more in it.
func trusting(t *testing.T, owner party, more map[string]any, keys map[string]any, rules ...any) map[string]any {
	t.Helper()
	pinned := map[string]any{owner.DID(): owner.pin(t, true)}
	for did, key := range keys {
		pinned[did] = key
	}
	document := map[string]any{
		"version": 1, "target": "acme",
		"trust": map[string]any{"roots": []any{owner.DID()}, "keys": pinned},
		"rules": append([]any{block("*", "")}, rules...),
	}
	for name, value := range more {
		document[name] = value
	}
	return document
}

func TestOnePinnedCompanyIsEnough(t *testing.T) {
	realPQDefaults(t)
	owner, lead, helper := newParty(t), newParty(t), newParty(t)
	var lines []string
	guard := guardFrom(t, trusting(t, owner, nil, nil), signer.WithGuardLog(func(line string, _ signer.GuardDecision) {
		lines = append(lines, line)
	}))
	first := owner.grant(t, lead.line(t), nil)
	if d := guard.Check(lead.act(t, first), readDocs); !d.Allowed {
		t.Fatalf("the company's agent: %+v", d)
	}
	d := guard.Check(helper.act(t, lead.grant(t, helper.line(t), first)), readDocs)
	if !d.Allowed || d.Passport.KeyNamedBy != lead.DID() {
		t.Fatalf("its helper: %+v", d)
	}
	if len(lines) != 2 || !strings.Contains(lines[1], "[key named by "+lead.DID()+"]") {
		t.Errorf("the log: %q", lines)
	}
	// Another ML-DSA key gets nowhere at the server, and is refused where it
	// signs: the agent knows its own key.
	if d := guard.Check(lead.actWithAnotherKey(t, first), readDocs); d.Allowed {
		t.Errorf("another key under a grant that names the agent's own: %+v", d)
	}
	if _, err := lead.forged(t).Sign(signer.SignOptions{
		Intent: map[string]any{"action": "read", "target": "acme", "resource": "docs/q3"}, ParentChain: first,
	}); err == nil || !strings.Contains(err.Error(), "names another post-quantum key for this agent") {
		t.Errorf("another key signed under a grant that names the agent's own: %v", err)
	}
	// A line that was cut.
	if _, err := owner.Delegate(signer.DelegateOptions{
		Action: "read", Target: "acme", Resource: "docs", To: strings.TrimSuffix(lead.line(t), lead.line(t)[len(lead.line(t))-8:]),
	}); err == nil {
		t.Error("a line that was cut made a grant")
	}
	// A grant to a DID alone says what to do about it.
	if d := guard.Check(lead.act(t, owner.grant(t, lead.DID(), nil)), readDocs); d.Allowed ||
		!strings.Contains(lines[len(lines)-1], "a grant does not name the ML-DSA key of "+lead.DID()+". Have the agent") {
		t.Errorf("a grant that names no key: %+v, %q", d, lines[len(lines)-1])
	}
}

// lent is a server's known agent, whose name another agent lends a key of its
// own to.
type lent struct {
	owner, lead, known   party
	call, middle, honest map[string]any
	kept                 []map[string]any
}

func lend(t *testing.T) lent {
	t.Helper()
	owner, lead, known, last := newParty(t), newParty(t), newParty(t), newParty(t)
	borrowed := known.forged(t)
	first := owner.grant(t, lead.line(t), nil)
	below := lead.grant(t, borrowed.line(t), first)
	return lent{
		owner: owner, lead: lead, known: known,
		call:   borrowed.act(t, below),
		middle: last.act(t, borrowed.grant(t, last.line(t), below)),
		honest: known.act(t, owner.grant(t, known.line(t), nil)),
		kept:   lead.grant(t, known.line(t), first),
	}
}

// openly is the guard's answer for a credential shown again and again, so each
// can be asked about more than once.
func openly(g *signer.Guard, credential map[string]any, call signer.GuardCall) signer.GuardDecision {
	call.Action, call.Resource = "read", "docs/q3"
	return g.Check(credential, call)
}

func TestANamedCallerNeedsAKeyOfItsOwn(t *testing.T) {
	realPQDefaults(t)
	l := lend(t)
	fresh := func() signer.GuardOption {
		return signer.WithGuardReplayStore(signer.NewMemoryReplayStore(100))
	}
	if d := openly(guardFrom(t, trusting(t, l.owner, nil, nil), fresh()), l.call, signer.GuardCall{}); !d.Allowed {
		t.Fatalf("nobody names it: %+v", d)
	}
	did := l.known.DID()
	for name, document := range map[string]map[string]any{
		"rules": trusting(t, l.owner, nil, nil, block(did, "")),
		"key":   trusting(t, l.owner, nil, map[string]any{did: l.known.pin(t, false)}),
		// A vitals service has both its keys pinned, as its live passes carry
		// two signatures. The lent key then fails against the pinned one.
		"vitals": trusting(t, l.owner, map[string]any{"heartbeat": map[string]any{"vitals": []any{did}}, "freshness": noSessions},
			map[string]any{did: l.known.pin(t, true)}),
		"issuer": trusting(t, l.owner, map[string]any{"trust": map[string]any{
			"roots": []any{l.owner.DID()}, "issuers": []any{did}, "keys": map[string]any{l.owner.DID(): l.owner.pin(t, true)},
		}}, nil),
	} {
		t.Run(name, func(t *testing.T) {
			guard := guardFrom(t, document, fresh())
			// A pinned key refuses the lent one at its signature, before
			// the note that names the caller.
			if d := openly(guard, l.call, signer.GuardCall{}); d.Allowed || (name != "vitals" && !strings.Contains(d.Note, did)) {
				t.Errorf("a lent key: %+v", d)
			}
			if d := openly(guard, l.middle, signer.GuardCall{}); d.Allowed {
				t.Errorf("a lent key in the middle: %+v", d)
			}
			if d := openly(guard, l.honest, signer.GuardCall{}); !d.Allowed {
				t.Errorf("the root's own word: %+v", d)
			}
		})
	}
	guard := guardFrom(t, trusting(t, l.owner, nil, map[string]any{did: l.known.pin(t, true)}, block(did, "")), fresh())
	if d := openly(guard, l.known.act(t, l.kept), signer.GuardCall{}); !d.Allowed {
		t.Errorf("a pinned key: %+v", d)
	}
	if d := openly(guard, l.call, signer.GuardCall{}); d.Allowed {
		t.Errorf("a lent key against a pinned one: %+v", d)
	}
}

// noSessions takes calls with no live pass on the routine tier alone.
var noSessions = map[string]any{"defaultTier": "routine", "tiers": map[string]any{
	"routine": map[string]any{"requireSession": false},
}}

// oneWorkspace is a peer check of a server's own that knows one agent.
type oneWorkspace struct{ did string }

func (w oneWorkspace) Refusal(issuer, peer string, _ any, _ signer.PeerKeys, _ time.Time) string {
	if issuer == w.did && peer == "spiffe://a/b" {
		return ""
	}
	return "the mTLS peer SPIFFE ID does not match the binding"
}

// tellingWorkspace says whom it knows, too.
type tellingWorkspace struct{ oneWorkspace }

func (w tellingWorkspace) SpiffeIDs(did string) []string {
	if did == w.did {
		return []string{"spiffe://a/b"}
	}
	return nil
}

func TestTheAdapterAndThePeerCheckNameCallers(t *testing.T) {
	realPQDefaults(t)
	l := lend(t)
	document := trusting(t, l.owner, nil, nil)
	plain := guardFrom(t, document)
	if d := openly(plain, l.call, signer.GuardCall{CallersByName: []string{l.known.DID()}}); d.Allowed {
		t.Errorf("the adapter names it: %+v", d)
	}
	if d := openly(plain, l.call, signer.GuardCall{CallersByName: []string{l.owner.DID()}}); !d.Allowed {
		t.Errorf("the adapter names another: %+v", d)
	}
	workspace := oneWorkspace{l.known.DID()}
	for says, check := range map[string]signer.PeerCheck{
		"Add SpiffeIDs(did string) []string": workspace,
		"trust.keys":                         tellingWorkspace{workspace},
	} {
		guard := guardFrom(t, document, signer.WithGuardPeerCheck(check),
			signer.WithGuardReplayStore(signer.NewMemoryReplayStore(100)))
		peer := signer.GuardCall{PeerSpiffeID: "spiffe://a/b"}
		if d := openly(guard, l.call, peer); d.Allowed || !strings.Contains(d.Note, says) {
			t.Errorf("%s: a lent key: %+v", says, d)
		}
		if d := openly(guard, l.middle, peer); d.Allowed {
			t.Errorf("%s: a lent key in the middle: %+v", says, d)
		}
		if d := openly(guard, l.honest, peer); !d.Allowed {
			t.Errorf("%s: the root's own word: %+v", says, d)
		}
	}
}

// With requireSuites asking for ML-DSA, a peer check that cannot say whom it
// knows may know a helper under a card, whose key only the lead's grant names.
func TestUnderACardASuiteAskedForByNameNeedsTheNames(t *testing.T) {
	realPQDefaults(t)
	owner, lead, helper := newParty(t), newParty(t), newParty(t)
	store, err := signer.NewMemoryJobStore("")
	if err != nil {
		t.Fatal(err)
	}
	card, err := owner.JobCard("Read the docs", signer.JobCardOptions{
		To: lead.DID(), Tools: []signer.JobTool{{Name: "read", Arguments: []string{"page"}}}, Target: "acme",
		Store: store, Approve: func(string, map[string]any) bool { return true },
	})
	if err != nil {
		t.Fatal(err)
	}
	intent := card["credentialSubject"].(map[string]any)["intent"].(map[string]any)
	chain, err := lead.Delegate(signer.DelegateOptions{
		Action: "read", Target: "acme", Resource: intent["resource"].(string), To: helper.line(t),
		ParentChain: []map[string]any{card}, ValidSeconds: 60,
	})
	if err != nil {
		t.Fatal(err)
	}
	asks := func(check signer.PeerCheck, pinned []party, suites ...string) signer.GuardDecision {
		t.Helper()
		call, err := helper.SignCall("read", map[string]any{"page": "q3"},
			signer.SignCallOptions{ParentChain: chain, PostQuantum: signer.Bool(true)})
		if err != nil {
			t.Fatal(err)
		}
		keys := map[string]any{lead.DID(): lead.pin(t, true)}
		for _, who := range pinned {
			keys[who.DID()] = who.pin(t, true)
		}
		document := trusting(t, owner, map[string]any{"credential": map[string]any{"requireSuites": suites}}, keys)
		guard := guardFrom(t, document, signer.WithGuardPeerCheck(check), signer.WithGuardJobStore(store))
		return guard.CheckCall(call, signer.CheckCallOptions{PeerSpiffeID: "spiffe://a/b"})
	}
	const both = "mldsa44-jcs-2024"
	workspace := oneWorkspace{helper.DID()}
	if d := asks(workspace, nil, "eddsa-jcs-2022", both); d.Allowed || !strings.Contains(d.Note, "Add SpiffeIDs(did") {
		t.Errorf("the check cannot say: %+v", d)
	}
	if d := asks(workspace, []party{helper}, "eddsa-jcs-2022", both); !d.Allowed {
		t.Errorf("the helper is pinned: %+v", d)
	}
	if d := asks(tellingWorkspace{oneWorkspace{"did:web:other.example"}}, nil, "eddsa-jcs-2022", both); strings.Contains(d.Note, "Add SpiffeIDs(did") {
		t.Errorf("the check can say: %+v", d)
	}
	// The policy asks for both signatures with no suite by name too.
	if d := asks(workspace, nil, "eddsa-jcs-2022"); d.Allowed || !strings.Contains(d.Note, "Add SpiffeIDs(did") {
		t.Errorf("no suite asked for: %+v", d)
	}
}

func TestAHasuraRoleForOneDIDIsForThatAgentAlone(t *testing.T) {
	realPQDefaults(t)
	owner, lead, known := newParty(t), newParty(t), newParty(t)
	const endpoint = "https://api.acme.example/graphql"
	pass := func(from party, to string, under []map[string]any) []map[string]any {
		chain, err := from.Delegate(signer.DelegateOptions{
			Action: signer.HasuraAction, Target: "acme", Resource: endpoint, To: to, ParentChain: under, ValidSeconds: 600,
		})
		if err != nil {
			t.Fatal(err)
		}
		return chain
	}
	borrowed := known.forged(t)
	call, err := borrowed.Sign(signer.SignOptions{
		Intent:      map[string]any{"action": signer.HasuraAction, "target": "acme", "resource": endpoint},
		ParentChain: pass(lead, borrowed.line(t), pass(owner, lead.line(t), nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	text, err := json.Marshal(call)
	if err != nil {
		t.Fatal(err)
	}
	ask := func(roles map[string]string) (bool, map[string]string) {
		hook, err := signer.NewHasuraWebhook(guardFrom(t, trusting(t, owner, nil, nil)),
			signer.HasuraOptions{Resource: endpoint, Roles: signer.RoleMapping{DIDRoles: roles}})
		if err != nil {
			t.Fatal(err)
		}
		return hook.Authenticate(http.Header{signer.HasuraCredentialHeader: {string(text)}})
	}
	if ok, session := ask(map[string]string{known.DID(): "admin"}); ok {
		t.Errorf("a lent key got the role: %v", session)
	}
	if ok, session := ask(nil); !ok || session["X-Hasura-Vouch-Key-Named-By"] != lead.DID() {
		t.Errorf("no role for it: %v %v", ok, session)
	}
}

func TestAStricterTierHoldsForWhoeverActsUnderIt(t *testing.T) {
	realPQDefaults(t)
	owner, strict, below, vitals := newParty(t), newParty(t), newParty(t), newParty(t)
	guard := guardFrom(t, trusting(t, owner, map[string]any{
		"heartbeat": map[string]any{"vitals": []any{vitals.DID()}}, "freshness": noSessions,
	}, map[string]any{vitals.DID(): vitals.pin(t, true)}, block(strict.DID(), "critical")))
	under := strict.grant(t, below.line(t), owner.grant(t, strict.line(t), nil))
	if d := guard.Check(below.act(t, under), readDocs); d.Allowed {
		t.Errorf("under the stricter agent: %+v", d)
	}
	if d := guard.Check(below.act(t, owner.grant(t, below.line(t), nil)), readDocs); !d.Allowed {
		t.Errorf("under the company alone: %+v", d)
	}
}
