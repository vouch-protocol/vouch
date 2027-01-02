package signer_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/policy"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// The inputs of the two shared guard cases "documents: a listed issuer has a
// post-quantum key, and signs without it" and the same for a pinned issuer
// (test-vectors/guard-decision).
type documentCase struct {
	Now        time.Time      `json:"now"`
	Credential string         `json:"credential"`
	Listed     string         `json:"listed"`
	Pinned     string         `json:"pinned"`
	Document   map[string]any `json:"document"`
}

const (
	documentDID = "did:web:agent.example"
	documentURL = "https://agent.example/.well-known/did.json"
)

func sharedDocumentCase(t *testing.T) documentCase {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "post-quantum-document.json"))
	if err != nil {
		t.Fatal(err)
	}
	var given documentCase
	if err := json.Unmarshal(raw, &given); err != nil {
		t.Fatal(err)
	}
	return given
}

// firstKey is the key a host with the older key resolver reads out of the
// document: the Ed25519 one.
func (c documentCase) firstKey(t *testing.T) ed25519.PublicKey {
	t.Helper()
	method := c.Document["verificationMethod"].([]any)[0].(map[string]any)
	_, raw, err := signer.MultikeyDecode(method["publicKeyMultibase"].(string))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (c documentCase) guard(t *testing.T, policyText string, opts ...signer.GuardOption) *signer.Guard {
	t.Helper()
	p, err := policy.Parse([]byte(policyText), filepath.Join(t.TempDir(), "test"), func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	g, err := p.Guard(append([]signer.GuardOption{
		signer.WithGuardClock(func() time.Time { return c.Now }),
		signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)),
		signer.WithGuardLog(nil),
	}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// documentHost serves DID documents by URL and writes down what was asked.
type documentHost struct {
	documents map[string]map[string]any
	asked     []string
}

func (h *documentHost) fetch(url string) (map[string]any, error) {
	h.asked = append(h.asked, url)
	if document, ok := h.documents[url]; ok {
		return document, nil
	}
	return nil, errors.New("not found")
}

// An agent whose DID document lists a post-quantum key signs with that key
// too. A credential without that proof is refused, whether the agent is listed
// or its Ed25519 key is pinned.
func TestAGuardAsksForThePostQuantumKeyInTheDocument(t *testing.T) {
	given := sharedDocumentCase(t)
	key := given.firstKey(t)
	resolver := signer.WithGuardKeyResolver(func(string) (ed25519.PublicKey, error) { return key, nil })
	for name, tc := range map[string]struct {
		policy string
		opts   []signer.GuardOption
	}{
		"a listed issuer":                          {given.Listed, nil},
		"a listed issuer, with a key resolver too": {given.Listed, []signer.GuardOption{resolver}},
		"a pinned issuer":                          {given.Pinned, nil},
		"a pinned issuer, with a key resolver too": {given.Pinned, []signer.GuardOption{resolver}},
	} {
		host := &documentHost{documents: map[string]map[string]any{documentURL: given.Document}}
		g := given.guard(t, tc.policy, append(tc.opts, signer.WithGuardDIDDocumentFetcher(host.fetch))...)
		d := g.Check(given.Credential, call("read", "reports/q3"))
		if d.Allowed || d.Reason != signer.GuardReasonDidNotVerify || d.Detail != signer.GuardDetailFailed || d.Note != "" {
			t.Errorf("%s: %+v", name, d)
		}
		if d.Issuer != documentDID || d.Passport != nil {
			t.Errorf("%s: %+v", name, d)
		}
		if len(host.asked) != 1 || host.asked[0] != documentURL {
			t.Errorf("%s: asked for %v", name, host.asked)
		}
	}
	// The guard gives one reason for every failed check, so check both halves:
	// every key in the document can be read (the case is not about a key
	// written in a form the core refuses), and the verifier says the
	// post-quantum proof is missing.
	for _, method := range given.Document["verificationMethod"].([]any) {
		multibase := method.(map[string]any)["publicKeyMultibase"].(string)
		algorithm, _, err := signer.MultikeyDecode(multibase)
		if err != nil || (algorithm != "Ed25519" && algorithm != signer.AlgorithmMLDSA44) {
			t.Errorf("%s: %q %v", method.(map[string]any)["id"], algorithm, err)
		}
	}
	var credential map[string]any
	if err := json.Unmarshal([]byte(given.Credential), &credential); err != nil {
		t.Fatal(err)
	}
	host := &documentHost{documents: map[string]map[string]any{documentURL: given.Document}}
	ok, _, reason, err := signer.VerifyWithReason(credential,
		signer.WithDIDDocumentFetcher(host.fetch),
		signer.WithNow(given.Now.UTC().Format(time.RFC3339)),
		signer.WithoutReplayStore())
	if ok || err != nil || reason != "a post-quantum proof is required" {
		t.Errorf("why: %v %q %v", ok, reason, err)
	}
}

// The document is what asks for the second proof: with the post-quantum key
// taken out of assertionMethod, the same credential is allowed, once.
func TestAGuardAsksOnlyForKeysTheDocumentListsForSigning(t *testing.T) {
	given := sharedDocumentCase(t)
	document := map[string]any{}
	for name, value := range given.Document {
		document[name] = value
	}
	ids := document["assertionMethod"].([]any)
	document["assertionMethod"], document["authentication"] = ids[:1], ids
	for name, text := range map[string]string{"listed": given.Listed, "pinned": given.Pinned} {
		host := &documentHost{documents: map[string]map[string]any{documentURL: document}}
		g := given.guard(t, text, signer.WithGuardDIDDocumentFetcher(host.fetch))
		if d := g.Check(given.Credential, call("read", "reports/q3")); !d.Allowed || d.RuleID != "read-reports" {
			t.Errorf("%s: %+v", name, d)
		}
		if d := g.Check(given.Credential, call("read", "reports/q3")); d.Allowed || d.Reason != signer.GuardReasonAlreadyUsed {
			t.Errorf("%s, a second time: %+v", name, d)
		}
	}
}

// A guard made with the key resolver alone, or with pinned keys and no fetcher,
// gives the answers it always gave.
func TestAGuardWithTheKeyResolverAloneKeepsItsAnswers(t *testing.T) {
	given := sharedDocumentCase(t)
	key := given.firstKey(t)
	asked := []string{}
	resolver := func(did string) (ed25519.PublicKey, error) { asked = append(asked, did); return key, nil }
	for name, text := range map[string]string{"listed": given.Listed, "pinned": given.Pinned} {
		for _, opts := range [][]signer.GuardOption{
			{signer.WithGuardKeyResolver(resolver)},
			{signer.WithGuardKeyResolver(resolver), signer.WithGuardDIDDocumentFetcher(nil), signer.WithGuardDIDLogFetcher(nil)},
		} {
			if d := given.guard(t, text, opts...).Check(given.Credential, call("read", "reports/q3")); !d.Allowed {
				t.Errorf("%s: %+v", name, d)
			}
		}
	}
	if want := []string{documentDID, documentDID}; !reflect.DeepEqual(asked, want) {
		t.Errorf("the resolver was asked for %v, want %v", asked, want)
	}
	// Nothing to look the key up with: refused, as before.
	d := given.guard(t, given.Listed).Check(given.Credential, call("read", "reports/q3"))
	if d.Allowed || d.Reason != signer.GuardReasonDidNotVerify {
		t.Errorf("no resolver and no fetcher: %+v", d)
	}
}

// What a document that is missing or wrong does: a listed issuer has no other
// key, so it is refused. A pinned one is checked with its pinned key when the
// document cannot be fetched, and refused when it names somebody else.
func TestAGuardAndADocumentItCannotUse(t *testing.T) {
	given := sharedDocumentCase(t)
	theirs := map[string]any{}
	for name, value := range given.Document {
		theirs[name] = value
	}
	theirs["id"] = "did:web:other.example"
	deep := map[string]any{"id": documentDID}
	for i, at := 0, deep; i < 600; i++ {
		next := map[string]any{}
		at["service"], at = next, next
	}
	for name, tc := range map[string]struct {
		fetch          signer.DIDDocumentFetcher
		listed, pinned bool
	}{
		"not fetched":        {func(string) (map[string]any, error) { return nil, errors.New("offline") }, false, true},
		"nil":                {func(string) (map[string]any, error) { return nil, nil }, false, true},
		"an error and a doc": {func(string) (map[string]any, error) { return given.Document, errors.New("offline") }, false, true},
		"empty":              {func(string) (map[string]any, error) { return map[string]any{}, nil }, false, false},
		"somebody else's":    {func(string) (map[string]any, error) { return theirs, nil }, false, false},
		"no keys for signing": {func(string) (map[string]any, error) {
			return map[string]any{"id": documentDID, "verificationMethod": given.Document["verificationMethod"]}, nil
		}, false, true},
		"nested too deeply": {func(string) (map[string]any, error) { return deep, nil }, false, false},
		"not JSON values":   {func(string) (map[string]any, error) { return map[string]any{"id": documentDID, "x": func() {}}, nil }, false, false},
		"a panic":           {func(string) (map[string]any, error) { panic("broken fetcher") }, false, false},
	} {
		for text, allowed := range map[string]bool{given.Listed: tc.listed, given.Pinned: tc.pinned} {
			d := given.guard(t, text, signer.WithGuardDIDDocumentFetcher(tc.fetch)).Check(given.Credential, call("read", "reports/q3"))
			if d.Allowed != allowed {
				t.Errorf("%s (pinned %v): %+v, want allowed %v", name, text == given.Pinned, d, allowed)
			}
			if !allowed && d.Reason != signer.GuardReasonDidNotVerify {
				t.Errorf("%s: %+v", name, d)
			}
		}
	}
}

// A guard with both options takes a did:web agent's keys from its document
// alone. The key resolver is not asked instead: not when the document cannot be
// fetched, and not when the policy turns lookups off. A guard with the key
// resolver alone keeps asking it, with lookups on or off.
func TestAGuardWithADocumentFetcherDoesNotFallBackOnTheKeyResolver(t *testing.T) {
	given := sharedDocumentCase(t)
	key := given.firstKey(t)
	off := strings.Replace(given.Listed, `"version":1`, `"version":1,"network":{"didResolution":false}`, 1)
	for name, tc := range map[string]struct {
		policy    string
		documents bool // the agent's document can be fetched
		fetched   int
	}{
		"lookups on, no document":   {given.Listed, false, 1},
		"lookups on, the document":  {given.Listed, true, 1},
		"lookups off, no document":  {off, false, 0},
		"lookups off, the document": {off, true, 0},
	} {
		host := &documentHost{}
		if tc.documents {
			host.documents = map[string]map[string]any{documentURL: given.Document}
		}
		asked := 0
		resolver := signer.WithGuardKeyResolver(func(string) (ed25519.PublicKey, error) { asked++; return key, nil })
		g := given.guard(t, tc.policy, signer.WithGuardDIDDocumentFetcher(host.fetch), resolver)
		d := g.Check(given.Credential, call("read", "reports/q3"))
		if d.Allowed || d.Reason != signer.GuardReasonDidNotVerify || asked != 0 || len(host.asked) != tc.fetched {
			t.Errorf("%s: %+v, the resolver was asked %d times, the fetcher for %v", name, d, asked, host.asked)
		}
		// The key resolver alone: one key, one signature, as before.
		if d := given.guard(t, tc.policy, resolver).Check(given.Credential, call("read", "reports/q3")); !d.Allowed || asked != 1 {
			t.Errorf("%s, the resolver alone: %+v, asked %d times", name, d, asked)
		}
	}
}

// The same for a grant issuer: with both options and lookups off, a did:web
// company's grant is not checked with the key resolver's one key.
func TestAGuardWithBothOptionsAsksNoResolverForAGrantIssuer(t *testing.T) {
	company, agent := newWebParty(t, "did:web:company.example"), newParty(t)
	grant := signedBy(t, company.sign.Sign, signer.SignOptions{
		Intent: map[string]any{"action": "read", "target": guardTarget, "resource": "a", "delegatee": agent.did}, ValidSeconds: 3600,
	})
	cred := signedBy(t, agent.sign.Sign, signer.SignOptions{
		Intent: map[string]any{"action": "read", "target": guardTarget, "resource": "a"}, ParentChain: []map[string]any{grant}, ValidSeconds: 60,
	})
	for name, tc := range map[string]struct {
		lookups bool
		fetched int
	}{"lookups on": {true, 1}, "lookups off": {false, 0}} {
		for _, both := range []bool{true, false} {
			host := &documentHost{documents: map[string]map[string]any{company.url: company.document}}
			asked := 0
			opts := []signer.GuardOption{
				signer.WithGuardLog(nil), signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)),
				signer.WithGuardKeyResolver(func(did string) (ed25519.PublicKey, error) {
					if did != company.sign.DID() {
						return nil, nil
					}
					asked++
					return company.sign.PublicKeyEd25519(), nil
				}),
			}
			if both {
				opts = append(opts, signer.WithGuardDIDDocumentFetcher(host.fetch))
			}
			g, err := loadPolicy(t, map[string]any{
				"target": guardTarget, "rules": allowAll, "checks": map[string]any{"revocation": false},
				"trust": map[string]any{"roots": []any{company.sign.DID()}}, "network": map[string]any{"didResolution": tc.lookups},
			}).Guard(opts...)
			if err != nil {
				t.Fatal(err)
			}
			d := g.Check(cred, call("read", "a"))
			if both && (d.Allowed || asked != 0 || len(host.asked) != tc.fetched) {
				t.Errorf("%s, both options: %+v, the resolver was asked %d times, the fetcher for %v", name, d, asked, host.asked)
			}
			// The key resolver alone gives its one key, as before.
			if !both && (!d.Allowed || asked != 1) {
				t.Errorf("%s, the resolver alone: %+v, asked %d times", name, d, asked)
			}
		}
	}
}

// A pinned agent whose credential carries a post-quantum proof that no key at
// hand can check is refused in plain words, as an agent that is not pinned is:
// no note, and nothing more in the log line.
func TestAPinnedAgentWithAPostQuantumProofAndNoKeyForItIsRefusedPlainly(t *testing.T) {
	agent := newWebParty(t, "did:web:agent.example")
	key, _ := agent.sign.PublicKeyMultikey()
	dual := signedBy(t, agent.sign.SignPostQuantum, signer.SignOptions{
		Intent: map[string]any{"action": "read", "target": guardTarget, "resource": "a"},
	})
	bare := map[string]any{"id": agent.sign.DID(), "verificationMethod": agent.document["verificationMethod"], "assertionMethod": agent.document["assertionMethod"].([]any)[:1]}
	for name, fetch := range map[string]signer.DIDDocumentFetcher{
		"no fetcher":                      nil,
		"the document cannot be fetched":  func(string) (map[string]any, error) { return nil, errors.New("offline") },
		"the document lists one key only": func(string) (map[string]any, error) { return bare, nil },
	} {
		for trust, by := range map[string]map[string]any{
			"pinned": {"keys": map[string]any{agent.sign.DID(): key}},
			"listed": {"issuers": []any{agent.sign.DID()}},
		} {
			line := ""
			g, err := loadPolicy(t, map[string]any{
				"target": guardTarget, "rules": allowAll, "checks": map[string]any{"revocation": false}, "trust": by,
			}).Guard(signer.WithGuardDIDDocumentFetcher(fetch), signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)),
				signer.WithGuardLog(func(l string, _ signer.GuardDecision) { line = l }))
			if err != nil {
				t.Fatal(err)
			}
			d := g.Check(dual, call("read", "a"))
			if d.Allowed || d.Reason != signer.GuardReasonDidNotVerify || d.Detail != signer.GuardDetailFailed || d.Note != "" {
				t.Errorf("%s, %s: %+v", name, trust, d)
			}
			if strings.Contains(line, "[") || !strings.HasSuffix(line, "("+signer.GuardDetailFailed+")") {
				t.Errorf("%s, %s: the log line is %q", name, trust, line)
			}
		}
	}
}

// Nothing is asked for: an issuer the policy does not accept, a host outside
// network.fetchHosts, network.didResolution false, a call that is refused
// before its credential is verified, or a DID that is no did:web.
func TestAGuardDoesNotAskForADocumentItMayNot(t *testing.T) {
	given := sharedDocumentCase(t)
	with := func(text, member string) string {
		return strings.Replace(text, `"version":1`, `"version":1,`+member, 1)
	}
	for name, tc := range map[string]struct {
		policy  string
		call    signer.GuardCall
		allowed bool
		reason  string
	}{
		"an issuer that is not accepted": {
			strings.Replace(given.Listed, documentDID, "did:web:friend.example", 1), call("read", "reports/q3"), false, signer.GuardReasonUntrustedIssuer,
		},
		"another host than the listed ones": {
			with(given.Listed, `"network":{"fetchHosts":["friend.example"]}`), call("read", "reports/q3"), false, signer.GuardReasonDidNotVerify,
		},
		"another port of the listed host": {
			with(given.Listed, `"network":{"fetchHosts":["agent.example:8443"]}`), call("read", "reports/q3"), false, signer.GuardReasonDidNotVerify,
		},
		"a pinned issuer on another host": {
			with(given.Pinned, `"network":{"fetchHosts":["friend.example"]}`), call("read", "reports/q3"), true, "",
		},
		"no lookups at all, listed": {
			with(given.Listed, `"network":{"didResolution":false}`), call("read", "reports/q3"), false, signer.GuardReasonDidNotVerify,
		},
		"no lookups at all, pinned": {
			with(given.Pinned, `"network":{"didResolution":false}`), call("read", "reports/q3"), true, "",
		},
		"another call than the signed one": {given.Listed, call("read", "reports/q4"), false, signer.GuardReasonMismatch},
	} {
		host := &documentHost{documents: map[string]map[string]any{documentURL: given.Document}}
		d := given.guard(t, tc.policy, signer.WithGuardDIDDocumentFetcher(host.fetch)).Check(given.Credential, tc.call)
		if d.Allowed != tc.allowed || d.Reason != tc.reason {
			t.Errorf("%s: %+v", name, d)
		}
		if len(host.asked) != 0 {
			t.Errorf("%s: asked for %v", name, host.asked)
		}
	}
	// The listed host is asked, by either spelling of its port.
	for _, listed := range []string{"agent.example", "AGENT.example:443"} {
		host := &documentHost{documents: map[string]map[string]any{documentURL: given.Document}}
		g := given.guard(t, with(given.Pinned, `"network":{"fetchHosts":["`+listed+`"]}`), signer.WithGuardDIDDocumentFetcher(host.fetch))
		if d := g.Check(given.Credential, call("read", "reports/q3")); d.Allowed || len(host.asked) != 1 {
			t.Errorf("%s: %+v, asked for %v", listed, d, host.asked)
		}
	}
}

// webParty is a did:web identity with both keys, and the document it publishes.
type webParty struct {
	seed     []byte
	sign     *signer.Signer
	document map[string]any
	url      string
}

func newWebParty(t *testing.T, did string) webParty {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	s, err := signer.New(signer.Config{DID: did, Ed25519Seed: seed, DefaultExpirySeconds: 300, MLDSAPrivateKey: signer.MLDSATestKey(t)})
	if err != nil {
		t.Fatal(err)
	}
	ed, err := s.PublicKeyMultikey()
	if err != nil {
		t.Fatal(err)
	}
	ml, err := s.PublicKeyMLDSAMultikey()
	if err != nil {
		t.Fatal(err)
	}
	url, err := signer.DIDWebDocumentURL(did)
	if err != nil {
		t.Fatal(err)
	}
	method := func(id, key string) any {
		return map[string]any{"id": id, "type": "Multikey", "controller": did, "publicKeyMultibase": key}
	}
	return webParty{seed: seed, sign: s, url: url, document: map[string]any{
		"id":                 did,
		"verificationMethod": []any{method(s.VerificationMethodID(), ed), method(s.MLDSAVerificationMethodID(), ml)},
		"assertionMethod":    []any{s.VerificationMethodID(), s.MLDSAVerificationMethodID()},
	}}
}

func signedBy(t *testing.T, sign func(signer.SignOptions) (map[string]any, error), opts signer.SignOptions) map[string]any {
	t.Helper()
	cred, err := sign(opts)
	if err != nil {
		t.Fatal(err)
	}
	return cred
}

// spoiled is cred with the first letters of one proof's value swapped.
func spoiled(t *testing.T, cred map[string]any, member int) map[string]any {
	t.Helper()
	raw, err := json.Marshal(cred)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	proof := out["proof"].([]any)[member].(map[string]any)
	value := proof["proofValue"].(string)
	proof["proofValue"] = value[:20] + map[bool]string{true: "2", false: "3"}[value[20] != '2'] + value[21:]
	return out
}

// Both proofs are checked with the keys in the document: a good pair is
// allowed, and a changed proof, a proof of another key and a proof left out are
// each refused, for a listed and for a pinned issuer.
func TestAGuardChecksBothProofsWithTheDocumentsKeys(t *testing.T) {
	agent, other := newWebParty(t, "did:web:agent.example"), newWebParty(t, "did:web:agent.example")
	key, _ := agent.sign.PublicKeyMultikey()
	intent := map[string]any{"action": "read", "target": guardTarget, "resource": "a"}
	dual := signedBy(t, agent.sign.SignPostQuantum, signer.SignOptions{Intent: intent})
	proofs := dual["proof"].([]any)
	one := map[string]any{}
	for name, value := range dual {
		one[name] = value
	}
	one["proof"] = proofs[0]
	mixed := map[string]any{}
	for name, value := range dual {
		mixed[name] = value
	}
	mixed["proof"] = []any{proofs[0], signedBy(t, other.sign.SignPostQuantum, signer.SignOptions{Intent: intent})["proof"].([]any)[1]}
	for trust, by := range map[string]map[string]any{
		"listed": {"issuers": []any{agent.sign.DID()}},
		"pinned": {"keys": map[string]any{agent.sign.DID(): key}},
	} {
		for name, tc := range map[string]struct {
			credential any
			allowed    bool
		}{
			"a proof left out":                   {one, false},
			"a changed Ed25519 proof":            {spoiled(t, dual, 0), false},
			"a changed post-quantum proof":       {spoiled(t, dual, 1), false},
			"the post-quantum proof of somebody": {mixed, false},
			"both proofs":                        {dual, true},
		} {
			host := &documentHost{documents: map[string]map[string]any{agent.url: agent.document}}
			p := loadPolicy(t, map[string]any{
				"target": guardTarget, "rules": allowAll, "checks": map[string]any{"revocation": false}, "trust": by,
			})
			g, err := p.Guard(signer.WithGuardDIDDocumentFetcher(host.fetch), signer.WithGuardLog(nil),
				signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)))
			if err != nil {
				t.Fatal(err)
			}
			if d := g.Check(tc.credential, call("read", "a")); d.Allowed != tc.allowed {
				t.Errorf("%s, %s: %+v", trust, name, d)
			}
			if len(host.asked) != 1 {
				t.Errorf("%s, %s: asked for %v", trust, name, host.asked)
			}
		}
	}
}

// The same for each grant: a company and a team lead with did:web documents
// that list a post-quantum key, and an agent with a did:key under them.
func TestAGuardAsksForThePostQuantumProofOfEveryGrant(t *testing.T) {
	company, lead := newWebParty(t, "did:web:company.example"), newWebParty(t, "did:web:lead.example:team%2D1")
	agent := newParty(t)
	companyKey, _ := company.sign.PublicKeyMultikey()
	grant := func(p webParty, both bool, to string, parent ...map[string]any) map[string]any {
		sign := p.sign.Sign
		if both {
			sign = p.sign.SignPostQuantum
		}
		return signedBy(t, sign, signer.SignOptions{
			Intent:      map[string]any{"action": "read", "target": guardTarget, "resource": "a", "delegatee": to},
			ParentChain: parent, ValidSeconds: 3600,
		})
	}
	for name, tc := range map[string]struct {
		company, lead bool
		allowed       bool
		asked         []string
	}{
		"both grants with both proofs": {true, true, true, []string{company.url, lead.url}},
		"the company's with one":       {false, true, false, []string{company.url}},
		"the lead's with one":          {true, false, false, []string{company.url, lead.url}},
	} {
		first := grant(company, tc.company, lead.sign.DID())
		chain, err := signer.GrantChain([]map[string]any{first}, grant(lead, tc.lead, agent.did, first))
		if err != nil {
			t.Fatal(err)
		}
		cred := signedBy(t, agent.sign.Sign, signer.SignOptions{
			Intent: map[string]any{"action": "read", "target": guardTarget, "resource": "a"}, ParentChain: chain, ValidSeconds: 60,
		})
		for trust, by := range map[string]map[string]any{
			"listed": {"roots": []any{company.sign.DID()}},
			"pinned": {"roots": []any{company.sign.DID()}, "keys": map[string]any{company.sign.DID(): companyKey}},
		} {
			host := &documentHost{documents: map[string]map[string]any{company.url: company.document, lead.url: lead.document}}
			p := loadPolicy(t, map[string]any{
				"target": guardTarget, "rules": allowAll, "checks": map[string]any{"revocation": false}, "trust": by,
			})
			g, err := p.Guard(signer.WithGuardDIDDocumentFetcher(host.fetch), signer.WithGuardLog(nil),
				signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)))
			if err != nil {
				t.Fatal(err)
			}
			if d := g.Check(cred, call("read", "a")); d.Allowed != tc.allowed {
				t.Errorf("%s, %s: %+v", trust, name, d)
			}
			// The lead is looked up only after the company's grant to it verified.
			if !reflect.DeepEqual(host.asked, tc.asked) {
				t.Errorf("%s, %s: asked for %v, want %v", trust, name, host.asked, tc.asked)
			}
		}
	}
}

// VerifyWith with the fetcher alone: the same rules without a guard.
func TestVerifyWithReadsTheDocument(t *testing.T) {
	agent := newWebParty(t, "did:web:agent.example%3A8443:users:one")
	if agent.url != "https://agent.example:8443/users/one/did.json" {
		t.Fatal(agent.url)
	}
	intent := map[string]any{"action": "read", "target": guardTarget, "resource": "a"}
	one := signedBy(t, agent.sign.Sign, signer.SignOptions{Intent: intent})
	dual := signedBy(t, agent.sign.SignPostQuantum, signer.SignOptions{Intent: intent})
	host := &documentHost{documents: map[string]map[string]any{agent.url: agent.document}}
	fetch := signer.WithDIDDocumentFetcher(host.fetch)
	key := signer.WithPublicKey(agent.sign.PublicKeyEd25519())
	resolver := signer.WithKeyResolver(func(string) (ed25519.PublicKey, error) { return agent.sign.PublicKeyEd25519(), nil })
	for name, opts := range map[string][]signer.VerifyOption{
		"alone": {fetch}, "with the key": {fetch, key}, "with a key resolver": {fetch, resolver},
	} {
		opts = append(opts, signer.WithoutReplayStore())
		if ok, _, reason, err := signer.VerifyWithReason(one, opts...); ok || err != nil || reason != "a post-quantum proof is required" {
			t.Errorf("one proof, %s: %v %q %v", name, ok, reason, err)
		}
		if ok, passport, reason, err := signer.VerifyWithReason(dual, opts...); !ok || err != nil || passport.Issuer != agent.sign.DID() {
			t.Errorf("both proofs, %s: %v %q %v", name, ok, reason, err)
		}
	}
	// A failed lookup by the host's own resolver still refuses the DID.
	failing := signer.WithKeyResolver(func(string) (ed25519.PublicKey, error) { return nil, errors.New("offline") })
	if ok, _, err := signer.VerifyWith(dual, fetch, failing, signer.WithoutReplayStore()); ok || err != nil {
		t.Errorf("a resolver that fails: %v %v", ok, err)
	}
	// No document: an invalid credential, and with no fetcher a caller error.
	none := signer.WithDIDDocumentFetcher((&documentHost{}).fetch)
	if ok, _, reason, err := signer.VerifyWithReason(dual, none, signer.WithoutReplayStore()); ok || err != nil || reason == "" {
		t.Errorf("no document: %v %q %v", ok, reason, err)
	}
	if _, _, err := signer.VerifyWith(dual, signer.WithDIDDocumentFetcher(nil), signer.WithoutReplayStore()); !errors.Is(err, signer.ErrNoVerificationKey) {
		t.Errorf("no fetcher: %v", err)
	}
	if ok, _, err := signer.VerifyWith(dual, fetch); !ok || err != nil {
		t.Errorf("the first time: %v %v", ok, err)
	}
	if ok, _, err := signer.VerifyWith(dual, fetch); ok || !errors.Is(err, signer.ErrCredentialAlreadyUsed) {
		t.Errorf("a second time: %v %v", ok, err)
	}
}

// Where a did:web document is, and the DIDs that name no such place (the rules
// of the Python and TypeScript SDKs).
func TestDIDWebDocumentURL(t *testing.T) {
	for did, want := range map[string]string{
		"did:web:example.com":                 "https://example.com/.well-known/did.json",
		"did:web:example.com:user:alice":      "https://example.com/user/alice/did.json",
		"did:web:example.com%3A8443":          "https://example.com:8443/.well-known/did.json",
		"did:web:example.com%3a8443:a":        "https://example.com:8443/a/did.json",
		"did:web:xn--bcher-kva.example:a%20b": "",
		"did:web:xn--bcher-kva.example:a%2Bb": "https://xn--bcher-kva.example/a%2Bb/did.json",
		"did:web:":                            "",
		"did:web:example.com:":                "",
		"did:web:example.com::a":              "",
		"did:web:example.com:..":              "",
		"did:web:example.com:%2e%2e":          "",
		"did:web:example.com:a%2Fb":           "",
		"did:web:example.com/a":               "",
		"did:web:example.com?a":               "",
		"did:web:user@example.com":            "",
		"did:web:example.com%2Fa":             "",
		"did:web:example.com%3A0":             "",
		"did:web:example.com%3A70000":         "",
		"did:web:example.com%3A80%3A80":       "",
		"did:web:127.0.0.1":                   "",
		"did:web:0x7f.1":                      "",
		"did:web:example.com\n":               "",
		"did:webvh:abc:example.com":           "",
		"did:key:z6Mk":                        "",
		"example.com":                         "",
		"":                                    "",
	} {
		got, err := signer.DIDWebDocumentURL(did)
		if got != want || (err != nil) != (want == "") {
			t.Errorf("%q: %q, %v, want %q", did, got, err, want)
		}
	}
}

// A live pass signed with the agent's own key does not vouch for the agent, also
// when the key came from its DID document or a key resolver.
func TestAGuardRefusesALivePassSignedWithTheAgentsOwnKey(t *testing.T) {
	agent, vitals := newWebParty(t, "did:web:agent.example"), newParty(t)
	own, err := signer.DIDKeyFromEd25519(agent.sign.PublicKeyEd25519())
	if err != nil {
		t.Fatal(err)
	}
	sameKey, err := signer.New(signer.Config{DID: own, Ed25519Seed: agent.seed, MLDSAPrivateKey: signer.MLDSATestKey(t)})
	if err != nil {
		t.Fatal(err)
	}
	key := agent.sign.PublicKeyEd25519()
	now := time.Now().UTC().Truncate(time.Second)
	doc := sessionPolicy(party{did: agent.sign.DID()}, party{did: own}, vitals)
	doc["target"], doc["rules"], doc["checks"] = guardTarget, allowAll, map[string]any{"revocation": false}
	host := &documentHost{documents: map[string]map[string]any{agent.url: agent.document}}
	for name, opt := range map[string]signer.GuardOption{
		"a document": signer.WithGuardDIDDocumentFetcher(host.fetch),
		"both": func(g *signer.Guard) {
			signer.WithGuardDIDDocumentFetcher(host.fetch)(g)
			signer.WithGuardKeyResolver(func(did string) (ed25519.PublicKey, error) {
				if did == agent.sign.DID() {
					return key, nil
				}
				return nil, nil
			})(g)
		},
	} {
		g, err := loadPolicy(t, doc).Guard(opt, signer.WithGuardLog(nil),
			signer.WithGuardClock(func() time.Time { return now }), signer.WithGuardReplayStore(signer.NewMemoryReplayStore(0)))
		if err != nil {
			t.Fatal(err)
		}
		// Signed by the agent, under the did:key of the same key.
		self := livePass(t, party{did: own, sign: sameKey}, agent.sign.DID(), now.Add(-time.Second), 300)
		good := livePass(t, vitals, agent.sign.DID(), now.Add(-time.Second), 300)
		for resource, tc := range map[string]struct {
			livePass any
			allowed  bool
		}{"self": {self, false}, "good": {good, true}} {
			cred := signedBy(t, agent.sign.SignPostQuantum, signer.SignOptions{
				Intent: map[string]any{"action": "read", "target": guardTarget, "resource": resource},
			})
			c := call("read", resource)
			c.Tier, c.LivePass = "sensitive", tc.livePass
			d := g.Check(cred, c)
			if d.Allowed != tc.allowed || (!tc.allowed && (d.Reason != signer.GuardReasonNoSession || d.Note != "live_pass_self_issued")) {
				t.Errorf("%s, %s: %+v", name, resource, d)
			}
		}
	}
}
