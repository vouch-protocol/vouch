package policy

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/help"
	"github.com/vouch-protocol/vouch/go-sidecar/signer"
	"github.com/vouch-protocol/vouch/go-sidecar/spiffe"
)

// The guard against the shared vectors at test-vectors/guard-decision, which
// the Python guard made: the same decision for every case, word for word.
// README.md there says what each member is.

type guardCase struct {
	Name        string                    `json:"name"`
	Step        int                       `json:"step"`
	Languages   []string                  `json:"languages"`
	Why         string                    `json:"why"`
	Policy      string                    `json:"policy"`
	Credential  *string                   `json:"credential"`
	Call        map[string]any            `json:"call"`
	Now         time.Time                 `json:"now"`
	RevokedList *string                   `json:"revokedList"`
	Can         []string                  `json:"can"`
	Answers     map[string]map[string]any `json:"answers"`
	Store       string                    `json:"store"`
	EscrowKey   string                    `json:"escrowKey"`
	Spiffe      *struct {
		Bindings     []map[string]any `json:"bindings"`
		TrustDomains []string         `json:"trustDomains"`
	} `json:"spiffe"`
	// AuthorityStates are the authorities' own signed words, the same as in
	// Answers, for an SDK that keeps them itself.
	AuthorityStates []map[string]any `json:"authorityStates"`

	Expect   map[string]any      `json:"expect"`
	Replay   *markedOnce         `json:"replay"`
	Seen     map[string]string   `json:"seen"`
	Asked    map[string][]string `json:"asked"`
	FreeNote bool                `json:"freeNote"`
}

type markedOnce struct {
	Key       string  `json:"key"`
	ExpiresAt float64 `json:"expiresAt"`
}

func readSharedVector(t *testing.T, into any, name ...string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(append([]string{"..", "..", "test-vectors"}, name...)...))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, into); err != nil {
		t.Fatal(err)
	}
}

// vectorHost is what one check may ask for. It writes down what was asked.
type vectorHost struct {
	given  *guardCase
	asked  map[string][]string
	seen   map[string]string
	replay *markedOnce
}

// vectorRecord is the did:webvh version a host has seen, and those it is told
// to keep.
type vectorRecord struct {
	version string
	kept    map[string]string
}

func (r vectorRecord) Get(string) (string, bool) { return r.version, r.version != "" }

func (r vectorRecord) Put(did, version string) error {
	r.kept[did] = version
	return nil
}

func (h *vectorHost) can(kind string) bool { return listed(h.given.Can, kind) }

func listed(names []string, name string) bool {
	for _, each := range names {
		if each == name {
			return true
		}
	}
	return false
}

func (h *vectorHost) get(kind, name string) (any, error) {
	if !h.can(kind) {
		return nil, fmt.Errorf("%s cannot be asked for here", kind)
	}
	if !listed(h.asked[kind], name) {
		h.asked[kind] = append(h.asked[kind], name)
	}
	answer, there := h.given.Answers[kind][name]
	if !there {
		return nil, fmt.Errorf("the case has no answer for %s", name)
	}
	if answer == nil {
		return nil, errors.New("it could not be fetched")
	}
	return answer, nil
}

// key is what a host that looks DIDs up gives a guard: the Ed25519 key the
// DID document lists for signing.
func (h *vectorHost) key(did string) (ed25519.PublicKey, error) {
	var document map[string]any
	switch {
	case !strings.HasPrefix(did, "did:web:") && !strings.HasPrefix(did, "did:webvh:"):
		return nil, nil // it has no document
	case strings.HasPrefix(did, "did:webvh:"):
		answer, err := h.get("logs", did)
		if err != nil {
			return nil, err
		}
		log := answer.(map[string]any)
		version, _ := log["seen"].(string)
		fetch := func(string) ([]byte, error) { return []byte(log["text"].(string)), nil }
		record := vectorRecord{version, h.seen}
		found, err := signer.ResolveDIDWebVH(did, fetch, record, h.given.Now, signer.DIDWebVHOptions{})
		if err != nil {
			return nil, err
		}
		document = found.Document
	default:
		answer, err := h.get("documents", did)
		if err != nil {
			return nil, err
		}
		document = answer.(map[string]any)
	}
	if document["id"] != did {
		return nil, errors.New("the document is another DID's")
	}
	assertions, _ := document["assertionMethod"].([]any)
	methods, _ := document["verificationMethod"].([]any)
	for _, m := range methods {
		method, _ := m.(map[string]any)
		for _, a := range assertions {
			if a != method["id"] {
				continue
			}
			text, _ := method["publicKeyMultibase"].(string)
			if algorithm, raw, err := signer.MultikeyDecode(text); err == nil && algorithm == "Ed25519" {
				return raw, nil
			}
		}
	}
	return nil, errors.New("the document lists no key for signing")
}

func (h *vectorHost) CheckAndMark(string, time.Time) (bool, error) {
	return false, errors.New("the guard has a clock of its own")
}

func (h *vectorHost) CheckAndMarkAt(key string, expiresAt, _ time.Time) (bool, error) {
	h.replay = &markedOnce{key, float64(expiresAt.UnixNano()) / 1e9}
	if h.given.Store == "error" {
		return false, errors.New("the replay store did not answer")
	}
	return h.given.Store == "first" || h.given.Store == "", nil
}

func (h *vectorHost) Epoch(did string) (int64, bool, error) {
	answer, err := h.get("epochs", did)
	if err != nil {
		return 0, false, err
	}
	said := answer.(map[string]any)
	epoch, known := said["epoch"].(float64)
	by, _ := said["by"].(map[string]any)
	for _, each := range by {
		epoch, known = math.Max(epoch, each.(float64)), true
	}
	return int64(epoch), known, nil
}

// publishedEpochs are the epochs the authorities said in states.
func publishedEpochs(t *testing.T, states []map[string]any) *signer.AuthorityEpochs {
	t.Helper()
	trusted := map[string]ed25519.PublicKey{}
	for _, state := range states {
		trusted[state["issuer"].(string)] = nil // a did:key holds its own key
	}
	epochs, err := signer.NewAuthorityEpochs(trusted, signer.AuthorityChecking{RequirePostQuantum: signer.Bool(false)})
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range states {
		if _, err := epochs.Publish(state); err != nil {
			t.Fatal(err)
		}
	}
	return epochs
}

// vectorList is a revoked list that goes bad after the guard was made.
type vectorList struct {
	text    string
	started bool
}

func (l *vectorList) Read() (string, bool, error) {
	if !l.started {
		l.started = true
		return `{"version":1,"revoked":[]}`, true, nil
	}
	return l.text, true, nil
}

func plainValue(t *testing.T, value any) any {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var out any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func orNil(text string) any {
	if text == "" {
		return nil
	}
	return text
}

func passportValue(p *signer.CredentialPassport) any {
	if p == nil {
		return nil
	}
	chain := []signer.DelegationLink{}
	chain = append(chain, p.DelegationChain...)
	said := map[string]any{
		"sub": p.Sub, "issuer": p.Issuer, "validFrom": p.ValidFrom, "validUntil": p.ValidUntil,
		"credentialId": p.CredentialID, "intent": p.Intent, "reputationScore": p.ReputationScore,
		"delegationChain": chain, "parentGrantDigest": orNil(p.ParentGrantDigest),
	}
	if p.KeyNamedBy != "" {
		said["keyNamedBy"] = p.KeyNamedBy
	}
	return said
}

func vectorCall(t *testing.T, given map[string]any) signer.GuardCall {
	t.Helper()
	call := signer.GuardCall{}
	for name, value := range given {
		switch name {
		case "action":
			call.Action = value.(string)
		case "resource":
			call.Resource = value.(string)
		case "target":
			call.Target = value.(string)
		case "tier":
			call.Tier = value.(string)
		case "consume":
			call.Presentation = !value.(bool)
		case "livePass":
			call.LivePass = value
		case "peerSpiffeId":
			call.PeerSpiffeID = value.(string)
		case "amount":
			amount := value.(float64)
			call.Amount = &amount
		default:
			t.Fatalf("the Go guard cannot be told %q", name)
		}
	}
	return call
}

// decideCase is what the guard says to a case, as plain JSON values, and what
// it asked the host for.
func decideCase(t *testing.T, given *guardCase) (map[string]any, *vectorHost) {
	t.Helper()
	host := &vectorHost{given: given, asked: map[string][]string{}, seen: map[string]string{}}
	line := ""
	guard := vectorGuard(t, given, host, &line)
	var credential any
	if given.Credential != nil {
		credential = *given.Credential
	}
	d := guard.Check(credential, vectorCall(t, given.Call))
	tableHelp(t, given.Name, d)
	return decisionValue(t, d, line), host
}

// decisionValue is a decision and its log line as plain JSON values.
func decisionValue(t *testing.T, d signer.GuardDecision, line string) map[string]any {
	t.Helper()
	return plainValue(t, map[string]any{
		"allowed": d.Allowed, "reason": orNil(d.Reason), "detail": orNil(d.Detail),
		"issuer": orNil(d.Issuer), "ruleId": orNil(d.RuleID), "note": orNil(d.Note), "log": line,
		"passport": passportValue(d.Passport),
	}).(map[string]any)
}

// vectorGuard is the guard of a case over its host. extra options are added.
func vectorGuard(t *testing.T, given *guardCase, host *vectorHost, line *string, extra ...signer.GuardOption) *signer.Guard {
	t.Helper()
	p, err := Parse([]byte(given.Policy), filepath.Join(t.TempDir(), "vouch-policy.json"), func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	opts := []signer.GuardOption{
		signer.WithGuardReplayStore(host),
		signer.WithGuardClock(func() time.Time { return given.Now }),
		signer.WithGuardStatusFetcher(func(url string) (map[string]any, error) {
			list, err := host.get("statusLists", url)
			if err != nil {
				return nil, err
			}
			return list.(map[string]any), nil
		}),
		signer.WithGuardLog(func(text string, _ signer.GuardDecision) { *line = text }),
	}
	if p.Network.DIDResolution {
		// The Go guard looks nothing up by itself, so the host reads this
		// setting.
		opts = append(opts, signer.WithGuardKeyResolver(host.key))
	}
	if len(given.AuthorityStates) > 0 {
		// Only the SDK's own epochs can leave out what one authority said.
		opts = append(opts, signer.WithGuardEpochs(publishedEpochs(t, given.AuthorityStates)))
	} else if host.can("epochs") {
		opts = append(opts, signer.WithGuardEpochs(host))
	}
	if host.can("lastPulse") {
		opts = append(opts, signer.WithGuardLastPulse(func(did string) string {
			answer, err := host.get("lastPulse", did)
			if err != nil {
				panic(err) // this function has no error to return
			}
			at, _ := answer.(map[string]any)["at"].(string)
			return at
		}))
	}
	if given.EscrowKey != "" {
		_, raw, err := signer.MultikeyDecode(given.EscrowKey)
		if err != nil {
			t.Fatal(err)
		}
		opts = append(opts, signer.WithGuardEscrowKey(raw))
	}
	if given.Spiffe != nil {
		bindings, err := spiffe.NewBindings(given.Spiffe.Bindings, spiffe.BindingsOptions{TrustDomains: given.Spiffe.TrustDomains})
		if err != nil {
			t.Fatal(err)
		}
		opts = append(opts, signer.WithGuardPeerCheck(bindings))
	}
	settings := p.GuardPolicy()
	if given.RevokedList != nil {
		settings.Revoked = &vectorList{text: *given.RevokedList}
	}
	guard, err := signer.NewGuard(settings, append(opts, extra...)...)
	if err != nil {
		t.Fatal(err)
	}
	return guard
}

// tableHelp checks a decision's help against the shared table, which the
// vectors do not hold.
func tableHelp(t *testing.T, name string, d signer.GuardDecision) {
	t.Helper()
	want := ""
	if !d.Allowed {
		want, _ = help.For(d.Reason, d.Detail)
	}
	if d.Help == want || fromCase(d) {
		return
	}
	t.Errorf("%s: help %q, the shared table says %q", name, d.Help, want)
}

// fromCase reports whether a refusal's help is the table's help for the
// check that failed. A case that names the signed time is taken only when
// the signature holds, because only then is the time the signer's.
func fromCase(d signer.GuardDecision) bool {
	for _, c := range []string{"signature", "key_not_signers", "expired", "not_yet_valid"} {
		text, _ := help.ForCase(d.Reason, d.Detail, c)
		general, _ := help.For(d.Reason, d.Detail)
		if text == general {
			continue
		}
		timed := c == "expired" || c == "not_yet_valid"
		if timed && d.Note != "the signature holds" {
			continue
		}
		if d.Help == text || (timed && strings.HasPrefix(d.Help, text+" ")) {
			return true
		}
	}
	return false
}

// notInGo are the members of a decision the Go guard does not give.
var notInGo = []string{"tier", "code"}

func compareDecision(t *testing.T, given *guardCase, got, expect map[string]any) {
	t.Helper()
	want := map[string]any{}
	for name, value := range expect {
		if !listed(notInGo, name) {
			want[name] = value
		}
	}
	for name := range want {
		if given.FreeNote && (name == "note" || name == "log") {
			continue
		}
		if !reflect.DeepEqual(got[name], want[name]) {
			t.Errorf("%s:\n got %v\nwant %v", name, got[name], want[name])
		}
	}
	if len(got) != len(want) {
		t.Errorf("the decision has %d members, and the vector %d", len(got), len(want))
	}
}

func forGo(t *testing.T, languages []string, why string) {
	t.Helper()
	if languages != nil && !listed(languages, "go") {
		t.Skip(why)
	}
}

func sortedNames(asked map[string][]string) map[string][]string {
	out := map[string][]string{}
	for kind, names := range asked {
		out[kind] = append([]string(nil), names...)
		sort.Strings(out[kind])
	}
	return out
}

// something in goWords: there, and not compared.
const something = "(something)"

// goWords is where the Go guard says something in words of its own, by case:
// exactly these members, with exactly these texts. The answer to the call is
// the vector's.
var goWords = map[string]map[string]any{
	"issuer: not trusted, 256 letters long": {"log": something},
	"call: an action with a new line in it": {"detail": "intent.action is 'read\nALLOW', called 'read'", "log": something},
	"call: an action with a tab in it":      {"detail": "intent.action is 'a\tb', called 'read'", "log": something},
	"call: an action that is an object":     {"detail": `intent.action is {"a":2,"b":1}, called 'read'`, "log": something},
	"call: an action with spaces that do not show": {
		"detail": "intent.action is 'a\u00a0b\u200bc', called 'read'", "log": something,
	},
	"call: a long action of letters with accents": {"detail": something, "log": something},
	"call: a long action of pictures":             {"detail": something, "log": something},
	"call: an action that is 1.0":                 {"detail": "intent.action is 1, called 'read'", "log": something},
	"call: an action that is more than a double can hold exactly": {
		"detail": "intent.action is 9007199254740992, called 'read'", "log": something,
	},
	"call: the call names an empty target, and so does the credential": {
		"reason": "credential does not match request", "detail": "intent.target is '', this server is 'files'",
		"note": nil, "log": something,
	},
	"issuer: not trusted, with half of a letter in it": {
		"detail": "did:web:\ufffd.example", "issuer": "did:web:\ufffd.example", "log": something,
	},
	"grants: a running copy passes its grant on": {"note": nil, "log": something},
	// The host here looks the key up itself, so the guard is told that there is
	// none, and not why. TestADeactivatedDIDIsNamedInTheNote is the guard that
	// reads the log.
	"logs: the DID was given up":                        {"note": nil, "log": something},
	"logs: the DID was given up since its log was seen": {"note": nil, "log": something},
}

func compareWithVector(t *testing.T, given *guardCase, expect map[string]any, replay *markedOnce, seen map[string]string, asked map[string][]string) {
	t.Helper()
	got, host := decideCase(t, given)
	want := map[string]any{}
	for name, value := range expect {
		want[name] = value
	}
	for name, text := range goWords[given.Name] {
		want[name] = text
		if text == something {
			if got[name] == nil || got[name] == "" {
				t.Errorf("%s is empty", name)
			}
			got[name] = something
		}
	}
	compareDecision(t, given, got, want)
	if replay == nil || host.replay == nil {
		if replay != host.replay {
			t.Errorf("replay: got %v, want %v", host.replay, replay)
		}
	} else if host.replay.Key != replay.Key {
		t.Errorf("replay: got the key %s, want %s", host.replay.Key, replay.Key)
	}
	if !reflect.DeepEqual(host.seen, seen) {
		t.Errorf("seen: got %v, want %v", host.seen, seen)
	}
	wantAsked := sortedNames(notPinned(t, given, asked))
	if len(given.AuthorityStates) > 0 {
		delete(wantAsked, "epochs") // they are known, and nobody is asked
	}
	if !reflect.DeepEqual(sortedNames(host.asked), wantAsked) {
		t.Errorf("asked for %v, want %v", host.asked, wantAsked)
	}
}

// notPinned is asked without the DIDs whose key the policy pins: the Go guard
// asks its host for a key, and it has that one.
func notPinned(t *testing.T, given *guardCase, asked map[string][]string) map[string][]string {
	t.Helper()
	p, err := Parse([]byte(given.Policy), filepath.Join(t.TempDir(), "vouch-policy.json"), func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]string{}
	for kind, names := range asked {
		for _, name := range names {
			if _, pinned := p.Keys[name]; !pinned || kind != "documents" {
				out[kind] = append(out[kind], name)
			}
		}
	}
	return out
}

type guardVector struct {
	// Waiting names what some languages do not do yet, and why.
	Waiting map[string]struct {
		Languages []string `json:"languages"`
		Why       string   `json:"why"`
	} `json:"waiting"`
	Reasons          []string          `json:"reasons"`
	ReasonsElsewhere map[string]string `json:"reasonsElsewhere"`
	Details          []string          `json:"details"`
	Start            []struct {
		Name      string   `json:"name"`
		Policy    string   `json:"policy"`
		Languages []string `json:"languages"`
		Why       string   `json:"why"`
		Error     *string  `json:"error"`
	} `json:"start"`
	Cases []*guardCase `json:"cases"`
}

func readGuardVector(t *testing.T) guardVector {
	t.Helper()
	var vector guardVector
	readSharedVector(t, &vector, "guard-decision", "vector.json")
	if len(vector.Cases) == 0 {
		t.Fatal("the vector has no cases")
	}
	return vector
}

func TestGuardDecisionVector(t *testing.T) {
	realPQDefaults(t)
	names := map[string]bool{}
	for _, given := range readGuardVector(t).Cases {
		names[given.Name] = true
		t.Run(given.Name, func(t *testing.T) {
			forGo(t, given.Languages, given.Why)
			compareWithVector(t, given, given.Expect, given.Replay, given.Seen, given.Asked)
		})
	}
	for name := range goWords {
		if !names[name] {
			t.Errorf("no case is named %q", name)
		}
	}
}

// A used credential is remembered long enough for every guard on one store.
func TestGuardVectorReplayEnd(t *testing.T) {
	realPQDefaults(t)
	vector := readGuardVector(t)
	waiting := vector.Waiting["replay.expiresAt"]
	for _, given := range vector.Cases {
		if given.Replay == nil {
			continue
		}
		t.Run(given.Name, func(t *testing.T) {
			forGo(t, given.Languages, given.Why)
			if listed(waiting.Languages, "go") {
				t.Skip(waiting.Why)
			}
			_, host := decideCase(t, given)
			if host.replay == nil || math.Abs(host.replay.ExpiresAt-given.Replay.ExpiresAt) > 0.002 {
				t.Errorf("got %v, want %v", host.replay, *given.Replay)
			}
		})
	}
}

// Every reason and detail the Go guard gives is one of the shared ones, and
// it gives one for every case, so the fixed texts are compared there.
func TestGuardVectorFixedTexts(t *testing.T) {
	realPQDefaults(t)
	vector := readGuardVector(t)
	for _, given := range vector.Cases {
		reason, _ := given.Expect["reason"].(string)
		if reason != "" && !listed(vector.Reasons, reason) {
			t.Errorf("%s: %q is not a shared reason", given.Name, reason)
		}
	}
	for _, detail := range []string{
		signer.GuardDetailNotJSON, signer.GuardDetailTooDeep, signer.GuardDetailNotObject, signer.GuardDetailTooLarge,
		signer.GuardDetailNoIssuer, signer.GuardDetailNoTarget, signer.GuardDetailFailed, signer.GuardDetailChainRequired,
		signer.GuardDetailChainUntrusted, signer.GuardDetailScope, signer.GuardDetailGrantExpired,
		signer.GuardDetailGrantNotYetValid, signer.GuardDetailGrantWindow, signer.GuardDetailLifetime,
		signer.GuardDetailStoreUnavailable, signer.GuardDetailGrant, signer.GuardDetailResource, signer.GuardDetailAmount,
		signer.GuardDetailCallAmount, signer.GuardDetailGrantEpoch, signer.GuardDetailNoWorkspaceCheck,
		signer.GuardDetailRevokedAgent, signer.GuardDetailRevokedGrant, signer.GuardDetailRevokedList,
	} {
		if !listed(vector.Details, detail) {
			t.Errorf("%q is not a shared detail", detail)
		}
	}
}

const vitalsWithNoKey = "a vitals service has no key"

func TestGuardStartVector(t *testing.T) {
	realPQDefaults(t)
	for _, given := range readGuardVector(t).Start {
		t.Run(given.Name, func(t *testing.T) {
			forGo(t, given.Languages, given.Why)
			// The messages name the policy "<vector>", a name in the working
			// folder, where its guard records: a temporary folder here.
			t.Chdir(t.TempDir())
			p, err := Parse([]byte(given.Policy), "<vector>", func(string) string { return "" })
			if err == nil {
				_, err = p.Guard(signer.WithGuardLog(nil))
			}
			got := ""
			if err != nil {
				got = strings.TrimPrefix(err.Error(), signer.ErrGuardPolicy.Error()+": ")
			}
			if given.Name == vitalsWithNoKey {
				// The Go guard is made, and no live pass of that vitals service counts.
				if err != nil {
					t.Error(err)
				}
				return
			}
			if (err == nil) != (given.Error == nil) || (given.Error != nil && got != *given.Error) {
				want := "<no error>"
				if given.Error != nil {
					want = *given.Error
				}
				t.Errorf("\n got %s\nwant %s", got, want)
			}
		})
	}
}

// Each case of steps.json, given what its last round has: the same end for
// each answer of the replay store, and nothing asked for beyond its rounds.
func TestGuardStepsVector(t *testing.T) {
	realPQDefaults(t)
	named := map[string]*guardCase{}
	for _, given := range readGuardVector(t).Cases {
		named[given.Name] = given
	}
	type reply struct {
		Next     string              `json:"next"`
		Fetch    map[string][]string `json:"fetch"`
		Replay   *markedOnce         `json:"replay"`
		Seen     map[string]string   `json:"seen"`
		Decision map[string]any      `json:"decision"`
		IfFirst  map[string]any      `json:"ifFirst"`
		IfUsed   map[string]any      `json:"ifUsed"`
		IfFailed map[string]any      `json:"ifFailed"`
	}
	var steps struct {
		Cases []struct {
			Case   string `json:"case"`
			Rounds []struct {
				Answers map[string]map[string]any `json:"answers"`
				Reply   reply                     `json:"reply"`
			} `json:"rounds"`
		} `json:"cases"`
	}
	readSharedVector(t, &steps, "guard-decision", "steps.json")
	for _, each := range steps.Cases {
		t.Run(each.Case, func(t *testing.T) {
			given := *named[each.Case]
			forGo(t, given.Languages, given.Why)
			asked := map[string][]string{}
			for _, round := range each.Rounds {
				for kind, names := range round.Reply.Fetch {
					asked[kind] = append(asked[kind], names...)
				}
			}
			last := each.Rounds[len(each.Rounds)-1]
			given.Answers = last.Answers
			ends := map[string]map[string]any{"first": last.Reply.Decision}
			if last.Reply.Next == "mark" {
				ends = map[string]map[string]any{
					"first": last.Reply.IfFirst, "used": last.Reply.IfUsed, "error": last.Reply.IfFailed,
				}
			}
			for store, decision := range ends {
				again := given
				again.Store = store
				// The host knows the store's own error, so the note is in its words.
				again.FreeNote = given.FreeNote || store == "error"
				compareWithVector(t, &again, decision, last.Reply.Replay, last.Reply.Seen, asked)
			}
		})
	}
}

// effectivePolicy is the whole policy as a document, with every default
// filled in, but for what the Go policy does not keep (notKeptInGo).
func effectivePolicy(p *Policy) map[string]any {
	keys := map[string]any{}
	for did, key := range p.Keys {
		if key.MLDSA == "" && key.SLHDSA128 == "" {
			keys[did] = key.Ed25519
			continue
		}
		entry := map[string]any{"ed25519": key.Ed25519}
		if key.MLDSA != "" {
			entry["mldsa"] = key.MLDSA
		}
		if key.SLHDSA128 != "" {
			entry["slhdsa128"] = key.SLHDSA128
		}
		keys[did] = entry
	}
	tiers := map[string]any{}
	for name, tier := range p.Tiers {
		epoch, cosign := tierAuthorityDefaults(name)
		if tier.Authority != nil {
			epoch, cosign = tier.Authority.EnforceEpoch, tier.Authority.RequireLiveCosign
		}
		var seal any
		if tier.IntentSealMaxAge != nil {
			seal = HumanDuration(*tier.IntentSealMaxAge)
		}
		requireSession := len(p.TrustedVitals) > 0
		if tier.RequireSession != nil {
			requireSession = *tier.RequireSession
		}
		tiers[name] = map[string]any{
			"statusMaxAge": HumanDuration(tier.StatusMaxAge), "requireSession": requireSession,
			"trustThreshold": tier.TrustThreshold, "intentSealMaxAge": seal,
			"authority": map[string]any{"enforceEpoch": epoch, "requireLiveCosign": cosign},
		}
	}
	list := func(names []string) []string { return append([]string{}, names...) }
	credential := map[string]any{
		"maxLifetime": HumanDuration(p.MaxLifetime), "maxPresentationLifetime": HumanDuration(p.MaxPresentationLifetime),
		"clockSkew": HumanDuration(p.ClockSkew), "requirePostQuantum": p.RequirePostQuantum, "maxBytes": p.MaxBytes,
	}
	if len(p.RequireSuites) > 0 {
		credential["requireSuites"] = p.RequireSuites
	}
	checks := map[string]any{"revocation": p.Revocation, "chain": p.Chain, "requireResource": p.RequireResource}
	if p.RevokedListFile != "" {
		checks["revokedList"] = p.RevokedListFile
	}
	store := p.Network.ReplayStore
	if store != "memory" {
		store = "<url>"
	}
	out := map[string]any{
		"version": p.Version,
		"trust": map[string]any{
			"issuers": list(p.Issuers), "keys": keys, "roots": list(p.Roots),
			"acceptDelegates": p.DelegatesAccepted(), "allowAnyIssuer": p.AllowAnyIssuer,
		},
		"credential": credential,
		"checks":     checks,
		"freshness":  map[string]any{"defaultTier": p.DefaultTier, "tiers": tiers},
		"network": map[string]any{
			"replayStore": store, "didResolution": p.Network.DIDResolution, "fetchHosts": list(p.Network.FetchHosts),
			"allowedHosts": list(p.Network.AllowedHosts), "allowedOrigins": list(p.Network.AllowedOrigins),
		},
		"heartbeat": map[string]any{"vitals": list(p.TrustedVitals), "quorum": p.Quorum},
		"signing": map[string]any{
			"defaultValidity": HumanDuration(p.Signing.DefaultValidity), "maxValidity": HumanDuration(p.Signing.MaxValidity),
			"hybrid": p.Signing.Hybrid, "consent": p.Signing.Consent, "allowAnyAction": p.Signing.AllowAnyAction,
			"allowGrants": p.Signing.AllowGrants,
		},
		"robotics": map[string]any{"maxInputBytes": p.Robotics.MaxInputBytes, "maxItems": p.Robotics.MaxItems},
	}
	if p.Target != "" {
		out["target"] = p.Target
	}
	if p.Rules != nil {
		// The Go policy keeps the rules by DID, in no order of the DIDs.
		rules := map[string]any{}
		for did, allow := range p.Rules.byDID {
			entries := []any{}
			for _, r := range allow {
				entry := map[string]any{"id": r.ID, "action": r.Action, "target": r.Target, "resource": r.Resource}
				if r.Tier != "" {
					entry["tier"] = r.Tier
				}
				entries = append(entries, entry)
			}
			rules[did] = entries
		}
		out["rules"] = rules
	}
	return out
}

// notKeptInGo are the settings the Go policy checks and does not keep: nothing
// in Go reads them.
var notKeptInGo = map[string][]string{
	"freshness": {"authorityEpochMaxStep"},
	"network":   {"fetchBudget", "workers", "maxPending", "maxPendingPerHost"},
	"heartbeat": {"client", "vitalsService"},
}

func TestEffectivePolicyVector(t *testing.T) {
	realPQDefaults(t)
	var vector struct {
		Cases []struct {
			Name           string         `json:"name"`
			Policy         string         `json:"policy"`
			ReplayStoreEnv *string        `json:"replayStoreEnv"`
			Effective      map[string]any `json:"effective"`
		} `json:"cases"`
	}
	readSharedVector(t, &vector, "policy-rules", "effective.json")
	for _, given := range vector.Cases {
		t.Run(given.Name, func(t *testing.T) {
			getenv := func(name string) string {
				if name == "VOUCH_REPLAY_STORE" && given.ReplayStoreEnv != nil {
					return *given.ReplayStoreEnv
				}
				return ""
			}
			p, err := Parse([]byte(given.Policy), filepath.Join(t.TempDir(), "vouch-policy.json"), getenv)
			if err != nil {
				t.Fatal(err)
			}
			want := given.Effective
			for section, names := range notKeptInGo {
				for _, name := range names {
					delete(want[section].(map[string]any), name)
				}
			}
			byDID := map[string]any{}
			blocks, written := want["rules"].([]any)
			for _, b := range blocks {
				block := b.(map[string]any)
				if allow := block["allow"].([]any); len(allow) > 0 {
					// The Go policy keeps no DID that has no rules.
					byDID[block["did"].(string)] = allow
				}
			}
			if delete(want, "rules"); written {
				want["rules"] = byDID
			}
			got := plainValue(t, effectivePolicy(p)).(map[string]any)
			if rules, _ := got["rules"].(map[string]any); !written && len(rules) == 0 {
				delete(got, "rules")
			}
			for name := range want {
				if !reflect.DeepEqual(got[name], want[name]) {
					t.Errorf("%s:\n got %v\nwant %v", name, got[name], want[name])
				}
			}
			if len(got) != len(want) {
				t.Errorf("the policy has %d members, and the vector %d", len(got), len(want))
			}
		})
	}
}

func TestReplayStoreVector(t *testing.T) {
	realPQDefaults(t)
	type question struct {
		Key       string  `json:"key"`
		ExpiresAt float64 `json:"expiresAt"`
		Now       float64 `json:"now"`
		Says      string  `json:"says"`
	}
	var vector struct {
		DefaultEntries int `json:"defaultEntries"`
		Cases          []struct {
			Name      string     `json:"name"`
			Languages []string   `json:"languages"`
			Why       string     `json:"why"`
			Entries   int        `json:"entries"`
			Steps     []question `json:"steps"`
		} `json:"cases"`
		Together []struct {
			Name      string         `json:"name"`
			Entries   int            `json:"entries"`
			Callers   int            `json:"callers"`
			Keys      int            `json:"keys"`
			ExpiresAt float64        `json:"expiresAt"`
			Now       float64        `json:"now"`
			Says      map[string]int `json:"says"`
		} `json:"together"`
	}
	readSharedVector(t, &vector, "replay-store", "cases.json")
	if vector.DefaultEntries != signer.DefaultReplayCapacity {
		t.Errorf("a store holds %d keys when nobody says, want %d", signer.DefaultReplayCapacity, vector.DefaultEntries)
	}
	at := func(seconds float64) time.Time { return time.UnixMilli(int64(math.Round(seconds * 1000))) }
	ask := func(store *signer.MemoryReplayStore, q question) string {
		first, err := store.CheckAndMarkAt(q.Key, at(q.ExpiresAt), at(q.Now))
		switch {
		case err != nil && !first:
			return "error"
		case first:
			return "first"
		}
		return "used"
	}
	for _, given := range vector.Cases {
		t.Run(given.Name, func(t *testing.T) {
			forGo(t, given.Languages, given.Why)
			store := signer.NewMemoryReplayStore(given.Entries)
			for i, q := range given.Steps {
				if got := ask(store, q); got != q.Says {
					t.Errorf("question %d: got %s, want %s", i, got, q.Says)
				}
			}
		})
	}
	for _, given := range vector.Together {
		t.Run(given.Name, func(t *testing.T) {
			store := signer.NewMemoryReplayStore(given.Entries)
			said := make(chan string, given.Callers)
			start := make(chan struct{})
			for n := 0; n < given.Callers; n++ {
				go func(n int) {
					<-start
					key := fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("together %d", n%given.Keys))))
					said <- ask(store, question{Key: key, ExpiresAt: given.ExpiresAt, Now: given.Now})
				}(n)
			}
			close(start)
			got := map[string]int{"first": 0, "used": 0, "error": 0}
			for n := 0; n < given.Callers; n++ {
				got[<-said]++
			}
			if !reflect.DeepEqual(got, given.Says) {
				t.Errorf("got %v, want %v", got, given.Says)
			}
		})
	}
}
