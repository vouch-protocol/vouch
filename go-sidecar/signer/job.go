// Job cards: one owner-signed grant for a whole job.
//
// You give your agent one prompt. A job card says what the agent, and every
// helper it makes, is free to do, may do only so many times, and must ask you
// about first. You sign it once, with AgentIdentity.JobCard. Every call goes
// through a guard (WithGuardJobStore), which checks it against the card and
// counts it in one place, so the whole family shares one set of limits.
//
// Every rule is the Rust core's (vouch_job_rules), so Go decides exactly as
// Python, TypeScript and the other SDKs do: the suggester, the card's screen,
// the call resource, the guard's job step, the counter's take and the owner's
// approval. This file only turns Go values into the core's requests, and
// keeps a counter in memory or in a folder.
package signer

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
)

// jobResourcePrefix is what every job resource starts with.
const jobResourcePrefix = "job:"

// jobRule runs the core's job rule fn (such as "job.check") on request and
// decodes its answer, numbers as json.Number so they go back exactly.
func jobRule(fn string, request map[string]any) (map[string]any, error) {
	whole := make(map[string]any, len(request)+1)
	for name, value := range request {
		whole[name] = value
	}
	whole["fn"] = fn
	out, err := core.JobRules(whole)
	if err != nil {
		return nil, coreError(err)
	}
	var answer map[string]any
	if err := core.IntoNumbers(out, &answer); err != nil {
		return nil, err
	}
	return answer, nil
}

// jobRuleWithSeed runs one job rule whose request also carries seed (JSON
// text, from ownerSeed). The seed never passes through the JSON encoder, and
// the request text is wiped after the call.
func jobRuleWithSeed(fn string, request map[string]any, seed []byte) (map[string]any, error) {
	whole := make(map[string]any, len(request)+1)
	for name, value := range request {
		whole[name] = value
	}
	whole["fn"] = fn
	out, err := core.JobRulesWithSecret(whole, "seed", seed)
	if err != nil {
		return nil, coreError(err)
	}
	var answer map[string]any
	if err := core.IntoNumbers(out, &answer); err != nil {
		return nil, err
	}
	return answer, nil
}

// jobTime is a protocol time (YYYY-MM-DDTHH:MM:SSZ).
func jobTime(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05Z")
}

// newJobIDs is a fresh card id and store id, from the core.
func newJobIDs() (cardID, storeID string, err error) {
	ids, err := jobRule("job.newIds", nil)
	if err != nil {
		return "", "", err
	}
	cardID, _ = ids["cardId"].(string)
	storeID, _ = ids["storeId"].(string)
	return cardID, storeID, nil
}

// JobTool is one of the agent's tools, as the card suggester reads it.
type JobTool struct {
	Name string `json:"name"`
	// Label is the name the owner's screen shows, when it differs.
	Label string `json:"label,omitempty"`
	// Description says what the tool does. It is read for its words only, to
	// tell what data the tool reaches (pay, health, personal, secrets), and is
	// never shown.
	Description string `json:"description,omitempty"`
	// Group places the tool yourself: "free", "limited" or "ask".
	Group string `json:"group,omitempty"`
	// Arguments are the names of the tool's arguments.
	Arguments []string      `json:"arguments,omitempty"`
	Hints     *JobToolHints `json:"hints,omitempty"`
}

// JobToolHints are what the tool says about itself.
type JobToolHints struct {
	ReadOnly    bool `json:"readOnly,omitempty"`
	Destructive bool `json:"destructive,omitempty"`
}

// JobContact is one of the owner's contacts. A card pins its values when the
// prompt names it.
type JobContact struct {
	Name   string         `json:"name"`
	Values map[string]any `json:"values"`
}

// JobCardOptions says whom a job card is for and how it is made.
type JobCardOptions struct {
	// To is the agent's line (AgentLine, or what `vouch whoami --keys` prints).
	// The card then names its post-quantum key, so no guard has to pin it. A
	// DID alone works too: a guard must then have the agent's ML-DSA key.
	To string
	// Tools are the agent's tools.
	Tools []JobTool
	// Target is the guard's target.
	Target string
	// Store is the counter. Give the guard the same one (WithGuardJobStore).
	// Nil: a new folder under JobsFolder(), where vouch job finds it, with the
	// card kept beside its counts.
	Store JobStore
	// Approve gets the card's screen and its body, and returns true on yes.
	// Only a yes signs.
	Approve func(screen string, body map[string]any) bool
	// Suggest is your own model, proposing the card body ({title, endsIn,
	// lines}) for a request ({prompt, tools, contacts?, workspace?}). The core
	// puts back anything it loosens. Nil: the core's suggester, with no model.
	Suggest func(request map[string]any) (map[string]any, error)
	// Contacts are the owner's contacts.
	Contacts []JobContact
	// EndsIn is how many seconds the card lasts (60 to 86400), in place of
	// what the prompt says.
	EndsIn int
	// Workspace is the folder file tools stay inside.
	Workspace string
	// Policy is your guard's policy, as JSON text or a map. A draft never
	// goes past it: a tool it does not allow is left off, a critical tier
	// asks first, and a sensitive tier is at most limited. Nil: no ceiling
	// but your tools' own groups.
	Policy any
	// KeyLocked says the owner's key is locked with a passphrase. Otherwise the
	// screen says that it is not.
	KeyLocked bool
}

// JobCard signs a job card for the agent opts.To, with this identity as the
// owner: one grant for a whole job, which the agent and every helper it makes
// work under, with one set of limits counted in opts.Store.
//
// The prompt and the tools become the card with no model. The card's screen
// goes to opts.Approve, and only true signs. The card is a root grant, signed
// by this identity alone, never under VOUCH_GRANT.
//
//	store, _ := signer.NewMemoryJobStore("")
//	line, _ := agent.AgentLine()
//	card, err := owner.JobCard("Look up 20 customers", signer.JobCardOptions{
//		To: line, Tools: tools, Target: "acme-dev", Store: store,
//		Approve: func(screen string, _ map[string]any) bool { fmt.Println(screen); return true },
//	})
//	guard, err := signer.NewGuard(policy, signer.WithGuardJobStore(store))
func (a *AgentIdentity) JobCard(prompt string, opts JobCardOptions) (map[string]any, error) {
	if opts.Approve == nil {
		return nil, errors.New("nobody can say yes to this job card here. Set Approve (a function that shows the " +
			"card and returns true on yes), or run: vouch job")
	}
	whom := map[string]any{}
	if err := NameDelegatee(whom, opts.To); err != nil {
		return nil, err
	}
	tools := opts.Tools
	if tools == nil {
		tools = []JobTool{}
	}
	request := map[string]any{"prompt": prompt, "tools": tools}
	if len(opts.Contacts) > 0 {
		request["contacts"] = opts.Contacts
	}
	if opts.Workspace != "" {
		request["workspace"] = opts.Workspace
	}
	if opts.Policy != nil {
		request["policy"] = opts.Policy
		request["agentDid"] = whom["delegatee"]
		request["target"] = opts.Target
	}
	var suggested map[string]any
	var err error
	if opts.Suggest == nil {
		suggested, err = jobRule("job.suggest", request)
	} else {
		proposal, perr := opts.Suggest(request)
		if perr != nil {
			return nil, perr
		}
		withProposal := map[string]any{"proposal": proposal}
		for name, value := range request {
			withProposal[name] = value
		}
		suggested, err = jobRule("job.review", withProposal)
	}
	if err != nil {
		return nil, err
	}
	body, _ := suggested["body"].(map[string]any)
	if body == nil {
		return nil, errors.New("the core gave no card body")
	}
	if opts.EndsIn != 0 {
		body["endsIn"] = opts.EndsIn
	}
	labels := map[string]any{}
	for _, tool := range tools {
		if tool.Label != "" {
			labels[tool.Name] = tool.Label
		}
	}
	shown, err := jobRule("job.show", map[string]any{
		"body": body, "agentDid": whom["delegatee"], "labels": labels, "fence": "off", "keyLocked": opts.KeyLocked,
	})
	if err != nil {
		return nil, err
	}
	screen, _ := shown["text"].(string)
	if !opts.Approve(screen, body) {
		return nil, errors.New("the owner said no, so no job card was signed")
	}
	// No store: a new folder under JobsFolder(), where vouch job finds it.
	counter := opts.Store
	if counter == nil {
		_, storeID, err := newJobIDs()
		if err != nil {
			return nil, err
		}
		if counter, err = OpenFileJobStore(storeID, "", true); err != nil {
			return nil, err
		}
	}
	card, err := a.issueJobCard(whom, body, counter.StoreID(), opts.Target)
	if err != nil {
		return nil, err
	}
	// A folder store keeps its card beside its counts, for vouch job.
	if files, ok := counter.(*FileJobStore); ok {
		if _, err := files.KeepCard(card); err != nil {
			return nil, err
		}
	}
	return card, nil
}

// issueJobCard signs the card the core makes of body, as a root grant for the
// agent whom says (what NameDelegatee writes). When
// this identity holds an ML-DSA key, the card names it and carries two
// proofs, Ed25519 and ML-DSA.
func (a *AgentIdentity) issueJobCard(whom map[string]any, body map[string]any, storeID, target string) (map[string]any, error) {
	cardID, _, err := newJobIDs()
	if err != nil {
		return nil, err
	}
	request := map[string]any{
		"body": body, "cardId": cardID, "storeId": storeID, "nowIso": jobTime(timeNow()),
		"ownerDid": a.DID(), "agentDid": whom["delegatee"], "target": target,
	}
	// Only a key this identity keeps: a later yes or stop signs with it too.
	postQuantum := a.held["mldsaSecretKey"] != nil
	if postQuantum {
		key, err := a.signer.PublicKeyMLDSAMultikey()
		if err != nil {
			return nil, err
		}
		request["mldsaPublicKey"] = key
	}
	issued, err := jobRule("job.issue", request)
	if err != nil {
		return nil, err
	}
	intent, _ := issued["intent"].(map[string]any)
	for name, value := range whom {
		if intent != nil {
			intent[name] = value
		}
	}
	from, err := parseISO8601(fmt.Sprint(issued["validFrom"]))
	if err != nil {
		return nil, err
	}
	number, _ := issued["validSeconds"].(json.Number)
	seconds, err := number.Int64()
	if err != nil || intent == nil {
		return nil, errors.New("the core gave no card to sign")
	}
	// Signed by this identity alone: a card is the first grant of a chain.
	opts := SignOptions{Intent: intent, ValidSeconds: int(seconds), ValidFrom: from}
	if postQuantum {
		// ML-DSA alone, even when this identity holds an SLH-DSA key too.
		opts.PostQuantumSuites = []string{MLDSACryptosuite(a.signer.MLDSALevel())}
		return a.signer.SignPostQuantum(opts)
	}
	return a.signer.Sign(opts)
}

// ownerSeed is this identity's Ed25519 seed as hex in JSON quotes, for the
// core to sign with. The caller clears it.
func (a *AgentIdentity) ownerSeed() (json.RawMessage, error) {
	if !a.signer.HoldsPrivateKey() {
		return nil, errors.New("the key of " + a.DID() + " is held elsewhere, so this identity cannot sign the owner's " +
			"yes or stop here")
	}
	seed := a.signer.ed25519Private.Seed()
	defer clear(seed)
	out := make([]byte, 0, 2+hex.EncodedLen(len(seed)))
	out = append(out, '"')
	out = hex.AppendEncode(out, seed)
	return append(out, '"'), nil
}

// ownerKeys adds the keys the core signs a yes or a stop with: the seed, and
// the ML-DSA secret key when this identity holds one (the core uses it only
// for a card that names that key). Call the returned function to clear them.
func (a *AgentIdentity) ownerKeys(ask map[string]any) (func(), error) {
	seed, err := a.ownerSeed()
	if err != nil {
		return nil, err
	}
	ask["seed"] = seed
	var secret json.RawMessage
	if held, _ := a.held["mldsaSecretKey"].([]byte); held != nil {
		secret = make([]byte, 0, 2+base64.StdEncoding.EncodedLen(len(held)))
		secret = append(secret, '"')
		secret = base64.StdEncoding.AppendEncode(secret, held)
		secret = append(secret, '"')
		ask["mldsaSecretKey"] = secret
	}
	return func() { clear(seed); clear(secret) }, nil
}

// mldsaMembers adds this signer's ML-DSA key pair, as a core rule signs the
// second signature of a live message with it: mldsaSecretKey and
// mldsaPublicKey, base64. A signer with no ML-DSA key is refused, saying how
// to add one. Call the returned function to clear the secret.
func (s *Signer) mldsaMembers(ask map[string]any) (func(), error) {
	if err := s.recordKey(); err != nil {
		return nil, err
	}
	held, err := s.mldsaPrivate.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("marshal ML-DSA private: %w", err)
	}
	defer clear(held)
	secret := make([]byte, 0, 2+base64.StdEncoding.EncodedLen(len(held)))
	secret = append(secret, '"')
	secret = base64.StdEncoding.AppendEncode(secret, held)
	secret = append(secret, '"')
	ask["mldsaSecretKey"] = json.RawMessage(secret)
	ask["mldsaPublicKey"] = base64.StdEncoding.EncodeToString(mldsaPublicBytes(s.mldsaPublic))
	return func() { clear(secret) }, nil
}

// SignJobApproval signs the owner's yes to one request a job counter filed
// (one of Read's "requests"), as this identity, the card's owner. Hand it to
// the counter's Approve. It is a VouchApproval for that one call, for the
// agent that asked. A yes to a request a device filed on its own lasts until
// the card ends; any other lasts seconds (0: 300, at most 900). For a card
// that names the owner's ML-DSA key, the yes carries both proofs.
func (a *AgentIdentity) SignJobApproval(card, request map[string]any, seconds int) (map[string]any, error) {
	ask := map[string]any{"card": card, "request": request, "now": jobTime(timeNow())}
	done, err := a.ownerKeys(ask)
	if err != nil {
		return nil, err
	}
	defer done()
	if seconds != 0 {
		ask["seconds"] = seconds
	}
	made, err := jobRule("approval.build", ask)
	if err != nil {
		return nil, err
	}
	approval, _ := made["approval"].(map[string]any)
	return approval, nil
}

// SignJobStop signs the owner's stop of a card, as this identity: a file
// every device that counts the card on its own honours (a counter's Stop
// with the stop and the card), for the card's whole window. For a card that
// names the owner's ML-DSA key, the stop carries both proofs.
func (a *AgentIdentity) SignJobStop(card map[string]any) (map[string]any, error) {
	ask := map[string]any{"card": card}
	done, err := a.ownerKeys(ask)
	if err != nil {
		return nil, err
	}
	defer done()
	made, err := jobRule("job.stopBuild", ask)
	if err != nil {
		return nil, err
	}
	stop, _ := made["stop"].(map[string]any)
	return stop, nil
}

// JobStore is what a guard needs from a job counter. StoreID is the id a
// card's countedAt.store names (or one of countedAt.alone, for a device that
// counts on its own).
type JobStore interface {
	StoreID() string
	// Take takes what one limited or ask-first call needs, in one step, at now
	// (a protocol time; "": the clock): {answer, full?, request?}. A store that
	// cannot answer says {"answer": "unavailable"}, and the call is refused.
	Take(check, arguments map[string]any, now string) map[string]any
	// Free answers for a free call: allowed, or stopped.
	Free(check map[string]any) map[string]any
	// Stop stops every card counted here, free lines too. With stop, the
	// owner's signed stop file, the store stops only when it checks out
	// against card at now and the card is counted here.
	Stop(stop, card map[string]any, now string) error
	// Read gives the counts, the requests and the family.
	Read() (map[string]any, error)
	// Approve keeps the owner's yes to request n, once the core has checked it
	// is the card owner's yes to that very call.
	Approve(n int, approval, card map[string]any, now string) error
}

// countingStore is the store a check is counted at: a device's own store
// when it counts on its own, else the card's hub.
func countingStore(check map[string]any) any {
	if store, ok := check["countStore"]; ok && store != nil {
		return store
	}
	return check["cardStore"]
}

func jobNowOr(now string) string {
	if now == "" {
		return jobTime(timeNow())
	}
	return now
}

// jobLine is what a memory counter keeps for one counter key.
type jobLine struct {
	n, total json.Number
	values   map[string]bool
}

// MemoryJobStore is the job counter in this process: one lock around the
// core's decision (job.takeStep), which makes every decision: the counts,
// which request a call waits on, and whether an owner's yes still checks out.
// It only keeps what the core says to keep, so it decides exactly as the
// folder store and every other language's counter do.
type MemoryJobStore struct {
	storeID string

	mu        sync.Mutex
	lines     map[string]*jobLine
	creds     map[string]bool
	requests  []map[string]any
	calls     map[string]int
	approvals map[string]map[string]any
	used      map[string]bool
	members   map[string]map[string]any
	stopped   bool
	// stoppedCards are the cards a signed stop ended here, by card digest.
	stoppedCards map[string]bool
	boot         string
}

// MemoryJobStoreOption sets up a MemoryJobStore.
type MemoryJobStoreOption func(*MemoryJobStore)

// WithJobBoot gives the store this start's own text, in place of a new random
// one. A store in memory forgets everything when the process ends (its
// counts, its stops and the yeses it used), so the boot text goes into the id
// of every request filed at a device on its own: a yes signed before a
// restart names an id that no longer exists, and is no yes. Give "" only when
// what the store holds is kept across restarts some other way.
func WithJobBoot(boot string) MemoryJobStoreOption {
	return func(s *MemoryJobStore) { s.boot = boot }
}

// NewMemoryJobStore makes a counter in memory for the store storeID, or for a
// new store when storeID is "". Apply the owner's stop files again when the
// process starts.
func NewMemoryJobStore(storeID string, opts ...MemoryJobStoreOption) (*MemoryJobStore, error) {
	if storeID == "" {
		var err error
		if _, storeID, err = newJobIDs(); err != nil {
			return nil, err
		}
	}
	boot, _, err := newJobIDs()
	if err != nil {
		return nil, err
	}
	s := &MemoryJobStore{
		storeID: storeID, lines: map[string]*jobLine{}, creds: map[string]bool{}, calls: map[string]int{},
		approvals: map[string]map[string]any{}, used: map[string]bool{}, members: map[string]map[string]any{},
		stoppedCards: map[string]bool{}, boot: boot,
	}
	for _, opt := range opts {
		opt(s)
	}
	return s, nil
}

// stoppedFor says whether calls under the card of check may not run here.
func (s *MemoryJobStore) stoppedFor(check map[string]any) bool {
	digest, _ := check["cardDigest"].(string)
	return s.stopped || (digest != "" && s.stoppedCards[digest])
}

// StoreID is the store this counter counts.
func (s *MemoryJobStore) StoreID() string { return s.storeID }

// open is the open request kept under a request key, and its approval.
func (s *MemoryJobStore) open(key string) (any, any) {
	n, ok := s.calls[key]
	if !ok {
		return nil, nil
	}
	request := s.requests[n-1]
	id, _ := request["requestId"].(string)
	if s.used[id] {
		return nil, nil
	}
	if approval, ok := s.approvals[id]; ok {
		return request, approval
	}
	return request, nil
}

func (s *MemoryJobStore) recordMembers(check map[string]any) {
	family, _ := check["family"].([]any)
	for _, each := range family {
		member, _ := each.(map[string]any)
		did, ok := member["did"].(string)
		if ok && s.members[did] == nil {
			s.members[did] = member
		}
	}
}

// Take takes what one limited or ask-first call needs, as JobStore says.
func (s *MemoryJobStore) Take(check, arguments map[string]any, now string) map[string]any {
	if countingStore(check) != s.storeID {
		return map[string]any{"answer": "wrong_store"}
	}
	if arguments == nil {
		arguments = map[string]any{}
	}
	key := fmt.Sprint(check["requestKey"])
	s.mu.Lock()
	defer s.mu.Unlock()
	stored := map[string]any{}
	takes, _ := check["takes"].([]any)
	for _, each := range takes {
		take, _ := each.(map[string]any)
		keyHex, _ := take["keyHex"].(string)
		entry := map[string]any{"n": json.Number("0"), "total": json.Number("0")}
		line := s.lines[keyHex]
		if line != nil {
			entry["n"], entry["total"] = line.n, line.total
		}
		if digest, ok := take["valueDigest"].(string); ok {
			entry["valueSeen"] = line != nil && line.values[digest]
		}
		stored[keyHex] = entry
	}
	request, approval := s.open(key)
	credentialKey := fmt.Sprint(check["credentialKey"])
	step, err := jobRule("job.takeStep", map[string]any{
		"check": check, "arguments": arguments, "stored": stored, "credentialSeen": s.creds[credentialKey],
		"request": request, "approval": approval, "stopped": s.stoppedFor(check), "now": jobNowOr(now),
	})
	if err != nil {
		return map[string]any{"answer": "unavailable", "why": err.Error()}
	}
	out := map[string]any{"answer": step["answer"]}
	if full, ok := step["full"]; ok {
		out["full"] = full
	}
	switch {
	case step["answer"] == "allowed":
		if used, ok := step["useApproval"].(string); ok {
			s.used[used] = true
			delete(s.calls, key)
			out["usedApproval"] = used
		}
		writes, _ := step["writes"].([]any)
		for _, each := range writes {
			write, _ := each.(map[string]any)
			keyHex, _ := write["keyHex"].(string)
			line := s.lines[keyHex]
			if line == nil {
				line = &jobLine{values: map[string]bool{}}
				s.lines[keyHex] = line
			}
			line.n, _ = write["n"].(json.Number)
			line.total, _ = write["total"].(json.Number)
			if value, ok := write["value"].(string); ok {
				line.values[value] = true
			}
		}
		s.creds[credentialKey] = true
	case step["newRequest"] != nil:
		made, _ := step["newRequest"].(map[string]any)
		n := len(s.requests) + 1
		var requestID string
		if store, ok := made["store"].(string); ok {
			// At a device on its own the id comes from the request itself.
			named, err := jobRule("job.requestId", map[string]any{
				"cardDigest": made["cardDigest"], "store": store, "requestKey": key, "n": n, "boot": s.boot,
			})
			if err != nil {
				return map[string]any{"answer": "unavailable", "why": err.Error()}
			}
			requestID, _ = named["requestId"].(string)
		} else {
			var err error
			if requestID, _, err = newJobIDs(); err != nil {
				return map[string]any{"answer": "unavailable", "why": err.Error()}
			}
		}
		kept := map[string]any{}
		for name, value := range made {
			kept[name] = value
		}
		kept["n"], kept["requestId"] = n, requestID
		s.requests = append(s.requests, kept)
		s.calls[key] = n
		out["request"] = n
	case step["request"] != nil:
		out["request"] = step["request"]
	}
	s.recordMembers(check)
	return out
}

// Free answers for a free call, as JobStore says.
func (s *MemoryJobStore) Free(check map[string]any) map[string]any {
	if countingStore(check) != s.storeID {
		return map[string]any{"answer": "wrong_store"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stoppedFor(check) {
		return map[string]any{"answer": "stopped"}
	}
	s.recordMembers(check)
	return map[string]any{"answer": "allowed"}
}

// Stop stops every card counted here, as JobStore says. A signed stop ends
// the card it was signed for, and no other.
func (s *MemoryJobStore) Stop(stop, card map[string]any, now string) error {
	if stop != nil {
		if card == nil {
			card = map[string]any{}
		}
		checked, err := jobRule("job.stopVerify", map[string]any{
			"stop": stop, "card": card, "storeId": s.storeID, "now": jobNowOr(now),
		})
		if err != nil {
			return err
		}
		digest, _ := checked["cardDigest"].(string)
		if digest == "" {
			return errors.New("the core named no card for this stop")
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		s.stoppedCards[digest] = true
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopped = true
	return nil
}

// Read gives {storeId, stopped, lines, requests, members}.
func (s *MemoryJobStore) Read() (map[string]any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	keys := make([]string, 0, len(s.lines))
	for key := range s.lines {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	lines := make([]any, 0, len(keys))
	for _, key := range keys {
		line := s.lines[key]
		lines = append(lines, map[string]any{"keyHex": key, "n": line.n, "total": line.total, "values": len(line.values)})
	}
	requests := make([]any, 0, len(s.requests))
	for _, request := range s.requests {
		copied := map[string]any{}
		for name, value := range request {
			copied[name] = value
		}
		id, _ := request["requestId"].(string)
		_, approved := s.approvals[id]
		copied["approved"], copied["used"] = approved, s.used[id]
		requests = append(requests, copied)
	}
	dids := make([]string, 0, len(s.members))
	for did := range s.members {
		dids = append(dids, did)
	}
	sort.Strings(dids)
	members := make([]any, 0, len(dids))
	for _, did := range dids {
		members = append(members, s.members[did])
	}
	out := map[string]any{
		"storeId": s.storeID, "stopped": s.stopped, "lines": lines, "requests": requests, "members": members,
	}
	if len(s.stoppedCards) > 0 {
		digests := make([]string, 0, len(s.stoppedCards))
		for digest := range s.stoppedCards {
			digests = append(digests, digest)
		}
		sort.Strings(digests)
		stopped := make([]any, len(digests))
		for i, digest := range digests {
			stopped[i] = digest
		}
		out["stoppedCards"] = stopped
	}
	return out, nil
}

// Approve keeps the owner's yes to request n, as JobStore says.
func (s *MemoryJobStore) Approve(n int, approval, card map[string]any, now string) error {
	when := jobNowOr(now)
	s.mu.Lock()
	defer s.mu.Unlock()
	if n < 1 || n > len(s.requests) {
		return fmt.Errorf("there is no request %d", n)
	}
	request := s.requests[n-1]
	if s.stoppedFor(request) {
		return errors.New("this job was stopped, so nothing can be approved")
	}
	if _, err := jobRule("approval.verify", map[string]any{
		"approval": approval, "card": card, "request": request, "now": when,
	}); err != nil {
		return err
	}
	id, _ := request["requestId"].(string)
	if s.used[id] {
		return fmt.Errorf("request %d was approved and used already", n)
	}
	if kept, ok := s.approvals[id]; ok {
		// One that ran out gives way to the new yes.
		if _, err := jobRule("approval.verify", map[string]any{
			"approval": kept, "card": card, "request": request, "now": when,
		}); err == nil {
			return fmt.Errorf("request %d is approved already", n)
		}
	}
	s.approvals[id] = approval
	return nil
}

// JobsFolder is where job counters live on this computer: $VOUCH_DIR/jobs,
// by default ~/.vouch/jobs. Every guard on the computer, in any language,
// shares a store there, and vouch job reads it.
func JobsFolder() (string, error) {
	base := strings.TrimSpace(os.Getenv("VOUCH_DIR"))
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		base = filepath.Join(home, ".vouch")
	} else if base == "~" || strings.HasPrefix(base, "~/") || strings.HasPrefix(base, "~"+string(filepath.Separator)) {
		// Only "~" and "~/..." mean the home folder; "~bob" is a name like any other.
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		base = filepath.Join(home, base[1:])
	}
	return filepath.Join(base, "jobs"), nil
}

// FileJobStore is the job counter in one folder on this computer, by default
// $VOUCH_DIR/jobs/<store id>. Every guard on the computer shares it, whatever
// language it is written in, and vouch job shows it. The core takes each
// count in one locked step.
type FileJobStore struct {
	storeID string
	folder  string
}

// OpenFileJobStore opens the folder counter of store storeID, in folder ("":
// JobsFolder()/<storeID>). With create it makes the store; without it, a
// store that is not there refuses every job call.
func OpenFileJobStore(storeID, folder string, create bool) (*FileJobStore, error) {
	if folder == "" {
		jobs, err := JobsFolder()
		if err != nil {
			return nil, err
		}
		folder = filepath.Join(jobs, storeID)
	}
	folder, err := filepath.Abs(folder)
	if err != nil {
		return nil, err
	}
	if create {
		if err := os.MkdirAll(filepath.Dir(folder), 0o700); err != nil {
			return nil, err
		}
		if _, err := jobRule("job.storeOpen", map[string]any{"folder": folder, "storeId": storeID, "create": true}); err != nil {
			return nil, err
		}
	}
	return &FileJobStore{storeID: storeID, folder: folder}, nil
}

// StoreID is the store this counter counts.
func (s *FileJobStore) StoreID() string { return s.storeID }

// Folder is where the counts are kept.
func (s *FileJobStore) Folder() string { return s.folder }

// Take takes what one limited or ask-first call needs, as JobStore says.
func (s *FileJobStore) Take(check, arguments map[string]any, now string) map[string]any {
	if arguments == nil {
		arguments = map[string]any{}
	}
	out, err := jobRule("job.storeTake", map[string]any{
		"folder": s.folder, "check": check, "arguments": arguments, "now": jobNowOr(now),
	})
	if err != nil {
		return map[string]any{"answer": "unavailable", "why": err.Error()}
	}
	return out
}

// Free answers for a free call, as JobStore says.
func (s *FileJobStore) Free(check map[string]any) map[string]any {
	out, err := jobRule("job.storeFree", map[string]any{"folder": s.folder, "check": check})
	if err != nil {
		return map[string]any{"answer": "unavailable", "why": err.Error()}
	}
	return out
}

// Stop stops every card counted here, as JobStore says.
func (s *FileJobStore) Stop(stop, card map[string]any, now string) error {
	request := map[string]any{"folder": s.folder, "storeId": s.storeID}
	if stop != nil {
		if card == nil {
			card = map[string]any{}
		}
		request["stop"], request["card"], request["now"] = stop, card, jobNowOr(now)
	}
	_, err := jobRule("job.storeStop", request)
	return err
}

// Read gives {storeId, stopped, lines, requests, members}.
func (s *FileJobStore) Read() (map[string]any, error) {
	return jobRule("job.storeRead", map[string]any{"folder": s.folder, "storeId": s.storeID})
}

// Approve keeps the owner's yes to request n, as JobStore says.
func (s *FileJobStore) Approve(n int, approval, card map[string]any, now string) error {
	_, err := jobRule("job.storeApprove", map[string]any{
		"folder": s.folder, "storeId": s.storeID, "n": n, "approval": approval, "card": card, "now": jobNowOr(now),
	})
	return err
}

// KeepCard keeps the signed card beside its counts (card.json), for vouch
// job to show and for vouch job approve. It returns where.
func (s *FileJobStore) KeepCard(card map[string]any) (string, error) {
	text, err := json.MarshalIndent(card, "", "  ")
	if err != nil {
		return "", err
	}
	path := filepath.Join(s.folder, "card.json")
	return path, os.WriteFile(path, text, 0o600)
}

// JobVitalsKeysAnswer is what JobVitalsKeys answers.
type JobVitalsKeysAnswer struct {
	// Vitals is the service the card is counted at, empty for a card counted
	// elsewhere.
	Vitals string `json:"vitals"`
	// Keys are its post-quantum keys, nil when nobody named any.
	Keys *DelegateeKeys `json:"keys"`
	// NamedBy is the card's owner, when a key here comes from the card alone.
	// Empty when you gave them all.
	NamedBy string `json:"namedBy"`
	// Problem is job_vitals_key_mismatch when the card names another key than
	// the one you gave: refuse the call.
	Problem string `json:"problem"`
}

// JobVitalsKeys gives the post-quantum keys of the vitals service that card is
// counted at.
//
// Give it a job card that you have verified. A key you give stands first. A
// key the card names counts only when its owner signed the card with an ML-DSA
// key you already had: ownerMLDSAPublicKey, as a Multikey, or empty. Take no
// key for the service from anywhere else: not from a pass, not from its own
// answers. given holds the keys you have for the service itself, or is nil.
func JobVitalsKeys(card map[string]any, ownerMLDSAPublicKey string, given *DelegateeKeys) (JobVitalsKeysAnswer, error) {
	request := map[string]any{"card": card, "given": given}
	if ownerMLDSAPublicKey != "" {
		request["ownerMldsaPublicKey"] = ownerMLDSAPublicKey
	}
	var found JobVitalsKeysAnswer
	answer, err := jobRule("job.vitalsKeys", request)
	if err != nil {
		return found, err
	}
	text, err := json.Marshal(answer)
	if err != nil {
		return found, err
	}
	return found, json.Unmarshal(text, &found)
}

// JobCallResource is the resource a call under a card signs:
// job:<card id>/sha256:<hex>, the hex being SHA-256 of the JCS of the call's
// arguments (without the credential). The card id is what follows "job:" in
// the card's resource.
func JobCallResource(cardID string, arguments map[string]any) (string, error) {
	if arguments == nil {
		arguments = map[string]any{}
	}
	made, err := jobRule("job.callResource", map[string]any{"cardId": cardID, "arguments": arguments})
	if err != nil {
		return "", err
	}
	resource, _ := made["resource"].(string)
	return resource, nil
}
