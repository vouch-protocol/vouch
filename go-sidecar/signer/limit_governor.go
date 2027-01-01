package signer

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/help"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
)

// The task governor (new in sidecar 1.0.0), as vouch.profiles.governor does
// it in Python. A governor decides what a worker agent may do for one request
// and hands it grants that hold only that: these tools, these arguments, this
// many calls. In the order the pieces are used:
//
//  1. InputLevels says which parts of a request may be acted on.
//  2. CompileTask turns the task policy into signed grants.
//  3. The worker signs each call with SignGovernedCall.
//  4. The tool checks it with a TaskGrantGuard.
//  5. The governor records what it decided (BuildDecisionRecord).
//
// IssuingEpochs ends a worker's tasks at once. The rules, and every reason,
// are the Rust core's. An error is a refusal.

var errNoCoreAnswer = errors.New("vouch: the core gave no answer")

// taskRecord copies params and adds more, leaving out nil values.
func taskRecord(params map[string]any, more map[string]any) map[string]any {
	out := make(map[string]any, len(params)+len(more))
	for _, members := range []map[string]any{params, more} {
		for name, value := range members {
			if value != nil {
				out[name] = value
			}
		}
	}
	return out
}

func taskAsk(request map[string]any) (map[string]any, error) {
	var out map[string]any
	if err := limitsCall(request, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// attachUnsigned signs what a rule left to sign, with the identity rule
// "attach". The Ed25519 key stays in the signer. A signer that holds an
// ML-DSA key hands it to the core, which adds the ML-DSA proof beside the
// Ed25519 one, so the record carries both.
func attachUnsigned(s *Signer, unsigned map[string]any) (map[string]any, error) {
	return attachWith(s, unsigned, true)
}

// attachWith is attachUnsigned; withMLDSA false gives the record the Ed25519
// proof alone (an authority state, which the tools check with the governor key
// they were given).
func attachWith(s *Signer, unsigned map[string]any, withMLDSA bool) (map[string]any, error) {
	input, _ := unsigned["signingInput"].(string)
	signature, err := s.signInput(input)
	if err != nil {
		return nil, err
	}
	request := map[string]any{
		"fn":        "attach",
		"prepared":  unsigned["prepared"],
		"publicKey": base64.StdEncoding.EncodeToString(s.PublicKeyEd25519()),
		"signature": signature,
	}
	secrets := map[string][]byte{}
	if withMLDSA && !isNilValue(s.mldsaPrivate) {
		secret, err := s.mldsaPrivate.MarshalBinary()
		if err != nil {
			return nil, fmt.Errorf("marshal ML-DSA private: %w", err)
		}
		defer clear(secret)
		public, err := s.mldsaPublic.MarshalBinary()
		if err != nil {
			return nil, fmt.Errorf("marshal ML-DSA public: %w", err)
		}
		request["mldsaPublicKey"] = b64std(public)
		secrets["mldsaSecretKey"] = secret
	}
	raw, err := core.IdentityRulesSecret(request, secrets)
	if err != nil {
		return nil, coreError(err)
	}
	var out map[string]json.RawMessage
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	var credential map[string]any
	if err := decodeExact(out["credential"], &credential); err != nil {
		return nil, err
	}
	return credential, nil
}

// ---------------------------------------------------------------------------
// The owner's and a peer's side
// ---------------------------------------------------------------------------

// taskContent is what a request is about: a string, an object, a list, or
// bytes.
func taskContent(content any, params map[string]any) map[string]any {
	if bytes, ok := content.([]byte); ok {
		return taskRecord(params, map[string]any{"contentB64": base64.StdEncoding.EncodeToString(bytes)})
	}
	return taskRecord(params, map[string]any{"content": content})
}

func inputRule(kind string, params map[string]any) (map[string]any, error) {
	return taskAsk(taskRecord(params, map[string]any{"fn": "governor.request", "kind": kind}))
}

func policyText(kind string, params map[string]any) ([]byte, error) {
	answer, err := inputRule(kind, params)
	if err != nil {
		return nil, err
	}
	return core.Marshal(answer["policy"])
}

// InputPolicy is the policy of the governor's guard for InputLevels, as JSON
// text for policy.Parse: the owner is the root, and others speak only under the
// owner's grant. maxLifetime "" keeps the default. A credential needs both
// proofs, Ed25519 and ML-DSA. keys pins keys by DID, as trust.keys
// ({did: {"ed25519": ..., "mldsa": ...}}, each a Multikey): a did:key names
// only its Ed25519 key, so the guard finds a did:key's ML-DSA key there. nil
// pins nothing.
func InputPolicy(ownerDID, governorDID, maxLifetime string, keys map[string]any) ([]byte, error) {
	params := map[string]any{"owner": ownerDID, "governor": governorDID}
	if maxLifetime != "" {
		params["maxLifetime"] = maxLifetime
	}
	if keys != nil {
		params["keys"] = keys
	}
	return policyText("inputPolicy", params)
}

// ToolPolicy is the policy of a tool's guard, as JSON text for policy.Parse.
// params is {"owner", "target", "tools": {tool: "routine" | "sensitive" |
// "critical"}, "vitals"?, "sealMaxAge"?, "keys"?}. A credential needs both
// proofs; "keys" pins keys by DID as in InputPolicy.
func ToolPolicy(params map[string]any) ([]byte, error) {
	return policyText("toolPolicy", params)
}

func hashedContent(content any, member string) (string, error) {
	answer, err := inputRule("hash", taskContent(content, nil))
	if err != nil {
		return "", err
	}
	text, ok := answer[member].(string)
	if !ok {
		return "", errNoCoreAnswer
	}
	return text, nil
}

// ContentHash is the SHA-256 of a request's content, in hex.
func ContentHash(content any) (string, error) { return hashedContent(content, "sha256") }

// InputResource is the resource a credential for this content names.
func InputResource(content any) (string, error) { return hashedContent(content, "resource") }

func signedInput(kind string, s *Signer, params map[string]any, now time.Time) (map[string]any, error) {
	unsigned, err := inputRule(kind, taskRecord(params, map[string]any{
		"did": s.DID(), "now": nowOr(now),
	}))
	if err != nil {
		return nil, err
	}
	return attachUnsigned(s, unsigned)
}

// SignOwnerRequest is the owner's credential for a request. A zero now is now.
func SignOwnerRequest(owner *Signer, content any, governorDID string, validSeconds int64, now time.Time) (map[string]any, error) {
	return signedInput("ownerRequest", owner,
		taskContent(content, map[string]any{"governor": governorDID, "validSeconds": validSeconds}), now)
}

// PeerGrant is the owner's grant that lets a peer speak to the governor in
// these scopes.
func PeerGrant(owner *Signer, peerDID string, scopes []string, governorDID string, validSeconds int64, now time.Time) (map[string]any, error) {
	return signedInput("peerGrant", owner, map[string]any{
		"peer": peerDID, "scopes": scopes, "governor": governorDID, "validSeconds": validSeconds,
	}, now)
}

// PeerMessageOptions is what SignPeerMessage says about a message. Anchors say
// what the peer read.
type PeerMessageOptions struct {
	Scope, GovernorDID string
	Anchors            any
	Grant              any // the grant as a value or JSON text; nil for none
	ValidSeconds       int64
	Now                time.Time
}

// SignPeerMessage is a peer's credential for one message, under its grant.
func SignPeerMessage(peer *Signer, content any, opts PeerMessageOptions) (map[string]any, error) {
	return signedInput("peerMessage", peer, taskContent(content, map[string]any{
		"scope": opts.Scope, "governor": opts.GovernorDID, "anchors": opts.Anchors,
		"grant": limitText(opts.Grant), "validSeconds": opts.ValidSeconds,
	}), opts.Now)
}

// ---------------------------------------------------------------------------
// Input levels
// ---------------------------------------------------------------------------

// InputLevelsOptions configures InputLevels.
type InputLevelsOptions struct {
	OwnerDID string
	// WorkerDID is the governed agent: whatever it signs is level 0.
	WorkerDID string
	// OwnerMode "strict" (the default) refuses an unsigned owner request;
	// "compatible" accepts it and records that it was unsigned.
	OwnerMode string
	// Level1BudgetBytes is the most bytes of vouched data one request may
	// carry; 0 keeps the default.
	Level1BudgetBytes int64
}

// InputLevels says the level of every part of a request: the owner's word,
// vouched data, or anything else.
type InputLevels struct {
	guard *Guard
	opts  InputLevelsOptions
}

// NewInputLevels takes a guard built from InputPolicy.
func NewInputLevels(guard *Guard, opts InputLevelsOptions) *InputLevels {
	return &InputLevels{guard: guard, opts: opts}
}

// Assign is the assignment of request: {"spans", "denied", ...}.
func (l *InputLevels) Assign(request any) (map[string]any, error) {
	ask := map[string]any{"fn": "governor.levels", "request": request, "owner": l.opts.OwnerDID}
	if l.opts.WorkerDID != "" {
		ask["worker"] = l.opts.WorkerDID
	}
	if l.opts.OwnerMode != "" {
		ask["ownerMode"] = l.opts.OwnerMode
	}
	if l.opts.Level1BudgetBytes != 0 {
		ask["level1BudgetBytes"] = l.opts.Level1BudgetBytes
	}
	results := []any{}
	// Each round judges one more part, so this is far past any request.
	for range 100_000 {
		ask["results"] = results
		step, err := taskAsk(ask)
		if err != nil {
			return nil, err
		}
		switch step["next"] {
		case "done":
			assignment, ok := step["assignment"].(map[string]any)
			if !ok {
				return nil, errNoCoreAnswer
			}
			return assignment, nil
		case "check":
			results = append(results, l.checked(ask, step))
		default:
			return nil, errNoCoreAnswer
		}
	}
	return nil, errNoCoreAnswer
}

// passportRecord is a passport as the core reads it.
func passportRecord(p *CredentialPassport) map[string]any {
	if p == nil {
		return nil
	}
	chain := make([]any, 0, len(p.DelegationChain))
	for _, link := range p.DelegationChain {
		chain = append(chain, map[string]any{"issuer": link.Issuer, "subject": link.Subject, "intent": link.Intent})
	}
	return map[string]any{
		"issuer": p.Issuer, "sub": p.Sub, "credentialId": p.CredentialID,
		"intent": p.Intent, "delegationChain": chain,
	}
}

// checked takes one envelope through the guard. The level is judged after
// every guard check and before the credential is marked used.
func (l *InputLevels) checked(ask, step map[string]any) map[string]any {
	action, _ := step["action"].(string)
	resource, _ := step["resource"].(string)
	call := GuardCall{Action: action, Resource: resource}
	call.then = func(first GuardDecision) *GuardDecision {
		judged, err := taskAsk(taskRecord(ask, map[string]any{
			"judge": map[string]any{"passport": passportRecord(first.Passport)},
		}))
		if err == nil && judged["allowed"] == true {
			return nil
		}
		why, _ := judged["reason"].(string)
		return &GuardDecision{Reason: "not a trusted input", Detail: why, Issuer: first.Issuer, Passport: first.Passport}
	}
	d := l.guard.Check(limitText(step["credential"]), call)
	text := func(value string) any {
		if value == "" {
			return nil
		}
		return value
	}
	out := map[string]any{
		"allowed": d.Allowed, "reason": text(d.Reason), "detail": text(d.Detail), "issuer": text(d.Issuer),
	}
	if d.Passport != nil {
		out["passport"] = passportRecord(d.Passport)
	}
	return out
}

// ---------------------------------------------------------------------------
// Compiling a task
// ---------------------------------------------------------------------------

// TaskPlan is a compiled task: the grant chain for each tool, where each
// argument came from, and the hash of the policy.
type TaskPlan struct {
	Grants       map[string][]map[string]any
	Sources      any
	PolicyHash   string
	ValidSeconds int64
}

// CompileTaskOptions is what CompileTask checks and grants. Tools is what your
// policy compiler returned, Assignment what InputLevels.Assign said, and
// Standing the grant (or chain) the governor holds, as a value or JSON text.
type CompileTaskOptions struct {
	Tools        any
	Assignment   map[string]any
	Standing     any
	Worker       string
	Target       string
	ValidSeconds int64  // 0 keeps the default
	WorkerEpoch  *int64 // nil for none
	Documents    any
	Now          time.Time
}

// CompileTask checks a task policy against the levels of its request, and signs
// a grant for each tool.
func CompileTask(governor *Signer, opts CompileTaskOptions) (*TaskPlan, error) {
	standing, ok := limitText(opts.Standing).(string)
	if !ok {
		return nil, errors.New("vouch: standing is required")
	}
	var held any
	if err := decodeExact([]byte(standing), &held); err != nil {
		return nil, errors.New("vouch: standing is not valid JSON")
	}
	request := taskRecord(map[string]any{
		"fn": "governor.compile", "tools": opts.Tools, "assignment": opts.Assignment,
		"standing": standing, "governor": governor.DID(), "worker": opts.Worker,
		"target": opts.Target, "now": nowOr(opts.Now),
	}, map[string]any{"documents": opts.Documents})
	if opts.ValidSeconds != 0 {
		request["validSeconds"] = opts.ValidSeconds
	}
	if opts.WorkerEpoch != nil {
		request["workerEpoch"] = *opts.WorkerEpoch
	}
	out, err := taskAsk(request)
	if err != nil {
		return nil, err
	}
	var parents []map[string]any
	switch h := held.(type) {
	case map[string]any:
		parents = []map[string]any{h}
	case []any:
		for _, item := range h {
			grant, ok := item.(map[string]any)
			if !ok {
				return nil, errors.New("vouch: standing is not a grant chain")
			}
			parents = append(parents, grant)
		}
	}
	unsigned, ok := out["grants"].(map[string]any)
	if !ok {
		return nil, errNoCoreAnswer
	}
	plan := &TaskPlan{Grants: map[string][]map[string]any{}, Sources: out["sources"]}
	for tool, value := range unsigned {
		one, ok := value.(map[string]any)
		if !ok {
			return nil, errNoCoreAnswer
		}
		grant, err := attachUnsigned(governor, one)
		if err != nil {
			return nil, err
		}
		if plan.Grants[tool], err = GrantChain(parents, grant); err != nil {
			return nil, err
		}
	}
	plan.PolicyHash, ok = out["policyHash"].(string)
	seconds, isNumber := out["validSeconds"].(json.Number)
	if !ok || !isNumber {
		return nil, errNoCoreAnswer
	}
	if plan.ValidSeconds, err = seconds.Int64(); err != nil {
		return nil, errNoCoreAnswer
	}
	return plan, nil
}

// ---------------------------------------------------------------------------
// The worker's side
// ---------------------------------------------------------------------------

// GovernedCall is a signed call and its Reasoned Action Proof.
type GovernedCall struct {
	Credential     map[string]any
	ReasonedAction map[string]any
}

// GovernedCallOptions is what SignGovernedCall says about a call. Anchors say
// why the worker makes it.
type GovernedCallOptions struct {
	Target  string
	Anchors any
	// Escrow seals the reason before the call is signed, as a critical tool
	// needs. It is given the agent's DID and the digest of the reason.
	Escrow       func(agentDID, committedDigest string) (any, error)
	ValidSeconds int64 // 0 is 60 seconds
	Documents    any
	Now          time.Time
}

// SignGovernedCall signs one call under grant, the chain issued for tool.
// arguments is an object or its JSON text.
func SignGovernedCall(worker *Signer, grant any, tool string, arguments any, opts GovernedCallOptions) (*GovernedCall, error) {
	request := taskRecord(map[string]any{
		"fn": "governor.prepareCall", "grant": limitText(grant), "tool": tool,
		"arguments": limitText(arguments), "target": opts.Target, "anchors": opts.Anchors,
		"did": worker.DID(), "now": nowOr(opts.Now),
	}, map[string]any{"documents": opts.Documents})
	if opts.ValidSeconds != 0 {
		request["validSeconds"] = opts.ValidSeconds
	}
	if opts.Escrow != nil {
		request["sealed"] = true
	}
	step, err := taskAsk(request)
	if err != nil {
		return nil, err
	}
	if step["next"] == "seal" {
		did, _ := step["agentDid"].(string)
		digest, _ := step["committedDigest"].(string)
		if opts.Escrow == nil || did == "" || digest == "" {
			return nil, errNoCoreAnswer
		}
		receipt, err := opts.Escrow(did, digest)
		if err != nil || limitText(receipt) == nil {
			return nil, errors.New("vouch: the escrow did not seal the reason")
		}
		request["escrowReceipt"] = limitText(receipt)
		request["signNow"] = nowOr(opts.Now)
		if step, err = taskAsk(request); err != nil {
			return nil, err
		}
	}
	reasoned, ok := step["reasonedAction"].(map[string]any)
	if !ok {
		return nil, errNoCoreAnswer
	}
	call := &GovernedCall{}
	if call.Credential, err = attachUnsigned(worker, step); err != nil {
		return nil, err
	}
	if call.ReasonedAction, err = attachUnsigned(worker, reasoned); err != nil {
		return nil, err
	}
	return call, nil
}

// ---------------------------------------------------------------------------
// The check at the tool
// ---------------------------------------------------------------------------

// TaskGrantGuardOptions configures a TaskGrantGuard.
type TaskGrantGuardOptions struct {
	GovernorDID string
	// MaxTaskSeconds is the longest task grant accepted; 0 keeps the default.
	MaxTaskSeconds int64
	// Amounts names, for each tool, the argument that says what it spends,
	// whatever the task grant says.
	Amounts map[string]string
	// Epochs gives the current epoch of a worker, such as an AuthorityEpochs. A
	// grant must then hold exactly it.
	Epochs GuardEpochSource
}

// TaskDecision is a tool's decision. Run the tool with Arguments, and only
// when Allowed.
type TaskDecision struct {
	GuardDecision
	Arguments map[string]any
}

// TaskGrantGuard is the check at the tool, for calls made under task grants.
type TaskGrantGuard struct {
	guard *Guard
	opts  TaskGrantGuardOptions
}

// NewTaskGrantGuard takes the tool's guard, usually built from ToolPolicy.
func NewTaskGrantGuard(guard *Guard, opts TaskGrantGuardOptions) *TaskGrantGuard {
	return &TaskGrantGuard{guard: guard, opts: opts}
}

// refuseBefore records and logs a refusal made before the guard was asked.
func (g *Guard) refuseBefore(d GuardDecision, call GuardCall) GuardDecision {
	d.Help, _ = help.For(d.Reason, d.Detail)
	d.Code, _ = help.CodeFor(d.Reason, d.Detail)
	d = g.recorded(d, auditCall{action: call.Action, resource: call.Resource})
	g.log(d, call)
	return d
}

// answeredTask is a refusal as the core words it.
func answeredTask(answer any) GuardDecision {
	m, _ := answer.(map[string]any)
	text := func(name string) string { value, _ := m[name].(string); return value }
	d := GuardDecision{Reason: text("reason"), Detail: text("detail"), Note: text("note")}
	if d.Reason == "" {
		d.Reason = GuardReasonDidNotVerify
	}
	return d
}

func taskUnavailable(note string) *GuardDecision {
	return &GuardDecision{Reason: GuardReasonDidNotVerify, Detail: GuardDetailStoreUnavailable, Note: note}
}

// Check decides one call. arguments are the tool's arguments alone, an object
// or its JSON text. A call refused here uses none of the grant's calls, and one
// refused before the guard marks its credential used can be sent again.
func (t *TaskGrantGuard) Check(credential any, tool string, arguments any) TaskDecision {
	text, _ := limitText(credential).(string)
	args, _ := limitText(arguments).(string)
	first, err := taskAsk(map[string]any{"fn": "governor.task", "tool": tool, "arguments": args})
	if err != nil {
		return TaskDecision{GuardDecision: t.guard.refuseBefore(
			guardDeny(GuardReasonMismatch, ""), GuardCall{Action: tool})}
	}
	resource, ok := first["resource"].(string)
	if first["next"] != "call" || !ok {
		return TaskDecision{GuardDecision: t.guard.refuseBefore(answeredTask(first["answer"]), GuardCall{Action: tool})}
	}
	call := GuardCall{Action: tool, Resource: resource}
	call.logArgs, _ = first["logArgs"].(string)
	// The grant's rule is asked in the guard's last check, and one of its
	// calls is taken in the guard's take, after the credential is marked
	// used and checked again: a call refused at any step takes no call.
	var parsed map[string]any
	var counting map[string]any
	taken := false
	call.then = func(allowed GuardDecision) *GuardDecision {
		if decodeExact([]byte(args), &parsed) != nil {
			d := guardDeny(GuardReasonMismatch, "")
			return &d
		}
		refusal, step := t.refusal(text, tool, args)
		if refusal != nil {
			refusal.Issuer = allowed.Issuer
			return refusal
		}
		counting = step
		return nil
	}
	call.take = func() *GuardDecision {
		if counting == nil {
			return taskUnavailable(errNoCoreAnswer.Error())
		}
		if d := t.count(counting); d != nil {
			return d
		}
		taken = true
		return nil
	}
	out := TaskDecision{GuardDecision: t.guard.Check(text, call)}
	if out.Allowed && !taken {
		// Never a yes that did not take one of the grant's calls.
		out.GuardDecision = *taskUnavailable(errNoCoreAnswer.Error())
	}
	if out.Allowed {
		out.Arguments = parsed
	}
	return out
}

// refusal is what the task grant says of a call the guard would allow: a
// refusal, or the core's counting step when it may run. The step is counted
// later, in the guard's take.
func (t *TaskGrantGuard) refusal(credential, tool, arguments string) (*GuardDecision, map[string]any) {
	request := map[string]any{
		"fn": "governor.task", "tool": tool, "arguments": arguments, "credential": credential,
		"governor": t.opts.GovernorDID, "now": formatProtocolTime(t.guard.now()),
		"clockSkewSeconds": t.guard.skew,
	}
	if t.opts.MaxTaskSeconds != 0 {
		request["maxTaskSeconds"] = t.opts.MaxTaskSeconds
	}
	if t.opts.Amounts != nil {
		request["amounts"] = t.opts.Amounts
	}
	if t.opts.Epochs != nil {
		request["epochs"] = map[string]any{}
	}
	failed := &GuardDecision{Reason: GuardReasonDidNotVerify, Detail: GuardDetailFailed}
	step, err := taskAsk(request)
	if err != nil {
		return failed, nil
	}
	if step["next"] == "epochs" {
		dids, ok := step["dids"].([]any)
		if !ok || t.opts.Epochs == nil {
			return failed, nil
		}
		known := map[string]any{}
		for _, item := range dids {
			did, ok := item.(string)
			if !ok {
				return failed, nil
			}
			known[did] = askEpoch(t.opts.Epochs, did)
		}
		request["epochs"] = known
		if step, err = taskAsk(request); err != nil {
			return failed, nil
		}
	}
	switch step["next"] {
	case "done":
		d := answeredTask(step["answer"])
		return &d, nil
	case "mark":
		return nil, step
	}
	return taskUnavailable(errNoCoreAnswer.Error()), nil
}

// askEpoch is the epoch of did: a number, nil when unknown, false when the
// source failed.
func askEpoch(source GuardEpochSource, did string) (answer any) {
	defer func() {
		if recover() != nil {
			answer = false
		}
	}()
	epoch, known, err := source.Epoch(did)
	switch {
	case err != nil:
		return false
	case !known:
		return nil
	}
	return epoch
}

// count notes the credential, then uses one of the grant's calls.
func (t *TaskGrantGuard) count(step map[string]any) *GuardDecision {
	then := func(name string) *GuardDecision {
		d := answeredTask(step[name])
		return &d
	}
	endsText, _ := step["endsAt"].(string)
	ends, err := time.Parse(time.RFC3339Nano, endsText)
	if err != nil {
		return then("ifFailed")
	}
	ended := func() bool { return t.guard.now().After(ends) }
	if ended() {
		return then("ifEnded")
	}
	store := t.guard.store
	if isNilStore(store) {
		store = DefaultReplayStore()
	}
	// mark is "" for a first use, else the answer that refuses the call.
	mark := func(value any) (refusal string) {
		defer func() {
			if recover() != nil {
				refusal = "ifFailed"
			}
		}()
		slot, _ := value.(map[string]any)
		key, _ := slot["key"].(string)
		number, _ := slot["expiresAt"].(json.Number)
		seconds, err := number.Float64()
		if key == "" || err != nil {
			return "ifFailed"
		}
		now, until := t.guard.now().UTC(), keepUntil(seconds)
		if now.After(until) {
			return "ifEnded"
		}
		fresh, err := checkAndMarkAt(store, key, until, now)
		switch {
		case err != nil:
			return "ifFailed"
		case !fresh:
			return "ifReplayed"
		}
		return ""
	}
	if refusal := mark(step["counted"]); refusal != "" {
		return then(refusal)
	}
	slots, ok := step["slots"].([]any)
	if !ok {
		return then("ifFailed")
	}
	for _, slot := range slots {
		switch refusal := mark(slot); refusal {
		case "":
			if ended() {
				return then("ifEnded")
			}
			return nil
		case "ifReplayed":
		default:
			return then(refusal)
		}
	}
	return then("ifUsedUp")
}

// ---------------------------------------------------------------------------
// The worker's epoch
// ---------------------------------------------------------------------------

// PublishEpoch delivers a signed authority state to every tool and answers with
// the epoch each one holds.
type PublishEpoch func(state map[string]any) ([]int64, error)

// PublishTo is a PublishEpoch for tools this program can call.
func PublishTo(tools ...*AuthorityEpochs) PublishEpoch {
	return func(state map[string]any) ([]int64, error) {
		if len(tools) == 0 {
			return nil, errors.New("vouch: PublishTo needs at least one tool")
		}
		// Every tool gets it, even when an earlier one did not take it.
		var told []int64
		var problem error
		for _, tool := range tools {
			epoch, err := tool.Publish(state)
			if err != nil {
				problem = err
				continue
			}
			told = append(told, epoch)
		}
		if problem != nil {
			return nil, problem
		}
		return told, nil
	}
}

// EndWorkerAuthority is the worker's next authority state, at afterEpoch + 1,
// signed by the governor. validSeconds 0 is 300 seconds.
func EndWorkerAuthority(governor *Signer, workerDID string, afterEpoch int64, validSeconds int, now time.Time) (map[string]any, error) {
	if afterEpoch < 0 {
		return nil, errors.New("vouch: afterEpoch must be a whole number of zero or more")
	}
	if workerDID == "" {
		return nil, errors.New("vouch: workerDID is required")
	}
	state, err := BuildAuthorityState(BuildAuthorityStateOptions{
		IssuerDID: governor.DID(), SubjectDID: workerDID, AuthorityEpoch: afterEpoch + 1,
		ValidSeconds: validSeconds, ValidFrom: now,
	})
	if err != nil {
		return nil, err
	}
	if err := governor.signRecord(state, "", now); err != nil {
		return nil, err
	}
	return state, nil
}

// Cancels that could not be stored, for every object in this program: by
// governor and worker, the number of the latest one.
var (
	unstoredLock sync.Mutex
	unstored     = map[[2]string]uint64{}
	cancelCount  uint64
)

func nextCancel() uint64 {
	unstoredLock.Lock()
	defer unstoredLock.Unlock()
	cancelCount++
	return cancelCount
}

// IssuingEpochs is the governor's side of each worker's epoch: stored,
// published to every tool, and only then used. A cancel succeeds only when the
// tools confirm the new epoch. Give it a store that outlives the program, so a
// restart carries on.
type IssuingEpochs struct {
	governor     *Signer
	publish      PublishEpoch
	store        LimitStore
	validSeconds int64

	mu      sync.Mutex
	started map[string]bool
	// seen is, for each worker, the highest epoch the tools answered this
	// object.
	seen map[string]int64
}

// IssuingEpochsOptions configures NewIssuingEpochs.
type IssuingEpochsOptions struct {
	Store        LimitStore
	ValidSeconds int64 // how long each published state lasts; 0 is 300 seconds
}

// NewIssuingEpochs takes the governor and the function that delivers each
// state to the tools (see PublishTo).
func NewIssuingEpochs(governor *Signer, publish PublishEpoch, opts IssuingEpochsOptions) *IssuingEpochs {
	return &IssuingEpochs{
		governor: governor, publish: publish, store: limitStoreOrDefault(opts.Store),
		validSeconds: opts.ValidSeconds, started: map[string]bool{}, seen: map[string]int64{},
	}
}

func (e *IssuingEpochs) markOf(worker string) [2]string { return [2]string{e.governor.DID(), worker} }

func (e *IssuingEpochs) unsure(worker string) bool {
	unstoredLock.Lock()
	defer unstoredLock.Unlock()
	_, marked := unstored[e.markOf(worker)]
	return marked
}

// through takes away the mark of a cancel that failed before number was taken.
func (e *IssuingEpochs) through(worker string, number uint64) {
	unstoredLock.Lock()
	defer unstoredLock.Unlock()
	if mark, ok := unstored[e.markOf(worker)]; ok && mark < number {
		delete(unstored, e.markOf(worker))
	}
}

// Start publishes the worker's epoch and gives the one to issue under. A second
// start of one worker is refused: raise its epoch with Cancel.
func (e *IssuingEpochs) Start(workerDID string) (epoch int64, err error) {
	e.mu.Lock()
	already := e.started[workerDID]
	// Held from now, so a second start cannot run beside this one.
	e.started[workerDID] = true
	e.mu.Unlock()
	if already {
		return 0, errors.New("vouch: this worker was already started; raise its epoch with Cancel")
	}
	done := false
	defer func() {
		if !done {
			e.mu.Lock()
			delete(e.started, workerDID)
			e.mu.Unlock()
		}
	}()
	unsure := e.unsure(workerDID)
	if unsure {
		// Finish the cancel that was not stored, so the epoch it was meant to
		// end is never published as open again.
		epoch, err = e.Cancel(workerDID)
		var refused *LimitRefusedError
		if err == nil {
			done = true
			return epoch, nil
		}
		if !errors.As(err, &refused) || !slices.Contains(refused.Reasons, "worker_unknown") {
			return 0, err
		}
	}
	number := nextCancel()
	answer, err := e.drive("start", workerDID, unsure)
	if err != nil {
		return 0, err
	}
	if epoch, err = epochOf(answer); err != nil {
		return 0, err
	}
	if unsure {
		e.through(workerDID, number)
	}
	done = true
	return epoch, nil
}

// Cancel ends the worker's tasks, and gives its new epoch once every tool has
// it.
func (e *IssuingEpochs) Cancel(workerDID string) (int64, error) {
	number := nextCancel()
	answer, err := e.drive("cancel", workerDID, e.unsure(workerDID))
	if err != nil || answer["unstored"] == true {
		unstoredLock.Lock()
		key := e.markOf(workerDID)
		unstored[key] = max(unstored[key], number)
		unstoredLock.Unlock()
	}
	if err != nil {
		return 0, err
	}
	epoch, err := epochOf(answer)
	if err != nil {
		return 0, err
	}
	e.through(workerDID, number)
	return epoch, nil
}

// Read is the epoch to issue this worker's grants under. An error when it has
// none: never started, or its newest state is not yet everywhere.
func (e *IssuingEpochs) Read(workerDID string) (int64, error) {
	answer, err := e.drive("read", workerDID, e.unsure(workerDID))
	if err != nil {
		return 0, err
	}
	return epochOf(answer)
}

func epochOf(answer limitAnswer) (int64, error) {
	if err := answer.err(); err != nil {
		return 0, err
	}
	number, ok := answer.numbers()["epoch"].(json.Number)
	if !ok {
		return 0, errNoCoreAnswer
	}
	return number.Int64()
}

type epochStep struct {
	limitStep
	State        map[string]any  `json:"state"`
	Prepared     json.RawMessage `json:"prepared"`
	SigningInput string          `json:"signingInput"`
	Then         map[string]any  `json:"then"`
	// Heard is the highest epoch the tools answered, once the rule took it.
	Heard *int64 `json:"heard"`
}

// drive is the loop of governor.epoch.
func (e *IssuingEpochs) drive(op, worker string, unsure bool) (limitAnswer, error) {
	var state, published, stored map[string]any
	swaps := 0
	// The rule bounds its own rounds; this is far past them.
	for range 200 {
		request := map[string]any{
			"fn": "governor.epoch", "op": op, "governor": e.governor.DID(), "worker": worker,
			"cancelUnsure": unsure, "now": formatProtocolTime(time.Now()),
		}
		if e.validSeconds != 0 {
			request["validSeconds"] = e.validSeconds
		}
		e.mu.Lock()
		if seen, ok := e.seen[worker]; ok {
			request["seen"] = seen
		}
		e.mu.Unlock()
		for name, value := range map[string]map[string]any{"state": state, "published": published, "stored": stored} {
			if value != nil {
				request[name] = value
			}
		}
		var step epochStep
		if err := limitsCall(request, &step); err != nil {
			return nil, err
		}
		if step.Heard != nil {
			// The rule took the tools' answer: remember the highest epoch.
			e.mu.Lock()
			e.seen[worker] = max(e.seen[worker], *step.Heard)
			e.mu.Unlock()
		}
		switch {
		case step.Next == "done":
			return step.Answer, nil
		case step.Next == "read" && stored == nil:
			text, err := e.store.Read(step.Key)
			if err != nil {
				return step.IfFailed, nil
			}
			stored = map[string]any{step.Key: text}
		case step.Next == "publish":
			signed, err := attachWith(e.governor, map[string]any{
				"prepared": step.Prepared, "signingInput": step.SigningInput,
			}, false)
			if err != nil {
				return nil, err
			}
			published = e.told(signed)
			state, stored = step.State, nil
		case step.Next == "swap":
			stored = nil
			until, err := keepTime(step.KeepUntil)
			wrote := false
			if err == nil {
				wrote, err = e.store.Swap(step.Key, step.Old, step.New, until)
			}
			switch {
			case err != nil:
				return step.IfFailed, nil
			case !wrote:
				if swaps++; swaps >= maxLimitSwaps {
					return step.IfBusy, nil
				}
				stepAside(swaps)
			case step.Then != nil:
				state, published = step.Then, nil
			default:
				return step.IfSwapped, nil
			}
		default:
			return nil, errNoCoreAnswer
		}
	}
	return nil, errNoCoreAnswer
}

// told publishes a state. The rule checks what the tools answered and says
// which epoch to remember (heard).
func (e *IssuingEpochs) told(state map[string]any) (published map[string]any) {
	failed := map[string]any{"failed": true}
	defer func() {
		if recover() != nil {
			published = failed
		}
	}()
	// The tools read the state as anyone reads it off the wire.
	text, err := core.Marshal(state)
	if err != nil {
		return failed
	}
	var wire map[string]any
	if err := json.Unmarshal(text, &wire); err != nil {
		return failed
	}
	told, err := e.publish(wire)
	if err != nil {
		return failed
	}
	if len(told) == 0 {
		return map[string]any{"told": nil}
	}
	return map[string]any{"told": told}
}

// ---------------------------------------------------------------------------
// The decision record
// ---------------------------------------------------------------------------

// BuildDecisionRecord is the unsigned record of one decision. params is
// {"assignment", "requestId", "governor", "verdict": "allow" | "deny",
// "reasons"?, "tools"?, "argumentSources"?, "grants"?, "weightsDigest"?,
// "configHash"?, "checks"?, "timestamp"?}.
func BuildDecisionRecord(params map[string]any) (map[string]any, error) {
	request := taskRecord(params, map[string]any{"fn": "governor.record"})
	if _, given := request["timestamp"]; !given {
		request["now"] = formatProtocolTime(time.Now())
	}
	answer, err := taskAsk(request)
	if err != nil {
		return nil, err
	}
	record, ok := answer["record"].(map[string]any)
	if !ok {
		return nil, errNoCoreAnswer
	}
	return record, nil
}

// SignDecisionRecord is the record with the governor's proof.
func SignDecisionRecord(record map[string]any, governor *Signer) (map[string]any, error) {
	if _, signed := record["proof"]; signed {
		return nil, errors.New("vouch: the record is signed already")
	}
	if record["governor"] != governor.DID() {
		return nil, errors.New("vouch: the signer is not the record's governor")
	}
	out := taskRecord(record, nil)
	if err := governor.signRecord(out, "", time.Time{}); err != nil {
		return nil, err
	}
	return out, nil
}

// VerifyDecisionRecord is true for a well-formed record with the governor's
// own proof, else false and why. The key is publicKey, or nil for the one a
// did:key governor names.
func VerifyDecisionRecord(record any, governorDID string, publicKey any) (bool, string, error) {
	request := map[string]any{"fn": "governor.verifyRecord", "record": limitText(record), "governor": governorDID}
	if publicKey != nil {
		request["publicKey"] = budgetKey(publicKey)
	}
	answer, err := taskAsk(request)
	if err != nil {
		return false, "", err
	}
	ok, isAnswer := answer["ok"].(bool)
	if !isAnswer {
		return false, "", errNoCoreAnswer
	}
	reason, _ := answer["reason"].(string)
	return ok, reason, nil
}

// AppendDecisionRecord adds a signed record to a hash-chained audit trail.
func AppendDecisionRecord(trail *AuditTrail, record map[string]any) (map[string]any, error) {
	var missing error
	text := func(name string) string {
		value, ok := record[name].(string)
		if !ok {
			missing = fmt.Errorf("vouch: the record has no %s", name)
		}
		return value
	}
	entry := AuditEntry{
		Action: "tool_governor.decision", Actor: text("governor"), Resource: text("requestId"),
		Decision: text("verdict"), Timestamp: text("timestamp"),
		Metadata: map[string]any{"requestId": record["requestId"], "record": record},
	}
	if missing != nil {
		return nil, missing
	}
	return trail.Append(entry)
}
