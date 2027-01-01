package signer

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/pqdefault"
)

// Reputation (new in sidecar 1.0.0), as vouch.profiles.reputation does it
// in Python. ReputationLedger collects receipts that others signed about an
// agent and works out the same score everyone else would from them.
// ReputationEngine keeps a simple score of your own in a LimitStore: it goes
// up with success and down with failure. The rules, and every reason, are the
// Rust core's. Keys are an ed25519.PublicKey, Multikey text, a JWK or 32
// bytes in base64. An error is a refusal.

// ReputationScore is an agent's kept score.
type ReputationScore struct {
	Score        float64
	TotalActions int64
	SuccessRate  float64
	// LastActionAt is in seconds since 1970. Nil before the first action.
	LastActionAt *int64
	// DecayApplied says whether it faded since the last action.
	DecayApplied bool
	// Tier is "exceptional", "trusted", "neutral", "cautionary" or "untrusted".
	Tier string
}

// ReputationEngine keeps one score for each agent.
type ReputationEngine struct {
	store  LimitStore
	config map[string]any
}

// NewReputationEngine makes an engine. store may be nil (one memory store for
// the process). config may be nil; its members are baseScore, maxScore,
// minScore, successReward, failurePenalty, decayRate, decayThresholdDays and
// defaultScore.
func NewReputationEngine(store LimitStore, config map[string]any) *ReputationEngine {
	return &ReputationEngine{store: limitStoreOrDefault(store), config: config}
}

// RecordSuccess counts a success.
func (e *ReputationEngine) RecordSuccess(did string) (ReputationScore, error) {
	return e.change("success", did, nil)
}

// RecordFailure counts a failure.
func (e *ReputationEngine) RecordFailure(did string) (ReputationScore, error) {
	return e.change("failure", did, nil)
}

// Slash takes amount off the score.
func (e *ReputationEngine) Slash(did string, amount float64) (ReputationScore, error) {
	return e.change("slash", did, &amount)
}

// Boost adds amount to the score.
func (e *ReputationEngine) Boost(did string, amount float64) (ReputationScore, error) {
	return e.change("boost", did, &amount)
}

// GetScore reads the score.
func (e *ReputationEngine) GetScore(did string) (ReputationScore, error) {
	return e.change("read", did, nil)
}

// Reset puts the score back to the base score.
func (e *ReputationEngine) Reset(did string) (ReputationScore, error) {
	return e.change("reset", did, nil)
}

func (e *ReputationEngine) change(op, did string, amount *float64) (ReputationScore, error) {
	request := map[string]any{"fn": "reputation.standing", "op": op, "did": did, "now": nowOr(time.Time{})}
	if amount != nil {
		request["amount"] = *amount
	}
	if e.config != nil {
		request["config"] = e.config
	}
	answer, err := runLimit(e.store, request)
	if err != nil {
		return ReputationScore{}, err
	}
	if err := answer.err(); err != nil {
		return ReputationScore{}, err
	}
	var numbers struct {
		Score        float64 `json:"score"`
		TotalActions int64   `json:"totalActions"`
		SuccessRate  float64 `json:"successRate"`
		LastActionAt *int64  `json:"lastActionAt"`
		DecayApplied bool    `json:"decayApplied"`
	}
	raw, err := json.Marshal(answer.numbers())
	if err == nil {
		err = json.Unmarshal(raw, &numbers)
	}
	if err != nil {
		return ReputationScore{}, err
	}
	tier, _ := answer["tier"].(string)
	return ReputationScore{
		Score: numbers.Score, TotalActions: numbers.TotalActions, SuccessRate: numbers.SuccessRate,
		LastActionAt: numbers.LastActionAt, DecayApplied: numbers.DecayApplied, Tier: tier,
	}, nil
}

// ---------------------------------------------------------------------------
// Signed records
// ---------------------------------------------------------------------------

// signedReputation is the record a rule makes, signed by issuer.
func signedReputation(issuer *Signer, name string, request map[string]any, now time.Time, postQuantum *bool) (map[string]any, error) {
	if issuer == nil {
		return nil, errors.New("vouch: a signed record needs the signer of its issuer")
	}
	if now.IsZero() {
		now = time.Now()
	}
	request["fn"] = "reputation." + name
	request["issuer"] = issuer.DID()
	request["now"] = formatProtocolTime(now)
	var built struct {
		Credential map[string]any `json:"credential"`
	}
	if err := limitsCall(request, &built); err != nil {
		return nil, err
	}
	if err := issuer.signRecordWith(built.Credential, postQuantum, now); err != nil {
		return nil, err
	}
	return built.Credential, nil
}

// StateReceiptOptions describe one interaction.
type StateReceiptOptions struct {
	Agent         string
	InteractionID string
	Action        string
	// Result is "success" or "failure".
	Result       string
	SLAMet       *bool
	CredentialID string
	Now          time.Time
	// PostQuantum is as in RecordSigning: nil, the default, signs with both
	// keys (new in 5.1.0).
	PostQuantum *bool
}

// BuildStateReceipt is a signed receipt for one interaction.
func BuildStateReceipt(relyingParty *Signer, opts StateReceiptOptions) (map[string]any, error) {
	request := map[string]any{
		"kind": "state", "agent": opts.Agent, "interactionId": opts.InteractionID,
		"action": opts.Action, "result": opts.Result,
	}
	if opts.SLAMet != nil {
		request["slaMet"] = *opts.SLAMet
	}
	optional(request, "credentialId", opts.CredentialID)
	return signedReputation(relyingParty, "receipt", request, opts.Now, opts.PostQuantum)
}

// PenaltyReceiptOptions describe one penalty.
type PenaltyReceiptOptions struct {
	Agent         string
	InteractionID string
	PenaltyKind   string
	Severity      *float64
	Dimension     string
	CredentialID  string
	Now           time.Time
	// PostQuantum is as in RecordSigning: nil, the default, signs with both
	// keys (new in 5.1.0).
	PostQuantum *bool
}

// BuildPenaltyReceipt is a signed receipt for a penalty.
func BuildPenaltyReceipt(authority *Signer, opts PenaltyReceiptOptions) (map[string]any, error) {
	request := map[string]any{
		"kind": "penalty", "agent": opts.Agent, "interactionId": opts.InteractionID,
		"penaltyKind": opts.PenaltyKind,
	}
	if opts.Severity != nil {
		request["severity"] = *opts.Severity
	}
	optional(request, "dimension", opts.Dimension)
	optional(request, "credentialId", opts.CredentialID)
	return signedReputation(authority, "receipt", request, opts.Now, opts.PostQuantum)
}

// ReceiptDigest is a receipt's content digest: its canonical form without the
// proof, so two copies of one signed receipt share it.
func ReceiptDigest(receipt map[string]any) (string, error) {
	answer, err := proofRules("contentDigest", map[string]any{"document": receipt}, nil)
	if err != nil {
		return "", err
	}
	text, _ := answer["digest"].(string)
	digest, err := base64.StdEncoding.DecodeString(text)
	if err != nil || len(digest) == 0 {
		return "", errors.New("vouch: the core gave no digest")
	}
	return "u" + base64.RawURLEncoding.EncodeToString(digest), nil
}

// BuildDispute is a signed dispute of a receipt (a map, or its JSON text).
// The zero now is the current time.
func BuildDispute(challenger *Signer, receipt any, reason string, now time.Time, options ...RecordSigning) (map[string]any, error) {
	return signedReputation(challenger, "dispute",
		map[string]any{"receipt": limitText(receipt), "reason": reason}, now, given(options).PostQuantum)
}

// BuildDisputeResolution is an arbiter's signed answer to a dispute.
// rationale may be empty.
func BuildDisputeResolution(arbiter *Signer, dispute any, upheld bool, rationale string, now time.Time, options ...RecordSigning) (map[string]any, error) {
	request := map[string]any{"dispute": limitText(dispute), "upheld": upheld}
	optional(request, "rationale", rationale)
	return signedReputation(arbiter, "resolution", request, now, given(options).PostQuantum)
}

// ReputationCredentialOptions describe a signed score at one moment.
type ReputationCredentialOptions struct {
	Agent string
	// Score holds "version", "composite" and "dimensions".
	Score        map[string]any
	EvidenceRoot string
	ReceiptCount *int
	ValidSeconds int
	CredentialID string
	Now          time.Time
	// PostQuantum is as in RecordSigning: nil, the default, signs with both
	// keys (new in 5.1.0).
	PostQuantum *bool
}

// BuildReputationCredential is a signed score.
func BuildReputationCredential(issuer *Signer, opts ReputationCredentialOptions) (map[string]any, error) {
	request := map[string]any{"agent": opts.Agent, "score": opts.Score}
	optional(request, "evidenceRoot", opts.EvidenceRoot)
	if opts.ReceiptCount != nil {
		request["receiptCount"] = *opts.ReceiptCount
	}
	if opts.ValidSeconds != 0 {
		request["validSeconds"] = opts.ValidSeconds
	}
	optional(request, "credentialId", opts.CredentialID)
	return signedReputation(issuer, "snapshot", request, opts.Now, opts.PostQuantum)
}

// ScorePredicate is one thing a proof says about a score.
type ScorePredicate struct {
	Path  string  `json:"path"`
	Op    string  `json:"op"`
	Value float64 `json:"value"`
}

// ReputationProofOptions describe a proof of a score.
type ReputationProofOptions struct {
	Agent string
	// Score holds "composite" and "dimensions".
	Score        map[string]any
	Predicates   []ScorePredicate
	Audience     string
	EvidenceRoot string
	ValidSeconds int
	CredentialID string
	Now          time.Time
	// PostQuantum is as in RecordSigning: nil, the default, signs with both
	// keys (new in 5.1.0).
	PostQuantum *bool
}

// BuildReputationProof is a signed proof that says whether each predicate
// holds, and never the score.
func BuildReputationProof(issuer *Signer, opts ReputationProofOptions) (map[string]any, error) {
	request := map[string]any{"agent": opts.Agent, "score": opts.Score, "predicates": listOf(opts.Predicates)}
	optional(request, "audience", opts.Audience)
	optional(request, "evidenceRoot", opts.EvidenceRoot)
	if opts.ValidSeconds != 0 {
		request["validSeconds"] = opts.ValidSeconds
	}
	optional(request, "credentialId", opts.CredentialID)
	return signedReputation(issuer, "proof", request, opts.Now, opts.PostQuantum)
}

// ReputationPointer says where an agent publishes its receipts. registry is
// needed; the others may be empty.
func ReputationPointer(registry, record, subject, evidenceRoot string) (map[string]any, error) {
	request := map[string]any{"fn": "reputation.pointer", "registry": registry}
	optional(request, "record", record)
	optional(request, "subject", subject)
	optional(request, "evidenceRoot", evidenceRoot)
	var out struct {
		Pointer map[string]any `json:"pointer"`
	}
	err := limitsCall(request, &out)
	return out.Pointer, err
}

// RecordCheck is what checking a record found.
type RecordCheck struct {
	Allowed bool     `json:"allowed"`
	Reasons []string `json:"reasons"`
	// Subject is the record's credentialSubject, only when allowed.
	Subject map[string]any `json:"subject"`
	// Assertions are what a proof asserts.
	Assertions []any `json:"assertions"`
}

// VerifyRecordOptions narrow the check of a score or of a proof of one.
type VerifyRecordOptions struct {
	// Subject, when given, must be the agent the record is about.
	Subject string
	// Require is the predicates a proof must show.
	Require  []ScorePredicate
	Audience string
	At       time.Time
	// RecordChecking checks the record's second signature: give the issuer's
	// ML-DSA key (new in 5.1.0).
	RecordChecking
}

func verifyRecord(kind string, record, publicKey any, more map[string]any, checking RecordChecking) (RecordCheck, error) {
	request := map[string]any{
		"fn": "reputation.verify", "type": kind, "record": limitText(record), "publicKey": budgetKey(publicKey),
	}
	checking.members(request)
	for name, value := range more {
		request[name] = value
	}
	var check RecordCheck
	if err := limitsCall(request, &check); err != nil {
		return RecordCheck{}, err
	}
	return check, nil
}

// VerifyStateReceipt checks a receipt's proof and subject.
func VerifyStateReceipt(receipt, publicKey any, options ...RecordChecking) (RecordCheck, error) {
	return verifyRecord("state", receipt, publicKey, nil, given(options))
}

// VerifyPenaltyReceipt checks a penalty receipt.
func VerifyPenaltyReceipt(receipt, publicKey any, options ...RecordChecking) (RecordCheck, error) {
	return verifyRecord("penalty", receipt, publicKey, nil, given(options))
}

// VerifyDispute checks a dispute.
func VerifyDispute(dispute, publicKey any, options ...RecordChecking) (RecordCheck, error) {
	return verifyRecord("dispute", dispute, publicKey, nil, given(options))
}

// VerifyDisputeResolution checks an arbiter's resolution.
func VerifyDisputeResolution(resolution, publicKey any, options ...RecordChecking) (RecordCheck, error) {
	return verifyRecord("resolution", resolution, publicKey, nil, given(options))
}

// VerifyReputationCredential checks a signed score and its dates. Only
// Subject and At of opts are used.
func VerifyReputationCredential(credential, publicKey any, opts VerifyRecordOptions) (RecordCheck, error) {
	more := map[string]any{"at": nowOr(opts.At)}
	optional(more, "subject", opts.Subject)
	return verifyRecord("snapshot", credential, publicKey, more, opts.RecordChecking)
}

// VerifyReputationProof checks a proof of a score.
func VerifyReputationProof(proof, publicKey any, opts VerifyRecordOptions) (RecordCheck, error) {
	more := map[string]any{"at": nowOr(opts.At)}
	optional(more, "subject", opts.Subject)
	optional(more, "audience", opts.Audience)
	if len(opts.Require) > 0 {
		more["require"] = opts.Require
	}
	return verifyRecord("proof", proof, publicKey, more, opts.RecordChecking)
}

// ---------------------------------------------------------------------------
// Deciding
// ---------------------------------------------------------------------------

// ReputationPolicy says how good a score must be. When Stakes is set
// ("high", "medium" or "low"), the other members are not used.
type ReputationPolicy struct {
	MinComposite  float64
	MinDimensions map[string]float64
	MaxAgeSeconds *int64
	Stakes        string
}

// PolicyForStakes is the default policy for high, medium or low stakes.
// Another word is refused when the policy is used.
func PolicyForStakes(level string) ReputationPolicy { return ReputationPolicy{Stakes: level} }

// ReputationValue is the score to judge: a signed score and its issuer's key,
// or one you worked out yourself.
type ReputationValue struct {
	// Snapshot is a signed score (a map, or its JSON text).
	Snapshot  any
	PublicKey any
	// Computed holds "composite" and "dimensions" that you worked out
	// yourself. Nothing signs it, so never fill it from what someone else
	// sent.
	Computed map[string]any
	// RecordChecking checks the snapshot's second signature: give the
	// issuer's ML-DSA key (new in 5.1.0).
	RecordChecking
}

// ReputationDecision says whether a score is good enough.
type ReputationDecision struct {
	Allowed bool
	Reasons []string
	// Composite is the score judged. Nil when there is none.
	Composite *float64
	// Below holds the dimensions that fell short.
	Below []any
}

// EvaluateReputation judges a score against a policy for one subject. The
// zero at is the current time.
func EvaluateReputation(value ReputationValue, policy ReputationPolicy, subject string, at time.Time) (ReputationDecision, error) {
	request := map[string]any{"fn": "reputation.evaluate", "subject": subject, "at": nowOr(at)}
	if policy.Stakes != "" {
		request["stakes"] = policy.Stakes
	} else {
		thresholds := map[string]any{"minComposite": policy.MinComposite}
		if policy.MinDimensions != nil {
			thresholds["minDimensions"] = policy.MinDimensions
		}
		if policy.MaxAgeSeconds != nil {
			thresholds["maxAgeSeconds"] = *policy.MaxAgeSeconds
		}
		request["policy"] = thresholds
	}
	if value.Snapshot != nil {
		request["snapshot"] = limitText(value.Snapshot)
		request["publicKey"] = budgetKey(value.PublicKey)
		value.RecordChecking.members(request)
	}
	if value.Computed != nil {
		request["computedScore"] = value.Computed
	}
	var answer struct {
		Allowed bool     `json:"allowed"`
		Reasons []string `json:"reasons"`
		Numbers *struct {
			Composite *float64 `json:"composite"`
			Below     []any    `json:"below"`
		} `json:"numbers"`
	}
	if err := limitsCall(request, &answer); err != nil {
		return ReputationDecision{}, err
	}
	out := ReputationDecision{Allowed: answer.Allowed, Reasons: answer.Reasons}
	if answer.Numbers != nil {
		out.Composite, out.Below = answer.Numbers.Composite, answer.Numbers.Below
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// The ledger
// ---------------------------------------------------------------------------

type heldReceipt struct{ text, issuer, digest, wholeDigest string }

// ScoreOptions change how receipts are weighed. The zero value uses the
// reference's defaults.
type ScoreOptions struct {
	At            time.Time
	HalfLifeDays  *float64
	Baseline      *float64
	Span          *float64
	TypeWeights   map[string]float64
	IssuerWeights map[string]float64
	// MLDSAKeyOf gives an issuer's ML-DSA public key (see RecordChecking), or
	// nil when you do not know it: a receipt needs both signatures (new in
	// 5.1.0).
	MLDSAKeyOf func(did string) any
	// RequirePostQuantum nil, the default, means true. Bool(false) also
	// counts receipts with one signature, made with 5.0.0 or older.
	RequirePostQuantum *bool
}

// ReputationLedger holds verified receipts in memory, each counted once. It
// is safe for use by several goroutines.
type ReputationLedger struct {
	mu              sync.Mutex
	keyOf           func(did string) any
	options         ScoreOptions
	receipts        map[string][]heldReceipt
	seen            map[string]bool
	excludedIDs     map[string]bool
	excludedDigests map[string]bool
	excludedClaims  map[string]bool
}

// NewReputationLedger makes a ledger. keyOf gives an issuer's key, or nil when
// you do not know it. options weigh every score the ledger works out.
func NewReputationLedger(keyOf func(did string) any, options ScoreOptions) *ReputationLedger {
	return &ReputationLedger{
		keyOf: keyOf, options: options, receipts: map[string][]heldReceipt{}, seen: map[string]bool{},
		excludedIDs: map[string]bool{}, excludedDigests: map[string]bool{}, excludedClaims: map[string]bool{},
	}
}

func issuerOfText(text string) string {
	var record struct {
		Issuer any `json:"issuer"`
	}
	if json.Unmarshal([]byte(text), &record) != nil {
		return ""
	}
	if object, ok := record.Issuer.(map[string]any); ok {
		record.Issuer = object["id"]
	}
	did, _ := record.Issuer.(string)
	return did
}

func (l *ReputationLedger) key(issuer string) any {
	if issuer == "" || l.keyOf == nil {
		return nil
	}
	return budgetKey(l.keyOf(issuer))
}

func (l *ReputationLedger) checking(issuer string) RecordChecking {
	out := RecordChecking{RequirePostQuantum: l.options.RequirePostQuantum}
	if issuer != "" && l.options.MLDSAKeyOf != nil {
		out.MLDSAPublicKey = l.options.MLDSAKeyOf(issuer)
	}
	return out
}

// Append verifies and admits a receipt (a map, or its JSON text). False when
// the ledger already holds it. A *LimitRefusedError says why it cannot be
// admitted.
func (l *ReputationLedger) Append(receipt any) (bool, error) {
	text, _ := limitText(receipt).(string)
	var admitted struct {
		Allowed     bool     `json:"allowed"`
		Reasons     []string `json:"reasons"`
		Agent       string   `json:"agent"`
		Issuer      string   `json:"issuer"`
		Digest      string   `json:"digest"`
		WholeDigest string   `json:"wholeDigest"`
		IDKey       any      `json:"idKey"`
	}
	issuer := issuerOfText(text)
	request := map[string]any{"fn": "reputation.admit", "receipt": text, "publicKey": l.key(issuer)}
	l.checking(issuer).members(request)
	if err := limitsCall(request, &admitted); err != nil {
		return false, err
	}
	if !admitted.Allowed {
		return false, &LimitRefusedError{Reasons: admitted.Reasons}
	}
	// A digest and an issuer's id never look alike: one is a list.
	var byID string
	if admitted.IDKey != nil {
		raw, err := json.Marshal([]any{admitted.IDKey})
		if err != nil {
			return false, err
		}
		byID = string(raw)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.seen[admitted.Digest] || (byID != "" && l.seen[byID]) {
		return false, nil
	}
	l.seen[admitted.Digest] = true
	if byID != "" {
		l.seen[byID] = true
	}
	l.receipts[admitted.Agent] = append(l.receipts[admitted.Agent],
		heldReceipt{text, admitted.Issuer, admitted.Digest, admitted.WholeDigest})
	return true, nil
}

func keysOf(set map[string]bool) []string {
	out := []string{}
	for key := range set {
		out = append(out, key)
	}
	slices.Sort(out)
	return out
}

// Score works out the score from the receipts that count: "score",
// "receiptCount", "evidenceRoot" and "leftOut". The zero at is the current
// time.
func (l *ReputationLedger) Score(agent string, at time.Time) (map[string]any, error) {
	l.mu.Lock()
	held := slices.Clone(l.receipts[agent])
	ids, digests, claims := keysOf(l.excludedIDs), keysOf(l.excludedDigests), keysOf(l.excludedClaims)
	l.mu.Unlock()
	keys, mldsaKeys, texts := map[string]any{}, map[string]any{}, []string{}
	for _, receipt := range held {
		if key := l.key(receipt.issuer); key != nil {
			keys[receipt.issuer] = key
		}
		if key := mldsaKey(l.checking(receipt.issuer).MLDSAPublicKey); key != nil {
			mldsaKeys[receipt.issuer] = key
		}
		texts = append(texts, receipt.text)
	}
	if at.IsZero() {
		at = l.options.At
	}
	request := map[string]any{
		"fn": "reputation.score", "agent": agent, "receipts": texts, "publicKeys": keys, "mldsaPublicKeys": mldsaKeys,
		"requirePostQuantum": pqdefault.Resolve(l.options.RequirePostQuantum), "at": nowOr(at),
		"excludedIds": ids, "excludedDigests": digests, "excludedClaims": claims,
	}
	for name, value := range map[string]*float64{
		"halfLifeDays": l.options.HalfLifeDays, "baseline": l.options.Baseline, "span": l.options.Span,
	} {
		if value != nil {
			request[name] = *value
		}
	}
	if l.options.TypeWeights != nil {
		request["typeWeights"] = l.options.TypeWeights
	}
	if l.options.IssuerWeights != nil {
		request["issuerWeights"] = l.options.IssuerWeights
	}
	var out map[string]any
	err := limitsCall(request, &out)
	return out, err
}

// counted is how many receipts the score counted: the leaves under its
// evidence root, whatever arrived since.
func counted(score map[string]any) (int, error) {
	number, ok := score["receiptCount"].(json.Number)
	if !ok {
		return 0, errNoCoreAnswer
	}
	count, err := number.Int64()
	if err != nil || count < 0 {
		return 0, errNoCoreAnswer
	}
	return int(count), nil
}

// Count is how many receipts count for the agent.
func (l *ReputationLedger) Count(agent string) (int, error) {
	score, err := l.Score(agent, time.Time{})
	if err != nil {
		return 0, err
	}
	return counted(score)
}

// Root is the Merkle root over the receipts that count, "" when there are
// none.
func (l *ReputationLedger) Root(agent string) (string, error) {
	score, err := l.Score(agent, time.Time{})
	if err != nil {
		return "", err
	}
	root, _ := score["evidenceRoot"].(string)
	return root, nil
}

// Exclude leaves out the receipt with this id.
func (l *ReputationLedger) Exclude(receiptID string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.excludedIDs[receiptID] = true
}

// ExcludeDigest leaves out the receipt with this content digest (see
// ReceiptDigest).
func (l *ReputationLedger) ExcludeDigest(digest string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.excludedDigests[digest] = true
}

// ApplyResolution checks an arbiter's resolution and, when it upholds the
// dispute, leaves the receipt out. True when one the ledger holds was left
// out.
func (l *ReputationLedger) ApplyResolution(resolution, arbiterPublicKey any, options ...RecordChecking) (bool, error) {
	check, err := VerifyDisputeResolution(resolution, arbiterPublicKey, options...)
	if err != nil {
		return false, err
	}
	if !check.Allowed || check.Subject == nil {
		return false, &LimitRefusedError{Reasons: check.Reasons}
	}
	if upheld, _ := check.Subject["upheld"].(bool); !upheld {
		return false, nil
	}
	named, _ := check.Subject["receipt"].(map[string]any)
	id, _ := named["id"].(string)
	if id == "" {
		return false, errors.New("vouch: the resolution names no receipt")
	}
	// What the receipt says: a copy signed again is left out too, also when
	// this ledger never held the disputed receipt.
	if claim, _ := named["claim"].(string); claim != "" {
		l.mu.Lock()
		l.excludedClaims[claim] = true
		l.mu.Unlock()
	}
	digest, _ := named["digest"].(string)
	if digest == "" {
		l.Exclude(id)
		return true, nil
	}
	l.ExcludeDigest(digest)
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, held := range l.receipts {
		for _, receipt := range held {
			if receipt.digest == digest || receipt.wholeDigest == digest {
				return true, nil
			}
		}
	}
	return false, nil
}

// Snapshot is a signed score of the agent as the ledger has it now. The zero
// at is the current time; validSeconds may be 0 for no end.
func (l *ReputationLedger) Snapshot(issuer *Signer, agent string, at time.Time, validSeconds int, options ...RecordSigning) (map[string]any, error) {
	score, err := l.Score(agent, at)
	if err != nil {
		return nil, err
	}
	count, err := counted(score)
	if err != nil {
		return nil, err
	}
	value, _ := score["score"].(map[string]any)
	root, _ := score["evidenceRoot"].(string)
	return BuildReputationCredential(issuer, ReputationCredentialOptions{
		Agent: agent, Score: value, EvidenceRoot: root, ReceiptCount: &count,
		ValidSeconds: validSeconds, Now: at, PostQuantum: given(options).PostQuantum,
	})
}
