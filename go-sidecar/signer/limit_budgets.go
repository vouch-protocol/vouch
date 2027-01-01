package signer

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"time"
)

// Budgets: a signed limit on what an agent may spend per payment, day, month
// and payee (new in sidecar 1.0.0). The rules, and every reason, are the
// Rust core's; this file runs the store and signs. Amounts are decimal text,
// such as "40.25", never a binary float.
//
// To spend, call CheckAndRecord: it checks and counts in one step.
// CheckPayment followed by RecordPayment leaves a race and is for dry runs.

// BudgetVerdict is the answer of one payment check.
type BudgetVerdict struct {
	Allowed bool
	// Reasons are codes, such as "over_daily".
	Reasons []string
	// Numbers are the figures behind the first limit that was passed, as
	// decimal text. Nil when none was.
	Numbers map[string]any
}

func budgetVerdict(answer limitAnswer) BudgetVerdict {
	return BudgetVerdict{Allowed: answer.allowed(), Reasons: answer.reasons(), Numbers: answer.numbers()}
}

// PaymentOptions describes a payment beside its amount. Empty text means not
// given.
type PaymentOptions struct {
	// Counterparty is required when the budget caps what each payee may get.
	Counterparty string
	// Currency is required by CheckPayment and CheckAndRecord.
	Currency string
	// Scope is what the payment is for ("payments" when empty).
	Scope string
	// Now is the time of the payment (the current time when zero).
	Now time.Time
}

// BudgetVerifierOptions says whose budget it is and where its totals are kept.
type BudgetVerifierOptions struct {
	// PublicKey is the key of the credential's issuer: an ed25519.PublicKey,
	// Multikey text, or a JWK.
	PublicKey any
	// AgentDID is the agent making the payments.
	AgentDID string
	// Store keeps the totals (default: one memory store for the process).
	Store LimitStore
	// RecordChecking checks the budget's second signature: give the issuer's
	// ML-DSA key (new in 5.1.0).
	RecordChecking
	// IssuerDID, when given, is the issuer whose key PublicKey is; any other
	// issuer is refused.
	IssuerDID string
}

// BudgetVerifier holds payments to a budget credential. The totals of the day
// and of the month belong to the issuer, the agent, the currency and the
// scopes, so a renewed budget carries them on. They are kept in the store, not
// in this value. A total the store cannot give is a refusal. An error from a
// check means refuse.
type BudgetVerifier struct {
	request map[string]any
	store   LimitStore
}

func budgetKey(key any) any {
	if public, ok := key.(ed25519.PublicKey); ok {
		encoded, err := EncodeEd25519Public(public)
		if err != nil {
			return nil
		}
		return encoded
	}
	return key
}

// NewBudgetVerifier makes a verifier for credential (a map, or its JSON text).
func NewBudgetVerifier(credential any, opts BudgetVerifierOptions) *BudgetVerifier {
	request := map[string]any{
		"credential": limitText(credential),
		"publicKey":  budgetKey(opts.PublicKey),
		"agentDid":   opts.AgentDID,
	}
	if opts.IssuerDID != "" {
		request["issuerDid"] = opts.IssuerDID
	}
	opts.RecordChecking.members(request)
	return &BudgetVerifier{request: request, store: limitStoreOrDefault(opts.Store)}
}

func nowOr(now time.Time) string {
	if now.IsZero() {
		now = time.Now()
	}
	return formatProtocolTime(now)
}

func optional(members map[string]any, name, value string) {
	if value != "" {
		members[name] = value
	}
}

func (b *BudgetVerifier) run(fn string, payment map[string]any, now time.Time) (limitAnswer, error) {
	request := map[string]any{"fn": fn, "now": nowOr(now)}
	for name, value := range b.request {
		request[name] = value
	}
	if payment != nil {
		request["payment"] = payment
	}
	return runLimit(b.store, request)
}

func (b *BudgetVerifier) verdict(fn, amount string, opts PaymentOptions) (BudgetVerdict, error) {
	payment := map[string]any{"amount": amount}
	optional(payment, "counterparty", opts.Counterparty)
	optional(payment, "currency", opts.Currency)
	optional(payment, "scope", opts.Scope)
	answer, err := b.run(fn, payment, opts.Now)
	if err != nil {
		return BudgetVerdict{}, err
	}
	return budgetVerdict(answer), nil
}

// CheckPayment checks a payment and counts nothing.
func (b *BudgetVerifier) CheckPayment(amount string, opts PaymentOptions) (BudgetVerdict, error) {
	return b.verdict("budget.check", amount, opts)
}

// CheckAndRecord checks a payment and, if it is allowed, counts it, in one
// step.
func (b *BudgetVerifier) CheckAndRecord(amount string, opts PaymentOptions) (BudgetVerdict, error) {
	return b.verdict("budget.spend", amount, opts)
}

// RecordPayment counts a payment that was already made, whatever the limits
// say. Only Counterparty and Now of opts are used. A *LimitRefusedError means
// it was not counted.
func (b *BudgetVerifier) RecordPayment(amount string, opts PaymentOptions) error {
	payment := map[string]any{"amount": amount}
	optional(payment, "counterparty", opts.Counterparty)
	answer, err := b.run("budget.record", payment, opts.Now)
	if err != nil {
		return err
	}
	return answer.err()
}

// ResetTotals starts the totals again at zero, for every budget that shares
// them: for the person who runs the verifier, after a wrong clock or a record
// that cannot be read. The zero time is the current time. A *LimitRefusedError
// means nothing was changed.
func (b *BudgetVerifier) ResetTotals(now time.Time) error {
	answer, err := b.run("budget.reset", nil, now)
	if err != nil {
		return err
	}
	return answer.err()
}

// BudgetCredentialOptions are the limits a budget credential grants. Empty
// text means no such limit.
type BudgetCredentialOptions struct {
	SubjectDID     string
	Currency       string
	PerTransaction string
	Daily          string
	Monthly        string
	// PerCounterparty caps each named payee. Anyone it does not name has no
	// cap, so set Daily too.
	PerCounterparty map[string]string
	// Scope is what the budget may be spent on (default ["payments"]).
	Scope []string
	// ValidSeconds is how long it lasts (default one day).
	ValidSeconds int
	Now          time.Time
	// PostQuantum is as in RecordSigning: nil, the default, signs with both
	// keys (new in 5.1.0).
	PostQuantum *bool
}

// BuildBudgetCredential makes a budget credential signed by the principal that
// grants it (signer).
func BuildBudgetCredential(signer *Signer, opts BudgetCredentialOptions) (map[string]any, error) {
	if signer == nil {
		return nil, errors.New("vouch: a budget credential needs the signer of its issuer")
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	request := map[string]any{
		"fn":         "budget.build",
		"issuer":     signer.DID(),
		"subjectDid": opts.SubjectDID,
		"currency":   opts.Currency,
		"now":        formatProtocolTime(now),
	}
	optional(request, "perTransaction", opts.PerTransaction)
	optional(request, "daily", opts.Daily)
	optional(request, "monthly", opts.Monthly)
	if len(opts.PerCounterparty) > 0 {
		request["perCounterparty"] = opts.PerCounterparty
	}
	if len(opts.Scope) > 0 {
		request["scope"] = opts.Scope
	}
	if opts.ValidSeconds != 0 {
		request["validSeconds"] = opts.ValidSeconds
	}
	var built struct {
		Credential map[string]any `json:"credential"`
	}
	if err := limitsCall(request, &built); err != nil {
		return nil, err
	}
	if err := signer.signRecordWith(built.Credential, opts.PostQuantum, now); err != nil {
		return nil, err
	}
	return built.Credential, nil
}

// MandateOptions names who checks a payment mandate.
type MandateOptions struct {
	// BudgetPublicKey is the key of the budget's issuer.
	BudgetPublicKey any
	AgentDID        string
	Now             time.Time
	// Scope is what the payment is for ("payments" when empty).
	Scope string
	// RecordChecking checks the budget's second signature: give the ML-DSA
	// key of the budget's issuer (new in 5.1.0).
	RecordChecking
}

// VerifyMandateWithinBudget checks one payment an outside mandate states
// ("amount", "currency" and optionally "payee") against the budget's own
// limits. Nothing is read from a store and nothing is counted.
func VerifyMandateWithinBudget(credential any, mandate map[string]any, opts MandateOptions) (BudgetVerdict, error) {
	request := map[string]any{
		"fn":         "budget.mandate",
		"credential": limitText(credential),
		"publicKey":  budgetKey(opts.BudgetPublicKey),
		"agentDid":   opts.AgentDID,
		"now":        nowOr(opts.Now),
		"mandate":    mandate,
	}
	optional(request, "scope", opts.Scope)
	opts.RecordChecking.members(request)
	var answer limitAnswer
	if err := limitsCall(request, &answer); err != nil {
		return BudgetVerdict{}, err
	}
	return budgetVerdict(answer), nil
}

// signRecord sets record["proof"], an eddsa-jcs-2022 proof by this signer's
// Ed25519 key, or its backend. An empty verificationMethod is the signer's.
func (s *Signer) signRecord(record map[string]any, verificationMethod string, created time.Time) error {
	if verificationMethod == "" {
		verificationMethod = s.VerificationMethodID()
	}
	proof, err := BuildDataIntegrityProof(record, BuildProofOptions{
		PrivateKey:         s.ed25519Private,
		Sign:               s.signFunc,
		VerificationMethod: verificationMethod,
		Created:            created,
	})
	if err != nil {
		return err
	}
	record["proof"] = proofToMap(proof)
	return nil
}

// signInput signs the signing input a core rule handed back (standard base64),
// with this signer's Ed25519 key or its backend.
func (s *Signer) signInput(input string) (string, error) {
	message, err := base64.StdEncoding.DecodeString(input)
	if err != nil {
		return "", err
	}
	var signature []byte
	if s.signFunc != nil {
		signature = s.signFunc(message)
	} else {
		signature, err = s.SignBytes(message)
		if err != nil {
			return "", err
		}
	}
	if len(signature) != ed25519.SignatureSize {
		return "", errors.New("the signing backend returned no valid signature")
	}
	return b64std(signature), nil
}
