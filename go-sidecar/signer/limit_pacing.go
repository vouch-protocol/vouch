package signer

import (
	"encoding/json"
	"math"
	"time"

	"github.com/cloudflare/circl/sign"
)

// Graduated pace control and weight-bound load authorization (new in
// sidecar 1.0.0), as vouch.profiles.pacing.pace and load_auth do them in Python. The
// rules, and every reason, are the Rust core's. Records are JSON objects. An
// error is a refusal.

// pacingAsk runs the rule pacing.<name> and reads the member of its answer
// into out.
func pacingAsk(name string, request map[string]any, member string, out any) error {
	request["fn"] = "pacing." + name
	var answer map[string]json.RawMessage
	if err := limitsCall(request, &answer); err != nil {
		return err
	}
	raw, ok := answer[member]
	if !ok {
		return &LimitRefusedError{}
	}
	return decodeExact(raw, out)
}

func pacingObject(name string, request map[string]any, member string) (map[string]any, error) {
	var out map[string]any
	err := pacingAsk(name, request, member, &out)
	return out, err
}

func pacingText(name string, request map[string]any, member string) (string, error) {
	var out string
	err := pacingAsk(name, request, member, &out)
	return out, err
}

// pacingSigned signs, with signer, the unsigned credential a rule makes.
func pacingSigned(signer *Signer, name, issuerMember string, request map[string]any, how PacingSigning) (map[string]any, error) {
	now := time.Now()
	request[issuerMember] = signer.DID()
	request["validFrom"] = formatProtocolTime(now)
	credential, err := pacingObject(name, request, "credential")
	if err != nil {
		return nil, err
	}
	return signTrustCredential(signer, credential, now, how.PostQuantum != nil && *how.PostQuantum)
}

// holderKeys writes each holder's key as the core reads one.
func holderKeys(keys map[string]any) map[string]any {
	out := make(map[string]any, len(keys))
	for did, key := range keys {
		out[did] = budgetKey(key)
	}
	return out
}

// PaceEpochOptions are the members of a pace epoch record.
type PaceEpochOptions struct {
	Epoch      int64
	PaceLambda float64
	// EffectiveFrom is when it takes effect (now when zero).
	EffectiveFrom time.Time
	// Scope is the activity classes it governs. Empty means all activity.
	Scope          []string
	ClassOverrides map[string]float64
	Statement      string
}

// PaceEpoch builds the unsigned pace epoch record.
func PaceEpoch(opts PaceEpochOptions) (map[string]any, error) {
	request := map[string]any{
		"epoch": opts.Epoch, "paceLambda": opts.PaceLambda, "effectiveFrom": nowOr(opts.EffectiveFrom),
	}
	if len(opts.Scope) > 0 {
		request["scope"] = opts.Scope
	}
	if len(opts.ClassOverrides) > 0 {
		request["classOverrides"] = opts.ClassOverrides
	}
	optional(request, "statement", opts.Statement)
	return pacingObject("pace.paceEpoch", request, "record")
}

// EpochDigest is what endorsements of a pace epoch record bind to.
func EpochDigest(record map[string]any) (string, error) {
	return pacingText("pace.epochDigest", map[string]any{"record": record}, "digest")
}

// EndorseEpoch is one quorum holder's signed endorsement of a pace epoch.
func EndorseEpoch(holder *Signer, record map[string]any) (map[string]any, error) {
	return EndorseEpochWith(holder, record, PacingSigning{})
}

// EndorseEpochWith is EndorseEpoch, signed as how says. New in 1.1.0.
func EndorseEpochWith(holder *Signer, record map[string]any, how PacingSigning) (map[string]any, error) {
	return pacingSigned(holder, "pace.endorseEpoch", "holder", map[string]any{"record": record}, how)
}

// QuorumPolicy says who holds shares of the pace control, and how many must
// agree. Make one with NewQuorumPolicy.
type QuorumPolicy struct {
	Holders []string `json:"holders"`
	Minimum int      `json:"minimum"`
}

// NewQuorumPolicy checks the holders and the minimum.
func NewQuorumPolicy(holders []string, minimum int) (QuorumPolicy, error) {
	request := map[string]any{"fn": "pacing.pace.quorumPolicy", "holders": holders, "minimum": minimum}
	var policy QuorumPolicy
	err := limitsCall(request, &policy)
	return policy, err
}

// VerifyEpoch gives the reasons a pace epoch is not in force. None means a
// quorum of distinct named holders signed this exact record.
func VerifyEpoch(record map[string]any, endorsements []map[string]any, policy QuorumPolicy, holderPublicKeys map[string]any) ([]string, error) {
	return VerifyEpochWith(record, endorsements, policy, holderPublicKeys, PacingProofs{})
}

// VerifyEpochWith is VerifyEpoch, with the proofs read as how says. New in 1.1.0.
func VerifyEpochWith(record map[string]any, endorsements []map[string]any, policy QuorumPolicy, holderPublicKeys map[string]any, how PacingProofs) ([]string, error) {
	var reasons []string
	err := pacingAsk("pace.verifyEpoch", how.members(map[string]any{
		"record": record, "endorsements": listOf(endorsements), "policy": policy,
		"holderPublicKeys": holderKeys(holderPublicKeys),
	}), "reasons", &reasons)
	if err != nil {
		return nil, err
	}
	return reasons, nil
}

// listOf keeps an empty list a list in JSON.
func listOf[T any](items []T) []T {
	if items == nil {
		return []T{}
	}
	return items
}

// SelectEpochOptions say when to choose, and what was accepted before.
type SelectEpochOptions struct {
	// At is the time (now when zero).
	At time.Time
	// FloorEpoch is the lowest epoch taken. Nil means none.
	FloorEpoch *int64
	// LastAccepted is the record this call gave last time, or nil.
	LastAccepted map[string]any
}

// SelectEpoch chooses the epoch in force, or nil. It never goes back.
func SelectEpoch(records []map[string]any, opts SelectEpochOptions) (map[string]any, error) {
	request := map[string]any{"records": listOf(records), "at": nowOr(opts.At)}
	if opts.FloorEpoch != nil {
		request["floorEpoch"] = *opts.FloorEpoch
	}
	if opts.LastAccepted != nil {
		request["lastAccepted"] = opts.LastAccepted
	}
	return pacingObject("pace.selectEpoch", request, "record")
}

// EffectiveLambdaOptions are what a verifier knows beside the record.
type EffectiveLambdaOptions struct {
	// ConsequenceClass is "routine" when empty.
	ConsequenceClass string
	DefaultLambda    *float64
	// LastObserved is when a current epoch was last seen (never when zero).
	LastObserved  time.Time
	MaxAgeSeconds *int64
	StaleLambda   *float64
	At            time.Time
}

// EffectiveLambda is the decay rate to apply now. record may be nil.
func EffectiveLambda(record map[string]any, opts EffectiveLambdaOptions) (float64, error) {
	request := map[string]any{"at": nowOr(opts.At)}
	if record != nil {
		request["record"] = record
	}
	optional(request, "consequenceClass", opts.ConsequenceClass)
	if opts.DefaultLambda != nil {
		request["defaultLambda"] = *opts.DefaultLambda
	}
	if !opts.LastObserved.IsZero() {
		request["lastObserved"] = formatProtocolTime(opts.LastObserved)
	}
	if opts.MaxAgeSeconds != nil {
		request["maxAgeSeconds"] = *opts.MaxAgeSeconds
	}
	if opts.StaleLambda != nil {
		request["staleLambda"] = *opts.StaleLambda
	}
	var rate float64
	err := pacingAsk("pace.effectiveLambda", request, "lambda", &rate)
	return rate, err
}

// EffectiveStanding is a grant's standing at a time (now when at is zero),
// 0 before anchoredAt.
func EffectiveStanding(anchoredAt time.Time, initialStanding, paceLambda float64, at time.Time) (float64, error) {
	var standing float64
	err := pacingAsk("pace.effectiveStanding", map[string]any{
		"anchoredAt": formatProtocolTime(anchoredAt), "initialStanding": initialStanding,
		"paceLambda": paceLambda, "at": nowOr(at),
	}, "standing", &standing)
	return standing, err
}

func withThresholds(request map[string]any, thresholds map[string]float64) map[string]any {
	if len(thresholds) > 0 {
		request["thresholds"] = thresholds
	}
	return request
}

// PermittedClasses are the consequence classes still open at this standing.
// thresholds may be nil for the default table.
func PermittedClasses(standing float64, thresholds map[string]float64) ([]string, error) {
	var classes []string
	err := pacingAsk("pace.permittedClasses", withThresholds(map[string]any{"standing": standing}, thresholds), "classes", &classes)
	return classes, err
}

// Permits says whether an operation of this class may proceed.
func Permits(consequenceClass string, standing float64, thresholds map[string]float64) (bool, error) {
	var permits bool
	err := pacingAsk("pace.permits", withThresholds(map[string]any{
		"consequenceClass": consequenceClass, "standing": standing,
	}, thresholds), "permits", &permits)
	return permits && err == nil, err
}

// HalfLifeSeconds is how long a grant takes to lose half its standing, +Inf
// when it never does.
func HalfLifeSeconds(paceLambda float64) (float64, error) {
	var seconds *float64
	if err := pacingAsk("pace.halfLifeSeconds", map[string]any{"paceLambda": paceLambda}, "seconds", &seconds); err != nil {
		return 0, err
	}
	if seconds == nil {
		return math.Inf(1), nil
	}
	return *seconds, nil
}

// PaceAnswer is what PaceKeeper.Accept found. A refusal never means "use your
// default rate": keep the last pace you had, or the stricter of that and your
// rate for a stale pace.
type PaceAnswer struct {
	Allowed bool
	Reasons []string
	// Pace is the pace in force, when allowed.
	Pace map[string]any
	// StoredPace is the pace the store holds, as far as this answer knows.
	StoredPace map[string]any
	Changed    bool
	// Candidates holds the reasons of each candidate, in order.
	Candidates [][]string
}

// PaceKeeperOptions say where a keeper keeps its pace and where it starts. On
// first use a keeper needs FloorEpoch or NewKeeper.
type PaceKeeperOptions struct {
	Store LimitStore
	// FloorEpoch is the epoch your earlier keeper last accepted, 1 or more.
	// Zero means not given.
	FloorEpoch int64
	// NewKeeper says this keeper never had a pace.
	NewKeeper bool
	// MLDSAKeys are the ML-DSA public keys you know, by DID. A record from one
	// of these DIDs always needs both proofs. New in 1.1.0.
	MLDSAKeys map[string]sign.PublicKey
	// RequirePostQuantum: Bool(true) needs both proofs on every record. Bool(false)
	// lets the Ed25519 proof decide for a signer whose ML-DSA key is not known. nil
	// does too for a record with one proof, and logs it, and refuses a record with
	// two proofs whose second one cannot be checked. New in 1.1.0.
	RequirePostQuantum *bool
}

// PaceKeeper keeps the pace in force, so it survives restarts and never goes
// back.
type PaceKeeper struct {
	policy QuorumPolicy
	keys   map[string]any
	opts   PaceKeeperOptions
}

// NewPaceKeeper makes a keeper for a quorum.
func NewPaceKeeper(policy QuorumPolicy, holderPublicKeys map[string]any, opts PaceKeeperOptions) *PaceKeeper {
	opts.Store = limitStoreOrDefault(opts.Store)
	return &PaceKeeper{policy: policy, keys: holderKeys(holderPublicKeys), opts: opts}
}

// Accept checks each candidate, chooses the pace in force and keeps it. Each
// candidate is the JSON text of {"record", "endorsements"}, as you received
// it. at is now when zero. scope is the activity this keeper keeps a pace for
// (nil: all).
func (k *PaceKeeper) Accept(candidates []string, at time.Time, scope []string) (PaceAnswer, error) {
	request := map[string]any{
		"fn": "pacing.pace.accept", "policy": k.policy, "holderPublicKeys": k.keys,
		"candidates": listOf(candidates), "at": nowOr(at),
	}
	PacingProofs{MLDSAKeys: k.opts.MLDSAKeys, RequirePostQuantum: k.opts.RequirePostQuantum}.members(request)
	if len(scope) > 0 {
		request["scope"] = scope
	}
	if k.opts.FloorEpoch != 0 {
		request["floorEpoch"] = k.opts.FloorEpoch
	}
	if k.opts.NewKeeper {
		request["newKeeper"] = true
	}
	answer, err := runLimit(k.opts.Store, request)
	if err != nil {
		return PaceAnswer{}, err
	}
	out := PaceAnswer{Allowed: answer.allowed(), Reasons: answer.reasons()}
	out.Pace, _ = answer["pace"].(map[string]any)
	out.StoredPace, _ = answer["storedPace"].(map[string]any)
	out.Changed, _ = answer["changed"].(bool)
	list, _ := answer["candidates"].([]any)
	for _, item := range list {
		out.Candidates = append(out.Candidates, limitAnswer{"reasons": item}.reasons())
	}
	return out, nil
}

// Tensor is one named parameter tensor.
type Tensor struct {
	Name  string `json:"name"`
	Bytes []byte `json:"bytes"` // written as standard base64
}

func tensorList(tensors []Tensor) []Tensor {
	out := make([]Tensor, len(tensors))
	for i, t := range tensors {
		if t.Bytes == nil {
			t.Bytes = []byte{}
		}
		out[i] = t
	}
	return out
}

// CanonicalTensorDigest digests a parameter set in its canonical order.
func CanonicalTensorDigest(tensors []Tensor) (string, error) {
	return pacingText("loadAuth.canonicalTensorDigest", map[string]any{"tensors": tensorList(tensors)}, "digest")
}

// DeriveWeightIdentifier is the identifier the parameters name themselves by.
func DeriveWeightIdentifier(tensorDigest string) (string, error) {
	return pacingText("loadAuth.deriveWeightIdentifier", map[string]any{"tensorDigest": tensorDigest}, "identifier")
}

// IdentifierFor digests a parameter set and derives its identifier.
func IdentifierFor(tensors []Tensor) (string, error) {
	return pacingText("loadAuth.identifierFor", map[string]any{"tensors": tensorList(tensors)}, "identifier")
}

// LoadAuthorizationOptions are the members of a load authorization record.
type LoadAuthorizationOptions struct {
	WeightIdentifier string
	Envelope         map[string]any
	DecayLambda      float64
	// AnchoredAt is when standing is measured from (now when zero).
	AnchoredAt time.Time
	// InitialStanding is 1 when nil.
	InitialStanding  *float64
	Conditions       map[string]string
	ParentIdentifier string
	RuntimeClasses   []string
}

// LoadAuthorization builds the unsigned load authorization record.
func LoadAuthorization(opts LoadAuthorizationOptions) (map[string]any, error) {
	request := map[string]any{
		"weightIdentifier": opts.WeightIdentifier, "envelope": opts.Envelope,
		"decayLambda": opts.DecayLambda, "anchoredAt": nowOr(opts.AnchoredAt),
	}
	if opts.InitialStanding != nil {
		request["initialStanding"] = *opts.InitialStanding
	}
	if len(opts.Conditions) > 0 {
		request["conditions"] = opts.Conditions
	}
	optional(request, "parentIdentifier", opts.ParentIdentifier)
	if len(opts.RuntimeClasses) > 0 {
		request["runtimeClasses"] = opts.RuntimeClasses
	}
	return pacingObject("loadAuth.loadAuthorization", request, "record")
}

// AuthorizationDigest is what endorsements of a load authorization bind to.
func AuthorizationDigest(record map[string]any) (string, error) {
	return pacingText("loadAuth.authorizationDigest", map[string]any{"record": record}, "digest")
}

// EndorseAuthorization is one quorum holder's signed endorsement of a load
// authorization.
func EndorseAuthorization(holder *Signer, record map[string]any) (map[string]any, error) {
	return EndorseAuthorizationWith(holder, record, PacingSigning{})
}

// EndorseAuthorizationWith is EndorseAuthorization, signed as how says. New in
// 1.1.0.
func EndorseAuthorizationWith(holder *Signer, record map[string]any, how PacingSigning) (map[string]any, error) {
	return pacingSigned(holder, "loadAuth.endorseAuthorization", "holder", map[string]any{"record": record}, how)
}

// RuntimeAttestation is a runtime's signed statement of its class and setup.
func RuntimeAttestation(runtime *Signer, runtimeClass string, configuration map[string]any) (map[string]any, error) {
	return RuntimeAttestationWith(runtime, runtimeClass, configuration, PacingSigning{})
}

// RuntimeAttestationWith is RuntimeAttestation, signed as how says. New in 1.1.0.
func RuntimeAttestationWith(runtime *Signer, runtimeClass string, configuration map[string]any, how PacingSigning) (map[string]any, error) {
	return pacingSigned(runtime, "loadAuth.runtimeAttestation", "runtime",
		map[string]any{"runtimeClass": runtimeClass, "configuration": configuration}, how)
}

// AttenuateEnvelope is the envelope in force at a standing.
func AttenuateEnvelope(envelope map[string]any, standing float64, thresholds map[string]float64) (map[string]any, error) {
	return pacingObject("loadAuth.attenuateEnvelope",
		withThresholds(map[string]any{"envelope": envelope, "standing": standing}, thresholds), "envelope")
}

// IsAttenuation says whether derived grants nothing authorized does not.
func IsAttenuation(derived, authorized map[string]any) (bool, error) {
	var attenuation bool
	err := pacingAsk("loadAuth.isAttenuation", map[string]any{"derived": derived, "authorized": authorized}, "attenuation", &attenuation)
	return attenuation && err == nil, err
}

// CheckLoadOptions are what a runtime has when it asks to load parameters.
type CheckLoadOptions struct {
	Record           map[string]any
	Endorsements     []map[string]any
	Policy           QuorumPolicy
	HolderPublicKeys map[string]any
	Tensors          []Tensor
	DeploymentClass  string
	// At is the time (now when zero).
	At           time.Time
	PaceLambda   *float64
	Thresholds   map[string]float64
	RuntimeClass string
	// MLDSAKeys are the ML-DSA public keys you know, by DID. A record from one
	// of these DIDs always needs both proofs. New in 1.1.0.
	MLDSAKeys map[string]sign.PublicKey
	// RequirePostQuantum: Bool(true) needs both proofs on every record. Bool(false)
	// lets the Ed25519 proof decide for a signer whose ML-DSA key is not known. nil
	// does too for a record with one proof, and logs it, and refuses a record with
	// two proofs whose second one cannot be checked. New in 1.1.0.
	RequirePostQuantum *bool
}

// LoadDecision is whether the parameters may be loaded, and under what
// envelope.
type LoadDecision struct {
	Admitted bool           `json:"admitted"`
	Standing float64        `json:"standing"`
	Envelope map[string]any `json:"envelope"`
	Reasons  []string       `json:"reasons"`
}

// CheckLoad decides one load, or one re-check of parameters still loaded.
func CheckLoad(opts CheckLoadOptions) (LoadDecision, error) {
	request := withThresholds(map[string]any{
		"fn": "pacing.loadAuth.checkLoad", "record": opts.Record, "endorsements": listOf(opts.Endorsements),
		"policy": opts.Policy, "holderPublicKeys": holderKeys(opts.HolderPublicKeys),
		"tensors": tensorList(opts.Tensors), "deploymentClass": opts.DeploymentClass, "at": nowOr(opts.At),
	}, opts.Thresholds)
	if opts.PaceLambda != nil {
		request["paceLambda"] = *opts.PaceLambda
	}
	optional(request, "runtimeClass", opts.RuntimeClass)
	PacingProofs{MLDSAKeys: opts.MLDSAKeys, RequirePostQuantum: opts.RequirePostQuantum}.members(request)
	var decision LoadDecision
	if err := limitsCall(request, &decision); err != nil {
		return LoadDecision{}, err
	}
	return decision, nil
}
