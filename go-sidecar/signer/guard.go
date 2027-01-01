package signer

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"net"
	neturl "net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/cloudflare/circl/sign"

	"github.com/vouch-protocol/vouch/go-sidecar/help"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/pqdefault"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/pyjson"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/shown"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/timefmt"
)

// The guard's refusal vocabulary, word for word the Python reference's
// (vouch/guard/_engine.py) and the TypeScript SDK's.
const (
	GuardReasonNoCredential           = "no credential"
	GuardReasonNotReadable            = "credential not readable"
	GuardReasonUntrustedIssuer        = "untrusted issuer"
	GuardReasonDidNotVerify           = "credential did not verify"
	GuardReasonMismatch               = "credential does not match request"
	GuardReasonAlreadyUsed            = "credential already used"
	GuardReasonRevoked                = "credential revoked"
	GuardReasonSuspended              = "credential suspended"
	GuardReasonStatusUnavailable      = "revocation status unavailable"
	GuardReasonGrantRevoked           = "grant revoked"
	GuardReasonGrantSuspended         = "grant suspended"
	GuardReasonGrantStatusUnavailable = "grant status unavailable"
	GuardReasonNoSession              = "no live session"
	GuardReasonLowTrust               = "trust below threshold"
	GuardReasonIntentNotFresh         = "intent not fresh"
	GuardReasonAuthorityNotFresh      = "authority not fresh"
	// GuardReasonAuditNotWritten: the policy requires an audit entry for
	// every call, and this call's could not be written.
	GuardReasonAuditNotWritten = "audit not written"

	GuardDetailNotJSON          = "not valid JSON"
	GuardDetailTooDeep          = "nested too deeply"
	GuardDetailNotObject        = "credential must be a JSON object"
	GuardDetailTooLarge         = "credential too large"
	GuardDetailNoIssuer         = "no issuer"
	GuardDetailNoTarget         = "the policy has no target, the name callers sign for"
	GuardDetailFailed           = "signature, issuer binding, or validity window failed"
	GuardDetailChainRequired    = "delegation chain required"
	GuardDetailChainUntrusted   = "delegation chain is not trusted"
	GuardDetailScope            = "scope exceeds the delegating grant"
	GuardDetailGrantExpired     = "a delegating grant has expired"
	GuardDetailGrantNotYetValid = "a delegating grant is not valid yet"
	GuardDetailGrantWindow      = "validity window reaches outside the delegating grant's"
	GuardDetailLifetime         = "validity window is longer than this server accepts"
	GuardDetailPassMissing      = "no live pass came with the call"
	GuardDetailPassExpired      = "the live pass has expired"
	GuardDetailPassNotYet       = "the live pass is not valid yet"
	GuardDetailPassOther        = "the live pass is not for this identity"
	GuardDetailPassFailed       = "the live pass did not verify"
	GuardDetailGrantLifetime    = "a grant in the chain lasts longer than this server accepts"
	GuardDetailStoreUnavailable = "replay store unavailable"
	GuardDetailGrant            = "a delegation grant is not a call credential"
	GuardDetailResource         = "intent.resource does not match these arguments"
	GuardDetailAmount           = "intent.amount does not match the amount this call spends"
	GuardDetailCallAmount       = "the call's amount is not a finite number the guard can compare"
	GuardDetailGrantEpoch       = "a delegating grant is not under its delegate's current authority epoch"
	// GuardDetailNoWorkspaceCheck: the server reads which workspace a call
	// comes from, and its guard was built without WithGuardPeerCheck.
	GuardDetailNoWorkspaceCheck = "this server does not check which workspace a call comes from"
	// Details for a refusal by this server's own revoked list.
	GuardDetailRevokedAgent = "this server revoked the agent, or one above it"
	GuardDetailRevokedGrant = "this server revoked it"
	GuardDetailRevokedList  = "this server's revoked list cannot be used"
	guardMaxNesting         = 64
)

var guardStatusRefusals = map[string]string{
	"revoked":                          GuardReasonRevoked,
	"suspended":                        GuardReasonSuspended,
	"status_unavailable":               GuardReasonStatusUnavailable,
	"delegation_revoked":               GuardReasonGrantRevoked,
	"delegation_suspended":             GuardReasonGrantSuspended,
	"delegation_status_unavailable":    GuardReasonGrantStatusUnavailable,
	"this credential was already used": GuardReasonAlreadyUsed,
	RevokedAgent:                       GuardReasonRevoked,
	RevokedGrant:                       GuardReasonGrantRevoked,
	RevokedListUnavailable:             GuardReasonStatusUnavailable,
}

var guardRevokedDetails = map[string]string{
	RevokedAgent:           GuardDetailRevokedAgent,
	RevokedGrant:           GuardDetailRevokedGrant,
	RevokedListUnavailable: GuardDetailRevokedList,
}

// RuleCheck answers whether a DID may take one action: the policy's rules
// (policy.RuleSet.Check). tier is the rule's freshness tier, or "".
type RuleCheck func(did, action, target, resource string) (allow bool, reason, ruleID, tier string)

// ChainRuleCheck is RuleCheck that also takes the DIDs of the caller's
// delegation chain, whose blocks' except lists hold for the call too
// (policy.RuleSet.CheckChain). note says which except refused the call and
// why (policy.Decision.FenceNote), or "", for the server's own log only.
type ChainRuleCheck func(did string, chain []string, action, target, resource string) (allow bool, reason, ruleID, tier, note string)

// GuardKey is a pinned key: Multikey text. A pinned post-quantum key makes
// that suite's proof required of the issuer.
// MLDSA is the issuer's ML-DSA key of any level: a did:key names only its
// Ed25519 key, so its ML-DSA key is pinned here.
type GuardKey struct {
	Ed25519   string
	MLDSA     string
	SLHDSA128 string
}

// GuardTier is one freshness tier.
type GuardTier struct {
	// RequireSession says whether a call on this tier must carry a live
	// pass. nil means: yes when the policy names a vitals service
	// (TrustedVitals), as in every SDK. Point it at false for a tier that
	// takes calls with no live pass.
	RequireSession *bool
	TrustThreshold float64
	// StatusMaxAge is the oldest status list (by its validFrom) the tier
	// accepts, in seconds; nil means the tier's default (routine 30 days,
	// sensitive 1 day, critical 1 hour, as in every SDK). Seconds(0) is
	// exactly zero.
	StatusMaxAge *int64
	// IntentSealMaxAge is the tier's intentSealMaxAge in seconds, or nil
	// when the tier asks for no intent seal. When set, every call on the
	// tier must carry a justification (credentialSubject.justification)
	// whose escrow receipt verifies under the guard's escrow key
	// (WithGuardEscrowKey) and is at most this old (Section 11.9); a call
	// without one is refused.
	IntentSealMaxAge *int64
	// Authority is the tier's written authority-state settings, nil when
	// none are written. A tier that turns one of them on needs
	// WithGuardAuthority.
	Authority *GuardAuthority
}

// GuardAuthority is a tier's authority-state settings.
type GuardAuthority struct {
	EnforceEpoch      bool
	RequireLiveCosign bool
}

// guardTierDefaultStatusMaxAge is each tier's statusMaxAge when the policy
// does not set one (the shared defaults).
var guardTierDefaultStatusMaxAge = map[string]int64{
	"routine":   30 * 86400,
	"sensitive": 86400,
	"critical":  3600,
}

// Seconds returns a pointer to n, for the guard settings where nil means
// "the default" and 0 means exactly zero.
func Seconds(n int64) *int64 {
	return &n
}

// guardTierDefaultTrustThreshold is each tier's trustThreshold for a tier
// the policy does not list (the shared defaults).
var guardTierDefaultTrustThreshold = map[string]float64{
	"routine":   0.5,
	"sensitive": 0.75,
	"critical":  0.9,
}

// tierSettings is the settings of a tier by name. An unknown name is the
// strictest tier, critical, as in every SDK: a rule or a call naming a tier
// this policy does not know never gets looser settings.
func (p GuardPolicy) tierSettings(name string) (GuardTier, string) {
	if _, known := guardTierDefaultStatusMaxAge[name]; !known {
		name = "critical"
	}
	settings, ok := p.Tiers[name]
	if !ok {
		settings = GuardTier{TrustThreshold: guardTierDefaultTrustThreshold[name]}
	}
	if settings.StatusMaxAge == nil {
		settings.StatusMaxAge = Seconds(guardTierDefaultStatusMaxAge[name])
	}
	return settings, name
}

// postQuantumRequired reports whether the policy requires a post-quantum
// proof of issuer: requirePostQuantum, a pinned post-quantum key, or a
// requireSuites entry other than eddsa-jcs-2022. Under a job card whose owner
// is pinned (cardPinned), requirePostQuantum asks both proofs of the card, not
// of the call.
func (p GuardPolicy) postQuantumRequired(issuer string, cardPinned bool) bool {
	if p.requirePostQuantum() && !cardPinned {
		return true
	}
	if pin := p.Keys[issuer]; pin.MLDSA != "" || pin.SLHDSA128 != "" {
		return true
	}
	for _, suite := range p.RequireSuites {
		if suite != "eddsa-jcs-2022" {
			return true
		}
	}
	return false
}

// checkedPostQuantumProof reports whether the credential was checked with a
// proof of a suite other than eddsa-jcs-2022, as the core counts its proofs
// (ProofSuites). mldsaChecked is false when this guard has no ML-DSA key for
// the caller, so that proof was left unchecked. Proofs the core counts none of
// are read as one that was checked.
func checkedPostQuantumProof(credential map[string]any, mldsaChecked bool) bool {
	suites := ProofSuites(credential)
	for _, suite := range suites {
		if suite != CryptosuiteEddsaJcs2022 && (mldsaChecked || !strings.HasPrefix(suite, "mldsa")) {
			return true
		}
	}
	return len(suites) == 0
}

// requirePostQuantum is credential.requirePostQuantum: true unless the policy
// says false.
func (p GuardPolicy) requirePostQuantum() bool {
	return pqdefault.Resolve(p.RequirePostQuantum)
}

// GuardPolicy is what a Guard decides by. A loaded policy file gives one
// (policy.Policy.GuardPolicy), or a caller fills it in.
type GuardPolicy struct {
	Target                  string
	Issuers                 []string
	Keys                    map[string]GuardKey
	Roots                   []string
	DelegatesAccepted       bool
	AllowAnyIssuer          bool
	ChainRequired           bool
	Revocation              bool
	MaxLifetime             int64  // seconds, for a call (default 3600)
	MaxPresentationLifetime int64  // seconds, for a presentation (Consume false)
	MaxGrantLifetime        int64  // seconds, the longest any grant in a chain may last (1m to 400d); 0 is no limit
	ClockSkew               *int64 // seconds; nil is the 30 second default, Seconds(0) is exactly zero
	// RequirePostQuantum is credential.requirePostQuantum: nil, the default,
	// refuses a credential or grant with no verified post-quantum proof;
	// Bool(false) accepts Ed25519 alone (a pinned post-quantum key still
	// requires its proof).
	RequirePostQuantum *bool
	// RequirePostQuantumJobCards is credential.requirePostQuantumJobCards: a
	// call under a job card is refused unless the card's owner is in Keys
	// with an ML-DSA key and the card names that key. RequirePostQuantum,
	// on by default, asks the same of every card.
	RequirePostQuantumJobCards bool
	RequireSuites              []string // credential.requireSuites
	MaxBytes                   int64    // default 256 KiB
	// FetchHosts is network.fetchHosts: when it lists any host, a DID
	// document is looked up, and a status list fetched, only from a listed
	// host (lower case, with its port when it has one; a name with no port
	// and the same name on port 443 are one host). Empty means no limit.
	FetchHosts []string
	// NoDIDResolution is network.didResolution false: no DID document or
	// did:webvh log is fetched, whatever fetchers the guard was given.
	NoDIDResolution bool
	// FetchBudget is network.fetchBudget, in seconds (default 20, at most
	// 300). No fetch is started once this much time has passed in a check,
	// so a DID document or a status list not asked for by then counts as one
	// that could not be fetched. A fetch already started runs to its end and
	// its answer is used: your fetch function sets its own time limit.
	FetchBudget   int64
	DefaultTier   string
	Tiers         map[string]GuardTier
	TrustedVitals []string
	Quorum        int64
	Rules         RuleCheck
	// ChainRules, when set, is asked in place of Rules, with the DIDs of the
	// caller's delegation chain (policy.Policy.GuardPolicy sets both). It is
	// asked first with none, before the chain is verified. A Rules on its own
	// is never told the chain: policy.RuleSet.Check then holds the excepts of
	// every block.
	ChainRules ChainRuleCheck
	// RuleDIDs are the DIDs the rules name one by one (a "*" may be left in).
	// policy.Policy.GuardPolicy sets it. An agent named there is checked with a
	// key you pin, or one the root's own grant names: a grant further down
	// cannot say which key is its own. nil means that you do not say, and that
	// then holds for every agent, except under a job card. Give an empty list
	// when the rules name nobody.
	RuleDIDs []string
	// StrictestTier, when set, gives the tier of an allowed call: own, the
	// caller's, or a stricter one the rules ask of an agent in its chain
	// (policy.RuleSet.StrictestTier). policy.Policy.GuardPolicy sets it. nil
	// keeps the caller's own.
	StrictestTier func(own, action, target, resource string, chain []string, defaultTier string) string
	Source        string
	// Revoked is the server's own list of revoked agents and grants, or nil
	// for none. It is asked for every call.
	Revoked GuardRevokedList
	// ReplayStore is network.replayStore: "" or "memory" for the in-memory
	// store, else a Redis URL. This package does not open a Redis store, so
	// NewGuard refuses a Redis URL unless WithGuardReplayStore gives a
	// shared store.
	ReplayStore string
	// PolicyText is the policy's JSON text (policy.Policy.GuardPolicy sets
	// it). Its "audit" member says where the guard records each decision,
	// and the trail names the policy by a hash of it. Empty for a policy
	// built here in code: the guard then records with the defaults.
	PolicyText string
	// PolicyFile is the whole path of the policy's file, or "" for none. The
	// guard records next to it, else in the current folder.
	PolicyFile string
}

// GuardCall is one call, as the guard sees it.
type GuardCall struct {
	Action   string
	Resource string
	// Target overrides the policy's target for this call.
	Target string
	// Tier overrides the rule's freshness tier.
	Tier string
	// LivePass is the live pass that came with the call (a JSON object,
	// or a list of copies), or nil.
	LivePass any
	// Presentation marks a credential that is shown again and again (an
	// agent card): it is not marked used, and the presentation lifetime cap
	// applies.
	Presentation bool
	// PeerSpiffeID is the caller's SPIFFE ID, read from its verified mTLS
	// certificate (spiffe.PeerID). A guard built without WithGuardPeerCheck
	// does not check it, so it refuses the call.
	PeerSpiffeID string
	// PeerRead says that the server read this call's workspace, whatever it
	// found (spiffe.PeerReader.CallFromRequest sets it). A guard built without
	// WithGuardPeerCheck refuses the call then too.
	PeerRead bool
	// SpiffeBinding is a VouchSpiffeBinding that came with the call. Used
	// only by a peer check that accepts presented bindings.
	SpiffeBinding any
	// SessionProof is the session proof that came beside the call: the call
	// credential signed again by the session key its job pass names. A call
	// under a card counted at a vitals service needs it.
	SessionProof any
	// Amount is what this call really spends, read by the tool from its own
	// arguments. When set, the credential's intent.amount must equal it, so
	// an agent cannot state a small amount and spend a large one. A finite
	// number of at most 2^53 - 1 in size either way; anything else refuses
	// the call. Nil compares nothing; a spend cap in the grant still needs
	// the amount stated.
	Amount *float64
	// AmountFunc, when set, gives the amount in place of Amount. It is called
	// only for a credential that passed every other check, so a refused call
	// asks for nothing. An error, or a number Amount would refuse, refuses the
	// call.
	AmountFunc func() (float64, error)
	// Transport is how the call came, for the trace span: "mcp", "http",
	// "function", "hasura", "a2a" or "openai". "" is "function".
	Transport string
	// Arguments are the call's arguments, without the credential. A call
	// under a job card signs their hash, and the card's lines are checked and
	// counted on them. CheckToolCall sets them.
	Arguments map[string]any
	// CallersByName are the DIDs your own code gives something to, outside the
	// policy (a role for one DID, say). The guard checks a call by one of them
	// as it does one by a DID its policy names.
	CallersByName []string

	// then runs on a call that is otherwise allowed, before the credential is
	// marked used: a decision it returns is the answer instead.
	then func(allowed GuardDecision) *GuardDecision
	// take runs last, on a call every other check let through, after the
	// mark and the late checks: it takes what the call uses up, such as one
	// of a task grant's calls, so a call refused earlier takes nothing. A
	// decision it returns is the answer instead.
	take func() *GuardDecision
	// after is this call as other guards of the same tool let it through a
	// moment ago, with this very credential, or nil. Only SignTools sets it.
	after *checkedCall
	// What the log line shows in place of Resource: a text of the server's own
	// (logResource), and the digest of the call's arguments, shown on a refused
	// line as it is (logArgs).
	logResource, logArgs string
	// resourceError says why no resource could be made of the call's arguments.
	resourceError string
	// jobResource is the job call resource the credential claims for exactly
	// these arguments, or "".
	jobResource string
	// takes is the names of the arguments the tool takes, nil when they are
	// not known: a call under a job card is held to them. takesAny: the tool
	// takes others too, or does not say.
	takes    []string
	takesAny bool
}

// PeerCheck is an extra check on who is calling, run after the credential
// has verified and before it is marked used. spiffe.Bindings is one: it
// requires the caller's mTLS SPIFFE ID to be the one the credential's
// verified issuer bound itself to. Refusal returns "" to allow, or a fixed
// detail; the guard then refuses with "untrusted issuer". binding is the one
// that came with the call, nil for none. keys are what the credential was
// checked with.
//
// Give a check of your own the method SpiffeIDs(did string) []string too. It
// returns the SPIFFE IDs you keep for that agent, or none. An agent with an ID
// there needs a key you have for it yourself, or one that the root's own grant
// names. Without that method this holds for every agent, except under a job
// card.
type PeerCheck interface {
	Refusal(issuer, peerSpiffeID string, binding any, keys PeerKeys, now time.Time) string
}

// PeerKeys is what a credential was checked with, for a PeerCheck.
type PeerKeys struct {
	// Ed25519 is the issuer's key the credential was checked with.
	Ed25519 ed25519.PublicKey
	// MLDSA is the ML-DSA key it was checked with too, nil when it carried no
	// such proof.
	MLDSA sign.PublicKey
	// PostQuantum says post-quantum is asked of this issuer: the policy
	// requires it, the credential carries such a proof, or a post-quantum key
	// is pinned for it.
	PostQuantum bool
}

// peerCheckUntil is a PeerCheck that reads the guard's clock and, with a
// yes, says the last moment the binding that counted still counts.
// spiffe.Bindings is one. The guard judges that moment again before and
// after it marks the credential used.
type peerCheckUntil interface {
	RefusalUntil(issuer, peerSpiffeID string, binding any, keys PeerKeys, clock func() time.Time) (string, time.Time)
}

// guardDetailBindingEnded is the peer check's detail for a binding that ended
// during the check (spiffe.DetailBindingInvalid).
const guardDetailBindingEnded = "the SPIFFE binding did not verify"

// GuardDecision is a guard's answer for one call.
type GuardDecision struct {
	Allowed  bool
	Reason   string
	Detail   string
	Note     string
	Issuer   string
	RuleID   string
	Passport *CredentialPassport
	// Help is one or two plain sentences on what to do next, fixed text from
	// the help table. Empty when the call is allowed or the table has none
	// for this reason. It is never built from what the caller sent.
	Help string
	// Code is the exact fixed code when a chain of grants was refused or the
	// credential was already used, spelled the same in every language, such as
	// "scope_exceeds_parent" or "nonce_replay" (help.RefusalCodes lists them).
	// It can say more than Reason and Detail do, so it is for this server's own
	// use and its log. To a caller send help.CodeFor(d.Reason, d.Detail), the
	// code of the text the caller gets. "" when the call is allowed or the
	// refusal has no code. Read Allowed to decide, never the code. It is left
	// out when the decision is written as JSON.
	Code string `json:"-"`
	// OneSignature names, for an allowed call under a job card, the agents
	// below the card that were checked on their Ed25519 signature alone: the
	// record carries no other, or this guard has no ML-DSA key for them (Note
	// then says so, and so does the log). Pin an agent's ML-DSA key to require
	// both from it.
	OneSignature []string `json:",omitempty"`
}

// onEd25519 is who a verified call was checked for on Ed25519 alone, and who
// of them carries an ML-DSA proof that was not checked.
type onEd25519 struct {
	oneSignature []string
	notChecked   []string
}

// GuardOption configures NewGuard.
type GuardOption func(*Guard)

// WithGuardReplayStore sets the replay store (default: DefaultReplayStore,
// one in-memory store for the whole process).
func WithGuardReplayStore(store ReplayStore) GuardOption {
	return func(g *Guard) { g.store = store }
}

// WithGuardClock sets the clock (for tests and replays).
func WithGuardClock(now func() time.Time) GuardOption {
	return func(g *Guard) { g.now = now }
}

// WithGuardKeyResolver resolves the key of a DID that is not pinned (for
// example a did:web the host resolves itself). It is asked only after the
// credential's delegation chain, if any, has verified. Return nil, nil for a
// DID it does not know; an error refuses the DID (see KeyResolver).
//
// It gives the guard one key, so the guard checks one signature with it. An
// agent can publish a post-quantum key in its DID document as well. Use
// WithGuardDIDDocumentFetcher, and the guard reads that document and checks both
// signatures.
//
// A guard with both options asks this one only for a DID of a method it has no
// fetcher for. With WithGuardDIDDocumentFetcher that is never a did:web DID,
// and with WithGuardDIDLogFetcher never a did:webvh DID: those keys come from
// the document alone. So a did:web agent that is not pinned is refused when
// its document cannot be fetched, and when the policy sets
// network.didResolution to false.
func WithGuardKeyResolver(resolver KeyResolver) GuardOption {
	return func(g *Guard) { g.resolver = resolver }
}

// WithGuardDIDDocumentFetcher lets the guard read an agent's DID document: fetch
// returns the JSON object at a URL, and the guard works out the URL from the
// did:web DID (DIDWebDocumentURL). The agent's keys then come from its document,
// so did:web agents and grant issuers need no key resolver. When a document
// lists a post-quantum key for signing, the guard asks for that signature too,
// on the credential and on every grant. A pinned DID's document is read for
// that as well.
//
//	g, err := signer.NewGuard(p, signer.WithGuardDIDDocumentFetcher(getJSON), signer.WithGuardStatusFetcher(getJSON))
//
// The guard asks fetch only for the document of a DID the policy accepts, only
// for a URL on a host in FetchHosts, and never with NoDIDResolution. The fetch
// itself is yours, and so are its rules: use HTTPS only, follow no redirects,
// reach public addresses only, set a time limit and a size limit, and refuse a
// document that names a member twice (see DIDDocumentFetcher). The guard
// starts no fetch once the policy's FetchBudget is spent; a fetch already
// started is bounded only by your own time limit.
//
// fetch is asked once for each DID in a call, so keep a document for a short
// while when calls come often, and for at most 300 seconds, as the other
// guards do: a key removed from a document is then refused within five
// minutes. A DID is refused when its document is not its
// own: one with another id, with none, or no JSON object. When a document cannot be fetched, a
// DID that is not pinned is refused, and a pinned one is checked with the keys
// that are pinned: pin its post-quantum key too (GuardKey) to ask for that
// signature every time.
func WithGuardDIDDocumentFetcher(fetch DIDDocumentFetcher) GuardOption {
	return func(g *Guard) { g.didDocs = fetch }
}

// WithGuardDIDLogFetcher does for did:webvh what WithGuardDIDDocumentFetcher
// does for did:web: fetch returns the bytes of the log at a URL
// (DIDWebVHLogURL), and the guard checks the log and reads the agent's keys from
// its latest state (see WithDIDLogFetcher). The fetch keeps the same rules:
// HTTPS only, no redirects, public addresses only, a time limit and a size
// limit (see DIDLogFetcher).
func WithGuardDIDLogFetcher(fetch DIDLogFetcher) GuardOption {
	return func(g *Guard) { g.didLogs = fetch }
}

// WithGuardStatusFetcher fetches status lists when the policy checks
// revocation. Without one, a credential that carries a status entry is
// refused under checks.revocation (fail closed).
func WithGuardStatusFetcher(fetch StatusListFetcher) GuardOption {
	return func(g *Guard) { g.status = fetch }
}

// WithGuardEscrowKey is the escrow's Ed25519 key, which a tier's
// intentSealMaxAge checks intent seals with: the seal time is the escrow
// receipt's depositedAt, and the receipt must verify under this key. Without
// it, every call on a tier that sets intentSealMaxAge is refused.
func WithGuardEscrowKey(key ed25519.PublicKey) GuardOption {
	return func(g *Guard) { g.escrowKey = append(ed25519.PublicKey(nil), key...) }
}

// WithGuardLastPulse tells the guard when the caller's last heartbeat pulse
// boundary was (a protocol time), so a seal made before it is refused as
// stale (Section 11.9). It returns "" when the host does not know. Without
// it, a seal is checked against the tier's intentSealMaxAge alone.
func WithGuardLastPulse(lastPulse func(issuer string) string) GuardOption {
	return func(g *Guard) { g.lastPulse = lastPulse }
}

// WithGuardPeerCheck adds a check on the caller after verification (for
// example spiffe.Bindings). Off unless given.
func WithGuardPeerCheck(check PeerCheck) GuardOption {
	return func(g *Guard) { g.peer = check }
}

// WithGuardLog sends the one line per decision to log, every line. A nil
// function turns logging off. By default the lines go to the standard
// logger, where the same refusal again (the same caller, action, resource and words)
// prints in full five times and is then counted: one line says how many, 10
// seconds later, and when you call Close.
func WithGuardLog(logf func(line string, decision GuardDecision)) GuardOption {
	return func(g *Guard) { g.logf = logf; g.logSet = true }
}

// Guard decides whether a call may run, from one policy: the same steps, in
// the same order and with the same refusal words as the Python and
// TypeScript guards. The verification itself runs in the Rust core.
type Guard struct {
	policy GuardPolicy
	// What the core reads to say which callers this policy names one by one,
	// and its answer.
	namesDocument map[string]any
	byName        map[string]bool
	skew          int64
	store         ReplayStore
	now           func() time.Time
	resolver      KeyResolver
	status        StatusListFetcher
	didDocs       DIDDocumentFetcher
	didLogs       DIDLogFetcher
	logf          func(string, GuardDecision)
	logSet        bool
	peer          PeerCheck
	registry      RevocationChecker
	// wall is the clock the fetch budget runs on. It is the real one, also
	// when now is a clock of the host's own.
	wall func() time.Time

	escrowKey ed25519.PublicKey
	lastPulse func(issuer string) string
	// identity is the guard's own key (WithGuardIdentity), and reporter
	// sends its reports of tries to the vitals service.
	identity  *AgentIdentity
	reporter  *tryReporter
	epochs    GuardEpochSource
	authority AuthoritySource

	// The actions sayUncounted has spoken of.
	uncounted     map[string]bool
	uncountedLock sync.Mutex

	// The notes the rules gave about an except (policy.Decision.FenceNote):
	// they name the policy's own rule, so a refused log line shows them as
	// written.
	fenceNotes sync.Map
	// How many fenceNotes holds, so rules of an embedder's own that return a
	// new note for every call cannot grow it without end.
	fenceNoteCount atomic.Int64

	// jobs counts the calls under a job card (WithGuardJobStore), nil for none.
	jobs JobStore

	// denyLines are the refused lines for the default log, said once each,
	// then counted.
	denyLines *repeatedLines

	// audit is the setting WithAudit gave, nil for the policy's.
	audit *Audit
	// recording is where the guard records each decision, nil when off.
	recording *recording
}

// ErrGuardPolicy is a policy a guard cannot protect anything with.
var ErrGuardPolicy = errors.New("guard policy")

// NewGuard builds a guard. It refuses a policy that cannot protect anything
// as written (nobody trusted, no rules, a chain required with no roots, a
// tier that needs a session with no vitals services).
func NewGuard(p GuardPolicy, opts ...GuardOption) (*Guard, error) {
	if len(p.Issuers) == 0 && len(p.Keys) == 0 && len(p.Roots) == 0 && !p.AllowAnyIssuer {
		return nil, fmt.Errorf("%w: the guard needs to know who may call it, and the policy trusts nobody yet: run "+
			"vouch trust yourcompany.com (or set trust.issuers, trust.keys or trust.roots, or trust.allowAnyIssuer "+
			"for an open endpoint)", ErrGuardPolicy)
	}
	if p.Rules == nil && p.ChainRules == nil {
		return nil, fmt.Errorf("%w: the guard has no rules, so it would refuse every call", ErrGuardPolicy)
	}
	if p.ChainRequired && len(p.Roots) == 0 {
		return nil, fmt.Errorf("%w: a chain is required but trust.roots is empty, so nothing says where a chain may start", ErrGuardPolicy)
	}
	if p.Revoked != nil {
		// A list that cannot be used stops the start; later it refuses every
		// call.
		text, listed, err := p.Revoked.Read()
		if err == nil && listed {
			_, _, err = RevokedMatch(text)
		}
		if err != nil {
			return nil, fmt.Errorf("%w: the revoked list cannot be used: %v", ErrGuardPolicy, err)
		}
	}
	if p.MaxLifetime == 0 {
		p.MaxLifetime = 3600
	}
	if p.MaxLifetime < 1 || p.MaxLifetime > 12*3600 {
		return nil, fmt.Errorf("%w: credential.maxLifetime must be between 1s and 12h, so every accepted credential stays single use", ErrGuardPolicy)
	}
	if p.MaxPresentationLifetime == 0 {
		p.MaxPresentationLifetime = 30 * 86400
	}
	if p.MaxGrantLifetime != 0 && (p.MaxGrantLifetime < MinGrantLifetime || p.MaxGrantLifetime > MaxGrantLifetimeLimit) {
		return nil, fmt.Errorf("%w: credential.maxGrantLifetime must be between 1m and 400d", ErrGuardPolicy)
	}
	skew := int64(30)
	if p.ClockSkew != nil {
		skew = *p.ClockSkew
	}
	if err := timefmt.CheckSkew(skew); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrGuardPolicy, err)
	}
	if p.MaxBytes == 0 {
		p.MaxBytes = 262144
	}
	if p.FetchBudget == 0 {
		p.FetchBudget = 20
	}
	if p.FetchBudget < 1 || p.FetchBudget > 300 {
		return nil, fmt.Errorf("%w: network.fetchBudget must be between 1s and 5m", ErrGuardPolicy)
	}
	if p.Quorum == 0 {
		p.Quorum = 1
	}
	if p.DefaultTier == "" {
		p.DefaultTier = "routine"
	}
	hosts := make([]string, 0, len(p.FetchHosts))
	for _, h := range p.FetchHosts {
		hosts = append(hosts, strings.ToLower(h))
	}
	p.FetchHosts = hosts
	// A pinned key that does not decode would be no key at all (and a
	// pinned post-quantum key's proof would never be required): refuse the
	// policy instead.
	for did, key := range p.Keys {
		if alg, raw, err := MultikeyDecode(key.Ed25519); err != nil || alg != "Ed25519" || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%w: the pinned ed25519 key of %s is not an Ed25519 Multikey", ErrGuardPolicy, did)
		}
		if key.MLDSA != "" {
			alg, raw, err := MultikeyDecode(key.MLDSA)
			if err != nil || !isMLDSALevel(alg) {
				return nil, fmt.Errorf("%w: the pinned mldsa key of %s is not an ML-DSA Multikey", ErrGuardPolicy, did)
			}
			if _, err := ParseMLDSAPublicKey(raw); err != nil {
				return nil, fmt.Errorf("%w: the pinned mldsa key of %s is not an ML-DSA Multikey", ErrGuardPolicy, did)
			}
		}
		if key.SLHDSA128 != "" {
			alg, raw, err := MultikeyDecode(key.SLHDSA128)
			if err != nil || alg != "SLH-DSA-SHA2-128s" || len(raw) != 32 {
				return nil, fmt.Errorf("%w: the pinned slhdsa128 key of %s is not an SLH-DSA-SHA2-128s Multikey", ErrGuardPolicy, did)
			}
		}
	}
	for name, tier := range p.Tiers {
		if tier.RequireSession != nil && *tier.RequireSession && len(p.TrustedVitals) == 0 {
			return nil, fmt.Errorf("%w: freshness tier %q requires a session but heartbeat.vitals is empty", ErrGuardPolicy, name)
		}
	}
	g := &Guard{policy: p, skew: skew, now: time.Now, wall: time.Now, denyLines: newRepeatedLines()}
	for _, opt := range opts {
		opt(g)
	}
	// A source that serves epochs means grant epochs are checked, as in
	// Python and TypeScript.
	if epochs, ok := g.authority.(GuardEpochSource); ok && g.epochs == nil {
		g.epochs = epochs
	}
	// The three tiers first, so the same policy always names the same tier.
	names := []string{"routine", "sensitive", "critical"}
	for name := range p.Tiers {
		names = append(names, name)
	}
	for _, name := range names {
		tier := p.Tiers[name]
		if tier.Authority == nil {
			continue
		}
		if g.authority == nil && (tier.Authority.EnforceEpoch || tier.Authority.RequireLiveCosign) {
			return nil, fmt.Errorf("%w: freshness tier %q checks authority state but this component has no authority source", ErrGuardPolicy, name)
		}
		if tier.Authority.EnforceEpoch && g.epochs == nil {
			g.epochs = sourceEpochs{g.authority}
		}
	}
	if g.identity != nil {
		reporter, err := newTryReporter(g.identity, g.jobs, g.now)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrGuardPolicy, err)
		}
		g.reporter = reporter
	}
	g.namesDocument = p.namesDocument()
	named, err := coreCallersByName(g.namesDocument, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrGuardPolicy, err)
	}
	g.byName = named
	g.sayNoLivePass()
	if isNilStore(g.store) {
		if p.ReplayStore != "" && p.ReplayStore != "memory" {
			// Never echo the value: a Redis URL can carry a password.
			return nil, fmt.Errorf("%w: network.replayStore names a Redis store, which this package cannot open by itself: "+
				"pass a shared store in code (signer.WithGuardReplayStore)", ErrGuardPolicy)
		}
		// One store for every guard in the process, as in Python and
		// TypeScript, so two guards never both accept one credential.
		g.store = DefaultReplayStore()
	}
	if err := g.startRecording(); err != nil {
		return nil, err
	}
	return g, nil
}

// requiresSession says whether a call on the tier must carry a live pass:
// what the tier says, else yes when the policy names a vitals service.
func (t GuardTier) requiresSession(p GuardPolicy) bool {
	if t.RequireSession == nil {
		return len(p.TrustedVitals) > 0
	}
	return *t.RequireSession
}

// sayNoLivePass names, once at start-up, the tiers that take calls with no
// live pass although the policy names a vitals service: through the guard's
// log, or the standard log when the guard's log is off, as Python and
// TypeScript always say it.
func (g *Guard) sayNoLivePass() {
	p := g.policy
	if len(p.TrustedVitals) == 0 {
		return
	}
	var open []string
	for _, name := range []string{"routine", "sensitive", "critical"} {
		if settings, _ := p.tierSettings(name); !settings.requiresSession(p) {
			open = append(open, name)
		}
	}
	if len(open) == 0 {
		return
	}
	line := "Vouch Protocol: heartbeat.vitals is set, but these tiers take calls with no live pass, " +
		`because the policy says "requireSession": false: ` + strings.Join(open, ", ")
	if g.logf != nil {
		func() {
			defer func() { _ = recover() }()
			g.logf(line, GuardDecision{})
		}()
		return
	}
	log.Print(line)
}

// Close says, through the standard log, how many times each refusal came
// that was counted and not said yet. Call it when the program stops: Go runs
// nothing of its own at exit. The guard still decides calls after Close.
func (g *Guard) Close() {
	if g.denyLines != nil {
		g.denyLines.flush()
	}
}

// Check decides one call. It never panics and logs exactly one line.
func (g *Guard) Check(credential any, call GuardCall) (decision GuardDecision) {
	end := startGuardSpan(call)
	defer func() {
		if r := recover(); r != nil {
			decision = guardDeny(GuardReasonDidNotVerify, GuardDetailFailed)
			decision.Note = "panic"
		}
		// Every refusal gets its help, the one a panic turned into too, and
		// the code of its reason and detail unless the verifier gave the exact
		// one.
		if !decision.Allowed {
			if decision.Help == "" {
				decision.Help, _ = help.For(decision.Reason, decision.Detail)
			}
			if decision.Code == "" {
				decision.Code, _ = help.CodeFor(decision.Reason, decision.Detail)
			}
		}
		decision = g.recorded(decision, auditCall{action: call.Action, resource: call.Resource})
		g.log(decision, call)
		end(decision)
	}()
	decision = g.decide(credential, call)
	return decision
}

func guardDeny(reason, detail string) GuardDecision {
	return GuardDecision{Reason: reason, Detail: detail}
}

// passGone are the refusals for a job pass that is gone or out of date:
// after a stop the vitals service gives no new pass, so a helper's call
// ends up here.
var passGone = map[string]bool{"job_pass_missing": true, "job_pass_stale": true, "job_session_proof_missing": true}

func (g *Guard) decide(raw any, call GuardCall) GuardDecision {
	d := g.decideCall(raw, call)
	if d.Allowed {
		return d
	}
	code := d.Code
	if code == "" {
		code, _ = help.CodeFor(d.Reason, d.Detail)
	}
	if passGone[code] {
		d = g.stoppedInstead(raw, d)
	}
	if g.reporter != nil && !d.Allowed {
		said := d.Code
		if said == "" {
			said, _ = help.CodeFor(d.Reason, d.Detail)
		}
		if _, text, _ := g.parse(raw); text != nil {
			g.reporter.note(text, call, said)
		}
	}
	return d
}

// stoppedInstead: a call refused for a job pass that is gone, or out of
// date, when the job was stopped or the caller paused. That is the reason,
// so the guard says so, the same way every time. The vitals counter's
// signed look decides; nothing is counted, and any other answer keeps the
// refusal as it was.
func (g *Guard) stoppedInstead(raw any, d GuardDecision) GuardDecision {
	counter, ok := g.jobs.(signedCallCounter)
	if !ok {
		return d
	}
	credential, text, _ := g.parse(raw)
	if credential == nil || text == nil {
		return d
	}
	said := counter.lastLook(json.RawMessage(text), jobTime(g.now()))
	if said != "stopped" && said != "paused" {
		return d
	}
	answer, err := jobRule("job.answer", map[string]any{"check": map[string]any{}, "taken": map[string]any{"answer": said}})
	if err != nil {
		return d
	}
	out := jobRefusal(map[string]any{"decision": answer})
	out.Issuer = d.Issuer
	return out
}

func (g *Guard) decideCall(raw any, call GuardCall) GuardDecision {
	p := g.policy
	target := call.Target
	if target == "" {
		target = p.Target
	}

	// 1. Read the credential.
	credential, text, problem := g.parse(raw)
	if credential == nil {
		if problem != "" {
			return guardDeny(GuardReasonNotReadable, problem)
		}
		return guardDeny(GuardReasonNoCredential, "")
	}

	// 2. The claimed issuer, before anything is fetched.
	claimed, _ := credential["issuer"].(string)
	if obj, ok := credential["issuer"].(map[string]any); ok {
		claimed, _ = obj["id"].(string)
	}
	if claimed == "" {
		return guardDeny(GuardReasonDidNotVerify, GuardDetailNoIssuer)
	}
	shown := printableDID(claimed)
	if !g.issuerAccepted(claimed, credential) {
		detail := shown
		if shown != "" && len(g.policy.Roots) > 0 {
			// What is missing is a grant, not a line in this server's policy.
			detail += guardNoGrant
		}
		d := guardDeny(GuardReasonUntrustedIssuer, detail)
		d.Issuer = shown
		if g.policy.DelegatesAccepted && len(g.policy.Roots) > 0 && !hasDelegationChain(credential) {
			// The verifier's code for a credential that needs a chain, only
			// when this guard takes delegates and this one came with none.
			d.Code = "delegation_chain_required"
		}
		return d
	}

	// 3. and 4. The claimed intent, lifetime and chain.
	if call.AmountFunc != nil {
		call.Amount = nil // asked for later, and compared then
	}
	if call.resourceError != "" {
		d := resourceRefusal(call.resourceError)
		d.Issuer = shown
		return d
	}
	subject, _ := credential["credentialSubject"].(map[string]any)
	if d, refused := g.claimRefusal(subject["intent"], credential["validFrom"], credential["validUntil"], claimed, hasDelegationChain(credential), call, target, false); refused {
		d.Issuer = shown
		return d
	}
	if len(p.FetchHosts) > 0 {
		for _, host := range guardWebHosts(claimed, credential, p.Keys) {
			if !hostListed(host, p.FetchHosts) {
				d := guardDeny(GuardReasonDidNotVerify, GuardDetailFailed)
				d.Issuer, d.Note = shown, "host not in fetchHosts"
				return d
			}
		}
	}

	// This server's revoked list: read once, so that the whole call is decided
	// on one reading of it.
	listed := readRevokedList(p.Revoked)
	// A call under a card whose owner this policy pins with both keys may
	// stand on the Ed25519 proof of an agent whose ML-DSA key nothing here
	// names; the job step then checks the owner.
	cardPinned := g.cardOwnerPinned(credential)

	// 5. The rules on the claimed values. A credential they refuse is still
	// verified (without being used up), so a forged one gets its
	// verification failure, never the rules' reason. The excepts of the DIDs
	// in its chain wait for step 7, once the chain is verified.
	allow, reason, ruleID, tier, note := p.rules(claimed, nil, call.Action, target, call.Resource)
	g.keepFenceNote(note)
	// The tier whose statusMaxAge applies to the status lists fetched while
	// verifying, as step 8 will pick it.
	// A stricter tier of an agent above the caller holds already here.
	byName := g.callersByName(claimed, credential, call)
	statusTier := g.tier(call, tier, target, claimedChain(credential))
	if !allow {
		failed, passport, _, _, _ := g.verified(credential, text, claimed, statusTier, listed, map[string]time.Time{}, byName, cardPinned)
		if failed == nil {
			return GuardDecision{Reason: reason, Issuer: shown, Passport: passport, Note: note}
		}
		failed.Issuer = shown
		failed.Note = guardRulesFirst + reason
		return *failed
	}

	// 6. Verify, without marking. listEnds keeps, for each status list used,
	// the last moment it counts, to judge it again below.
	listEnds := map[string]time.Time{}
	failed, passport, issuerKey, issuerMLDSA, checked := g.verified(credential, text, claimed, statusTier, listed, listEnds, byName, cardPinned)
	if failed != nil {
		failed.Issuer = shown
		return *failed
	}

	// 7. The verified values again.
	if d, refused := g.claimRefusal(passport.Intent, passport.ValidFrom, passport.ValidUntil, passport.Issuer, len(passport.DelegationChain) > 0, call, target, true); refused {
		d.Issuer, d.Passport = shown, passport
		return d
	}
	// credential.maxGrantLifetime, on the verified grants: their windows come
	// from the signed grants, so a forged one has already failed.
	if g.policy.MaxGrantLifetime != 0 {
		windows := make([][2]any, len(passport.DelegationChain))
		for i, link := range passport.DelegationChain {
			windows[i] = [2]any{link.ValidFrom, link.ValidUntil}
		}
		if GrantTooLong(windows, g.policy.MaxGrantLifetime) >= 0 {
			return GuardDecision{Reason: GuardReasonDidNotVerify, Detail: GuardDetailGrantLifetime, Issuer: shown, Passport: passport}
		}
	}
	var chain []string
	for _, link := range passport.DelegationChain {
		chain = append(chain, link.Issuer, link.Subject)
	}
	allow, reason, ruleID, tier, note = p.rules(passport.Issuer, chain, call.Action, target, call.Resource)
	g.keepFenceNote(note)
	if !allow {
		return GuardDecision{Reason: reason, Issuer: shown, Passport: passport, Note: note}
	}
	tier = g.tier(call, tier, target, chain)

	// 8. Freshness for the tier: a live pass when the tier needs one
	// (or one came), and its decayed trust, decided by the core.
	if reason, note, detail := g.sessionRefusal(tier, call, passport.Issuer, issuerKey, listed, credential); reason != "" {
		return GuardDecision{Reason: reason, Detail: detail, Note: note, Issuer: shown, Passport: passport}
	}
	// The source is asked once: the check after the look-ups reuses its answer.
	authority := &authorityAnswer{}
	if reason, note := g.authorityRefusal(tier, call, passport, issuerKey, listed, authority); reason != "" {
		return GuardDecision{Reason: reason, Note: note, Issuer: shown, Passport: passport}
	}
	// The last pulse is asked for once: the checks after the look-ups reuse it.
	pulse := &onePulse{}
	if note := g.sealRefusal(tier, credential, passport.Issuer, listed, pulse); note != "" {
		return GuardDecision{Reason: GuardReasonIntentNotFresh, Note: note, Issuer: shown, Passport: passport}
	}
	// Grant epochs, on every tier, when the guard was given an epoch source:
	// each grant that records its delegate's epoch (the last one always)
	// holds the epoch the source knows.
	if g.epochs != nil && len(passport.DelegationChain) > 0 {
		if note := grantEpochRefusal(passport.DelegationChain, epochsThatCount(g.epochs, listed)); note != "" {
			return GuardDecision{Reason: GuardReasonAuthorityNotFresh, Detail: GuardDetailGrantEpoch, Note: note, Issuer: shown, Passport: passport}
		}
	}
	if g.registry != nil {
		if reason, note := g.registryRefusal(passport); reason != "" {
			return GuardDecision{Reason: reason, Note: note, Issuer: shown, Passport: passport}
		}
	}
	var bindingUntil time.Time
	if g.peer != nil {
		// The caller's workload must be the one the verified issuer bound
		// itself to (spiffe.Bindings).
		// The binding is held to the rule its issuer's call was checked under.
		// Post-quantum asked of this issuer means a binding counts only with
		// both proofs, the ML-DSA one under the key of this call.
		mldsaChecked := !slices.Contains(checked.notChecked, passport.Issuer)
		keys := PeerKeys{
			Ed25519: issuerKey, MLDSA: issuerMLDSA,
			PostQuantum: p.postQuantumRequired(passport.Issuer, cardPinned) || checkedPostQuantumProof(credential, mldsaChecked),
		}
		presented := call.SpiffeBinding
		var detail string
		if timed, ok := g.peer.(peerCheckUntil); ok {
			// The end of the binding that counted, to judge it again below.
			detail, bindingUntil = timed.RefusalUntil(passport.Issuer, call.PeerSpiffeID, presented, keys, func() time.Time { return g.now().UTC() })
		} else {
			detail = g.peer.Refusal(passport.Issuer, call.PeerSpiffeID, presented, keys, g.now().UTC())
		}
		if detail != "" {
			return GuardDecision{Reason: GuardReasonUntrustedIssuer, Detail: detail, Issuer: shown, Passport: passport}
		}
	} else if call.PeerRead || call.PeerSpiffeID != "" {
		// The server read the caller's workspace, and nothing here checks it.
		return GuardDecision{
			Reason: GuardReasonUntrustedIssuer, Detail: GuardDetailNoWorkspaceCheck,
			Note: "build the guard with signer.WithGuardPeerCheck(spiffe bindings)", Issuer: shown, Passport: passport,
		}
	}

	if call.AmountFunc != nil {
		if d, refused := amountRefusal(call.AmountFunc, passport.Intent); refused {
			d.Issuer, d.Passport = shown, passport
			return d
		}
	}

	// The look-ups take time, and so does the store: a credential, grant,
	// status list, live pass, intent seal or workspace binding that
	// ended meanwhile no longer counts. Nothing is fetched again.
	ended := GuardDecision{
		Reason: GuardReasonDidNotVerify, Detail: GuardDetailFailed,
		Note: noteEnded, Issuer: shown, Passport: passport,
	}
	late := func() (GuardDecision, bool) {
		if hasEnded(credential, g.skew, g.now()) {
			return ended, true
		}
		if reason := statusRefusal(credential, listEnds, g.now()); reason != "" {
			d := guardVerifyRefusal(reason)
			d.Note, d.Issuer, d.Passport = noteListEnded, shown, passport
			return d, true
		}
		if call.LivePass != nil {
			if reason, note, detail := g.sessionRefusal(tier, call, passport.Issuer, issuerKey, listed, credential); reason != "" {
				return GuardDecision{Reason: reason, Detail: detail, Note: note, Issuer: shown, Passport: passport}, true
			}
		}
		if reason, note := g.authorityRefusal(tier, call, passport, issuerKey, listed, authority); reason != "" {
			return GuardDecision{Reason: reason, Note: note, Issuer: shown, Passport: passport}, true
		}
		if note := g.sealRefusal(tier, credential, passport.Issuer, listed, pulse); note != "" {
			return GuardDecision{Reason: GuardReasonIntentNotFresh, Note: note, Issuer: shown, Passport: passport}, true
		}
		if !bindingUntil.IsZero() && g.now().After(bindingUntil) {
			return GuardDecision{Reason: GuardReasonUntrustedIssuer, Detail: guardDetailBindingEnded, Issuer: shown, Passport: passport}, true
		}
		return GuardDecision{}, false
	}
	if d, refused := late(); refused {
		return d
	}

	// The job step: the card's lines, after the guard's own rules (they stay
	// the ceiling). The core keeps its order: check, mark, late checks, take,
	// answer.
	spend := !call.Presentation
	jobDone := map[string]any{}
	var job map[string]any
	if maybeJob(credential, call.Resource) {
		job = g.jobStep(text, call, target, spend, jobDone, cardPinned)
		if job["next"] == "done" {
			if job["job"] != true {
				job = nil
			} else if !jobAllows(job) {
				d := jobRefusal(job)
				d.Issuer, d.Passport = shown, passport
				return d
			}
		}
	}

	// A call let through on its card's pinned owner must be one the card's
	// lines decide.
	if cardPinned && job == nil {
		d := guardDeny(GuardReasonDidNotVerify, GuardDetailFailed)
		d.Note, d.Issuer, d.Passport = noteNotDecidedByCard, shown, passport
		return d
	}

	// The last check runs once, before the mark and, for a call under a job
	// card, before any job store is asked: a call it refuses uses no slot, no
	// request and no yes.
	if call.then != nil {
		if d := call.then(GuardDecision{Allowed: true, Issuer: shown, RuleID: ruleID, Passport: passport}); d != nil {
			return *d
		}
	}

	if job != nil {
		// A call under a job card: the core says what comes next. A call
		// counted at a vitals service gets a last look there once the core
		// says yes, as the guard's last step.
		var counted map[string]any
	steps:
		for round := 0; round < 4; round++ {
			switch job["next"] {
			case "done":
				if !jobAllows(job) {
					d := jobRefusal(job)
					d.Issuer, d.Passport = shown, passport
					return d
				}
				if counted != nil {
					if d := g.jobLastLook(text, counted); d != nil {
						d.Issuer, d.Passport = shown, passport
						return *d
					}
				}
				if d, refused := g.takeLast(call, shown, passport); refused {
					return d
				}
				if call.Amount == nil && call.AmountFunc == nil {
					g.sayUncounted(call.Action, credential)
				}
				allowed := GuardDecision{Allowed: true, Issuer: shown, RuleID: ruleID, Passport: passport}
				// The log says who was checked on the Ed25519 proof alone.
				allowed.Note = ed25519Note(credential, checked.notChecked)
				allowed.OneSignature = checked.oneSignature
				return allowed
			case "mark":
				// A call the trail cannot record is refused before its
				// credential is used up, so it can be sent again.
				if !g.auditReady() {
					return g.auditNotReady(shown)
				}
				if d, refused := g.markUsed(passport, ended, shown); refused && !(d.Reason == GuardReasonAlreadyUsed && call.after.marked(g)) {
					return d
				}
				jobDone["marked"] = true
			case "late":
				if d, refused := late(); refused {
					return d
				}
				jobDone["late"] = true
			case "take":
				// An entry the policy requires must be writable before a slot
				// or a yes is taken: a call refused for want of one takes
				// nothing.
				if !g.auditReady() {
					return g.auditNotReady(shown)
				}
				taken := g.jobTake(job, call, text)
				if taken["answer"] == "already_used" && call.after.counted(g) {
					taken = map[string]any{"answer": "allowed"}
				}
				jobDone["taken"] = taken
				counted, _ = job["check"].(map[string]any)
			default:
				break steps
			}
			job = g.jobStep(text, call, target, spend, jobDone, cardPinned)
		}
		d := GuardDecision{Reason: jobReason("job_store_unavailable"), Detail: "the job steps did not end", Code: "job_store_unavailable"}
		d.Issuer, d.Passport = shown, passport
		return d
	}

	// 9. Mark it used, last. A store keeps a key until its credential ends, so
	// its answer counts only up to then.
	if spend {
		if d, refused := g.markUsed(passport, ended, shown); refused {
			return d
		}
		if d, refused := late(); refused {
			return d
		}
	}

	if d, refused := g.takeLast(call, shown, passport); refused {
		return d
	}

	// 10. Allow.
	if call.Amount == nil && call.AmountFunc == nil {
		g.sayUncounted(call.Action, credential)
	}
	return GuardDecision{Allowed: true, Issuer: shown, RuleID: ruleID, Passport: passport}
}

// takeLast runs the call's take, when it has one, as the last step before the
// yes. A trail that cannot take the entry refuses first, so it takes nothing.
func (g *Guard) takeLast(call GuardCall, shown string, passport *CredentialPassport) (GuardDecision, bool) {
	if call.take == nil {
		return GuardDecision{}, false
	}
	if !g.auditReady() {
		return g.auditNotReady(shown), true
	}
	if d := call.take(); d != nil {
		d.Issuer, d.Passport = shown, passport
		return *d, true
	}
	return GuardDecision{}, false
}

// markUsed marks the credential used in the replay store: the refusal when
// it was used already, ended, or the store could not say.
func (g *Guard) markUsed(passport *CredentialPassport, ended GuardDecision, shown string) (GuardDecision, bool) {
	refusal := rememberOnce(passport, g.store, g.skew, g.now)
	switch refusal {
	case "":
		return GuardDecision{}, false
	case ErrCredentialAlreadyUsed.Error():
		return GuardDecision{Reason: GuardReasonAlreadyUsed, Issuer: shown, Passport: passport}, true
	case reasonExpired:
		return ended, true
	default:
		return GuardDecision{Reason: GuardReasonDidNotVerify, Detail: GuardDetailStoreUnavailable, Note: refusal, Issuer: shown, Passport: passport}, true
	}
}

// sayUncounted tells the owner, once for each action, that a grant caps what a
// call spends and nothing tells this guard what that is.
func (g *Guard) sayUncounted(action string, credential map[string]any) {
	subject, _ := credential["credentialSubject"].(map[string]any)
	chain, _ := subject["delegationChain"].([]any)
	capped := false
	for _, link := range chain {
		policy, _ := link.(map[string]any)
		for _, name := range []string{"parentCredential", "credentialSubject", "intent", "policy"} {
			policy, _ = policy[name].(map[string]any)
		}
		capped = capped || policy["maxSpend"] != nil
	}
	if !capped {
		return
	}
	g.uncountedLock.Lock()
	defer g.uncountedLock.Unlock()
	if g.uncounted[action] || len(g.uncounted) >= 1000 {
		return
	}
	if g.uncounted == nil {
		g.uncounted = map[string]bool{}
	}
	g.uncounted[action] = true
	log.Printf("Vouch Protocol: a grant caps what %q may spend, and this guard is not told what a call spends, so it "+
		"takes the caller's word. Set GuardCall.Amount to what the call spends", action)
}

// parse reads the credential and returns it with the JSON text it came from.
// No credential and no detail: none was sent. A detail: what was sent cannot
// be used.
func (g *Guard) parse(raw any) (map[string]any, []byte, string) {
	var text []byte
	switch v := raw.(type) {
	case nil:
		return nil, nil, ""
	case map[string]any:
		if v == nil {
			return nil, nil, ""
		}
		encoded, err := json.Marshal(v)
		if err != nil {
			return nil, nil, GuardDetailNotObject
		}
		text = encoded
	case string:
		text = []byte(v)
	case []byte:
		text = v
	default:
		return nil, nil, GuardDetailNotObject
	}
	if len(text) == 0 {
		return nil, nil, ""
	}
	if int64(len(text)) > g.policy.MaxBytes {
		return nil, nil, GuardDetailTooLarge
	}
	if pyjson.Depth(text) > guardMaxNesting {
		return nil, nil, GuardDetailTooDeep
	}
	if !utf8.Valid(text) {
		return nil, nil, GuardDetailNotJSON
	}
	var decoded any
	if err := json.Unmarshal(text, &decoded); err != nil {
		return nil, nil, GuardDetailNotJSON
	}
	obj, ok := decoded.(map[string]any)
	if !ok {
		return nil, nil, GuardDetailNotObject
	}
	return obj, text, ""
}

func (g *Guard) issuerAccepted(claimed string, credential map[string]any) bool {
	p := g.policy
	_, pinned := p.Keys[claimed]
	return containsDID(p.Issuers, claimed) || pinned ||
		(p.DelegatesAccepted && hasDelegationChain(credential)) ||
		containsDID(p.Roots, claimed) || p.AllowAnyIssuer
}

// guardMaxSafeAmount is the largest integer every language holds exactly
// (2^53 - 1).
const guardMaxSafeAmount = 9007199254740991

// comparableAmount is value as a float64 when it is an amount every guard
// compares the same way: a JSON number (never a bool), finite, and at most
// 2^53 - 1 in size, where a float64 holds every integer exactly.
func comparableAmount(value any) (float64, bool) {
	var f float64
	switch v := value.(type) {
	case float64:
		f = v
	case json.Number:
		parsed, err := strconv.ParseFloat(string(v), 64)
		if err != nil {
			return 0, false
		}
		f = parsed
	default:
		return 0, false
	}
	if math.IsNaN(f) || math.IsInf(f, 0) || math.Abs(f) > guardMaxSafeAmount {
		return 0, false
	}
	return f, true
}

func hasDelegationChain(credential map[string]any) bool {
	subject, _ := credential["credentialSubject"].(map[string]any)
	chain, _ := subject["delegationChain"].([]any)
	return len(chain) > 0
}

// claimRefusal is steps 3 and 4 (strict false) and step 7 (strict true).
func (g *Guard) claimRefusal(rawIntent, validFrom, validUntil any, issuer string, chained bool, call GuardCall, target string, strict bool) (GuardDecision, bool) {
	intent, _ := rawIntent.(map[string]any)
	if _, grant := intent["delegatee"]; grant {
		return guardDeny(GuardReasonMismatch, GuardDetailGrant), true
	}
	if a, _ := intent["action"].(string); a != call.Action || intent["action"] == nil {
		return guardDeny(GuardReasonMismatch, fmt.Sprintf("intent.action is %s, called %s", shortRepr(intent["action"]), pyQuote(call.Action))), true
	}
	if target == "" {
		return guardDeny(GuardReasonMismatch, GuardDetailNoTarget), true
	}
	if t, _ := intent["target"].(string); t != target {
		return guardDeny(GuardReasonMismatch, fmt.Sprintf("intent.target is %s, this server is %s", shortRepr(intent["target"]), pyQuote(target))), true
	}
	if r, ok := intent["resource"].(string); !ok || r != call.Resource {
		return guardDeny(GuardReasonMismatch, GuardDetailResource), true
	}
	if call.Amount != nil {
		spends, ok := comparableAmount(*call.Amount)
		if !ok {
			return guardDeny(GuardReasonMismatch, GuardDetailCallAmount), true
		}
		if stated, ok := comparableAmount(intent["amount"]); !ok || stated != spends {
			return guardDeny(GuardReasonMismatch, GuardDetailAmount), true
		}
	}
	from, errFrom := timefmt.ParseAny(validFrom)
	until, errUntil := timefmt.ParseAny(validUntil)
	if errFrom != nil || errUntil != nil {
		if strict {
			return guardDeny(GuardReasonDidNotVerify, GuardDetailFailed), true
		}
	} else {
		limit := g.policy.MaxLifetime
		if call.Presentation {
			limit = g.policy.MaxPresentationLifetime
		}
		if until.Sub(from) > time.Duration(limit)*time.Second {
			return guardDeny(GuardReasonDidNotVerify, GuardDetailLifetime), true
		}
	}
	if !chained && (g.policy.ChainRequired || (len(g.policy.Roots) > 0 && !containsDID(g.policy.Roots, issuer))) {
		return guardDeny(GuardReasonDidNotVerify, GuardDetailChainRequired), true
	}
	return GuardDecision{}, false
}

func (g *Guard) pinnedKey(did string) (ed25519.PublicKey, bool) {
	key, ok := g.policy.Keys[did]
	if !ok {
		return nil, false
	}
	alg, raw, err := MultikeyDecode(key.Ed25519)
	if err != nil || alg != "Ed25519" {
		return nil, true // named with no usable key: no key (fail closed)
	}
	return ed25519.PublicKey(raw), true
}

// pinnedEscrowMLDSA is the ML-DSA key a pin of this Ed25519 key names, or nil.
// With several such pins the first DID in order wins.
func (g *Guard) pinnedEscrowMLDSA(ed25519Key string) sign.PublicKey {
	ml, _ := g.pinnedPostQuantum()
	dids := make([]string, 0, len(ml))
	for did := range ml {
		if g.policy.Keys[did].Ed25519 == ed25519Key {
			dids = append(dids, did)
		}
	}
	if len(dids) == 0 {
		return nil
	}
	sort.Strings(dids)
	return ml[dids[0]]
}

// pinnedPostQuantum reads the pinned ML-DSA (any level) and
// SLH-DSA-SHA2-128s keys, by DID. A key that does not decode is left out.
func (g *Guard) pinnedPostQuantum() (map[string]sign.PublicKey, map[string][]byte) {
	ml := map[string]sign.PublicKey{}
	slh := map[string][]byte{}
	for did, key := range g.policy.Keys {
		if key.MLDSA != "" {
			if alg, raw, err := MultikeyDecode(key.MLDSA); err == nil && isMLDSALevel(alg) {
				if pk, err := ParseMLDSAPublicKey(raw); err == nil {
					ml[did] = pk
				}
			}
		}
		if key.SLHDSA128 != "" {
			if alg, raw, err := MultikeyDecode(key.SLHDSA128); err == nil && alg == "SLH-DSA-SHA2-128s" {
				slh[did] = raw
			}
		}
	}
	return ml, slh
}

// noteEnded is the log note for a credential that ended while it was being
// checked.
const noteEnded = "the credential ended while it was being checked"

// noteListEnded is the log note when a status list stops counting while the
// call is checked.
const noteListEnded = "a status list stopped counting while the call was being checked"

// endReasons are what the verifier says when a credential, a proof or a
// grant has ended.
var endReasons = map[string]bool{reasonExpired: true, "a proof expired": true, "delegation_expired": true}

// windowCauses are the verifier's causes for a refusal over the validity
// window: whether the signature holds. A credential that ended during the
// check keeps its own note.
var windowCauses = map[string]bool{"the signature holds": true, "the signature does not hold": true}

// tier is the tier of a call: its own, else the strictest the rules ask of the
// caller and of the agents in its chain, else the policy's.
func (g *Guard) tier(call GuardCall, own, target string, chain []string) string {
	if call.Tier != "" {
		return call.Tier
	}
	if g.policy.StrictestTier != nil {
		own = g.policy.StrictestTier(own, call.Action, target, call.Resource, chain, g.policy.DefaultTier)
	}
	if own == "" {
		return g.policy.DefaultTier
	}
	return own
}

// verified checks a credential without marking it used: the refusal, or its
// passport and the Ed25519 key it was checked with.
//
// listEnds is filled with the last moment each status list used still counts:
// its own end, or the tier's statusMaxAge, whichever comes first.
func (g *Guard) verified(credential map[string]any, text []byte, claimed, tier string, listed revokedReading, listEnds map[string]time.Time, byName []string, cardPinned bool) (*GuardDecision, *CredentialPassport, ed25519.PublicKey, sign.PublicKey, onEd25519) {
	p := g.policy
	// The moment each list handed on becomes older than the tier accepts, and
	// each list's own end.
	aged, ends := map[string]time.Time{}, map[string]time.Time{}
	opts := []VerifyOption{
		// The core decides on the text as received, not on Go's reading of it.
		WithCredentialText(text),
		// Every date is read from this guard's own clock.
		withClock(g.now),
		WithClockSkew(g.skew),
		WithoutReplayStore(),
		// The guard decides issuer trust itself (step 2).
		WithoutPinnedDidKey(),
		WithKeyResolver(func(did string) (ed25519.PublicKey, error) {
			if key, named := g.pinnedKey(did); named {
				if key == nil {
					return nil, errors.New("the pinned key is not usable")
				}
				return key, nil
			}
			if g.resolver != nil && !g.hasFetcherFor(did) {
				if !g.mayFetchDID(did) {
					return nil, errors.New("the DID's host is not in network.fetchHosts")
				}
				return g.resolver(did)
			}
			// Not known here: a did:key uses its own key, a DID whose method
			// has a fetcher the keys its document lists, and anything else has
			// no key and is refused.
			return nil, nil
		}),
	}
	// One time budget for every fetch of this check (network.fetchBudget).
	budgetEnds := g.wall().Add(time.Duration(p.FetchBudget) * time.Second)
	spent := func() bool { return !g.wall().Before(budgetEnds) }
	opts = append(opts, g.didFetchers(spent)...)
	// The claimed issuer's key comes from a pin, through the key resolver
	// above, or from its DID document. VerifyWithReason asks for the last two
	// only after the delegation chain has verified from its trusted root down:
	// a DID no trusted party named is never looked up.
	if key, named := g.pinnedKey(claimed); named && key != nil {
		opts = append(opts, WithPublicKey(key))
	}
	if roots := g.chainRoots(); len(roots) > 0 {
		// Who needs a chain at all is decided by claimRefusal, as in every SDK.
		opts = append(opts, WithTrustedRoot(roots...), WithChainOutsideRoots())
	}
	ml, slh := g.pinnedPostQuantum()
	opts = append(opts,
		WithMLDSAKeyResolver(func(did string) (sign.PublicKey, error) { return ml[did], nil }),
		WithSLHDSA128KeyResolver(func(did string) ([]byte, error) { return slh[did], nil }),
	)
	if key := ml[claimed]; key != nil {
		opts = append(opts, WithMLDSAPublicKey(key))
	}
	if key := slh[claimed]; key != nil {
		opts = append(opts, WithSLHDSA128PublicKey(key))
	}
	// Only a call under a card from a pinned owner may carry the Ed25519
	// proof alone; every other call follows the policy.
	postQuantum := p.requirePostQuantum() && !cardPinned
	opts = append(opts, WithRequirePostQuantum(postQuantum), func(c *verifyConfig) { c.underPinnedCard = cardPinned })
	if len(p.RequireSuites) > 0 {
		opts = append(opts, WithRequireSuites(p.RequireSuites...))
	}
	// Why a status list was not used, for the log only.
	unusable, handedOn := "", false
	refuse := func(why string) (map[string]any, error) {
		if unusable == "" {
			unusable = why
		}
		return nil, errors.New(why)
	}
	if p.Revocation {
		fetch := g.status
		if fetch == nil {
			fetch = func(string) (map[string]any, error) {
				return refuse("nothing fetches status lists here: give the guard WithGuardStatusFetcher")
			}
		}
		// A status list older than the tier's statusMaxAge (by its
		// validFrom) is not used, as in every SDK.
		settings, _ := p.tierSettings(tier)
		maxAge := time.Duration(*settings.StatusMaxAge) * time.Second
		base := fetch
		asks := g.status != nil
		fetch = func(url string) (map[string]any, error) {
			if asks && spent() {
				// No time left in this check: the list is not asked for.
				return refuse("the status list could not be fetched")
			}
			if !plainHTTPSURL(url) {
				return refuse("a status list URL is https with no user name or password")
			}
			if !g.mayFetchURL(url) {
				return refuse("the status list host is not in network.fetchHosts")
			}
			list, err := base(url)
			if err != nil || list == nil {
				_, _ = refuse("the status list could not be fetched")
				return list, err
			}
			// A list with no readable validFrom could be any age, so the
			// tier's statusMaxAge cannot be met.
			from, ok := list["validFrom"].(string)
			if !ok {
				return refuse("the status list has no validFrom, so its age is not known")
			}
			issued, perr := parseISO8601(from)
			if perr != nil {
				return refuse("the status list has no validFrom, so its age is not known")
			}
			if g.now().Sub(issued) > maxAge {
				return refuse("the status list is older than this tier accepts")
			}
			kept := issued.Add(maxAge)
			if old, there := aged[url]; !there || kept.Before(old) {
				aged[url] = kept
			}
			handedOn = true
			return list, nil
		}
		opts = append(opts, WithStatusFetcher(fetch))
	}
	if listed.there {
		opts = append(opts, WithRevokedList(listed.text))
	}
	opts = append(opts, func(c *verifyConfig) { c.listEnds, c.callersByName = ends, byName })
	started := g.now()
	outcome, err := verifyWithOutcome(credential, opts...)
	ok, passport, reason := outcome.Valid, outcome.Passport, outcome.Reason
	if err != nil && reason == "" {
		d := guardDeny(GuardReasonDidNotVerify, GuardDetailFailed)
		// A post-quantum proof of a pinned issuer with no key to check it is a
		// credential that did not verify, as it is for an issuer that is not
		// pinned. Anything else is a fault of the check itself.
		if !errors.Is(err, ErrMissingMLDSAKey) {
			d.Note = "error"
		}
		if note := g.unpinnedNote(credential, claimed, postQuantum); note != "" {
			d.Note = note
		}
		return &d, nil, nil, nil, onEd25519{}
	}
	if !ok || passport == nil {
		d := guardVerifyRefusal(reason)
		if (reason == ReasonReplicaChainTooLong || outcome.Cause == ReasonReplicaChainTooLong) && d.Reason == GuardReasonDidNotVerify {
			d.Detail = GuardDetailReplica
		}
		// The exact code stays with the decision, for this server and its log.
		d.Code = outcome.Code
		// The help says which check failed when the verifier's answer shows it
		// (a window refusal only when the signature was checked too).
		if name, found := help.VerifierCase(reason, outcome.Cause); found {
			// The signed time, which the core gives only when the signature holds.
			d.Help, _ = help.ForCaseAt(d.Reason, d.Detail, name, outcome.WindowTime)
		}
		// Which proof a grant or a status list was refused over, for the log
		// only.
		d.Note = outcome.Cause
		if reason == RevokedListUnavailable && listed.problem != "" {
			d.Note = "revoked_list:" + listed.problem
		} else if outcome.RevokedEntry != "" {
			d.Note = "revoked_list:" + outcome.RevokedEntry
		} else if d.Note == "" && (d.Reason == GuardReasonStatusUnavailable || d.Reason == GuardReasonGrantStatusUnavailable) {
			d.Note = unusable
			if unusable == "" && handedOn {
				d.Note = "the status list does not fit this credential: it has expired, its signature is wrong, or it is another list"
			}
		}
		// The log says it ended during the check only when that is why it
		// was refused.
		if (d.Note == "" || windowCauses[d.Note]) && endReasons[reason] && !hasEnded(credential, g.skew, started) {
			d.Note = noteEnded
		}
		// A did:key this policy trusts with no ML-DSA key pinned, while the
		// check needed one: the log says how to pin it. The caller is told no
		// more than before.
		if d.Reason == GuardReasonDidNotVerify && d.Detail == GuardDetailFailed {
			if reason == reasonNamedSigner {
				if note := g.unsaidNote(); note != "" {
					d.Note = note
				} else if note := g.namedSignerNote(credential, claimed, byName); note != "" {
					d.Note = note
				}
			}
			asked := p.requirePostQuantum()
			if note := g.unpinnedNote(credential, claimed, asked); note != "" {
				d.Note = note
			}
			// Under a pinned owner's card one signature can be enough, so
			// there the note needs that very reason.
			oneIsWhy := !cardPinned || reason == reasonNeedsPQProof
			if asked && (d.Note == causeProofMissing || (d.Note == "" && oneIsWhy)) {
				if note := oneSignatureNote(credential); note != "" {
					d.Note = note
				}
			}
			if d.Note == causeKeyNotKnown || (d.Note == "" && reason == reasonNoMLDSAKey) {
				if did := g.signerNoGrantNames(credential, claimed); did != "" {
					d.Note = grantNamesNoKeyNote(did)
				}
			}
		}
		return &d, nil, nil, nil, onEd25519{}
	}
	if passport.Issuer != claimed {
		d := guardDeny(GuardReasonDidNotVerify, GuardDetailFailed)
		return &d, nil, nil, nil, onEd25519{}
	}
	for _, found := range []map[string]time.Time{ends, aged} {
		for url, end := range found {
			if kept, there := listEnds[url]; !there || end.Before(kept) {
				listEnds[url] = end
			}
		}
	}
	algorithm, key, err := MultikeyDecode(outcome.IssuerKey)
	if err != nil || algorithm != "Ed25519" {
		key = nil
	}
	var mldsa sign.PublicKey
	if algorithm, raw, err := MultikeyDecode(outcome.issuerMLDSAKey); err == nil && isMLDSALevel(algorithm) {
		mldsa, _ = ParseMLDSAPublicKey(raw)
	}
	return nil, passport, key, mldsa, *outcome.onEd25519
}

// hasFetcherFor reports whether the guard was given a fetcher for did's
// method. The DID document is then the one place the keys of a DID that is not
// pinned come from, and the key resolver is never asked for it: not when the
// document cannot be fetched, and not when the policy turns lookups off (the
// DID then has no key, and is refused).
func (g *Guard) hasFetcherFor(did string) bool {
	return fetcherFor(did, g.didDocs, g.didLogs)
}

// didFetchers is the DID document and did:webvh log fetchers for one check,
// kept to network.fetchHosts (a pinned DID's document too, which the check of
// the credential's hosts leaves out) and to the check's fetch budget: once
// spent reports true, nothing more is asked for.
func (g *Guard) didFetchers(spent func() bool) []VerifyOption {
	if g.policy.NoDIDResolution {
		return nil
	}
	listed := func(url string) error {
		if spent() {
			return errors.New("the fetch time of this check is used up")
		}
		if !g.mayFetchURL(url) {
			return errors.New("the DID document host is not in network.fetchHosts")
		}
		return nil
	}
	var opts []VerifyOption
	if g.didDocs != nil {
		opts = append(opts, WithDIDDocumentFetcher(func(url string) (map[string]any, error) {
			if err := listed(url); err != nil {
				return nil, err
			}
			return g.didDocs(url)
		}))
	}
	if g.didLogs != nil {
		opts = append(opts, WithDIDLogFetcher(func(url string) ([]byte, error) {
			if err := listed(url); err != nil {
				return nil, err
			}
			return g.didLogs(url)
		}))
	}
	return opts
}

// mayFetchDID reports whether did's document may be looked up under
// network.fetchHosts: always for a DID that is not did:web or did:webvh, and
// for one of those only when its host is listed. A did:web or did:webvh DID
// whose host cannot be read is not looked up.
func (g *Guard) mayFetchDID(did string) bool {
	hosts := g.policy.FetchHosts
	if len(hosts) == 0 {
		return true
	}
	if !strings.HasPrefix(did, "did:web:") && !strings.HasPrefix(did, "did:webvh:") {
		return true
	}
	host, ok := didWebHost(did)
	return ok && hostListed(host, hosts)
}

// mayFetchURL reports whether url may be fetched under network.fetchHosts:
// always when the policy lists no hosts, and otherwise only when the URL's
// host is listed. DID documents, did:webvh logs and status lists all go by
// this one rule.
func (g *Guard) mayFetchURL(url string) bool {
	hosts := g.policy.FetchHosts
	if len(hosts) == 0 {
		return true
	}
	host, ok := urlHost(url)
	return ok && hostListed(host, hosts)
}

// didWebHost is the host a did:web document or did:webvh log is fetched
// from: lower case, percent-decoded once, with its port when it has one.
func didWebHost(did string) (string, bool) {
	parts := strings.Split(did, ":")
	var host string
	switch {
	case strings.HasPrefix(did, "did:webvh:") && len(parts) > 3:
		host = parts[3]
	case strings.HasPrefix(did, "did:web:") && len(parts) > 2:
		host = parts[2]
	default:
		return "", false
	}
	decoded, err := neturl.PathUnescape(host)
	if err != nil || decoded == "" {
		return "", false
	}
	return strings.ToLower(decoded), true
}

// keepFenceNote remembers a note the rules gave about an except, so the log
// shows it as written. It names a rule of the policy, so there are at most
// two for each rule with an except.
//
// Only the two shapes policy.Decision.FenceNote writes are kept, and at most
// maxFenceNotes of them: any other note is logged in fixed words.
func (g *Guard) keepFenceNote(note string) {
	if !strings.HasPrefix(note, fenceNoteStart) && !strings.HasPrefix(note, fenceNoteStrictStart) {
		return
	}
	if _, known := g.fenceNotes.Load(note); known || g.fenceNoteCount.Load() >= maxFenceNotes {
		return
	}
	if _, had := g.fenceNotes.LoadOrStore(note, true); !had {
		g.fenceNoteCount.Add(1)
	}
}

// The start of each note policy.Decision.FenceNote writes, and how many
// notes a guard keeps (two for each rule with an except).
const (
	fenceNoteStart       = "an except in rule "
	fenceNoteStrictStart = "the resource is not in a strict form, which the except in rule "
	maxFenceNotes        = 2 * 4096
)

// rules asks ChainRules when it is set, else Rules, which takes no chain.
func (p GuardPolicy) rules(did string, chain []string, action, target, resource string) (bool, string, string, string, string) {
	if p.ChainRules != nil {
		return p.ChainRules(did, chain, action, target, resource)
	}
	allow, reason, ruleID, tier := p.Rules(did, action, target, resource)
	return allow, reason, ruleID, tier, ""
}

// guardWebHosts is every did:web or did:webvh host a check of credential
// may fetch from, once each: the claimed issuer's, and each delegation
// link's issuer and subject. A pinned DID is left out here: its document is
// kept to the listed hosts where it is fetched (didFetchers).
func guardWebHosts(claimed string, credential map[string]any, pinned map[string]GuardKey) []string {
	dids := []any{claimed}
	subject, _ := credential["credentialSubject"].(map[string]any)
	chain, _ := subject["delegationChain"].([]any)
	for _, l := range chain {
		if link, ok := l.(map[string]any); ok {
			dids = append(dids, link["issuer"], link["subject"])
		}
	}
	var out []string
	for _, d := range dids {
		did, ok := d.(string)
		if !ok {
			continue
		}
		if _, isPinned := pinned[did]; isPinned {
			continue
		}
		if host, ok := didWebHost(did); ok && !containsDID(out, host) {
			out = append(out, host)
		}
	}
	return out
}

// urlHost is a URL's host as network.fetchHosts lists hosts: lower case,
// with its port when it has one.
func urlHost(raw string) (string, bool) {
	u, err := neturl.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return "", false
	}
	host := strings.ToLower(u.Hostname())
	if port := u.Port(); port != "" {
		host = net.JoinHostPort(host, port)
	}
	return host, true
}

// plainHTTPSURL reports whether raw is an https URL with a host and no user
// name or password.
func plainHTTPSURL(raw string) bool {
	u, err := neturl.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Hostname() == "" {
		return false
	}
	// Any "@" in the authority, even with an empty name, sets User.
	return u.User == nil && u.Opaque == ""
}

// hostListed reports whether host (lower case, with its port when it has
// one) is in hosts exactly. A name with no port and the same name on port
// 443 are one host; a subdomain or any other port is a different one.
func hostListed(host string, hosts []string) bool {
	if containsDID(hosts, host) {
		return true
	}
	if name, port, err := net.SplitHostPort(host); err == nil {
		return port == "443" && containsDID(hosts, name)
	}
	return containsDID(hosts, net.JoinHostPort(host, "443"))
}

func (g *Guard) chainRoots() []string {
	p := g.policy
	if len(p.Roots) > 0 {
		return append([]string(nil), p.Roots...)
	}
	out := append([]string(nil), p.Issuers...)
	for did := range p.Keys {
		if !containsDID(out, did) {
			out = append(out, did)
		}
	}
	return out
}

func guardVerifyRefusal(reason string) GuardDecision {
	if r, ok := guardStatusRefusals[reason]; ok {
		return guardDeny(r, guardRevokedDetails[reason])
	}
	switch {
	case reason == ErrReplayStore.Error():
		return guardDeny(GuardReasonDidNotVerify, GuardDetailStoreUnavailable)
	case reason == "delegation_expired":
		return guardDeny(GuardReasonDidNotVerify, GuardDetailGrantExpired)
	case reason == "delegation_not_yet_valid":
		return guardDeny(GuardReasonDidNotVerify, GuardDetailGrantNotYetValid)
	case reason == "scope_exceeds_parent:time":
		return guardDeny(GuardReasonDidNotVerify, GuardDetailGrantWindow)
	case strings.HasPrefix(reason, "scope_exceeds_parent:"):
		return guardDeny(GuardReasonDidNotVerify, GuardDetailScope)
	case strings.HasPrefix(reason, "the chain's starting point") || reason == "untrusted_principal":
		return guardDeny(GuardReasonDidNotVerify, GuardDetailChainUntrusted)
	case reason == "delegation_chain_required":
		return guardDeny(GuardReasonDidNotVerify, GuardDetailChainRequired)
	}
	return guardDeny(GuardReasonDidNotVerify, GuardDetailFailed)
}

// GuardDetailReplica is the detail when a copy of an agent (a replica)
// handed on what it may not: anything at all without a job card, another
// replica grant under one.
const GuardDetailReplica = "a copy of an agent cannot hand this on: ask the agent it was copied from"

// sessionRefusal is step 8's session part, decided by the core
// (vouch_guard_session_refusal): ("", "", "") when the call may go on. The
// third value is the detail the caller is told, when the core gives one (a
// live pass that is missing, expired, not yet valid, for someone else, or
// did not verify). verifiedKey is the key the credential was checked with.
func (g *Guard) sessionRefusal(tier string, call GuardCall, issuer string, verifiedKey ed25519.PublicKey, listed revokedReading, credential map[string]any) (string, string, string) {
	// As VerifyLivePass: a live pass read with json.Unmarshal that holds a
	// whole float outside the 64-bit range has no exact reading, so the
	// signature would be checked over another number than its text holds.
	if call.LivePass != nil && core.CheckExactJSON(call.LivePass) != nil {
		return GuardReasonNoSession, "live_pass_malformed:ValueError", GuardDetailPassFailed
	}
	p := g.policy
	settings, _ := p.tierSettings(tier)
	vitalsServices := map[string]any{}
	for _, did := range p.TrustedVitals {
		if key, pinned := p.Keys[did]; pinned {
			vitalsServices[did] = key.Ed25519
		} else {
			vitalsServices[did] = nil
		}
	}
	var issuerKey any
	if text := keyText(verifiedKey); text != "" {
		issuerKey = text
	}
	request := map[string]any{
		"requireSession":   settings.requiresSession(p),
		"trustThreshold":   settings.TrustThreshold,
		"livePass":         call.LivePass,
		"issuer":           issuer,
		"issuerKey":        issuerKey,
		"vitals":           vitalsServices,
		"quorum":           p.Quorum,
		"now":              formatProtocolTime(g.now()),
		"clockSkewSeconds": g.skew,
	}
	if listed.there {
		// A vitals service this server revoked does not count.
		request["revokedList"] = listed.text
	}
	// A call under a card counted at a vitals service needs that card's job
	// pass and a proof by the session key the pass names. A card the core
	// cannot read gives no context here: the job step refuses that call.
	if credential != nil && maybeJob(credential, call.Resource) {
		if context, err := jobRule("job.passContext", map[string]any{"credential": credential}); err == nil {
			if job, ok := context["job"].(map[string]any); ok {
				request["job"] = job
				request["sessionProof"] = call.SessionProof
				request["call"] = credential
			}
		}
	}
	answer, err := core.GuardSessionRefusal(request)
	if err != nil {
		return GuardReasonNoSession, "live_pass_malformed:ValueError", GuardDetailPassFailed
	}
	var out struct {
		Refusal *struct {
			Reason string `json:"reason"`
			Note   string `json:"note"`
			Detail string `json:"detail"`
		} `json:"refusal"`
	}
	if err := core.Into(answer, &out); err != nil {
		return GuardReasonNoSession, "live_pass_malformed:ValueError", GuardDetailPassFailed
	}
	if out.Refusal == nil {
		return "", "", ""
	}
	return out.Refusal.Reason, out.Refusal.Note, out.Refusal.Detail
}

// guardSealTier is the consequence tier number a freshness tier's seal
// check reports (Section 11.9: high is 3, critical is 4).
var guardSealTier = map[string]int{"routine": TierRoutine, "sensitive": TierHigh, "critical": TierCritical}

// noPulseKnown stands for "no pulse boundary known": every seal is after it,
// so only the receipt and the tier's intentSealMaxAge decide.
const noPulseKnown = "1970-01-01T00:00:00Z"

// onePulse holds an issuer's last pulse, asked for at most once per call.
type onePulse struct {
	read  bool
	value string
}

// sealRefusal is step 8's intent seal part: when the tier sets
// intentSealMaxAge, the verified credential must carry an escrow receipt
// that verifies under the guard's escrow key and is fresh enough (the Rust
// core's intent recheck). It returns "" when the call may go on, else the
// core's reason, for the log, or "escrow_revoked" for an escrow this server
// revoked: by the did:key of its key, by the DID its receipt names, or by a
// DID the policy pins that key for. pulse keeps the last pulse once it has
// been asked for.
func (g *Guard) sealRefusal(tier string, credential map[string]any, issuer string, listed revokedReading, pulse *onePulse) string {
	settings, name := g.policy.tierSettings(tier)
	if settings.IntentSealMaxAge == nil {
		return ""
	}
	if !pulse.read {
		if g.lastPulse != nil {
			pulse.value = g.lastPulse(issuer)
		}
		pulse.read = true
	}
	last := pulse.value
	if last == "" {
		last = noPulseKnown
	}
	req := FreshnessRequirement{RequireFreshSeal: true, MaxAgeSeconds: *settings.IntentSealMaxAge}
	// The receipt follows the policy's post-quantum rule; the escrow's ML-DSA
	// key is the one a pin of its Ed25519 key names.
	own, keyErr := EncodeEd25519Public(g.escrowKey)
	check := RecordCheckOptions{RequirePostQuantum: Bool(g.policy.requirePostQuantum())}
	if keyErr == nil {
		check.EscrowMLDSAKey = g.pinnedEscrowMLDSA(own)
	}
	reason, err := VerifyIntentFreshness(credential, guardSealTier[name], last, req, g.escrowKey, formatProtocolTime(g.now()), g.skew, check)
	if err != nil {
		return "intent_recheck_error"
	}
	if reason != "" || !listed.there {
		return reason
	}
	if keyErr != nil {
		return "escrow_receipt_invalid"
	}
	names := []map[string]any{{"issuer": "did:key:" + own}}
	subject, _ := credential["credentialSubject"].(map[string]any)
	justification, _ := subject["justification"].(map[string]any)
	if receipt, there := justification["escrowReceipt"].(map[string]any); there {
		names = append(names, receipt)
	}
	for did, pin := range g.policy.Keys {
		if pin.Ed25519 == own {
			names = append(names, map[string]any{"issuer": did})
		}
	}
	if listed.names(names...) {
		return "escrow_revoked"
	}
	return ""
}

func (g *Guard) log(decision GuardDecision, call GuardCall) {
	if g.logSet && g.logf == nil {
		return
	}
	var line string
	if decision.Allowed {
		// What the credential was verified for.
		issuer := decision.Issuer
		if issuer == "" {
			issuer = "-"
		}
		resource := call.Resource
		if len(resource) > 128 || !printableASCII(resource) {
			resource = "-"
		}
		if call.logResource != "" {
			resource = cutTo(call.logResource, 300)
			if strings.IndexFunc(resource, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
				resource = "<unprintable>"
			}
		}
		if decision.Note == noteJobCallEd25519Alone || strings.HasPrefix(decision.Note, noteOnlyEd25519Checked) {
			resource += " [" + decision.Note + "]"
		}
		if decision.Passport != nil && decision.Passport.KeyNamedBy != "" {
			// This server has the caller's post-quantum key from a grant.
			resource += " [key named by " + loggable(decision.Passport.KeyNamedBy) + "]"
		}
		line = strings.TrimRight(fmt.Sprintf("ALLOW  %s  %s  %s", loggable(issuer), loggable(call.Action), resource), " ")
	} else {
		// A refused call's claimed issuer, action and resource are the
		// caller's own words, so each is a short digest. An issuer this policy
		// names is the owner's own text.
		issuer := shown.Digest(decision.Issuer)
		if decision.Issuer != "" && g.names(decision.Issuer) {
			issuer = loggable(decision.Issuer)
		}
		// The detail and the note are shown only in fixed words.
		detail := loggable(decision.Reason)
		if fixed := refusedDetail(decision.Reason, decision.Detail); fixed != "" {
			detail += " (" + fixed + ")"
		}
		if decision.Note != "" {
			note := refusedNote(decision.Note)
			if _, owners := g.fenceNotes.Load(decision.Note); owners || g.isUnpinnedNote(decision.Note, decision.Issuer) {
				note = decision.Note
			}
			detail += " [" + loggableUpTo(note, 400) + "]"
		}
		// The exact code, only when it says more than the reason and the
		// detail do.
		if sent, _ := help.CodeFor(decision.Reason, decision.Detail); decision.Code != "" && decision.Code != sent {
			detail += " code=" + decision.Code
		}
		resource := shown.Digest(call.Resource)
		if call.logResource != "" {
			resource = shown.Digest(call.logResource)
		}
		if call.logArgs != "" {
			resource = call.logArgs
		}
		action := shown.Digest(call.Action)
		line = strings.TrimRight(fmt.Sprintf("DENY   %s  %s  %s  %s", issuer, action, resource, detail), " ")
		if g.logf == nil {
			g.denyLines.say(issuer, action, resource, detail, line)
			return
		}
	}
	if g.logf != nil {
		func() {
			defer func() { _ = recover() }()
			g.logf(line, decision)
		}()
		return
	}
	log.Print(line)
}

// names reports whether this guard's policy names did: in trust.issuers,
// trust.keys or trust.roots.
func (g *Guard) names(did string) bool {
	if _, pinned := g.policy.Keys[did]; pinned {
		return true
	}
	return containsDID(g.policy.Issuers, did) || containsDID(g.policy.Roots, did)
}

// cutTo is text of at most limit characters.
func cutTo(text string, limit int) string {
	if runes := []rune(text); len(runes) > limit {
		return string(runes[:limit-3]) + "..."
	}
	return text
}

// loggable is a caller's text for a log line, cut when it is long. Text with a
// newline or a control code in it, which could forge a line, is left out.
func loggable(text string) string {
	return loggableUpTo(text, 160)
}

// loggableUpTo is loggable with a limit of its own: a note may be longer.
func loggableUpTo(text string, limit int) string {
	for _, r := range text {
		if !unicode.IsPrint(r) {
			return "<unprintable>"
		}
	}
	if runes := []rune(text); len(runes) > limit {
		return string(runes[:limit-3]) + "..."
	}
	return text
}

func printableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// shownResource is the core's rule for whether an audit entry shows a
// resource a template made: at most 128 printable characters, letters of any
// language included (test-vectors/guard-audit, "shown").
func shownResource(s string) bool {
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) > 128 {
		return false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// printableDID is the DID for a log line or refusal detail, or "" when it is
// not a plain DID.
func printableDID(value string) string {
	if len(value) > 256 {
		return ""
	}
	for _, r := range value {
		if !unicode.IsPrint(r) || unicode.IsSpace(r) {
			return ""
		}
	}
	return value
}

// shortRepr is a bounded Python-style repr of an unverified value.
func shortRepr(v any) string {
	var text string
	switch x := v.(type) {
	case nil:
		text = "None"
	case string:
		text = pyQuote(x)
	case bool:
		if x {
			text = "True"
		} else {
			text = "False"
		}
	case float64:
		if x == math.Trunc(x) && math.Abs(x) < 1e16 {
			text = strconv.FormatInt(int64(x), 10)
		} else {
			text = strconv.FormatFloat(x, 'g', -1, 64)
		}
	default:
		encoded, _ := json.Marshal(x)
		text = string(encoded)
	}
	if len(text) <= 80 {
		return text
	}
	return text[:77] + "..."
}

// pyQuote is Python's repr of a plain string: single quotes, unless the text
// holds a single quote and no double quote.
func pyQuote(s string) string {
	quote := "'"
	if strings.Contains(s, "'") && !strings.Contains(s, `"`) {
		quote = `"`
	}
	escaped := strings.ReplaceAll(s, `\`, `\\`)
	if quote == "'" {
		escaped = strings.ReplaceAll(escaped, "'", `\'`)
	}
	return quote + escaped + quote
}
