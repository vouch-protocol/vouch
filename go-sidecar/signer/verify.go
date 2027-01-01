// Credential verification: the verifier's decision runs in the Rust core
// (vouch_core::decision, through internal/core), the same code every SDK
// calls. This file keeps the host's jobs: the Go options, asking the
// caller's key resolvers, reading did:web documents and did:webvh logs through
// the caller's fetchers, fetching status lists, and the replay store.
//
// VerifyWith is the full verifier. VerifyCredential and Verify are the older
// entry points; they run the same checks.

package signer

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/cloudflare/circl/sign"

	"github.com/vouch-protocol/vouch/go-sidecar/help"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/core"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/pqdefault"
	"github.com/vouch-protocol/vouch/go-sidecar/internal/timefmt"
)

// CredentialPassport is a verified credential, with the intent and delegation
// chain surfaced directly so a caller does not have to re-walk the raw map.
type CredentialPassport struct {
	Sub             string
	Issuer          string
	ValidFrom       string
	ValidUntil      string
	CredentialID    string
	Intent          map[string]any
	ReputationScore *int
	DelegationChain []DelegationLink
	RawCredential   map[string]any

	// ParentGrantDigest is the credential's parentGrantDigest when it has
	// one, else "". A credential that carries one is a sub-grant: it verifies
	// on its own (its signature and window), but whether it was made under a
	// trusted chain is checked with its grant chain, by verifying a credential
	// signed under it or the chain presented as a fleet chain
	// (VerifyDelegatedChain). A verify command or tool shows SubGrantNote for
	// it.
	ParentGrantDigest string `json:"parentGrantDigest,omitempty"`

	// KeyNamedBy is the DID whose grant names the issuer's post-quantum key,
	// when you have that key from a grant alone, else "". You then have its
	// word that this key is the issuer's.
	KeyNamedBy string `json:"keyNamedBy,omitempty"`
}

// Action returns intent["action"] as a string, or "" if absent.
func (p *CredentialPassport) Action() string { return intentString(p.Intent, "action") }

// Target returns intent["target"] as a string, or "" if absent.
func (p *CredentialPassport) Target() string { return intentString(p.Intent, "target") }

// Resource returns intent["resource"] as a string, or "" if absent.
func (p *CredentialPassport) Resource() string { return intentString(p.Intent, "resource") }

func intentString(intent map[string]any, key string) string {
	if intent == nil {
		return ""
	}
	if v, ok := intent[key].(string); ok {
		return v
	}
	return ""
}

// Errors the verifier returns for a caller-side problem, as opposed to an
// invalid credential (which returns false with a nil error).
var (
	// ErrNoVerificationKey: no key was supplied and the issuer's key cannot be
	// resolved here (only did:key resolves offline).
	ErrNoVerificationKey = errors.New("vouch: no key to check the signature with")

	// ErrChainRootsRequired: the credential carries a delegation chain and the
	// caller named no trusted starting points.
	ErrChainRootsRequired = errors.New("the chain's starting point is not trusted: pass trusted roots")

	// ErrReplayStore: the replay store could not answer, so the credential is
	// refused rather than accepted untracked.
	ErrReplayStore = errors.New("the replay store could not answer")

	// ErrCredentialAlreadyUsed: the credential was accepted before; a second
	// presentation is refused.
	ErrCredentialAlreadyUsed = errors.New("this credential was already used")

	// ErrReplayWindow: WithMaxReplayWindow was given zero or a negative window.
	ErrReplayWindow = errors.New("vouch: the replay window must be positive")
)

// MaxEncodedChainBytes is the resource guard on a delegation chain: a chain
// whose JSON encoding is larger than this is refused before any signature is
// checked (reason "verifier_budget_exceeded", limit LimitSize). There is no
// fixed depth limit; a caller may set one with WithMaxDepth (or
// VerifyDelegatedChainOptions.MaxDepth).
const MaxEncodedChainBytes = 1 << 20

// ReasonBudgetExceeded is the chain reason for the encoded-size guard and
// the depth budget (WithMaxDepth).
const ReasonBudgetExceeded = "verifier_budget_exceeded"

// The limit a ReasonBudgetExceeded refusal reached (VerifyOutcome.Limit,
// FleetResult.Limit).
const (
	// LimitSize is the encoded-size guard, MaxEncodedChainBytes.
	LimitSize = "size"
	// LimitDepth is the caller's depth budget (WithMaxDepth, MaxDepth).
	LimitDepth = "depth"
)

// ReplayStore remembers credentials a verifier has already accepted.
//
// CheckAndMark must be atomic: it records key until expiresAt and reports
// fresh=true only for the first caller to present that key. It returns an
// error when it cannot answer (the verifier then refuses).
type ReplayStore interface {
	CheckAndMark(key string, expiresAt time.Time) (fresh bool, err error)
}

// KeyResolver returns the Ed25519 public key for a DID: a delegation grant
// issuer's, or the credential issuer's. Return nil, nil for a DID the
// resolver does not know (a did:key then uses its own key). An error means
// the lookup failed: the DID is refused, and a did:key's own key is never
// used in its place.
//
// A KeyResolver gives one key, so one signature is checked with it: the
// Ed25519 one. A DID document can list a post-quantum key as well.
// WithDIDDocumentFetcher (WithGuardDIDDocumentFetcher for a guard) reads the
// document, so that signature is asked for and checked too.
type KeyResolver func(did string) (ed25519.PublicKey, error)

// unusablePostQuantumKey stands for a lookup that failed or answered
// something that is not a key: the core keeps the requirement and refuses.
const unusablePostQuantumKey = "unusable"

// MLDSAKeyResolver returns the ML-DSA public key (of any level) for a DID:
// the credential issuer's, or a delegation grant issuer's. A key it returns
// makes that DID's ML-DSA proof required, as a pinned key does. Return nil,
// nil for a DID it has no key for; an error refuses the credential.
type MLDSAKeyResolver func(did string) (sign.PublicKey, error)

// ReasonUnpinnedDidKey is the refusal for a did:key issuer the caller neither
// pinned nor listed (the same words in every SDK).
const ReasonUnpinnedDidKey = "the issuer is a did:key that was not pinned or listed: pass its key, or list its DID in the trusted roots"

// WithoutPinnedDidKey accepts a did:key issuer the caller has not pinned
// (WithPublicKey, WithKeyResolver, WithTrustedRootKeys) or listed
// (WithTrustedRoot). Only for a host that decides issuer trust itself, as
// the guard does. It changes who may be the issuer and nothing about the
// signatures: the Ed25519 signature is still checked, and so are the
// ML-DSA and SLH-DSA signatures a credential carries.
func WithoutPinnedDidKey() VerifyOption {
	return func(c *verifyConfig) { c.noDidKeyPin = true }
}

func resolvedText(v any) string {
	s, _ := v.(string)
	return s
}

// SLHDSA128KeyResolver returns the SLH-DSA-SHA2-128s public key (32 bytes)
// for a DID: the credential issuer's, or a delegation grant issuer's. A key it
// returns makes that DID's slhdsa128-jcs-2024 proof required. Return nil, nil
// for a DID it has no key for; an error, or a key of the wrong length,
// refuses the credential.
type SLHDSA128KeyResolver func(did string) ([]byte, error)

// WithCredentialText hands over the credential exactly as it was received
// (the JSON text the map was decoded from). The Rust core then reads that
// text with its one strict reader and decides on it, so the answer is the
// one every other SDK gives for the same bytes: text that is not UTF-8, a
// lone surrogate escape, a member named twice, or a number Go's reader
// would round is refused rather than read as something the issuer never
// signed. Callers that decode a credential themselves should use
// json.Decoder.UseNumber and check utf8.Valid, or pass the text here.
func WithCredentialText(text []byte) VerifyOption {
	return func(c *verifyConfig) { c.credentialText = append([]byte(nil), text...) }
}

// VerifyOption configures VerifyWith.
type VerifyOption func(*verifyConfig)

type verifyConfig struct {
	publicKey         []byte
	mldsa             sign.PublicKey
	now               string
	clock             func() time.Time
	skew              int64
	trustedRoots      []string
	rootsNamed        bool
	rootKeys          map[string]ed25519.PublicKey
	keyResolver       KeyResolver
	mldsaResolver     MLDSAKeyResolver
	slhdsaResolver    SLHDSA128KeyResolver
	replay            ReplayStore
	noReplay          bool
	maxReplayWindow   time.Duration
	requirePQ         bool
	slhdsa128         []byte
	requireSuites     []string
	expectedResource  string
	hasExpected       bool
	statusFetch       StatusListFetcher
	didLogFetch       DIDLogFetcher
	didDocFetch       DIDDocumentFetcher
	webvhRecord       DIDWebVHVersionRecord
	noWebvhRecord     bool
	chainOutsideRoots bool
	noDidKeyPin       bool
	webvhCache        *DIDWebVHStateCache
	credentialText    []byte
	asGrant           bool
	maxDepth          *int
	limitOut          *string
	causeOut          *string
	windowTimeOut     *string
	keyOut            *string
	mldsaKeyOut       *string
	// underPinnedCard is a guard's own: the call's chain starts with a job card
	// whose owner it pins with the ML-DSA key the card names.
	underPinnedCard bool
	onEd25519Out    *onEd25519
	revokedList     *string
	revokedOut      *string
	// listEnds, when set, is filled with the last moment each status list
	// used still counts (statusEnds), for a caller with more steps to run.
	listEnds map[string]time.Time
	// callersByName are the signers that whoever asks names itself, so a key
	// that only a grant further down names does not count for them. nil is
	// nobody: a check with no policy. The core is always told.
	callersByName []string
	err           error
}

// nameRoots records the DIDs a chain may start from. Naming none still
// counts as naming them: nobody is trusted.
func (c *verifyConfig) nameRoots(dids []string) {
	c.rootsNamed = true
	for _, d := range dids {
		c.addRoot(d)
	}
}

// webvhRecordInUse returns the did:webvh version record this verification
// uses: the caller's, else DefaultDIDWebVHVersionRecord, or nil after
// WithoutDIDWebVHVersionRecord. Every did:webvh trusted root is pinned in a
// record that can pin.
func (c *verifyConfig) webvhRecordInUse() DIDWebVHVersionRecord {
	if c.noWebvhRecord {
		return nil
	}
	var record DIDWebVHVersionRecord = DefaultDIDWebVHVersionRecord()
	if !isNilValue(c.webvhRecord) {
		record = c.webvhRecord
	}
	if pinner, ok := record.(DIDWebVHVersionPinner); ok {
		for _, root := range c.trustedRoots {
			if IsDIDWebVH(root) {
				pinner.Pin(root)
			}
		}
	}
	return record
}

// addRoot records a trusted root, accepting a bare domain for its did:web.
func (c *verifyConfig) addRoot(value string) (string, bool) {
	did, err := NormalizeTrustedRoot(value)
	if err != nil {
		if c.err == nil {
			c.err = err
		}
		return "", false
	}
	c.trustedRoots = append(c.trustedRoots, did)
	return did, true
}

// WithPublicKey checks the proof with this Ed25519 public key. Without it, a
// did:key issuer's key is read from the DID; any other issuer is refused with
// ErrNoVerificationKey. For a did:key issuer the key must be the DID's key.
func WithPublicKey(key []byte) VerifyOption {
	return func(c *verifyConfig) { c.publicKey = key }
}

// WithMLDSAPublicKey supplies the credential issuer's ML-DSA key (of any
// level: a did:key names only its Ed25519 key, so this is how its ML-DSA key
// is pinned). It means the credential itself must carry the ML-DSA proof of
// that key's level, even with WithRequirePostQuantum(false). It applies to
// the credential only: a delegation grant's ML-DSA member is checked with
// that grant issuer's key (WithMLDSAKeyResolver, or its DID document).
func WithMLDSAPublicKey(key sign.PublicKey) VerifyOption {
	return func(c *verifyConfig) {
		if isNilValue(key) {
			c.mldsa = nil
		} else {
			c.mldsa = key
		}
	}
}

// WithNow evaluates the validity windows at this protocol time instead of the
// current time.
func WithNow(nowISO string) VerifyOption {
	return func(c *verifyConfig) { c.now = nowISO }
}

// withClock reads every date of the check from clock, in place of WithNow: a
// guard hands over its own clock this way.
func withClock(clock func() time.Time) VerifyOption {
	return func(c *verifyConfig) { c.clock = clock }
}

// WithClockSkew sets the allowed clock skew in seconds (0 to 120; default 30).
func WithClockSkew(seconds int64) VerifyOption {
	return func(c *verifyConfig) { c.skew = seconds }
}

// WithTrustedRoot names who a delegation chain may start from: one DID, or
// several. Every Vouch Protocol SDK uses this name (trustedRoot,
// trusted_root).
//
//	ok, passport, err := signer.VerifyWith(cred, signer.WithTrustedRoot("did:web:yourcompany.com"))
//
// A bare domain is short for its did:web ("yourcompany.com" is
// "did:web:yourcompany.com"). A credential that carries a chain is refused
// when no trusted root is named. WithTrustedRoot() with no DID trusts nobody.
// A root that is neither a DID nor a domain name makes VerifyWith return an
// error.
//
// Use it more than once and the DIDs add up. It works together with
// WithTrustedRootKeys.
//
// It names who may start a chain and nothing else. It gives no key, and it
// does not change which signatures a credential needs (Ed25519 always, and
// a post-quantum one unless WithRequirePostQuantum(false) is given).
func WithTrustedRoot(dids ...string) VerifyOption {
	return func(c *verifyConfig) { c.nameRoots(dids) }
}

// WithTrustedRootKeys names trusted roots together with their keys: each DID
// becomes a trusted starting point and its key resolves grants it issued.
func WithTrustedRootKeys(roots map[string]ed25519.PublicKey) VerifyOption {
	return func(c *verifyConfig) {
		c.rootsNamed = true
		if c.rootKeys == nil {
			c.rootKeys = make(map[string]ed25519.PublicKey, len(roots))
		}
		for root, key := range roots {
			if did, ok := c.addRoot(root); ok {
				c.rootKeys[did] = key
			}
		}
	}
}

// WithChainKeys supplies keys for delegation grant issuers that are not
// did:key, without making them trusted starting points.
func WithChainKeys(keys map[string]ed25519.PublicKey) VerifyOption {
	return func(c *verifyConfig) {
		if c.rootKeys == nil {
			c.rootKeys = make(map[string]ed25519.PublicKey, len(keys))
		}
		for did, key := range keys {
			if _, set := c.rootKeys[did]; !set {
				c.rootKeys[did] = key
			}
		}
	}
}

// WithKeyResolver resolves the Ed25519 key of a delegation grant issuer, or of
// the credential issuer, that the other options do not supply. It gives one
// key, so it checks one signature. For a did:web DID, WithDIDDocumentFetcher
// reads every key the DID document lists, a post-quantum key too.
func WithKeyResolver(resolver KeyResolver) VerifyOption {
	return func(c *verifyConfig) { c.keyResolver = resolver }
}

// WithMLDSAKeyResolver resolves the ML-DSA key of the credential issuer and
// of each delegation grant issuer: how a verifier pins the ML-DSA keys of
// did:key issuers it trusts. A key it returns makes that proof required.
func WithMLDSAKeyResolver(resolver MLDSAKeyResolver) VerifyOption {
	return func(c *verifyConfig) { c.mldsaResolver = resolver }
}

// WithSLHDSA128KeyResolver resolves the SLH-DSA-SHA2-128s key of the
// credential issuer and of each delegation grant issuer, as
// WithMLDSAKeyResolver does for ML-DSA.
func WithSLHDSA128KeyResolver(resolver SLHDSA128KeyResolver) VerifyOption {
	return func(c *verifyConfig) { c.slhdsaResolver = resolver }
}

// WithSLHDSA128PublicKey supplies the credential issuer's SLH-DSA-SHA2-128s
// key (32 bytes). It means the credential itself must carry the SLH-DSA
// proof. A credential whose issuer publishes that key in its DID document
// needs no key here.
func WithSLHDSA128PublicKey(key []byte) VerifyOption {
	return func(c *verifyConfig) { c.slhdsa128 = append([]byte{}, key...) }
}

// WithRequireSuites names cryptosuites the credential's proofs must include,
// from eddsa-jcs-2022, mldsa44-jcs-2024, mldsa65-jcs-2024 and
// slhdsa128-jcs-2024 (mldsa87-jcs-2024 is refused with
// ReasonSuiteNotDefined). A credential
// without one of them is refused (ReasonRequiredSuiteMissing). The Ed25519
// proof is always required.
func WithRequireSuites(suites ...string) VerifyOption {
	return func(c *verifyConfig) { c.requireSuites = append([]string{}, suites...) }
}

// WithRequirePostQuantum says whether a credential, and every delegation
// grant in its chain, must carry a verified post-quantum proof. It is true by
// default: a credential signed with Ed25519 alone is refused, because anyone
// who can forge Ed25519 could otherwise leave the post-quantum proof off.
// WithRequirePostQuantum(false) accepts Ed25519-only credentials; an issuer
// whose ML-DSA key the verifier knows (WithMLDSAPublicKey, a resolver, or its
// DID document) still needs its ML-DSA proof.
func WithRequirePostQuantum(require bool) VerifyOption {
	return func(c *verifyConfig) { c.requirePQ = require }
}

// WithReplayStore sets the store that remembers accepted credentials, for
// example one shared by several servers. After every other check passes the
// verifier atomically checks and marks ReplayKey(issuer, proofValue), kept
// until validUntil plus the largest clock skew any verifier may allow (120
// seconds), so verifiers with different skews can share one store; a second
// presentation is refused with ErrCredentialAlreadyUsed. VerifyWith uses
// DefaultReplayStore when no store is given.
//
// A nil store (or a typed nil such as a nil *MemoryReplayStore) means the
// default store; only WithoutReplayStore turns replay protection off.
func WithReplayStore(store ReplayStore) VerifyOption {
	return func(c *verifyConfig) {
		if isNilStore(store) {
			c.replay = nil
		} else {
			c.replay = store
		}
		c.noReplay = false
	}
}

// isNilStore reports whether store is nil or a typed nil pointer.
func isNilStore(store ReplayStore) bool { return isNilValue(store) }

// WithoutReplayStore turns replay protection off for this call: the same
// credential then verifies every time it is presented.
func WithoutReplayStore() VerifyOption {
	return func(c *verifyConfig) {
		c.replay = nil
		c.noReplay = true
	}
}

// WithMaxReplayWindow sets the longest validity window that is single use
// (default DefaultMaxReplayWindow, 12 hours). A credential with a longer
// window is neither refused nor tracked: long-lived credentials such as badges
// are meant to be shown many times. A window of zero or less is an error.
func WithMaxReplayWindow(d time.Duration) VerifyOption {
	return func(c *verifyConfig) {
		if d <= 0 {
			if c.err == nil {
				c.err = ErrReplayWindow
			}
			return
		}
		c.maxReplayWindow = d
	}
}

// WithStatusFetcher checks credentialStatus (Specification §11.2) with the
// strict status check (CheckCredentialStatus): the credential's own entries,
// with the issuer's key, and those of every delegation grant, with each grant
// issuer's key. A revoked or suspended credential is refused, and so is one
// whose status cannot be established. Without this option VerifyWith does not
// read credentialStatus at all, so a verifier built on this package must pass
// it, or call CheckCredentialStatus itself, for credentials that carry status.
func WithStatusFetcher(fetch StatusListFetcher) VerifyOption {
	return func(c *verifyConfig) { c.statusFetch = fetch }
}

// WithDIDLogFetcher resolves did:webvh issuers through fetch, which returns
// the bytes of the log at the URL DIDWebVHLogURL names. Without it nothing is
// fetched and a did:webvh issuer needs a key from the other options.
//
// The credential issuer's key, and each delegation grant issuer's, comes from
// the latest state of the DID's verified log (ResolveDIDWebVH, checked against
// the current time) when no other option supplies it: the key the proof names
// must be one the document lists in assertionMethod, controlled by the DID.
// When that document lists an ML-DSA assertion key, the post-quantum proof
// is required and checked with that key, so it cannot be dropped. A log that
// fails to resolve, or a key the document does not list, makes the credential
// invalid ((false, nil, nil)). The credential's validity window is checked
// before the issuer's log is fetched.
//
// Each log is checked against the version record
// (DefaultDIDWebVHVersionRecord unless WithDIDWebVHVersionRecord or
// WithoutDIDWebVHVersionRecord says otherwise), so a log served later rolled
// back or forked is refused. Every log the fetcher returns is checked in full
// unless WithDIDWebVHStateCache is given.
func WithDIDLogFetcher(fetch DIDLogFetcher) VerifyOption {
	return func(c *verifyConfig) { c.didLogFetch = fetch }
}

// WithDIDDocumentFetcher reads did:web DID documents through fetch, which
// returns the document at the URL DIDWebDocumentURL names. Without it nothing
// is fetched and a did:web issuer needs a key from the other options.
//
// The credential issuer's key, and each delegation grant issuer's, comes from
// its document when no other option supplies it: the key the proof names must
// be one the document lists in assertionMethod, controlled by the DID. When
// the document lists a post-quantum key there (ML-DSA of any level, or
// SLH-DSA-SHA2-128s), that proof is required and checked too. A document is
// read even for a DID whose Ed25519 key another option supplies, so the
// post-quantum key it lists counts there as well.
//
// A DID is looked up only once it is known to matter: the credential's window
// and chain fields are checked first, a grant issuer is looked up after every
// grant above it has verified, and the credential issuer comes last. Each
// document is fetched once per verification. When it cannot be fetched, a DID
// with no key from another option is refused, and one with a key is checked
// with that key. WithMLDSAKeyResolver and WithMLDSAPublicKey ask for the
// post-quantum proof whether or not the document can be fetched.
//
// A document says whose signature this is. Whether you trust that issuer is
// yours to decide: name your trusted roots (WithTrustedRoot), or compare the
// passport's Issuer with your own list. The fetch is yours too: use HTTPS
// only, follow no redirects, reach public addresses only, set a time limit and
// a size limit, and refuse a document that names a member twice (see
// DIDDocumentFetcher). VerifyWith sets no time limit of
// its own across fetches: a verification asks for every document it needs, so
// stop your fetcher once your own time for the call is spent.
//
// did:webvh DIDs are read with WithDIDLogFetcher. A nil fetch is no fetcher.
func WithDIDDocumentFetcher(fetch DIDDocumentFetcher) VerifyOption {
	return func(c *verifyConfig) { c.didDocFetch = fetch }
}

// WithDIDWebVHVersionRecord gives did:webvh resolution the caller's record of
// the highest version seen per DID in place of DefaultDIDWebVHVersionRecord
// (a shared store, for several servers): a log that no longer holds the
// version seen before (served truncated, or forked) is refused, and each
// log's latest version is recorded once it verifies. A record that has a
// Pin method (DIDWebVHVersionPinner) has every did:webvh trusted root pinned.
// A nil record (or a typed nil) means the default record.
func WithDIDWebVHVersionRecord(record DIDWebVHVersionRecord) VerifyOption {
	return func(c *verifyConfig) {
		c.webvhRecord = record
		c.noWebvhRecord = false
	}
}

// WithoutDIDWebVHVersionRecord resolves did:webvh logs with no record of the
// versions seen before, so a log served rolled back or forked is not noticed.
// Meant for tests and one-off checks.
func WithoutDIDWebVHVersionRecord() VerifyOption {
	return func(c *verifyConfig) {
		c.webvhRecord = nil
		c.noWebvhRecord = true
	}
}

// WithDIDWebVHStateCache lets did:webvh resolution reuse verified states from
// cache (see DIDWebVHStateCache): a state is kept for at most five minutes,
// never longer than the log's ttl, and only while the version record has seen
// nothing newer. Use one cache per fetcher. Without it, every log the fetcher
// returns is checked in full.
func WithDIDWebVHStateCache(cache *DIDWebVHStateCache) VerifyOption {
	return func(c *verifyConfig) { c.webvhCache = cache }
}

// WithChainOutsideRoots accepts, with trusted roots named, a credential
// without a delegation chain from an issuer that is not a root (by default
// such a credential is refused with delegation_chain_required, as the
// reference refuses it).
func WithChainOutsideRoots() VerifyOption {
	return func(c *verifyConfig) { c.chainOutsideRoots = true }
}

// WithExpectedResource refuses a credential whose intent.resource is not
// exactly resource (the request's effective resource).
func WithExpectedResource(resource string) VerifyOption {
	return func(c *verifyConfig) {
		c.expectedResource = resource
		c.hasExpected = true
	}
}

// WithMaxDepth refuses a delegation chain with more than n links
// (ReasonBudgetExceeded, Limit LimitDepth), before any of its signatures is
// checked. Without it there is no depth budget; the encoded-size guard
// always applies. A negative n is a caller error.
func WithMaxDepth(n int) VerifyOption {
	return func(c *verifyConfig) {
		if n < 0 {
			if c.err == nil {
				c.err = errors.New("vouch: the depth budget must not be negative")
			}
			return
		}
		c.maxDepth = &n
	}
}

// VerifyOutcome is a verification's full answer: whether the credential
// verified, its passport, the refusal reason ("" when it verified), and for
// a ReasonBudgetExceeded refusal the limit reached (LimitSize or
// LimitDepth, "" otherwise).
type VerifyOutcome struct {
	Valid    bool
	Passport *CredentialPassport
	Reason   string
	Limit    string
	// Cause is for a log: which proof a grant or a status list was refused
	// over, "a proof whose key is not known" or "a post-quantum proof is
	// missing". Reason is the same with and without it.
	Cause string
	// WindowTime is, for a refusal over the validity window whose signature
	// holds, the signed end time (expired) or start time (not yet valid), in
	// UTC ISO 8601 with Z. "" otherwise, since unsigned times could have been
	// changed.
	WindowTime string
	// IssuerKey is the Ed25519 key a valid credential was checked with (a
	// Multikey).
	IssuerKey string
	// issuerMLDSAKey is the ML-DSA key it was checked with too (a
	// Multikey), for the guard's workspace check.
	issuerMLDSAKey string
	// onEd25519 is who was checked on Ed25519 alone, for the guard.
	onEd25519 *onEd25519
	// RevokedEntry is the DID or the grant's digest on the server's own
	// revoked list that refused it (WithRevokedList).
	RevokedEntry string
	// Code is one fixed word for a refused chain of grants or a credential
	// used again, spelled the same in every language, such as
	// "scope_exceeds_parent" or "nonce_replay" (help.RefusalCodes lists
	// them). "" when the credential verified, or when the refusal has no
	// code. It is for showing, logging and testing: read Valid to decide.
	Code string
}

// VerifyWithOutcome is VerifyWithReason returning a VerifyOutcome, which
// also names the budget limit a refusal reached. err is as for VerifyWith.
func VerifyWithOutcome(credential map[string]any, opts ...VerifyOption) (VerifyOutcome, error) {
	outcome, err := verifyWithOutcome(credential, opts...)
	traceVerify(outcome.Valid, outcome.Passport, outcome.Reason, err)
	return outcome, err
}

// verifyWithOutcome is VerifyWithOutcome with no trace span, for a guard, whose
// own span reports the decision.
func verifyWithOutcome(credential map[string]any, opts ...VerifyOption) (VerifyOutcome, error) {
	var limit, cause, key, mldsaKey, entry, windowTime string
	var checked onEd25519
	all := append(append([]VerifyOption(nil), opts...), func(c *verifyConfig) {
		c.limitOut, c.causeOut, c.keyOut, c.revokedOut = &limit, &cause, &key, &entry
		c.windowTimeOut = &windowTime
		c.mldsaKeyOut, c.onEd25519Out = &mldsaKey, &checked
	})
	ok, passport, reason, err := verifyWithReason(credential, all...)
	code := ""
	if ok {
		limit, cause, windowTime = "", "", ""
	} else {
		key, mldsaKey = "", ""
		code, _ = help.CodeFor(reason, "")
	}
	return VerifyOutcome{
		Valid: ok, Passport: passport, Reason: reason, Limit: limit, Cause: cause,
		WindowTime: windowTime, IssuerKey: key, RevokedEntry: entry, Code: code,
		issuerMLDSAKey: mldsaKey, onEd25519: &checked,
	}, err
}

// WithGrantRole checks the credential as a delegation grant on its own (for
// example a root grant a host publishes), which may leave intent.target out.
// Without it the credential is the one presented to act on and must name its
// target. Use it only where the caller knows it holds a grant; never decide
// it from the credential itself.
func WithGrantRole() VerifyOption {
	return func(c *verifyConfig) { c.asGrant = true }
}

// VerifyWith verifies a credential: the proof (every member of a proof set,
// each made for assertionMethod by a verification method of the issuer), the
// vouchVersion, the validity window, the intent.resource binding, the
// delegation chain (which needs trusted roots), with WithStatusFetcher the
// credential status, and, with a replay store, that the credential was not
// presented before.
//
// With trusted roots named, a credential without a delegation chain is
// accepted only from a root (delegation_chain_required), so leaving the chain
// off never steps outside a grant; WithChainOutsideRoots turns that off.
//
// A delegation chain's link fields are checked first, and the chain is
// verified from its trusted root down before the issuer's own key is looked
// up, so the key resolver is asked about a DID only after a trusted party's
// chain has named it, and a credential whose chain fails is refused as
// invalid whatever its own proof holds.
//
// The simplest call verifies a did:key credential whose chain starts at a
// trusted root:
//
//	ok, passport, err := signer.VerifyWith(cred, signer.WithTrustedRoot("did:web:yourcompany.com"))
//
// Signatures: the Ed25519 signature is always needed, and by default a
// post-quantum one too (WithRequirePostQuantum(false) accepts Ed25519 alone).
// A credential that carries an ML-DSA or an SLH-DSA signature needs the key
// for it (WithMLDSAPublicKey, WithSLHDSA128PublicKey, a key resolver, or the
// issuer's DID document), and every signature it carries must check out.
// Giving one of those keys makes that signature required.
//
// Replay protection is on by default: VerifyWith remembers every short-lived
// credential (valid 12 hours or less) it accepts until it expires
// (DefaultReplayStore, one per process), so a second presentation is refused
// with ErrCredentialAlreadyUsed. A credential valid for longer, such as a
// badge, is not tracked. Pass WithReplayStore for a store shared by several
// servers, or WithoutReplayStore to turn it off.
//
// err is non-nil for a caller-side problem (no key, no trusted roots for a
// chain, a missing ML-DSA key, a bad clock skew or now, a replay store
// error) and for the replay refusal above; any other invalid or expired
// credential returns (false, nil, nil). VerifyWithReason returns the refusal
// text as well.
func VerifyWith(credential map[string]any, opts ...VerifyOption) (bool, *CredentialPassport, error) {
	ok, passport, _, err := VerifyWithReason(credential, opts...)
	return ok, passport, err
}

// VerifyWithReason is VerifyWith that also returns why a credential was
// refused: the reference's refusal text, the same in every SDK ("" when it
// verified).
func VerifyWithReason(credential map[string]any, opts ...VerifyOption) (bool, *CredentialPassport, string, error) {
	ok, passport, reason, err := verifyWithReason(credential, opts...)
	traceVerify(ok, passport, reason, err)
	return ok, passport, reason, err
}

func verifyWithReason(credential map[string]any, opts ...VerifyOption) (bool, *CredentialPassport, string, error) {
	cfg := verifyConfig{skew: 30, requirePQ: pqdefault.On()}
	for _, o := range opts {
		if o != nil {
			o(&cfg)
		}
	}
	if cfg.replay == nil && !cfg.noReplay {
		cfg.replay = DefaultReplayStore()
	}
	return verifyCredentialCfg(credential, cfg)
}

// VerifyCredential verifies a credential's Data Integrity proof and its
// validity window, and checks the required intent.resource binding
// (Specification §5.4.1, §8.4). publicKey verifies the proof (nil resolves a
// did:key issuer, anything else is refused); nowISO and clockSkewSeconds
// bound the validity window. Returns (valid, passport, err).
//
// Pass the credential's ML-DSA public key as the trailing optional argument
// to check a post-quantum credential; without it, a credential carrying an
// ML-DSA proof returns ErrMissingMLDSAKey rather than passing on the Ed25519
// proof alone. So this entry point checks the Ed25519 signature, and the
// ML-DSA signature with that key. A credential with no post-quantum proof is
// refused, as VerifyWith refuses it by default. It takes no SLH-DSA key: for
// a credential that carries an SLH-DSA signature, use VerifyWith with
// WithSLHDSA128PublicKey.
//
// A credential that carries a delegation chain needs trusted roots, which
// this entry point cannot take: it returns ErrChainRootsRequired. Use
// VerifyWith with WithTrustedRoot. This entry point keeps no replay store.
func VerifyCredential(
	credential map[string]any,
	publicKey []byte,
	nowISO string,
	clockSkewSeconds int64,
	mldsaPublicKey ...sign.PublicKey,
) (bool, *CredentialPassport, error) {
	if nowISO == "" {
		return false, nil, errors.New("parse now: empty timestamp")
	}
	cfg := verifyConfig{publicKey: publicKey, now: nowISO, skew: clockSkewSeconds, requirePQ: pqdefault.On()}
	WithMLDSAPublicKey(optionalMLDSA(mldsaPublicKey))(&cfg)
	ok, passport, reason, err := verifyCredentialCfg(credential, cfg)
	traceVerify(ok, passport, reason, err)
	return ok, passport, err
}

// verifyCredential is the fleet path: chainKeys resolve grant issuers that are
// not did:key, and trustedRoots are the chain's starting points. The fleet
// walk binds each issuer itself (the first to a trusted root, every later one
// to the delegatee the credential before it names).
func verifyCredential(
	credential map[string]any,
	publicKey []byte,
	nowISO string,
	clockSkewSeconds int64,
	chainKeys map[string]ed25519.PublicKey,
	trustedRoots []string,
	requirePQ bool,
) (bool, *CredentialPassport, error) {
	cfg := verifyConfig{
		publicKey: publicKey, now: nowISO, skew: clockSkewSeconds, trustedRoots: trustedRoots,
		chainOutsideRoots: true, noDidKeyPin: true, requirePQ: requirePQ,
	}
	WithChainKeys(chainKeys)(&cfg)
	ok, passport, _, err := verifyCredentialCfg(credential, cfg)
	return ok, passport, err
}

// Verify verifies a credential, resolving the issuer's key automatically when
// publicKey is nil: a did:key issuer resolves offline from the DID itself. A
// did:web issuer without an explicit publicKey cannot be resolved here (no
// network resolution in this package); it is refused with
// ErrNoVerificationKey, so pass the key explicitly for did:web.
//
// A did:key encodes one key, so a post-quantum credential's ML-DSA key can
// never be resolved from the issuer. Pass it as the trailing optional argument.
// So Verify checks the Ed25519 signature, and the ML-DSA signature with that
// key. A credential with no post-quantum proof is refused, as VerifyWith
// refuses it by default. It takes no SLH-DSA key: for a credential that carries an SLH-DSA
// signature, use VerifyWith with WithSLHDSA128PublicKey.
// A credential that carries a delegation chain needs trusted roots: use
// VerifyWith with WithTrustedRoot. Verify keeps no replay store; VerifyWith
// remembers accepted credentials by default, and is the entry point to use.
func Verify(
	credential map[string]any,
	publicKey []byte,
	clockSkewSeconds int64,
	mldsaPublicKey ...sign.PublicKey,
) (bool, *CredentialPassport, error) {
	cfg := verifyConfig{publicKey: publicKey, skew: clockSkewSeconds, requirePQ: pqdefault.On()}
	WithMLDSAPublicKey(optionalMLDSA(mldsaPublicKey))(&cfg)
	ok, passport, reason, err := verifyCredentialCfg(credential, cfg)
	traceVerify(ok, passport, reason, err)
	return ok, passport, err
}

// optionalMLDSA unwraps the trailing optional ML-DSA key argument.
func optionalMLDSA(keys []sign.PublicKey) sign.PublicKey {
	if len(keys) == 0 {
		return nil
	}
	return keys[0]
}

// coreDecision is the core's verdict (decide_json in
// core/vouch-core/src/decision.rs).
type coreDecision struct {
	Valid    bool            `json:"valid"`
	Reason   *string         `json:"reason"`
	Limit    string          `json:"limit"`
	Cause    string          `json:"cause"`
	Window   string          `json:"windowTime"`
	Revoked  string          `json:"revokedEntry"`
	Passport json.RawMessage `json:"passport"`
	Key      string          `json:"issuerKey"`
	MLDSAKey string          `json:"issuerMldsaKey"`
	// Who was checked on Ed25519 alone (under a job card only).
	OneSignature    []string `json:"oneSignature"`
	MLDSANotChecked []string `json:"mldsaNotChecked"`
	Replay          *struct {
		Key       string  `json:"key"`
		ExpiresAt float64 `json:"expiresAt"`
		SingleUse bool    `json:"singleUse"`
	} `json:"replay"`
}

// corePlan is what the core says to fetch (fetch_plan_json).
type corePlan struct {
	Refusal     *string  `json:"refusal"`
	Limit       string   `json:"limit"`
	Cause       string   `json:"cause"`
	WindowTime  string   `json:"windowTime"`
	DIDs        []string `json:"dids"`
	StatusLists []string `json:"statusLists"`
}

// refusal is a verdict: false with the reason.
type refusal struct{ reason string }

func (r *refusal) Error() string { return r.reason }

// ask runs one core entry point on request and decodes the answer into out.
// A post-quantum credential with no ML-DSA key is ErrMissingMLDSAKey; a
// credential the core cannot read is a refusal; any other error is the
// caller's settings.
func ask(fn func(any) ([]byte, error), request map[string]any, out any) error {
	answer, err := fn(request)
	if err != nil {
		var ce *core.Error
		if errors.As(err, &ce) {
			msg := ce.Msg
			switch {
			case strings.Contains(msg, "missing_mldsa_key"):
				return ErrMissingMLDSAKey
			case strings.HasPrefix(ce.Msg, "json:"):
				return &refusal{reason: "the credential is malformed (Error)"}
			}
			return errors.New(msg)
		}
		return err
	}
	return json.Unmarshal(answer, out)
}

// keyText is a key as the core reads it (a Multikey).
func keyText(key ed25519.PublicKey) string {
	text, err := EncodeEd25519Public(key)
	if err != nil {
		return ""
	}
	return text
}

// mldsaText is an ML-DSA key as the core reads it (a Multikey of its
// level), or "unusable" for a key of no ML-DSA level: the core then keeps
// the requirement and refuses.
func mldsaText(key sign.PublicKey) string {
	raw := mldsaPublicBytes(key)
	if raw == nil {
		return unusablePostQuantumKey
	}
	text, err := EncodeMLDSAPublic(raw)
	if err != nil {
		return ""
	}
	return text
}

// wallClock is the computer's clock; tests set another.
var wallClock = time.Now

// verifyCredentialCfg runs the core's decision with everything the host
// gathers for it. It returns (valid, passport, refusal reason, error).
func verifyCredentialCfg(credential map[string]any, cfg verifyConfig) (bool, *CredentialPassport, string, error) {
	if cfg.err != nil {
		return false, nil, "", cfg.err
	}
	if err := timefmt.CheckSkew(cfg.skew); err != nil {
		return false, nil, "", err
	}
	started := wallClock()
	fixed := cfg.clock == nil && cfg.now != ""
	// Finding keys and lists takes time, so each decision after one, and the
	// mark in the replay store, reads the time again from the clock. When the
	// caller fixed the time (WithNow), every decision and the mark use it. The
	// one exception is the check right after the replay store answers: a
	// shared store forgets a key in real time, so there the time this check
	// has taken is added to the fixed time. A credential that ends while it is
	// being checked is refused, and so is one whose status list stops counting
	// meanwhile.
	var now time.Time
	later := func() time.Time {
		switch {
		case cfg.clock != nil:
			// The core reads a time to the microsecond.
			return cfg.clock().UTC().Truncate(time.Microsecond)
		case fixed:
			return now
		default:
			return wallClock().UTC()
		}
	}
	afterStore := func() time.Time {
		if fixed {
			return now.Add(wallClock().Sub(started))
		}
		return later()
	}
	if fixed {
		parsed, err := parseISO8601(cfg.now)
		if err != nil {
			return false, nil, "", fmt.Errorf("parse now: %w", err)
		}
		now = parsed.Truncate(time.Microsecond)
	} else {
		now = later()
	}
	if credential == nil {
		return false, nil, "the credential is not a JSON object", nil
	}
	if cfg.credentialText != nil && !utf8.Valid(cfg.credentialText) {
		return false, nil, "the credential is malformed (Error)", nil
	}
	// A map read with json.Unmarshal keeps a long amount only as a float64,
	// so one that holds a whole float64 outside the 64-bit range is refused.
	// With the text at hand the core reads every number from the text.
	check := core.CheckExactJSON
	if cfg.credentialText != nil {
		check = core.CheckUTF8Only
	}
	if check(credential) != nil {
		return false, nil, "the credential is malformed (Error)", nil
	}
	if _, err := core.Marshal(credential); err != nil {
		return false, nil, "the credential is malformed (Error)", nil
	}

	maxWindow := cfg.maxReplayWindow
	if maxWindow == 0 {
		maxWindow = DefaultMaxReplayWindow
	}
	// The core decides on the text exactly as it was received when the
	// caller has it (WithCredentialText), so a number or an escape Go's
	// reader would round cannot verify as something the issuer never signed.
	var credentialForCore any = credential
	if cfg.credentialText != nil {
		credentialForCore = string(cfg.credentialText)
	}
	request := map[string]any{
		"credential":             credentialForCore,
		"now":                    formatProtocolTime(now),
		"clockSkewSeconds":       cfg.skew,
		"requirePostQuantum":     cfg.requirePQ,
		"callersByName":          append([]string{}, cfg.callersByName...),
		"checkStatus":            cfg.statusFetch != nil,
		"maxReplayWindowSeconds": math.Ceil(maxWindow.Seconds()),
	}
	if cfg.underPinnedCard {
		// A guard that pins the owner of the call's job card: an agent below
		// the card whose ML-DSA key is not known is checked on Ed25519.
		request["mldsaMayBeUncheckedUnderCard"] = true
	}
	cfg.applyTrustedRoots(request)
	if cfg.hasExpected {
		request["expectedResource"] = cfg.expectedResource
	}
	explicit := cfg.publicKey != nil
	if explicit {
		request["publicKey"] = keyText(cfg.publicKey)
	}
	if cfg.slhdsa128 != nil {
		// A key of the wrong length goes to the core as it is not a key.
		if text, err := EncodeSLHDSA128Public(cfg.slhdsa128); err == nil {
			request["slhdsa128PublicKey"] = text
		} else {
			request["slhdsa128PublicKey"] = "unusable"
		}
	}
	if len(cfg.requireSuites) > 0 {
		request["requireSuites"] = cfg.requireSuites
	}
	if cfg.asGrant {
		request["credentialRole"] = "grant"
	}
	if cfg.maxDepth != nil {
		request["maxDepth"] = *cfg.maxDepth
	}
	if cfg.mldsa != nil {
		request["mldsaPublicKey"] = mldsaText(cfg.mldsa)
	}

	issuer := credentialIssuerDID(credential)
	documents := cfg.documentSource()
	// windowTime is the signed time of a window refusal, which the core
	// gives only when the signature holds.
	verdict := func(reason, limit, cause string, windowTime ...string) (bool, *CredentialPassport, string, error) {
		if cfg.limitOut != nil && reason == ReasonBudgetExceeded {
			*cfg.limitOut = limit
		}
		if cfg.causeOut != nil {
			*cfg.causeOut = cause
		}
		if cfg.windowTimeOut != nil && len(windowTime) > 0 {
			*cfg.windowTimeOut = windowTime[0]
		}
		switch {
		// An issuer whose document the caller's fetcher gets, and which lists
		// no such key, is an invalid credential, not a caller error.
		case reason == "no key to check the signature with" && !documents.resolves(issuer):
			return false, nil, reason, ErrNoVerificationKey
		case len(cfg.trustedRoots) == 0 && strings.HasPrefix(reason, "the chain's starting point is not trusted"):
			return false, nil, reason, ErrChainRootsRequired
		}
		return false, nil, reason, nil
	}
	failed := func(err error) (bool, *CredentialPassport, string, error) {
		var r *refusal
		if errors.As(err, &r) {
			return false, nil, r.reason, nil
		}
		return false, nil, "", err
	}

	// 1. Everything that needs nothing fetched.
	var plan corePlan
	request["phase"] = "documents"
	if err := ask(core.VerifyInputsNeeded, request, &plan); err != nil {
		return failed(err)
	}
	delete(request, "phase")
	if plan.Refusal != nil {
		return verdict(*plan.Refusal, plan.Limit, plan.Cause, plan.WindowTime)
	}

	// 2. The keys, from the trusted root down: first the grant issuers of the
	// delegation chain, and the chain is verified with them; only then the
	// credential issuer's own, so a DID no trusted party named is never looked
	// up or fetched.
	signers := chainSigners(credential)
	resolved := map[string]any{}
	mldsaKeys := map[string]any{}
	slhdsaKeys := map[string]any{}
	docs := map[string]any{}
	gather := func(dids []string, issuerOnly bool) {
		for _, did := range dids {
			if did == "" {
				continue
			}
			if _, done := resolved[did]; !done && !(issuerOnly && explicit) {
				if key, final := resolveChainKeyAnswered(did, cfg.rootKeys, cfg.keyResolver); key != nil {
					resolved[did] = keyText(key)
				} else if final {
					// A source named the DID with no usable key: that is its
					// only key, and nothing else is asked (fail closed).
					resolved[did] = ""
				}
			}
			if _, done := mldsaKeys[did]; !done && cfg.mldsaResolver != nil && !(issuerOnly && cfg.mldsa != nil) {
				// nil, nil is no answer. A key makes the ML-DSA proof
				// required of that DID; an error is a lookup that failed,
				// which refuses rather than dropping the requirement.
				if key, err := cfg.mldsaResolver(did); err != nil {
					mldsaKeys[did] = unusablePostQuantumKey
				} else if !isNilValue(key) {
					mldsaKeys[did] = mldsaText(key)
				}
			}
			if _, done := slhdsaKeys[did]; !done && cfg.slhdsaResolver != nil && !(issuerOnly && cfg.slhdsa128 != nil) {
				// As for ML-DSA; a key of the wrong length is an unusable
				// key, so the requirement stands and nothing can meet it.
				if key, err := cfg.slhdsaResolver(did); err != nil {
					slhdsaKeys[did] = unusablePostQuantumKey
				} else if key != nil {
					if text, err := EncodeSLHDSA128Public(key); err == nil {
						slhdsaKeys[did] = text
					} else {
						slhdsaKeys[did] = unusablePostQuantumKey
					}
				}
			}
			// The DID document is read even for a DID whose Ed25519 key was
			// pinned or handed over: the post-quantum keys it publishes are
			// required of that DID's proofs, so pinning one key never hides
			// another.
			_, keyed := resolved[did]
			pinned := keyed || (issuerOnly && explicit)
			if _, done := docs[did]; !done && (pinned || containsDID(plan.DIDs, did)) && documents.resolves(did) {
				if doc := documents.document(did); doc != nil {
					docs[did] = doc
				}
			}
		}
	}
	request["resolvedKeys"] = resolved
	request["mldsaKeys"] = mldsaKeys
	request["slhdsa128Keys"] = slhdsaKeys
	request["documents"] = docs
	// Before a grant issuer's keys are asked for or its DID document fetched,
	// the core checks every grant above it (throughLink), so a DID that no
	// verified grant named is never looked up.
	for i, did := range chainLinkIssuers(credential) {
		if i > 0 {
			var probe struct {
				Reason *string `json:"reason"`
				Limit  string  `json:"limit"`
				Cause  string  `json:"cause"`
			}
			request["throughLink"] = i
			err := ask(core.VerifyDelegationChainRequest, request, &probe)
			delete(request, "throughLink")
			if err != nil {
				return failed(err)
			}
			if probe.Reason != nil {
				return verdict(*probe.Reason, probe.Limit, probe.Cause)
			}
		}
		gather([]string{did}, false)
	}
	if len(signers) > 0 {
		var chain struct {
			Reason *string `json:"reason"`
			Limit  string  `json:"limit"`
			Cause  string  `json:"cause"`
		}
		if err := ask(core.VerifyDelegationChainRequest, request, &chain); err != nil {
			return failed(err)
		}
		if chain.Reason != nil {
			return verdict(*chain.Reason, chain.Limit, chain.Cause)
		}
	}
	gather([]string{issuer}, true)

	// 3. The decision, without status first: status lists are fetched only
	// for a credential whose signatures and chain have verified.
	var decision coreDecision
	request["checkStatus"] = false
	request["now"] = formatProtocolTime(later())
	if cfg.revokedList != nil {
		request["revokedList"] = *cfg.revokedList
	}
	err := ask(core.VerifyDecision, request, &decision)
	delete(request, "revokedList")
	if err != nil {
		return failed(err)
	}
	if !decision.Valid {
		if cfg.revokedOut != nil {
			*cfg.revokedOut = decision.Revoked
		}
		return verdict(reasonText(decision.Reason), decision.Limit, decision.Cause, decision.Window)
	}
	// A did:key carries its own key, so anyone can make one: it is accepted
	// only when the caller pinned or listed it. Named trusted roots do not
	// lift this for an issuer that is not one of them and carries no
	// delegation chain: a credential that only names a parent grant by
	// digest proves nothing about who stands behind it.
	if !cfg.noDidKeyPin && strings.HasPrefix(issuer, "did:key:") && !explicit &&
		len(signers) == 0 && !containsDID(cfg.trustedRoots, issuer) &&
		resolvedText(resolved[issuer]) == "" {
		return verdict(ReasonUnpinnedDidKey, "", "")
	}
	var ends map[string]time.Time
	if cfg.statusFetch != nil {
		request["checkStatus"] = true
		var lists corePlan
		request["phase"] = "statusLists"
		if err := ask(core.VerifyInputsNeeded, request, &lists); err != nil {
			return failed(err)
		}
		delete(request, "phase")
		if lists.Refusal != nil {
			return verdict(*lists.Refusal, lists.Limit, lists.Cause, lists.WindowTime)
		}
		statusLists := map[string]any{}
		for _, url := range lists.StatusLists {
			// A list with no exact reading counts as not fetched.
			if list, err := cfg.statusFetch(url); err == nil && list != nil && core.CheckExactJSON(list) == nil {
				statusLists[url] = list
			}
		}
		request["statusLists"] = statusLists
		if len(lists.StatusLists) > 0 {
			// A list may be signed with another key of its issuer than the
			// one the credential used, and a grant issuer's lists must carry
			// every post-quantum proof its DID document publishes a key for.
			// So the documents are read now: every grant issuer's, even one
			// whose Ed25519 key was handed over, and the credential issuer's
			// unless a key source answered for it.
			want := append([]string(nil), signers...)
			if _, keyed := resolved[issuer]; explicit || !keyed {
				want = append(want, issuer)
			}
			for _, did := range want {
				if _, done := docs[did]; done || !documents.resolves(did) {
					continue
				}
				if doc := documents.document(did); doc != nil {
					docs[did] = doc
				}
			}
		}
		decision = coreDecision{}
		request["now"] = formatProtocolTime(later())
		if err := ask(core.VerifyDecision, request, &decision); err != nil {
			return failed(err)
		}
		if !decision.Valid {
			return verdict(reasonText(decision.Reason), decision.Limit, decision.Cause, decision.Window)
		}
		ends = statusEnds(statusLists, cfg.skew)
		if cfg.listEnds != nil {
			for url, end := range ends {
				cfg.listEnds[url] = end
			}
		}
	}

	// 4. Accept each short-lived credential once.
	if cfg.replay != nil && decision.Replay != nil && decision.Replay.SingleUse {
		fresh, err := checkAndMarkAt(cfg.replay, decision.Replay.Key, keepUntil(decision.Replay.ExpiresAt), later())
		if err != nil {
			return false, nil, ErrReplayStore.Error(), fmt.Errorf("%w: %v", ErrReplayStore, err)
		}
		if !fresh {
			return false, nil, ErrCredentialAlreadyUsed.Error(), ErrCredentialAlreadyUsed
		}
		// A store keeps a key until its credential ends, so its answer counts
		// only up to then. A status list counts only up to its own end.
		at := afterStore()
		if hasEnded(credential, cfg.skew, at) {
			return verdict(reasonExpired, "", "")
		}
		if reason := statusRefusal(credential, ends, at); reason != "" {
			return verdict(reason, "", "")
		}
	}
	if cfg.keyOut != nil {
		*cfg.keyOut = decision.Key
	}
	if cfg.mldsaKeyOut != nil {
		*cfg.mldsaKeyOut = decision.MLDSAKey
	}
	if cfg.onEd25519Out != nil {
		*cfg.onEd25519Out = onEd25519{decision.OneSignature, decision.MLDSANotChecked}
	}
	passport, err := passportFrom(decision.Passport, credential)
	if err != nil {
		return false, nil, "", err
	}
	return true, passport, "", nil
}

func reasonText(reason *string) string {
	if reason == nil {
		return "the credential did not verify"
	}
	return *reason
}

// chainSigners returns the issuers named by a credential's delegation links.
func chainSigners(credential map[string]any) []string {
	links, _ := jsonList(subjectOf(credential)["delegationChain"])
	var out []string
	for _, l := range links {
		link, _ := l.(map[string]any)
		if did, ok := link["issuer"].(string); ok && !containsDID(out, did) {
			out = append(out, did)
		}
	}
	return out
}

// chainLinkIssuers is the issuer of each link of the credential's delegation
// chain, in order ("" for a link with none).
func chainLinkIssuers(credential map[string]any) []string {
	links, _ := jsonList(subjectOf(credential)["delegationChain"])
	out := make([]string, len(links))
	for i, l := range links {
		link, _ := l.(map[string]any)
		out[i], _ = link["issuer"].(string)
	}
	return out
}

// containsDID reports whether dids holds did.
func containsDID(dids []string, did string) bool {
	for _, d := range dids {
		if d == did {
			return true
		}
	}
	return false
}

// applyTrustedRoots puts the trusted roots into a core request. Roots the
// caller named go in even when the list is empty: an empty list trusts no
// starting point, so an issuer outside it needs a chain, which is stricter
// than naming no roots at all.
func (c *verifyConfig) applyTrustedRoots(request map[string]any) {
	if !c.rootsNamed && len(c.trustedRoots) == 0 {
		return
	}
	roots := c.trustedRoots
	if roots == nil {
		roots = []string{}
	}
	request["trustedRoot"] = roots
	if c.chainOutsideRoots {
		request["chainRequiredOutsideRoots"] = false
	}
}

// resolveChainKeyAnswered returns did's key from the caller's sources (the
// trusted root keys and chain keys first, then the key resolver), and whether
// a source answered for did (a key given for a did:key that is not its own
// key is no key). A resolver error is an answer with no key, so the DID is
// refused; a resolver that returns nil, nil does not know the DID.
func resolveChainKeyAnswered(did string, rootKeys map[string]ed25519.PublicKey, resolver KeyResolver) (ed25519.PublicKey, bool) {
	if key, ok := rootKeys[did]; ok {
		return key, true
	}
	if resolver != nil {
		key, err := resolver(did)
		if err != nil {
			// A lookup that failed is an answer with no usable key: the
			// DID's own key (a did:key's) is never used in its place.
			return nil, true
		}
		if key != nil {
			return key, true
		}
	}
	return nil, false
}

// passportFrom builds the Go passport from the core's.
func passportFrom(raw json.RawMessage, credential map[string]any) (*CredentialPassport, error) {
	var p struct {
		Sub             string           `json:"sub"`
		Issuer          string           `json:"issuer"`
		ValidFrom       any              `json:"validFrom"`
		ValidUntil      any              `json:"validUntil"`
		CredentialID    string           `json:"credentialId"`
		Intent          map[string]any   `json:"intent"`
		ReputationScore *int             `json:"reputationScore"`
		DelegationChain []DelegationLink `json:"delegationChain"`
		ParentGrant     *string          `json:"parentGrantDigest"`
		KeyNamedBy      string           `json:"keyNamedBy"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	// The intent is the caller's own map, so its values keep their Go types.
	intent, _ := subjectOf(credential)["intent"].(map[string]any)
	if intent == nil {
		intent = p.Intent
	}
	passport := &CredentialPassport{
		Sub:             p.Sub,
		Issuer:          p.Issuer,
		ValidFrom:       asString(p.ValidFrom),
		ValidUntil:      asString(p.ValidUntil),
		CredentialID:    p.CredentialID,
		Intent:          intent,
		ReputationScore: p.ReputationScore,
		DelegationChain: p.DelegationChain,
		RawCredential:   credential,
		KeyNamedBy:      p.KeyNamedBy,
	}
	if len(passport.DelegationChain) == 0 {
		passport.DelegationChain = nil
	}
	if p.ParentGrant != nil {
		passport.ParentGrantDigest = *p.ParentGrant
	}
	return passport, nil
}

// credentialIssuerDID returns the issuer DID the verifier binds proofs to: the
// issuer string, or the id of an issuer object, when it is a DID. "" otherwise.
func credentialIssuerDID(credential map[string]any) string {
	var issuer string
	switch v := credential["issuer"].(type) {
	case string:
		issuer = v
	case map[string]any:
		issuer = asString(v["id"])
	}
	if !strings.HasPrefix(issuer, "did:") || len(issuer) <= 4 {
		return ""
	}
	return issuer
}

// issuerOf returns the credential's issuer DID: the issuer string, the id of
// an issuer object, or the first entry of an issuer array. "" when none.
func issuerOf(credential map[string]any) string {
	switch v := credential["issuer"].(type) {
	case string:
		return v
	case map[string]any:
		return asString(v["id"])
	case []any:
		if len(v) > 0 {
			return asString(v[0])
		}
	}
	return ""
}

func asString(v any) string {
	s, _ := v.(string)
	return s
}

// parseISO8601 parses a protocol time with the one strict grammar shared by
// every implementation (internal/timefmt): YYYY-MM-DDTHH:MM:SS, an optional
// 1-9 digit fraction kept at full precision, and Z or a +HH:MM / -HH:MM
// offset. Returns the instant in UTC.
func parseISO8601(s string) (time.Time, error) {
	return timefmt.Parse(s)
}

// parseISO8601Any parses a decoded JSON value, refusing non-strings.
func parseISO8601Any(v any) (time.Time, error) {
	return timefmt.ParseAny(v)
}

// ParseProtocolTime parses a protocol time with the strict shared grammar.
func ParseProtocolTime(s string) (time.Time, error) {
	return timefmt.Parse(s)
}

// CheckClockSkew returns an error unless seconds is within 0..120.
func CheckClockSkew(seconds int64) error {
	return timefmt.CheckSkew(seconds)
}

// isNilValue reports whether x is nil or an interface holding a typed nil
// (a nil pointer, map, func, slice or channel).
func isNilValue(x any) bool {
	if x == nil {
		return true
	}
	v := reflect.ValueOf(x)
	switch v.Kind() {
	case reflect.Ptr, reflect.Map, reflect.Func, reflect.Interface, reflect.Slice, reflect.Chan:
		return v.IsNil()
	}
	return false
}
