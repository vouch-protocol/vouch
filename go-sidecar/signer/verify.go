// Credential verification with the validity window and required intent.resource
// binding, plus did:key resolution. Mirrors vouch/verifier.py's
// CredentialPassport and verify().
//
// VerifyProof (data_integrity_hybrid.go) checks only the signature, whichever
// proof shape the credential carries; this file adds the binding, temporal
// and structural checks Specification §8.1 requires, and builds a passport
// the same shape as the Python and TypeScript SDKs return.
//
// VerifyWith is the full verifier. VerifyCredential and Verify are the older
// entry points; they run the same checks.

package signer

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"

	"github.com/vouch-protocol/vouch/go-sidecar/attenuation"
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
	ErrReplayStore = errors.New("vouch: the replay store could not be checked")

	// ErrCredentialAlreadyUsed: the credential was accepted before; a second
	// presentation is refused.
	ErrCredentialAlreadyUsed = errors.New("this credential was already used")

	// ErrReplayWindow: WithMaxReplayWindow was given zero or a negative window.
	ErrReplayWindow = errors.New("vouch: the replay window must be positive")
)

// SupportedVouchVersions lists every credentialSubject.vouchVersion this
// codebase has issued. A credential with any other value, or none, is refused.
var SupportedVouchVersions = []string{ProtocolVersion}

// MaxEncodedChainBytes is the resource guard on a delegation chain: a chain
// whose JSON encoding is larger than this is refused before any signature is
// checked (reason "verifier_budget_exceeded"). There is no fixed depth limit;
// a chain is limited by scope narrowing, not by its number of links.
const MaxEncodedChainBytes = 1 << 20

// ReasonBudgetExceeded is the chain reason for the encoded-size guard.
const ReasonBudgetExceeded = "verifier_budget_exceeded"

// ReplayStore remembers credentials a verifier has already accepted.
//
// CheckAndMark must be atomic: it records key until expiresAt and reports
// fresh=true only for the first caller to present that key. It returns an
// error when it cannot answer (the verifier then refuses).
type ReplayStore interface {
	CheckAndMark(key string, expiresAt time.Time) (fresh bool, err error)
}

// KeyResolver returns the Ed25519 public key for a DID, used for delegation
// chain grant issuers that are not did:key. Return an error when the key
// cannot be found.
type KeyResolver func(did string) (ed25519.PublicKey, error)

// MLDSA44KeyResolver returns the ML-DSA-44 public key for a DID, used to check
// the post-quantum half of each delegation grant when the caller requires the
// post-quantum profile.
type MLDSA44KeyResolver func(did string) (*mldsa44.PublicKey, error)

// VerifyOption configures VerifyWith.
type VerifyOption func(*verifyConfig)

type verifyConfig struct {
	publicKey        []byte
	mldsa44          *mldsa44.PublicKey
	now              string
	skew             int64
	trustedRoots     []string
	rootKeys         map[string]ed25519.PublicKey
	keyResolver      KeyResolver
	mldsaResolver    MLDSA44KeyResolver
	replay           ReplayStore
	noReplay         bool
	maxReplayWindow  time.Duration
	requirePQ        bool
	expectedResource string
	hasExpected      bool
	statusFetch      StatusListFetcher
	didLogFetch      DIDLogFetcher
	webvhRecord      DIDWebVHVersionRecord
	noWebvhRecord    bool
	webvhCache       *DIDWebVHStateCache
	err              error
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

// WithMLDSA44PublicKey supplies the credential issuer's ML-DSA-44 key. It
// means the credential itself must carry a post-quantum proof (a proof set, or
// the earlier composite proof). It applies to the credential only: a
// delegation grant's ML-DSA-44 member is checked when that grant issuer's key
// is known (WithMLDSA44KeyResolver), and required with WithRequirePostQuantum.
func WithMLDSA44PublicKey(key *mldsa44.PublicKey) VerifyOption {
	return func(c *verifyConfig) { c.mldsa44 = key }
}

// WithNow evaluates the validity windows at this protocol time instead of the
// current time.
func WithNow(nowISO string) VerifyOption {
	return func(c *verifyConfig) { c.now = nowISO }
}

// WithClockSkew sets the allowed clock skew in seconds (0 to 120; default 30).
func WithClockSkew(seconds int64) VerifyOption {
	return func(c *verifyConfig) { c.skew = seconds }
}

// WithTrustedRoots names the DIDs a delegation chain may start from. A bare
// domain is short for its did:web ("yourcompany.com" is
// "did:web:yourcompany.com"). A credential that carries a chain is refused
// without trusted roots; a root that is neither a DID nor a domain name makes
// VerifyWith return an error.
func WithTrustedRoots(dids ...string) VerifyOption {
	return func(c *verifyConfig) {
		for _, d := range dids {
			c.addRoot(d)
		}
	}
}

// WithTrustedRootKeys names trusted roots together with their keys: each DID
// becomes a trusted starting point and its key resolves grants it issued.
func WithTrustedRootKeys(roots map[string]ed25519.PublicKey) VerifyOption {
	return func(c *verifyConfig) {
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

// WithKeyResolver resolves delegation grant issuer keys the other options do
// not supply (for example a did:web resolver).
func WithKeyResolver(resolver KeyResolver) VerifyOption {
	return func(c *verifyConfig) { c.keyResolver = resolver }
}

// WithMLDSA44KeyResolver resolves each delegation grant issuer's ML-DSA-44 key
// when the post-quantum profile is required.
func WithMLDSA44KeyResolver(resolver MLDSA44KeyResolver) VerifyOption {
	return func(c *verifyConfig) { c.mldsaResolver = resolver }
}

// WithRequirePostQuantum requires the post-quantum profile everywhere: the
// credential must carry a post-quantum proof (so WithMLDSA44PublicKey is
// needed too) and so must every delegation grant, with its issuer's ML-DSA-44
// key known.
func WithRequirePostQuantum() VerifyOption {
	return func(c *verifyConfig) { c.requirePQ = true }
}

// WithReplayStore sets the store that remembers accepted credentials, for
// example one shared by several servers. After every other check passes the
// verifier atomically checks and marks ReplayKey(issuer, proofValue), kept
// until validUntil plus the skew; a second presentation is refused with
// ErrCredentialAlreadyUsed. VerifyWith uses DefaultReplayStore when no store
// is given.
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
// When that document lists an ML-DSA-44 assertion key, the post-quantum proof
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

// WithExpectedResource refuses a credential whose intent.resource is not
// exactly resource (the request's effective resource).
func WithExpectedResource(resource string) VerifyOption {
	return func(c *verifyConfig) {
		c.expectedResource = resource
		c.hasExpected = true
	}
}

// VerifyWith verifies a credential: the proof (every member of a proof set,
// each made for assertionMethod by a verification method of the issuer), the
// vouchVersion, the validity window, the intent.resource binding, the
// delegation chain (which needs trusted roots), with WithStatusFetcher the
// credential status, and, with a replay store, that the credential was not
// presented before.
//
// A delegation chain is checked from its trusted root down before the
// issuer's own key is looked up, so the key resolver is asked about a DID only
// after a verified grant has named it, and a credential whose chain fails is
// refused as invalid whatever its own proof holds.
//
// The simplest call verifies a did:key credential whose chain starts at a
// trusted root:
//
//	ok, passport, err := signer.VerifyWith(cred, signer.WithTrustedRoots("did:web:yourcompany.com"))
//
// Replay protection is on by default: VerifyWith remembers every short-lived
// credential (valid 12 hours or less) it accepts until it expires
// (DefaultReplayStore, one per process), so a second presentation is refused
// with ErrCredentialAlreadyUsed. A credential valid for longer, such as a
// badge, is not tracked. Pass WithReplayStore for a store shared by several
// servers, or WithoutReplayStore to turn it off.
//
// err is non-nil for a caller-side problem (no key, no trusted roots for a
// chain, a missing ML-DSA-44 key, a bad clock skew or now, a replay store
// error) and for the replay refusal above; any other invalid or expired
// credential returns (false, nil, nil).
func VerifyWith(credential map[string]any, opts ...VerifyOption) (bool, *CredentialPassport, error) {
	cfg := verifyConfig{skew: 30}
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
// The proof is verified by shape, so a post-quantum credential carrying a
// proof set verifies here the same way a classical one does. Pass the
// credential's ML-DSA-44 public key as the trailing optional argument to check
// a post-quantum credential; without it, a credential carrying an ML-DSA-44
// proof returns ErrMissingMLDSA44Key rather than passing on the Ed25519 proof
// alone.
//
// A credential that carries a delegation chain needs trusted roots, which
// this entry point cannot take: it returns ErrChainRootsRequired. Use
// VerifyWith with WithTrustedRoots. This entry point keeps no replay store
// (it is for checking a credential at a given time); VerifyWith remembers
// accepted credentials by default.
//
// err is non-nil for a caller-side problem; an otherwise well-formed but
// invalid/expired credential returns (false, nil, nil).
func VerifyCredential(
	credential map[string]any,
	publicKey []byte,
	nowISO string,
	clockSkewSeconds int64,
	mldsa44PublicKey ...*mldsa44.PublicKey,
) (bool, *CredentialPassport, error) {
	if nowISO == "" {
		return false, nil, errors.New("parse now: empty timestamp")
	}
	cfg := verifyConfig{publicKey: publicKey, now: nowISO, skew: clockSkewSeconds}
	WithMLDSA44PublicKey(optionalMLDSA44(mldsa44PublicKey))(&cfg)
	return verifyCredentialCfg(credential, cfg)
}

// verifyCredential is the fleet path: chainKeys resolve grant issuers that are
// not did:key, and trustedRoots are the chain's starting points.
func verifyCredential(
	credential map[string]any,
	publicKey []byte,
	nowISO string,
	clockSkewSeconds int64,
	chainKeys map[string]ed25519.PublicKey,
	trustedRoots []string,
) (bool, *CredentialPassport, error) {
	cfg := verifyConfig{publicKey: publicKey, now: nowISO, skew: clockSkewSeconds, trustedRoots: trustedRoots}
	WithChainKeys(chainKeys)(&cfg)
	return verifyCredentialCfg(credential, cfg)
}

// credentialWindow returns the credential's validFrom and validUntil, read at
// full precision, and whether now is inside that window (with the skew). A
// window that is not two valid times, or ends before it starts, is not.
func credentialWindow(credential map[string]any, now time.Time, skew int64) (time.Time, time.Time, bool) {
	validFrom, vfErr := parseISO8601Any(credential["validFrom"])
	validUntil, vuErr := parseISO8601Any(credential["validUntil"])
	if vfErr != nil || vuErr != nil {
		return time.Time{}, time.Time{}, false
	}
	ok := timefmt.WindowState(now, &validFrom, &validUntil, skew) == timefmt.WindowOK
	return validFrom, validUntil, ok
}

func verifyCredentialCfg(credential map[string]any, cfg verifyConfig) (bool, *CredentialPassport, error) {
	if cfg.err != nil {
		return false, nil, cfg.err
	}
	if err := timefmt.CheckSkew(cfg.skew); err != nil {
		return false, nil, err
	}
	var now time.Time
	if cfg.now == "" {
		now = time.Now().UTC()
	} else {
		parsed, err := parseISO8601(cfg.now)
		if err != nil {
			return false, nil, fmt.Errorf("parse now: %w", err)
		}
		now = parsed
	}
	if credential == nil {
		return false, nil, nil
	}
	issuer := credentialIssuerDID(credential)
	if issuer == "" || !credentialShapeOK(credential) {
		return false, nil, nil
	}

	// For a did:key issuer every key must be the one the DID encodes, and a
	// did:key that does not decode refuses (D31). Both are read offline.
	publicKey := cfg.publicKey
	if IsDIDKey(issuer) {
		resolved, err := Ed25519FromDIDKey(issuer)
		if err != nil {
			return false, nil, nil //nolint:nilerr // an unusable did:key is an invalid credential
		}
		if publicKey != nil && !ed25519.PublicKey(publicKey).Equal(resolved) {
			// The proof names the did:key's own key; a different key cannot
			// stand in for it.
			return false, nil, nil
		}
	}

	subjectRaw, hasSubject := credential["credentialSubject"]
	subject, _ := subjectRaw.(map[string]any)
	if hasSubject && subject == nil {
		return false, nil, nil
	}
	// The credential's own binding fields: a present delegationChain is a list
	// and a present parentGrantDigest is a string (null, {}, "", 0 or false is
	// malformed, never absent, D29), and a credential never carries a digest
	// together with a non-empty delegationChain. A sub-grant with a string
	// digest and no chain passes; its digest is in the passport.
	if bindingFieldsProblem(subject) != "" {
		return false, nil, nil // malformed_delegation
	}
	// The delegation chain needs trusted starting points (D25), an oversized
	// chain is refused before any signature is checked (D20), and the link
	// fields alone must show a continuous, bound chain from a trusted root
	// before any key is looked up, the credential's own included (D30).
	var prefiltered []map[string]any
	chainPresent := chainIsPresent(subject)
	if chainPresent {
		// The size guard runs before the roots check (D35).
		if chainOverBudget(subject["delegationChain"]) {
			return false, nil, nil
		}
		if len(cfg.trustedRoots) == 0 {
			return false, nil, ErrChainRootsRequired
		}
		links, reason := chainPrefilter(credential, subject["delegationChain"], cfg.trustedRoots)
		if reason != "" {
			return false, nil, nil
		}
		prefiltered = links
	}

	// Validity window at full precision; an inverted window is refused.
	validFrom, validUntil, windowOK := credentialWindow(credential, now, cfg.skew)
	if !windowOK {
		return false, nil, nil
	}

	if subject == nil {
		return false, nil, nil
	}
	if !vouchVersionSupported(subject["vouchVersion"]) {
		return false, nil, nil
	}
	intent, _ := subject["intent"].(map[string]any)
	if intent == nil {
		return false, nil, nil
	}
	resource, isString := intent["resource"].(string)
	if !isString || resource == "" {
		return false, nil, nil
	}
	if cfg.hasExpected && resource != cfg.expectedResource {
		return false, nil, nil
	}

	// Delegation chain (Specification 9.3): grant signatures, linkage, expiry,
	// and non-expansion on every dimension. It is checked from its trusted
	// root down before the credential issuer's own key is looked up: each
	// grant issuer's key is asked for only after the grant naming that issuer
	// has verified, so the key resolver is never asked about a DID no trusted
	// party named.
	// With WithDIDLogFetcher a did:webvh issuer's DID document is one of the
	// key sources, for the chain's grants and for the credential itself.
	var documents *didDocumentSource
	if cfg.didLogFetch != nil {
		documents = newDIDDocumentSource(cfg.didLogFetch, cfg.webvhRecordInUse(), cfg.webvhCache)
	}
	var chain []DelegationLink
	var chainGrants []map[string]any
	chainCfg := chainConfig{
		now:           now,
		skew:          cfg.skew,
		rootKeys:      cfg.rootKeys,
		rootDIDs:      cfg.trustedRoots,
		keyResolver:   cfg.keyResolver,
		mldsaResolver: cfg.mldsaResolver,
		requirePQ:     cfg.requirePQ,
		documents:     documents,
	}
	if chainPresent {
		// The link-field pre-filter ran above, before any key was looked up.
		reason, grants := checkChainGrants(credential, prefiltered, chainCfg)
		if reason != "" {
			return false, nil, nil
		}
		chainGrants = grants
		chain = linksFromGrants(grants)
	}

	// The key that checks the proof (D1, D31): the supplied key, else the
	// caller's key sources (trusted root keys, chain keys, the key resolver),
	// else the did:key itself, else (with WithDIDLogFetcher) a did:webvh
	// issuer's DID document. For a chained credential this runs only after
	// the whole chain has verified.
	mlKey := cfg.mldsa44
	fromDocument, publishesMLDSA44 := false, false
	if publicKey == nil {
		k, final := resolveChainKeyAnswered(issuer, cfg.rootKeys, cfg.keyResolver)
		switch {
		case k != nil:
			publicKey = k
		case IsDIDKey(issuer):
			return false, nil, nil // a supplied key was not the did:key's own
		case !final && documents.resolves(issuer):
			// The proofs are checked before anything is fetched (the validity
			// window was checked above).
			if !proofsWellFormed(credential, issuer, now, cfg.skew) {
				return false, nil, nil
			}
			edVM, mlVM := proofMethods(credential)
			found := documents.keys(issuer, edVM, mlVM, mlKey == nil)
			if found.ed25519 == nil {
				return false, nil, nil // the document lists no such key for assertions
			}
			publicKey, fromDocument, publishesMLDSA44 = found.ed25519, true, found.publishesMLDSA44
			if mlKey == nil {
				mlKey = found.mldsa44
			}
		}
	}
	if publicKey == nil {
		return false, nil, ErrNoVerificationKey
	}

	// Every proof is bound to the issuer and made for assertionMethod (D6).
	if !proofsWellFormed(credential, issuer, now, cfg.skew) {
		return false, nil, nil
	}

	proofOK, err := VerifyProof(credential, publicKey, mlKey)
	if err != nil {
		if errors.Is(err, ErrMissingMLDSA44Key) && !fromDocument {
			return false, nil, err
		}
		return false, nil, nil //nolint:nilerr // malformed proof is "invalid", not a caller error
	}
	if !proofOK {
		return false, nil, nil
	}
	// A DID document that publishes an ML-DSA-44 assertion key requires the
	// post-quantum proof, so it cannot be stripped from the credential.
	if (cfg.requirePQ || cfg.mldsa44 != nil || publishesMLDSA44) && !carriesPostQuantumProof(credential["proof"]) {
		return false, nil, nil
	}

	// Status (D2): the credential's own entries, then each grant's.
	if cfg.statusFetch != nil {
		statusOpts := StatusCheckOptions{
			Fetch:            cfg.statusFetch,
			IssuerKey:        publicKey,
			IssuerMLDSA44Key: mlKey,
			ClockSkewSeconds: cfg.skew,
		}
		grantKeys := func(grant map[string]any) (ed25519.PublicKey, *mldsa44.PublicKey) {
			ed, ml, _ := grantIssuerKeys(grant, issuerOf(grant), chainCfg)
			return ed, ml
		}
		if !statusAcceptedWith(credential, chainGrants, statusOpts, grantKeys, now) {
			return false, nil, nil
		}
	}

	var repScore *int
	if raw, ok := subject["reputationScore"]; ok {
		if f, ok := raw.(float64); ok {
			v := int(f)
			repScore = &v
		}
	}

	// Replay (D3): only after every other check passed.
	if cfg.replay != nil {
		maxWindow := cfg.maxReplayWindow
		if maxWindow == 0 {
			maxWindow = DefaultMaxReplayWindow
		}
		// A credential valid for longer than the replay window is meant to
		// be shown many times: it is not tracked (D36).
		if validUntil.Sub(validFrom) <= maxWindow {
			key, ok := replayKey(credential, issuer)
			if !ok {
				return false, nil, nil
			}
			// The store checks and marks at the verification time, so a
			// verification at a fixed time (WithNow) is judged at that time.
			fresh, err := checkAndMarkAt(cfg.replay, key, validUntil.Add(time.Duration(cfg.skew)*time.Second), now)
			if err != nil {
				return false, nil, fmt.Errorf("%w: %v", ErrReplayStore, err)
			}
			if !fresh {
				return false, nil, ErrCredentialAlreadyUsed
			}
		}
	}

	passport := &CredentialPassport{
		Sub:             asString(subject["id"]),
		Issuer:          issuer,
		ValidFrom:       asString(credential["validFrom"]),
		ValidUntil:      asString(credential["validUntil"]),
		CredentialID:    asString(credential["id"]),
		Intent:          intent,
		ReputationScore: repScore,
		DelegationChain: chain,
		RawCredential:   credential,
		// The shape check refused a digest that is not a string.
		ParentGrantDigest: asString(subject[ParentGrantDigestField]),
	}
	return true, passport, nil
}

// statusAccepted runs the strict status check on a verified credential and on
// each of its delegation grants that carries a status entry, each against a
// list signed by that credential's own issuer: opts holds the credential
// issuer's keys, and a grant issuer's keys come from rootKeys, keyResolver
// (or its did:key) and mldsaResolver. It is false when any entry is revoked or
// suspended, or its status cannot be established (with no fetcher, a status
// entry never can).
func statusAccepted(
	credential map[string]any,
	grants []map[string]any,
	opts StatusCheckOptions,
	rootKeys map[string]ed25519.PublicKey,
	keyResolver KeyResolver,
	mldsaResolver MLDSA44KeyResolver,
	now time.Time,
) bool {
	grantKeys := func(grant map[string]any) (ed25519.PublicKey, *mldsa44.PublicKey) {
		issuer := issuerOf(grant)
		return resolveChainKey(issuer, rootKeys, keyResolver), resolveChainMLDSA44Key(issuer, mldsaResolver)
	}
	return statusAcceptedWith(credential, grants, opts, grantKeys, now)
}

// statusAcceptedWith is statusAccepted with grantKeys giving each grant
// issuer's keys, from the same sources as the grant's own proof (VerifyWith
// adds a did:webvh issuer's DID document to them).
func statusAcceptedWith(
	credential map[string]any,
	grants []map[string]any,
	opts StatusCheckOptions,
	grantKeys func(grant map[string]any) (ed25519.PublicKey, *mldsa44.PublicKey),
	now time.Time,
) bool {
	if !checkCredentialStatusAt(credential, opts, now).OK {
		return false
	}
	for _, grant := range grants {
		if _, carries := grant["credentialStatus"]; !carries {
			continue
		}
		grantOpts := opts
		grantOpts.IssuerKey, grantOpts.IssuerMLDSA44Key = grantKeys(grant)
		if grantOpts.IssuerKey == nil || !checkCredentialStatusAt(grant, grantOpts, now).OK {
			return false
		}
	}
	return true
}

// linksFromGrants builds the passport's chain from the signed grants, never
// from the unsigned link fields beside them.
func linksFromGrants(grants []map[string]any) []DelegationLink {
	if len(grants) == 0 {
		return nil
	}
	out := make([]DelegationLink, 0, len(grants))
	for _, g := range grants {
		gs, _ := g["credentialSubject"].(map[string]any)
		gi, _ := gs["intent"].(map[string]any)
		out = append(out, DelegationLink{
			Issuer:           issuerOf(g),
			Subject:          asString(gi["delegatee"]),
			Intent:           gi,
			ValidFrom:        asString(g["validFrom"]),
			ValidUntil:       asString(g["validUntil"]),
			ParentProofValue: proofBinding(g),
		})
	}
	return out
}

// chainIsPresent reports whether the subject carries a non-empty
// delegationChain, or one of a shape the chain check refuses.
func chainIsPresent(subject map[string]any) bool {
	if subject == nil {
		return false
	}
	raw, ok := subject["delegationChain"]
	if !ok || raw == nil {
		return false
	}
	switch v := raw.(type) {
	case []any:
		return len(v) > 0
	case []map[string]any:
		return len(v) > 0
	}
	return true
}

// chainOverBudget reports whether the chain's JCS encoding is larger
// than MaxEncodedChainBytes, or it cannot be measured (not plain JSON, or
// nested deeper than 128 levels). The size is measured the way every
// implementation measures it (attenuation.EncodedSize).
func chainOverBudget(chain any) bool {
	over, err := attenuation.ChainBudgetExceeded(chain, -1)
	return err != nil || over != ""
}

// carriesPostQuantumProof reports whether the proof is a proof set or the
// earlier composite proof, the two shapes that carry an ML-DSA-44 signature.
func carriesPostQuantumProof(raw any) bool {
	switch p := raw.(type) {
	case []any, []map[string]any:
		return true
	case map[string]any:
		cs, _ := p["cryptosuite"].(string)
		return cs == CryptosuiteHybridEddsaMldsa44
	}
	return false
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

// credentialShapeOK checks the VC envelope: @context starts with the VC 2.0
// context and type includes VerifiableCredential and VouchCredential.
func credentialShapeOK(credential map[string]any) bool {
	ctx, ok := credential["@context"].([]any)
	if !ok || len(ctx) == 0 || ctx[0] != VCContextV2 {
		return false
	}
	types, ok := credential["type"].([]any)
	return ok && containsString(types, VCType) && containsString(types, VouchCredentialType)
}

var supportedCryptosuites = map[string]bool{
	CryptosuiteEddsaJcs2022:       true,
	CryptosuiteHybridEddsaMldsa44: true,
	CryptosuiteMLDSA44Jcs2024:     true,
	CryptosuiteMLDSA44JcsLegacy:   true,
}

func isMLDSA44Suite(cs string) bool {
	return cs == CryptosuiteMLDSA44Jcs2024 || cs == CryptosuiteMLDSA44JcsLegacy
}

// proofWellFormed checks one proof (D6): a DataIntegrityProof with a supported
// cryptosuite, proofPurpose assertionMethod, a verificationMethod whose DID
// (before '#') is the issuer, a proofValue, a created that is a protocol
// time (not compared with now), and an expires that has not passed.
func proofWellFormed(p map[string]any, issuer string, now time.Time, skew int64) bool {
	if t, _ := p["type"].(string); t != ProofTypeDataIntegrity {
		return false
	}
	if cs, _ := p["cryptosuite"].(string); !supportedCryptosuites[cs] {
		return false
	}
	if purpose, _ := p["proofPurpose"].(string); purpose != "assertionMethod" {
		return false
	}
	vm, _ := p["verificationMethod"].(string)
	if vm == "" || strings.SplitN(vm, "#", 2)[0] != issuer {
		return false
	}
	if pv, _ := p["proofValue"].(string); pv == "" {
		return false
	}
	// created must be a protocol time; it is not compared with now.
	if raw, present := p["created"]; present {
		if _, err := parseISO8601Any(raw); err != nil {
			return false
		}
	}
	if raw, present := p["expires"]; present {
		expires, err := parseISO8601Any(raw)
		if err != nil || timefmt.WindowState(now, nil, &expires, skew) != timefmt.WindowOK {
			return false
		}
	}
	return true
}

// proofsWellFormed checks every proof the credential carries: a single
// eddsa-jcs-2022 or earlier composite proof, or a proof set of exactly one
// eddsa-jcs-2022 and one ML-DSA-44 proof, each well formed and bound to the
// issuer.
func proofsWellFormed(credential map[string]any, issuer string, now time.Time, skew int64) bool {
	switch raw := credential["proof"].(type) {
	case map[string]any:
		if !proofWellFormed(raw, issuer, now, skew) {
			return false
		}
		cs, _ := raw["cryptosuite"].(string)
		return cs == CryptosuiteEddsaJcs2022 || cs == CryptosuiteHybridEddsaMldsa44
	case []any, []map[string]any:
		proofs, ok := proofSet(raw)
		if !ok || len(proofs) != 2 {
			return false
		}
		ed, ml := 0, 0
		for _, p := range proofs {
			if !proofWellFormed(p, issuer, now, skew) {
				return false
			}
			cs, _ := p["cryptosuite"].(string)
			switch {
			case cs == CryptosuiteEddsaJcs2022:
				ed++
			case isMLDSA44Suite(cs):
				ml++
			}
		}
		return ed == 1 && ml == 1
	}
	return false
}

func vouchVersionSupported(raw any) bool {
	v, ok := raw.(string)
	if !ok {
		return false
	}
	for _, s := range SupportedVouchVersions {
		if v == s {
			return true
		}
	}
	return false
}

// optionalMLDSA44 unwraps the trailing optional ML-DSA-44 key argument.
func optionalMLDSA44(keys []*mldsa44.PublicKey) *mldsa44.PublicKey {
	if len(keys) == 0 {
		return nil
	}
	return keys[0]
}

// Verify verifies a credential, resolving the issuer's key automatically when
// publicKey is nil: a did:key issuer resolves offline from the DID itself. A
// did:web issuer without an explicit publicKey cannot be resolved here (no
// network resolution in this package); it is refused with
// ErrNoVerificationKey, so pass the key explicitly for did:web.
//
// A did:key encodes one key, so a post-quantum credential's ML-DSA-44 key can
// never be resolved from the issuer. Pass it as the trailing optional argument.
// A credential that carries a delegation chain needs trusted roots: use
// VerifyWith with WithTrustedRoots. Verify keeps no replay store; VerifyWith
// remembers accepted credentials by default, and is the entry point to use.
func Verify(
	credential map[string]any,
	publicKey []byte,
	clockSkewSeconds int64,
	mldsa44PublicKey ...*mldsa44.PublicKey,
) (bool, *CredentialPassport, error) {
	cfg := verifyConfig{publicKey: publicKey, skew: clockSkewSeconds}
	WithMLDSA44PublicKey(optionalMLDSA44(mldsa44PublicKey))(&cfg)
	return verifyCredentialCfg(credential, cfg)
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
