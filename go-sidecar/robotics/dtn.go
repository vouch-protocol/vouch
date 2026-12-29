// Disconnected-edge / DTN trust primitives (PAD-106 to PAD-124), Go.
//
// Mirrors vouch/robotics (Python), core/vouch-core/src/robotics_dtn.rs (Rust), and
// packages/sdk-ts/src/robotics/dtn.ts (TypeScript) with byte-identical credential
// shapes, so a disconnected-edge credential signed in any language verifies in every
// other. Covers all 19 PADs: bounded-staleness revocation, presenter freshness +
// graded decay, channel-geometry presence, ephemeris-scoped authority, two-body
// kinematic plausibility, distributed proof-of-location, beam presence, dead-man
// revocation, a dynamic sparse-Merkle revocation accumulator, swarm quarantine,
// quorum-of-orbits trust distribution, offline key continuity, time-quality,
// connectivity-scaled autonomy, integrity-risk, perception consensus, mesh standing,
// and DTN bundle custody.
//
// Open layer only: signed formats and deterministic verifier predicates. Hardware
// acquisition (ranging, TPM, orbital state) is the caller's concern.
package robotics

import (
	"crypto/ed25519"
	"errors"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// Credential types.
const (
	FreshnessTokenType        = "FreshnessToken"
	PresenceAttestationType   = "ChannelGeometryPresenceAttestation"
	GeoscopedGrantType        = "EphemerisScopedGrantCredential"
	RangeObservationType      = "RangeObservationCredential"
	ProofOfLocationType       = "ProofOfLocationCredential"
	BeamPresenceType          = "BeamPresenceAttestation"
	ConditionalRevocationType = "ConditionalRevocationCredential"
	RevocationAccumulatorType = "RevocationAccumulatorRoot"
	DistressType              = "DistressAttestation"
	TrustStateUpdateType      = "TrustStateUpdate"
	KeyContinuityPredelType   = "KeyContinuityPredelegation"
	ContinuityApprovalType    = "ContinuityApproval"
	TimeQualityType           = "TimeQualityAttestation"
	AutonomyScheduleType      = "AutonomyDecaySchedule"
	IntegrityRiskType         = "IntegrityRiskAttestation"
	PerceptionClaimType       = "SharedPerceptionClaim"
	InteractionAttestType     = "InteractionAttestation"
	BundleCredentialType      = "BundleTrustCredential"
	CustodyTransferType       = "BundleCustodyTransfer"
)

// Consequence tiers.
const (
	ConsequenceRoutine   = "routine"
	ConsequenceSensitive = "sensitive"
	ConsequenceCritical  = "critical"
)

// Physical constants.
const (
	SpeedOfLightMps = 299792458.0
	MuEarth         = 3.986004418e14
)

// Integrity levels.
const (
	IntegrityFull     = "full"
	IntegrityNarrowed = "narrowed"
	IntegritySuspect  = "suspect"
)

// tierDefaults are the core's default budgets for a consequence tier.
func tierDefaults(tier string) map[string]any {
	d, _ := rcallObject("tier_defaults", withParams(map[string]any{"tier": tier}))
	return d
}

func tierOrCritical(t string) string {
	switch t {
	case ConsequenceRoutine, ConsequenceSensitive, ConsequenceCritical:
		return t
	default:
		return ConsequenceCritical
	}
}

func asFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	default:
		return 0, false
	}
}

func vec3Slice(v [3]float64) []any { return []any{v[0], v[1], v[2]} }

// ---- PAD-106: bounded-staleness revocation --------------------------------

// DefaultStalenessBudgetSeconds returns the default max snapshot age per tier.
func DefaultStalenessBudgetSeconds(tier string) int64 {
	v := tierDefaults(tier)["stalenessBudgetSeconds"]
	n, _ := v.(int)
	return int64(n)
}

// FreshnessVerdict is the outcome of EvaluateFreshness.
type FreshnessVerdict struct {
	Allow           bool
	Tier            string
	Reason          string
	StalenessSecond int64
	HasStaleness    bool
	BudgetSeconds   int64
}

// EvaluateFreshness decides whether a locally-held revocation snapshot is fresh
// enough for the given consequence tier, at now. Fails closed on ambiguity.
// A nil snapshot means the verifier holds no revocation view. budgetOverride is
// used when non-nil.
func EvaluateFreshness(tier string, snapshot map[string]any, now time.Time, budgetOverride *int64) FreshnessVerdict {
	p := map[string]any{"tier": tier, "snapshot": jsonOrEmpty(snapshot), "now": nowArg(now)}
	if budgetOverride != nil {
		p["budgetSeconds"] = *budgetOverride
	}
	res, err := rcallObject("evaluate_freshness", map[string]any{"params": p, "now": nowArg(now)})
	if err != nil {
		t := tierOrCritical(tier)
		return FreshnessVerdict{Tier: t, Reason: err.Error(), BudgetSeconds: DefaultStalenessBudgetSeconds(t)}
	}
	return freshnessVerdict(res)
}

// ---- PAD-107 / 119: freshness token + graded decay ------------------------

// DefaultMaxEpochGap returns the default acceptable epoch gap per tier.
func DefaultMaxEpochGap(tier string) int64 {
	v := tierDefaults(tier)["maxEpochGap"]
	n, _ := v.(int)
	return int64(n)
}

// BuildFreshnessToken issues subjectDID a token proving recent contact at epoch.
func BuildFreshnessToken(s *signer.Signer, subjectDID string, epoch int64, nonce string, how ...Signing) (map[string]any, error) {
	return build(s, "build_freshness_token", withParams(map[string]any{
		"relayDid": s.DID(), "subjectDid": subjectDID, "epoch": epoch, "nonce": nonce,
	}), signing(how))
}

// Replay is the replay protection a verifier applies to a signed edge
// artifact (freshness token, presence, beam, time quality, integrity risk,
// bundle): the epoch rule, the nonce rule, and where accepted nonces are
// remembered. One of ExpectedNonce or SeenNonces is required.
type Replay struct {
	// VerifierEpoch is the verifier's current epoch (non-negative).
	VerifierEpoch int64
	// Tier picks the default epoch gap ("" or unknown = critical).
	Tier string
	// MaxEpochGap, when non-nil, replaces the tier default.
	MaxEpochGap *int64
	// SeenEpoch, when non-nil, is the newest epoch already accepted from this
	// source (no rollback).
	SeenEpoch *int64
	// ExpectedNonce is the nonce the verifier issued for this exchange.
	ExpectedNonce string
	// SeenNonces holds nonces already accepted; the nonce is added on success.
	SeenNonces map[string]bool
}

// ExpectingNonce is a Replay with an expected nonce at verifierEpoch,
// critical tier.
func ExpectingNonce(verifierEpoch int64, nonce string) *Replay {
	return &Replay{VerifierEpoch: verifierEpoch, Tier: ConsequenceCritical, ExpectedNonce: nonce}
}

// RememberingNonces is a Replay with a seen-nonce set at verifierEpoch,
// critical tier.
func RememberingNonces(verifierEpoch int64, seen map[string]bool) *Replay {
	return &Replay{VerifierEpoch: verifierEpoch, Tier: ConsequenceCritical, SeenNonces: seen}
}

// params adds the replay rules to a facade request (the core is stateless).
func (r *Replay) params(p map[string]any) map[string]any {
	p["verifierEpoch"] = r.VerifierEpoch
	if r.Tier != "" {
		p["tier"] = r.Tier
	}
	if r.MaxEpochGap != nil {
		p["maxEpochGap"] = *r.MaxEpochGap
	}
	if r.SeenEpoch != nil {
		p["seenEpoch"] = *r.SeenEpoch
	}
	if r.ExpectedNonce != "" {
		p["expectedNonce"] = r.ExpectedNonce
	}
	if r.SeenNonces != nil {
		p["seenNonces"] = setList(r.SeenNonces)
	}
	return p
}

// remember records an accepted artifact's nonce (the host keeps the state).
func (r *Replay) remember(subject map[string]any) {
	if r.SeenNonces == nil {
		return
	}
	if n, ok := subject["nonce"].(string); ok {
		r.SeenNonces[n] = true
	}
}

// replayed runs a replay-checked verifier facade under keys' post-quantum
// rule and remembers the nonce of an accepted artifact.
func replayed(name string, replay *Replay, now time.Time, params map[string]any, keys Keys) (map[string]any, error) {
	out, err := rcallObject(name, withRule(map[string]any{"now": nowArg(now), "params": replay.params(params)}, keys))
	if err != nil {
		return nil, errors.New("robotics: " + err.Error())
	}
	if out != nil {
		replay.remember(out)
	}
	return out, nil
}

// EpochGapBudget is the allowed epoch gap: an explicit non-negative gap, else
// the tier default.
func EpochGapBudget(tier string, maxEpochGap *int64) (int64, error) {
	p := map[string]any{"tier": optStr(tier)}
	if maxEpochGap != nil {
		p["maxEpochGap"] = *maxEpochGap
	}
	v, err := rcallValue("epoch_gap_budget", map[string]any{"params": p})
	if err != nil {
		return 0, errors.New("robotics: " + err.Error())
	}
	n, _ := v.(int)
	return int64(n), nil
}

// EpochAcceptable is the shared epoch rule: the artifact's epoch is a
// non-negative integer (never a boolean), not ahead of verifierEpoch, at most
// the gap behind it, and not older than seenEpoch. Errors on a negative
// verifierEpoch.
func EpochAcceptable(epoch any, verifierEpoch int64, tier string, maxEpochGap, seenEpoch *int64) (bool, error) {
	p := map[string]any{"epoch": epoch, "verifierEpoch": verifierEpoch, "tier": optStr(tier)}
	if maxEpochGap != nil {
		p["maxEpochGap"] = *maxEpochGap
	}
	if seenEpoch != nil {
		p["seenEpoch"] = *seenEpoch
	}
	ok, err := rcallBool("epoch_acceptable", map[string]any{"params": p})
	if err != nil {
		return false, errors.New("robotics: " + err.Error())
	}
	return ok, nil
}

// NonceAcceptable is the shared nonce rule: a non-empty string nonce that
// equals expectedNonce (when not "") and is not in seenNonces (when non-nil).
// At least one of the two is required (an error otherwise).
func NonceAcceptable(nonce any, expectedNonce string, seenNonces map[string]bool) (bool, error) {
	ok, err := rcallBool("nonce_acceptable", map[string]any{"params": map[string]any{
		"nonce": nonce, "expectedNonce": optStr(expectedNonce), "seenNonces": setList(seenNonces),
	}})
	if err != nil {
		return false, errors.New("robotics: " + err.Error())
	}
	return ok, nil
}

// VerifyFreshnessToken verifies a FreshnessToken: the relay's proof bound to
// the relay as issuer, the token is for expectedSubject (a token is not a
// bearer pass), and the Replay nonce and epoch rules. On success the nonce is
// remembered. Returns the subject, or nil.
func VerifyFreshnessToken(token map[string]any, relayKeys Keys, expectedSubject string, replay *Replay, now time.Time) (map[string]any, error) {
	if expectedSubject == "" {
		return nil, errors.New("robotics: expected_subject is required")
	}
	if replay == nil {
		return nil, errors.New("robotics: replay rules are required")
	}
	return replayed("verify_freshness_token", replay, now, map[string]any{
		"credential": jsonOrEmpty(token), "publicKeys": keyMap(relayKeys, token), "expectedSubject": expectedSubject,
	}, relayKeys)
}

// DecayWeight returns a continuously-decaying trust weight in [0,1].
func DecayWeight(elapsedEpochs int64, halfLifeEpochs float64, form string) (float64, error) {
	v, err := rcallValue("decay_weight", map[string]any{"params": map[string]any{
		"elapsedEpochs": elapsedEpochs, "halfLifeEpochs": halfLifeEpochs, "form": form,
	}})
	if err != nil {
		return 0, errors.New("robotics: " + err.Error())
	}
	f, _ := asFloat(v)
	return f, nil
}

// DefaultWeightThreshold returns the default minimum trust weight per tier.
func DefaultWeightThreshold(tier string) float64 {
	v := tierDefaults(tier)["weightThreshold"]
	f, _ := asFloat(v)
	return f
}

// DecayPermits admits an action only if the decayed weight meets the tier threshold.
func DecayPermits(elapsedEpochs int64, halfLifeEpochs float64, tier, form string, thresholdOverride *float64) (bool, error) {
	p := map[string]any{"elapsedEpochs": elapsedEpochs, "halfLifeEpochs": halfLifeEpochs, "tier": optStr(tier), "form": form}
	if thresholdOverride != nil {
		p["thresholdOverride"] = *thresholdOverride
	}
	ok, err := rcallBool("decay_permits", map[string]any{"params": p})
	if err != nil {
		return false, errors.New("robotics: " + err.Error())
	}
	return ok, nil
}

// ---- PAD-108: channel-geometry presence -----------------------------------

// ExpectedRangeM returns the Euclidean distance between two positions.
func ExpectedRangeM(a, b [3]float64) float64 {
	return math.Sqrt((a[0]-b[0])*(a[0]-b[0]) + (a[1]-b[1])*(a[1]-b[1]) + (a[2]-b[2])*(a[2]-b[2]))
}

// RadialVelocityMps returns the peer's velocity along the line of sight.
func RadialVelocityMps(verifier, peer, peerVel [3]float64) float64 {
	los := [3]float64{peer[0] - verifier[0], peer[1] - verifier[1], peer[2] - verifier[2]}
	dist := math.Sqrt(los[0]*los[0] + los[1]*los[1] + los[2]*los[2])
	if dist == 0 {
		return 0
	}
	return (los[0]*peerVel[0] + los[1]*peerVel[1] + los[2]*peerVel[2]) / dist
}

// ExpectedDopplerHz returns the predicted Doppler shift (Hz); negative when receding.
func ExpectedDopplerHz(verifier, peer, peerVel [3]float64, carrierHz, propagationMps float64) float64 {
	return -(RadialVelocityMps(verifier, peer, peerVel) / propagationMps) * carrierHz
}

// Verifier-side caps on signed geometry.
const (
	// DefaultMaxToleranceM is the widest presence tolerance accepted by default.
	DefaultMaxToleranceM = 10.0
	// DefaultMaxBeamwidthRad is the widest beam accepted by default (10 deg).
	DefaultMaxBeamwidthRad = 10.0 * math.Pi / 180.0
)

// CheckPresence reports whether a measured range agrees with the claimed
// position within tolerance (non-finite never agrees).
func CheckPresence(verifierPosition, claimedPeerPosition [3]float64, measuredRangeM, toleranceM float64) bool {
	if !finite3(verifierPosition) || !finite3(claimedPeerPosition) || !finiteNum(measuredRangeM) || !finiteNum(toleranceM) {
		return false
	}
	res, err := rcallObject("check_presence", map[string]any{"params": map[string]any{
		"verifierPosition": vec3Slice(verifierPosition), "claimedPeerPosition": vec3Slice(claimedPeerPosition),
		"measuredRangeM": measuredRangeM, "toleranceM": toleranceM,
	}})
	return err == nil && res["ok"] == true
}

// optVec is a vector, or nil (absent).
func optVec(v *[3]float64) any {
	if v == nil {
		return nil
	}
	return vec3Slice(*v)
}

func finiteNum(x float64) bool { return !math.IsNaN(x) && !math.IsInf(x, 0) }

func finite3(v [3]float64) bool {
	for _, x := range v {
		if !finiteNum(x) {
			return false
		}
	}
	return true
}

// BuildPresenceOptions configures BuildPresenceAttestation.
type BuildPresenceOptions struct {
	PeerDID         string
	Nonce           string
	ClaimedPosition [3]float64
	MeasuredRangeM  float64
	ToleranceM      float64
	ClaimedVelocity *[3]float64
	// PostQuantum says whether the credential carries the ML-DSA proof beside
	// the Ed25519 one. nil, the default, means yes, so the signer needs its
	// ML-DSA key. signer.Bool(false) signs with the Ed25519 key alone.
	PostQuantum *bool
}

// BuildPresenceAttestation builds a signed channel-geometry presence attestation.
func BuildPresenceAttestation(s *signer.Signer, opts BuildPresenceOptions) (map[string]any, error) {
	return build(s, "build_presence_attestation", withParams(map[string]any{
		"issuerDid": s.DID(), "peerDid": opts.PeerDID, "nonce": opts.Nonce, "claimedPosition": vec3Slice(opts.ClaimedPosition),
		"measuredRangeM": opts.MeasuredRangeM, "toleranceM": opts.ToleranceM, "claimedVelocity": optVec(opts.ClaimedVelocity),
	}), opts.PostQuantum)
}

// VerifyPresenceAttestation verifies a presence attestation: the proof bound
// to its issuer, the Replay nonce rule, and that the measured range agrees with
// the claimed position relative to verifierPosition, within the smaller of the
// signed tolerance and maxToleranceM (0 = DefaultMaxToleranceM). All geometry
// must be finite. On success the nonce is remembered.
func VerifyPresenceAttestation(att map[string]any, keys Keys, verifierPosition [3]float64, maxToleranceM float64, replay *Replay, now time.Time) (map[string]any, error) {
	if !finiteNum(maxToleranceM) {
		return nil, errors.New("robotics: max_tolerance_m must be a finite number")
	}
	if replay == nil {
		return nil, errors.New("robotics: replay rules are required")
	}
	if !finite3(verifierPosition) {
		return nil, nil
	}
	params := map[string]any{"credential": jsonOrEmpty(att), "publicKeys": keyMap(keys, att), "verifierPosition": vec3Slice(verifierPosition)}
	if maxToleranceM != 0 {
		params["maxToleranceM"] = maxToleranceM
	}
	return replayed("verify_presence_attestation", replay, now, params, keys)
}

// ---- PAD-109: ephemeris-scoped authority ----------------------------------

// RegionContains reports whether position lies inside the region predicate.
func RegionContains(region map[string]any, position [3]float64) (bool, error) {
	if !finite3(position) {
		return false, nil
	}
	ok, err := rcallBool("region_contains", map[string]any{"params": map[string]any{
		"region": jsonOrEmpty(region), "position": vec3Slice(position),
	}})
	if err != nil {
		return false, errors.New("robotics: " + err.Error())
	}
	return ok, nil
}

// RegionAttenuates reports whether child is fully contained in parent.
func RegionAttenuates(parent, child map[string]any) (bool, error) {
	ok, err := rcallBool("region_attenuates", map[string]any{"params": map[string]any{
		"parent": jsonOrEmpty(parent), "child": jsonOrEmpty(child),
	}})
	if err != nil {
		return false, errors.New("robotics: " + err.Error())
	}
	return ok, nil
}

// BuildGeoscopedGrantOptions configures BuildGeoscopedGrant. ValidSeconds is
// required: authority tied to a place also ends in time. A zero ValidFrom uses
// now.
type BuildGeoscopedGrantOptions struct {
	HolderDID     string
	GrantID       string
	Region        map[string]any
	ValidSeconds  int
	PhysicalScope map[string]any
	ParentGrantID string
	ValidFrom     time.Time
	// PostQuantum says whether the credential carries the ML-DSA proof beside
	// the Ed25519 one. nil, the default, means yes, so the signer needs its
	// ML-DSA key. signer.Bool(false) signs with the Ed25519 key alone.
	PostQuantum *bool
}

// BuildGeoscopedGrant builds a signed EphemerisScopedGrantCredential valid for
// ValidSeconds from ValidFrom. A non-positive ValidSeconds is refused.
func BuildGeoscopedGrant(s *signer.Signer, opts BuildGeoscopedGrantOptions) (map[string]any, error) {
	if opts.ValidSeconds <= 0 {
		return nil, errors.New("robotics: valid_seconds must be a positive whole number of seconds")
	}
	return build(s, "build_geoscoped_grant", withParams(map[string]any{
		"issuerDid": s.DID(), "holderDid": opts.HolderDID, "grantId": opts.GrantID, "region": jsonOrEmpty(opts.Region),
		"physicalScope": jsonOrEmpty(opts.PhysicalScope), "parentGrantId": optStr(opts.ParentGrantID),
		"validSeconds": opts.ValidSeconds, "created": optTime(opts.ValidFrom),
	}), opts.PostQuantum)
}

// VerifyGeoscopedGrant verifies the proof, the validity window (a grant with no
// validUntil is refused), a credentialSubject with no member besides id,
// grantId, region, physicalScope and parentGrantId, and (when parentRegion !=
// nil) a region inside parentRegion.
func VerifyGeoscopedGrant(cred map[string]any, keys Keys, parentRegion map[string]any, now time.Time) map[string]any {
	out, err := rcallObject("verify_geoscoped_grant", withRule(map[string]any{"now": nowArg(now), "params": map[string]any{
		"credential": jsonOrEmpty(cred), "publicKeys": keyMap(keys, cred), "parentRegion": jsonOrEmpty(parentRegion),
	}}, keys))
	if err != nil || out == nil {
		return nil
	}
	if own, ok := cred["credentialSubject"].(map[string]any); ok {
		return own
	}
	return out
}

// VerifyGeoscopedSubGrant verifies a geoscoped sub-grant against its parent
// grant credential (the signed parent grant).
//
// Two key sources, for two different jobs. rootKeys holds the parties you
// trust to issue a root grant: the parent must verify under it and must be a
// root grant itself (no parentGrantId of its own). Only the parent's issuer is
// looked up in it. holderKeys (may be empty) holds the key of the party the
// parent grants to (its credentialSubject id); a did:key holder needs no
// entry. A holder key is never used to check a root grant.
//
// The sub-grant must be signed by the parent's issuer or by the parent's
// holder. It must name the parent's grantId as its parentGrantId (with a
// grantId of its own), end no later than the parent, sit inside the parent's
// region, and, when the parent carries a physicalScope, carry one of its own
// that is no broader. Anything else gives nil.
func VerifyGeoscopedSubGrant(cred, parent map[string]any, rootKeys, holderKeys Keys, now time.Time) map[string]any {
	if cred == nil || parent == nil {
		return nil
	}
	params := map[string]any{
		"credential": cred, "parent": parent, "rootKeys": keyMap(rootKeys, parent),
	}
	if !NoKeySource(holderKeys) {
		params["holderKeys"] = keyMap(holderKeys, cred)
	}
	out, err := rcallObject("verify_geoscoped_sub_grant", withRule(map[string]any{"now": nowArg(now), "params": params}, rootKeys, holderKeys))
	if err != nil || out == nil {
		return nil
	}
	if own, ok := cred["credentialSubject"].(map[string]any); ok {
		return own
	}
	return out
}

// GeoscopePermits reports whether a verified grant permits action at position.
func GeoscopePermits(subject map[string]any, position [3]float64) bool {
	if subject == nil || !finite3(position) {
		return false
	}
	ok, err := rcallBool("geoscope_permits", map[string]any{"params": map[string]any{
		"subject": subject, "position": vec3Slice(position),
	}})
	return err == nil && ok
}

// ---- PAD-114: two-body propagation + kinematic plausibility ---------------

func stumpffC(z float64) float64 {
	if z > 1e-12 {
		return (1 - math.Cos(math.Sqrt(z))) / z
	}
	if z < -1e-12 {
		return (math.Cosh(math.Sqrt(-z)) - 1) / -z
	}
	return 0.5
}

func stumpffS(z float64) float64 {
	if z > 1e-12 {
		s := math.Sqrt(z)
		return (s - math.Sin(s)) / (s * s * s)
	}
	if z < -1e-12 {
		s := math.Sqrt(-z)
		return (math.Sinh(s) - s) / (s * s * s)
	}
	return 1.0 / 6.0
}

func dot3(a, b [3]float64) float64 { return a[0]*b[0] + a[1]*b[1] + a[2]*b[2] }
func norm3(a [3]float64) float64   { return math.Sqrt(dot3(a, a)) }

// PropagateTwoBody propagates a state vector forward by dt seconds under two-body gravity.
func PropagateTwoBody(r0, v0 [3]float64, dt, mu float64) ([3]float64, [3]float64, error) {
	if mu <= 0 {
		return r0, v0, errors.New("robotics: mu must be positive")
	}
	if dt == 0 {
		return r0, v0, nil
	}
	r0mag := norm3(r0)
	if r0mag == 0 {
		return r0, v0, errors.New("robotics: degenerate state |r0|=0")
	}
	v0mag := norm3(v0)
	sqrtMu := math.Sqrt(mu)
	vr0 := dot3(r0, v0) / r0mag
	alpha := 2/r0mag - v0mag*v0mag/mu
	chi := sqrtMu * math.Abs(alpha) * dt
	converged := false
	for i := 0; i < 100; i++ {
		z := alpha * chi * chi
		c := stumpffC(z)
		sfn := stumpffS(z)
		f := (r0mag*vr0/sqrtMu)*chi*chi*c + (1-alpha*r0mag)*chi*chi*chi*sfn + r0mag*chi - sqrtMu*dt
		df := (r0mag*vr0/sqrtMu)*chi*(1-alpha*chi*chi*sfn) + (1-alpha*r0mag)*chi*chi*c + r0mag
		if df == 0 {
			return r0, v0, errors.New("robotics: two-body propagation stalled")
		}
		dchi := f / df
		chi -= dchi
		if math.Abs(dchi) < 1e-8 {
			converged = true
			break
		}
	}
	if !converged {
		return r0, v0, errors.New("robotics: two-body propagation did not converge")
	}
	z := alpha * chi * chi
	c := stumpffC(z)
	sfn := stumpffS(z)
	fl := 1 - (chi*chi/r0mag)*c
	gl := dt - (chi*chi*chi/sqrtMu)*sfn
	r := [3]float64{fl*r0[0] + gl*v0[0], fl*r0[1] + gl*v0[1], fl*r0[2] + gl*v0[2]}
	rmag := norm3(r)
	if rmag == 0 {
		return r0, v0, errors.New("robotics: degenerate propagated state")
	}
	fdot := (sqrtMu / (rmag * r0mag)) * (alpha*chi*chi*chi*sfn - chi)
	gdot := 1 - (chi*chi/rmag)*c
	v := [3]float64{fdot*r0[0] + gdot*v0[0], fdot*r0[1] + gdot*v0[1], fdot*r0[2] + gdot*v0[2]}
	return r, v, nil
}

// ReachableTwoBody reports whether claimed is reachable from the prior orbital state.
func ReachableTwoBody(priorPosition, priorVelocity, claimedPosition [3]float64, elapsedSeconds, mu, maxDeltaVMps, toleranceM float64) (bool, error) {
	if elapsedSeconds < 0 {
		return false, errors.New("robotics: elapsedSeconds must be non-negative")
	}
	if !finite3(priorPosition) || !finite3(priorVelocity) || !finite3(claimedPosition) ||
		!finiteNum(elapsedSeconds) || !finiteNum(mu) || !finiteNum(maxDeltaVMps) || !finiteNum(toleranceM) {
		return false, nil
	}
	ok, err := rcallBool("reachable_two_body", map[string]any{"params": map[string]any{
		"priorPosition": vec3Slice(priorPosition), "priorVelocity": vec3Slice(priorVelocity),
		"claimedPosition": vec3Slice(claimedPosition), "elapsedSeconds": elapsedSeconds,
		"mu": mu, "maxDeltaVMps": maxDeltaVMps, "toleranceM": toleranceM,
	}})
	if err != nil {
		return false, errors.New("robotics: " + err.Error())
	}
	return ok, nil
}

// KinematicallyReachable dispatches on the envelope: surface, orbital ball, or two-body.
func KinematicallyReachable(priorPosition, claimedPosition [3]float64, elapsedSeconds float64, envelope map[string]any, priorVelocity *[3]float64, toleranceM float64) (bool, error) {
	if elapsedSeconds < 0 {
		return false, errors.New("robotics: elapsedSeconds must be non-negative")
	}
	if !finite3(priorPosition) || !finite3(claimedPosition) || !finiteNum(elapsedSeconds) || !finiteNum(toleranceM) ||
		(priorVelocity != nil && !finite3(*priorVelocity)) {
		return false, nil
	}
	p := map[string]any{
		"priorPosition": vec3Slice(priorPosition), "claimedPosition": vec3Slice(claimedPosition),
		"elapsedSeconds": elapsedSeconds, "envelope": jsonOrEmpty(envelope), "toleranceM": toleranceM,
	}
	if priorVelocity != nil {
		p["priorVelocity"] = vec3Slice(*priorVelocity)
	}
	ok, err := rcallBool("kinematically_reachable", map[string]any{"params": p})
	if err != nil {
		return false, errors.New("robotics: " + err.Error())
	}
	return ok, nil
}

// ---- PAD-113: distributed proof of location -------------------------------

// BuildRangeObservation signs one observer's measured range to a target.
func BuildRangeObservation(s *signer.Signer, targetDID string, observerPosition [3]float64, measuredRangeM float64, nonce string, epoch int64, how ...Signing) (map[string]any, error) {
	return build(s, "build_range_observation", withParams(map[string]any{
		"observerDid": s.DID(), "targetDid": targetDID, "observerPosition": vec3Slice(observerPosition),
		"measuredRangeM": measuredRangeM, "nonce": nonce, "epoch": epoch,
	}), signing(how))
}

// VerifyRangeObservation verifies an observer's signed range observation.
func VerifyRangeObservation(obs map[string]any, observerKeys Keys, now time.Time) map[string]any {
	return dtnSubject("verify_range_observation", obs, observerKeys, now)
}

// dtnSubject runs a DTN verifier facade on cred ({credential, publicKeys})
// and returns cred's own subject when the core accepts it, else nil.
func dtnSubject(name string, cred map[string]any, keys Keys, now time.Time) map[string]any {
	out, err := rcallObject(name, withRule(map[string]any{"now": nowArg(now), "params": map[string]any{
		"credential": jsonOrEmpty(cred), "publicKeys": keyMap(keys, cred),
	}}, keys))
	if err != nil || out == nil {
		return nil
	}
	if own, ok := cred["credentialSubject"].(map[string]any); ok {
		return own
	}
	return out
}

// CountConsistent counts the DISTINCT observers whose range observation is
// consistent with claimedPosition (|measured - dist(observer, claimed)| <=
// tolerance). observations are RangeObservation credentials the core verifies; an
// observation counts for its verified issuer only, when it names that issuer as observer, and
// each observer counts once. When targetDID is not "", only observations of
// that target count.
func CountConsistent(observations Evidence, claimedPosition [3]float64, toleranceM float64, targetDID string) (int, error) {
	if !finiteNum(toleranceM) || toleranceM < 0 {
		return 0, errors.New("robotics: tolerance_m must be a finite non-negative number")
	}
	if !finite3(claimedPosition) {
		return 0, errors.New("robotics: claimed_position must be finite")
	}
	v, err := rcallValue("count_consistent", observations.request("observations", map[string]any{
		"claimedPosition": vec3Slice(claimedPosition), "toleranceM": toleranceM, "targetDid": optStr(targetDID),
	}))
	if err != nil {
		return 0, errors.New("robotics: " + err.Error())
	}
	n, _ := v.(int)
	return n, nil
}

// Evidence is the signed evidence a threshold predicate counts: the raw
// credentials, the key source for their issuers, an optional trusted-issuer
// (member) set and the verifier's clock (zero = host clock). The core
// verifies every credential and counts only what it verified itself.
type Evidence struct {
	Credentials    []map[string]any
	Keys           Keys
	TrustedIssuers map[string]bool
	Now            time.Time
}

// request is a predicate facade request with the evidence under field.
func (e Evidence) request(field string, extra map[string]any) map[string]any {
	p := map[string]any{field: anyMaps(e.Credentials), "publicKeys": keyMap(e.Keys, e.Credentials...)}
	if e.TrustedIssuers != nil {
		p["trustedIssuers"] = setList(e.TrustedIssuers)
	}
	for k, v := range extra {
		p[k] = v
	}
	return withRule(map[string]any{"params": p, "now": nowArg(e.Now)}, e.Keys)
}

// LocationConfirmed reports whether at least threshold distinct observers are
// consistent with the claimed position.
func LocationConfirmed(observations Evidence, claimedPosition [3]float64, toleranceM float64, threshold int, targetDID string) (bool, error) {
	if threshold <= 0 {
		return false, errors.New("robotics: threshold must be a positive integer")
	}
	if !finiteNum(toleranceM) || toleranceM < 0 {
		return false, errors.New("robotics: tolerance_m must be a finite non-negative number")
	}
	if !finite3(claimedPosition) {
		return false, errors.New("robotics: claimed_position must be finite")
	}
	ok, err := rcallBool("location_confirmed", observations.request("observations", map[string]any{
		"claimedPosition": vec3Slice(claimedPosition), "toleranceM": toleranceM, "threshold": threshold,
		"targetDid": optStr(targetDID),
	}))
	if err != nil {
		return false, errors.New("robotics: " + err.Error())
	}
	return ok, nil
}

// BuildProofOfLocation issues a combiner proof-of-location credential.
func BuildProofOfLocation(s *signer.Signer, targetDID string, position [3]float64, observerDIDs []string, epoch int64, how ...Signing) (map[string]any, error) {
	return build(s, "build_proof_of_location", withParams(map[string]any{
		"combinerDid": s.DID(), "targetDid": targetDID, "position": vec3Slice(position), "observerDids": strsToAny(observerDIDs), "epoch": epoch,
	}), signing(how))
}

// ---- PAD-121: narrow-beam presence ----------------------------------------

// WithinBeam reports whether peerDirection lies within half the beamwidth.
func WithinBeam(pointing, peerDirection [3]float64, beamwidthRad float64) bool {
	if !finite3(pointing) || !finite3(peerDirection) || !finiteNum(beamwidthRad) {
		return false
	}
	ok, err := rcallBool("within_beam", map[string]any{"params": map[string]any{
		"pointing": vec3Slice(pointing), "peerDirection": vec3Slice(peerDirection), "beamwidthRad": beamwidthRad,
	}})
	return err == nil && ok
}

// BuildBeamPresence signs a narrow-beam presence attestation.
func BuildBeamPresence(s *signer.Signer, peerDID, nonce string, pointing [3]float64, beamwidthRad float64, how ...Signing) (map[string]any, error) {
	return build(s, "build_beam_presence", withParams(map[string]any{
		"issuerDid": s.DID(), "peerDid": peerDID, "nonce": nonce, "pointing": vec3Slice(pointing), "beamwidthRad": beamwidthRad,
	}), signing(how))
}

// VerifyBeamPresence verifies a beam presence attestation: the proof bound to
// its issuer, the Replay nonce rule, and that peerDirection lies within the
// smaller of the signed beam width and maxBeamwidthRad (0 =
// DefaultMaxBeamwidthRad). All geometry must be finite. On success the nonce is
// remembered.
func VerifyBeamPresence(att map[string]any, keys Keys, peerDirection [3]float64, maxBeamwidthRad float64, replay *Replay, now time.Time) (map[string]any, error) {
	if replay == nil {
		return nil, errors.New("robotics: replay rules are required")
	}
	if !finite3(peerDirection) || !finiteNum(maxBeamwidthRad) {
		return nil, nil
	}
	params := map[string]any{"credential": jsonOrEmpty(att), "publicKeys": keyMap(keys, att), "peerDirection": vec3Slice(peerDirection)}
	if maxBeamwidthRad != 0 {
		params["maxBeamwidthRad"] = maxBeamwidthRad
	}
	return replayed("verify_beam_presence", replay, now, params, keys)
}

// ---- PAD-112: conditional dead-man revocation -----------------------------

// BuildConditionalRevocation pre-signs a dead-man revocation.
func BuildConditionalRevocation(s *signer.Signer, targetCredentialID, subjectDID string, deadlineEpoch int64, how ...Signing) (map[string]any, error) {
	return build(s, "build_conditional_revocation", withParams(map[string]any{
		"authorityDid": s.DID(), "targetCredentialId": targetCredentialID, "subjectDid": subjectDID, "deadlineEpoch": deadlineEpoch,
	}), signing(how))
}

// VerifyConditionalRevocation verifies the authority's proof bound to the
// issuer, a string targetCredentialId, and an integer deadlineEpoch.
func VerifyConditionalRevocation(cred map[string]any, authorityKeys Keys, now time.Time) map[string]any {
	return dtnSubject("verify_conditional_revocation", cred, authorityKeys, now)
}

// RevocationRenewalType is a signed renewal of a dead-man revocation's target.
const RevocationRenewalType = "ConditionalRevocationRenewal"

// BuildRevocationRenewal signs a renewal of targetCredentialID at renewalEpoch,
// cancelling a dead-man revocation whose deadline is at or before it.
func BuildRevocationRenewal(s *signer.Signer, targetCredentialID, subjectDID string, renewalEpoch int64, how ...Signing) (map[string]any, error) {
	return build(s, "build_revocation_renewal", withParams(map[string]any{
		"authorityDid": s.DID(), "targetCredentialId": targetCredentialID, "subjectDid": subjectDID, "renewalEpoch": renewalEpoch,
	}), signing(how))
}

// ConditionalRevocationActive reports whether the dead-man revocation has
// fired: the deadline passed and no renewal at or beyond the deadline was
// observed. Only renewals the core verifies count (renewal credentials over
// RevocationRenewalType), issued by authorityDID (required when renewals are
// given), naming the same target and subject.
func ConditionalRevocationActive(subject map[string]any, currentEpoch int64, authorityDID string, renewals Evidence) (bool, error) {
	ok, err := rcallBool("conditional_revocation_active", renewals.request("renewals", map[string]any{
		"subject": jsonOrEmpty(subject), "currentEpoch": currentEpoch, "authorityDid": optStr(authorityDID),
	}))
	if err != nil {
		return false, errors.New("robotics: " + err.Error())
	}
	return ok, nil
}

// ---- PAD-120: dynamic revocation accumulator (sparse Merkle tree) ----------

// SparseMerkleTree is the dynamic sparse-Merkle revocation accumulator
// (PAD-115): the set of revoked credential ids. The tree hashing, roots and
// non-membership proofs are the core's; this holds the set.
type SparseMerkleTree struct {
	revoked map[string]struct{}
}

// NewSparseMerkleTree returns an empty accumulator.
func NewSparseMerkleTree() *SparseMerkleTree {
	return &SparseMerkleTree{revoked: map[string]struct{}{}}
}

// Revoke adds credentialID to the revoked set.
func (t *SparseMerkleTree) Revoke(credentialID string) { t.revoked[credentialID] = struct{}{} }

// Unrevoke removes credentialID from the revoked set.
func (t *SparseMerkleTree) Unrevoke(credentialID string) { delete(t.revoked, credentialID) }

// IsRevoked reports whether credentialID is in the revoked set.
func (t *SparseMerkleTree) IsRevoked(credentialID string) bool {
	_, ok := t.revoked[credentialID]
	return ok
}

func (t *SparseMerkleTree) ids() []any {
	out := make([]any, 0, len(t.revoked))
	for id := range t.revoked {
		out = append(out, id)
	}
	return out
}

// Root is the accumulator root.
func (t *SparseMerkleTree) Root() [32]byte {
	var root [32]byte
	if raw, err := unmb64(t.RootMultibase()); err == nil && len(raw) == 32 {
		copy(root[:], raw)
	}
	return root
}

// RootMultibase is the accumulator root as multibase text.
func (t *SparseMerkleTree) RootMultibase() string {
	res, err := rcallObject("sparse_merkle_root", map[string]any{"params": map[string]any{"revokedIds": t.ids()}})
	if err != nil {
		return ""
	}
	r, _ := res["root"].(string)
	return r
}

// NonRevocationProof is the compressed non-membership proof for credentialID.
func (t *SparseMerkleTree) NonRevocationProof(credentialID string) map[string]any {
	proof, _ := rcallObject("build_non_revocation_proof", map[string]any{"params": map[string]any{
		"revokedIds": t.ids(), "credentialId": credentialID,
	}})
	return proof
}

// VerifyNonRevocationProof verifies a non-membership proof against root.
func VerifyNonRevocationProof(credentialID string, proof map[string]any, root [32]byte) bool {
	ok, err := rcallBool("verify_non_revocation_proof", map[string]any{"params": map[string]any{
		"credentialId": credentialID, "proof": jsonOrEmpty(proof), "root": mb64(root[:]),
	}})
	return err == nil && ok
}

// BuildRevocationAccumulatorRoot signs the current accumulator root.
func BuildRevocationAccumulatorRoot(s *signer.Signer, tree *SparseMerkleTree, epoch int64, how ...Signing) (map[string]any, error) {
	return build(s, "build_revocation_accumulator_root", withParams(map[string]any{
		"authorityDid": s.DID(), "epoch": epoch, "revokedIds": tree.ids(),
	}), signing(how))
}

// BuildNonRevocationProof builds a carried non-membership proof.
func BuildNonRevocationProof(tree *SparseMerkleTree, credentialID string) map[string]any {
	return tree.NonRevocationProof(credentialID)
}

// VerifyNonRevocation verifies non-revocation against a signed accumulator root.
// VerifyNonRevocationOptions configures VerifyNonRevocation. VerifierEpoch
// is the verifier's current epoch; Tier ("" = critical) or MaxEpochGap set the
// allowed gap; SeenEpoch, when non-nil, refuses a root older than one already
// accepted. A zero Now uses the host clock.
type VerifyNonRevocationOptions struct {
	VerifierEpoch int64
	Tier          string
	MaxEpochGap   *int64
	SeenEpoch     *int64
	Now           time.Time
}

// VerifyNonRevocation verifies, offline and holding no status list, that
// credentialID is not revoked as of the authority's signed accumulator root:
// the root bound to its issuer with subject id = issuer, and the root's epoch
// within the gap of VerifierEpoch and not older than SeenEpoch (no rollback).
// Returns (ok, rootEpoch); record the epoch as the new SeenEpoch on success.
func VerifyNonRevocation(credentialID string, proof, signedRoot map[string]any, authorityKeys Keys, opts VerifyNonRevocationOptions) (bool, int64, error) {
	if credentialID == "" {
		return false, 0, errors.New("robotics: credential_id is required")
	}
	params := map[string]any{
		"credentialId": credentialID, "proof": jsonOrEmpty(proof), "signedRoot": jsonOrEmpty(signedRoot),
		"publicKeys": keyMap(authorityKeys, signedRoot), "verifierEpoch": opts.VerifierEpoch, "tier": optStr(opts.Tier),
	}
	if opts.MaxEpochGap != nil {
		params["maxEpochGap"] = *opts.MaxEpochGap
	}
	if opts.SeenEpoch != nil {
		params["seenEpoch"] = *opts.SeenEpoch
	}
	res, err := rcallObject("verify_non_revocation", withRule(map[string]any{"now": nowArg(opts.Now), "params": params}, authorityKeys))
	if err != nil {
		return false, 0, errors.New("robotics: " + err.Error())
	}
	if res["ok"] != true {
		return false, 0, nil
	}
	epoch, _ := res["epoch"].(int)
	return true, int64(epoch), nil
}

// ---- PAD-110/111/116: quarantine, quorum, key continuity ------------------

// BuildDistressAttestation signs evidence-bound distress against a target.
func BuildDistressAttestation(s *signer.Signer, targetDID, reason, evidenceRef string, epoch int64, how ...Signing) (map[string]any, error) {
	return build(s, "build_distress_attestation", withParams(map[string]any{
		"observerDid": s.DID(), "targetDid": targetDID, "reason": reason, "evidenceRef": evidenceRef, "epoch": epoch,
	}), signing(how))
}

// VerifyDistressAttestation verifies an observer's distress attestation bound
// to the observer as issuer (the subject's observer must be the issuer).
func VerifyDistressAttestation(att map[string]any, observerKeys Keys, now time.Time) map[string]any {
	return dtnSubject("verify_distress_attestation", att, observerKeys, now)
}

// IsQuarantined reports whether at least threshold distinct attested members
// signed distress against targetDID within the inclusive epoch window
// (required, so a quarantine lapses once its distress ages out). distress
// holds DistressAttestation credentials the core verifies; the count is over
// verified issuers in memberDIDs whose subject names them as observer. With
// dedupeByKey, members that share one key (in distress.Keys) count once.
func IsQuarantined(distress Evidence, targetDID string, threshold int, memberDIDs map[string]bool, window [2]int64, dedupeByKey bool) (bool, error) {
	ok, err := rcallBool("is_quarantined", distress.request("credentials", map[string]any{
		"targetDid": targetDID, "threshold": threshold, "members": setList(memberDIDs),
		"window": []any{window[0], window[1]}, "dedupeByKey": dedupeByKey,
	}))
	if err != nil {
		return false, errors.New("robotics: " + err.Error())
	}
	return ok, nil
}

// BuildTrustStateUpdate signs an anchor's trust-state change.
func BuildTrustStateUpdate(s *signer.Signer, scope string, change map[string]any, epoch int64, failureDomain string, how ...Signing) (map[string]any, error) {
	return build(s, "build_trust_state_update", withParams(map[string]any{
		"anchorDid": s.DID(), "scope": scope, "change": jsonOrEmpty(change), "epoch": epoch, "failureDomain": failureDomain,
	}), signing(how))
}

// VerifyTrustStateUpdate verifies an anchor's trust-state update bound to the
// anchor as issuer (the subject id must be the issuer).
func VerifyTrustStateUpdate(update map[string]any, anchorKeys Keys, now time.Time) map[string]any {
	return dtnSubject("verify_trust_state_update", update, anchorKeys, now)
}

// TrustAnchor is one provisioned trust anchor for AcceptTrustStateUpdate: its
// key and the failure domain the verifier assigns it.
type TrustAnchor struct {
	DID           string
	PublicKey     ed25519.PublicKey
	FailureDomain string
}

// AcceptTrustStateUpdate accepts a trust-state change only on corroboration by
// independent anchors. Each update is verified with its anchor's own key from
// anchors (only provisioned anchors count) and its failure domain comes from
// anchors (the domain written in the update is ignored). Every verified update
// must agree on the same (scope, change, epoch), else nothing is accepted. The
// epoch must be strictly greater than currentEpoch; a (scope, epoch) already
// in accepted is refused, and on acceptance it is recorded there (accepted may
// be nil). At least threshold distinct failure domains must sign. rule, when
// given, is the post-quantum rule of the updates' proofs (by default each
// needs both proofs, with the anchor's ML-DSA key in rule.MLDSAKeys).
func AcceptTrustStateUpdate(updates []map[string]any, anchors []TrustAnchor, currentEpoch int64, threshold int, accepted map[string]bool, now time.Time, rule ...CheckRule) (bool, error) {
	if threshold <= 0 {
		return false, errors.New("robotics: threshold must be a positive integer")
	}
	anchorMap := map[string]any{}
	for _, a := range anchors {
		if strings.HasPrefix(a.DID, "did:") && a.FailureDomain != "" {
			anchorMap[a.DID] = map[string]any{"x": b64url(a.PublicKey), "domain": a.FailureDomain}
		}
	}
	if len(anchorMap) == 0 {
		return false, nil
	}
	recorded := []any{}
	for key, ok := range accepted {
		scope, epoch, found := strings.Cut(key, "\x00")
		n, err := strconv.ParseInt(epoch, 10, 64)
		if ok && found && err == nil {
			recorded = append(recorded, []any{scope, n})
		}
	}
	res, err := rcallObject("accept_trust_state_update", withRule(map[string]any{"now": nowArg(now), "params": map[string]any{
		"updates": anyMaps(updates), "anchors": anchorMap, "currentEpoch": currentEpoch,
		"threshold": threshold, "accepted": recorded,
	}}, ruleKeys(rule)...))
	if err != nil {
		return false, errors.New("robotics: " + err.Error())
	}
	if res["accepted"] != true {
		return false, nil
	}
	if accepted != nil {
		list, _ := res["recorded"].([]any)
		for _, raw := range list {
			pair, _ := raw.([]any)
			if len(pair) != 2 {
				continue
			}
			scope, _ := pair[0].(string)
			n, _ := pair[1].(int)
			accepted[AcceptedTrustUpdateKey(scope, int64(n))] = true
		}
	}
	return true, nil
}

// AcceptedTrustUpdateKey is the key AcceptTrustStateUpdate records in its
// accepted set for (scope, epoch).
func AcceptedTrustUpdateKey(scope string, epoch int64) string {
	return scope + "\x00" + strconv.FormatInt(epoch, 10)
}

// BuildKeyContinuityPredelegation pre-delegates a threshold of members to
// re-issue missionCredentialID inside the inclusive epochWindow.
func BuildKeyContinuityPredelegation(s *signer.Signer, missionCredentialID string, memberDIDs []string, threshold int, epochWindow [2]int64, how ...Signing) (map[string]any, error) {
	return build(s, "build_key_continuity_predelegation", withParams(map[string]any{
		"authorityDid": s.DID(), "missionCredentialId": missionCredentialID, "memberDids": strsToAny(memberDIDs),
		"threshold": threshold, "epochWindow": []any{epochWindow[0], epochWindow[1]},
	}), signing(how))
}

// BuildContinuityApproval signs a member's approval of a re-issuance.
func BuildContinuityApproval(s *signer.Signer, reissuanceID, supersedes string, epoch int64, how ...Signing) (map[string]any, error) {
	return build(s, "build_continuity_approval", withParams(map[string]any{
		"memberDid": s.DID(), "reissuanceId": reissuanceID, "supersedes": supersedes, "epoch": epoch,
	}), signing(how))
}

// KeyContinuityCheck carries the inputs of VerifyKeyContinuity.
// AuthorityKeys finds the authority's key; its MLDSAKeys and
// RequirePostQuantum set the post-quantum rule of the whole check, the
// members' approvals included, so put the members' ML-DSA keys there too.
type KeyContinuityCheck struct {
	Predelegation        map[string]any
	AuthorityKeys        Keys
	ReissuanceID         string
	Supersedes           string
	Approvals            []map[string]any
	MemberKeys           map[string]ed25519.PublicKey
	SupersededCredential map[string]any
	ReissuedCredential   map[string]any
	Now                  time.Time
}

// VerifyKeyContinuity confirms an offline re-issuance.
//
//  1. The pre-delegation verifies, bound to the authority as issuer, and
//     pre-delegated exactly the credential being superseded (its subject id
//     equals Supersedes); it carries a member list, a threshold and an
//     epochWindow [lo, hi].
//  2. Each approval verifies with the member's own key (MemberKeys), names its
//     signer as member, is in the member list, is for THIS re-issuance and
//     THIS superseded credential, and has an epoch inside the window.
//  3. At least threshold distinct members approved (members sharing one key
//     count once).
//  4. The pre-delegation's bound, preserve_or_narrow, holds between
//     SupersededCredential (whose id is Supersedes) and ReissuedCredential
//     (whose id is ReissuanceID): see PreservesOrNarrows. The caller verifies
//     those two credentials' own signatures by their type.
func VerifyKeyContinuity(c KeyContinuityCheck) bool {
	if c.Predelegation == nil || c.SupersededCredential == nil || c.ReissuedCredential == nil {
		return false
	}
	ok, err := rcallBool("verify_key_continuity", withRule(map[string]any{"now": nowArg(c.Now), "params": map[string]any{
		"predelegation": c.Predelegation, "authorityKeys": keyMap(c.AuthorityKeys, c.Predelegation),
		"reissuanceId": c.ReissuanceID, "supersedes": c.Supersedes, "approvals": anyMaps(c.Approvals),
		"memberKeys": pubMap(c.MemberKeys), "supersededCredential": c.SupersededCredential,
		"reissuedCredential": c.ReissuedCredential,
	}}, c.AuthorityKeys))
	return err == nil && ok
}

// PreservesOrNarrows reports whether reissued grants nothing original did not:
//
//   - the issuer is the original's (absent in both counts as the same), or
//     authorityDID when it is not "" (the authority that pre-delegated it);
//   - the same subject party and the same types;
//   - the reissued subject has exactly the original's fields (a dropped
//     field could be a dropped limit), each no broader (a physicalScope must
//     attenuate the original's, a list must be a subset, anything else must
//     be equal);
//   - credentialStatus is kept unchanged (same value, or absent in both), so
//     the re-issued credential stays revocable;
//   - when the original has a validFrom, the reissued one has one, no earlier;
//   - when the original has a validUntil, the reissued one has one, no later;
//   - no other top-level field is added or changed.
func PreservesOrNarrows(original, reissued map[string]any, authorityDID string) bool {
	if original == nil || reissued == nil {
		return false
	}
	ok, err := rcallBool("preserves_or_narrows", map[string]any{"params": map[string]any{
		"original": original, "reissued": reissued, "authorityDid": optStr(authorityDID),
	}})
	return err == nil && ok
}

// ---- PAD-115/117/118: time-quality, autonomy, integrity -------------------

// DefaultTimeUncertaintyBudget returns the default max time uncertainty (s) per tier.
func DefaultTimeUncertaintyBudget(tier string) float64 {
	v := tierDefaults(tier)["timeUncertaintyBudget"]
	f, _ := asFloat(v)
	return f
}

// BuildTimeQualityAttestation signs the node's time-source quality at epoch
// (a fresh nonce when nonce is "").
func BuildTimeQualityAttestation(s *signer.Signer, sourceClass string, sinceDisciplineS, uncertaintyS float64, epoch int64, nonce string, how ...Signing) (map[string]any, error) {
	if !finiteNum(sinceDisciplineS) || !finiteNum(uncertaintyS) {
		return nil, errors.New("robotics: uncertainty_s and since_discipline_s must be finite and non-negative")
	}
	if nonce == "" {
		u, err := uuidV4()
		if err != nil {
			return nil, err
		}
		nonce = u
	}
	return build(s, "build_time_quality_attestation", withParams(map[string]any{
		"signerDid": s.DID(), "sourceClass": sourceClass, "sinceDisciplineS": sinceDisciplineS,
		"uncertaintyS": uncertaintyS, "epoch": epoch, "nonce": nonce,
	}), signing(how))
}

// VerifyTimeQualityAttestation verifies a time-quality attestation: bound to
// the node it describes, the Replay epoch and nonce rules (the nonce is
// remembered on success), and finite non-negative numbers.
func VerifyTimeQualityAttestation(att map[string]any, keys Keys, replay *Replay, expectedSubject string, now time.Time) (map[string]any, error) {
	if replay == nil {
		return nil, errors.New("robotics: replay rules are required")
	}
	return replayed("verify_time_quality_attestation", replay, now, map[string]any{
		"credential": jsonOrEmpty(att), "publicKeys": keyMap(keys, att), "expectedSubject": optStr(expectedSubject),
	}, keys)
}

// TimeQualityPermits admits a time-dependent decision only if uncertainty is
// within budget (finite numbers only).
func TimeQualityPermits(subject map[string]any, tier string, budgetOverride *float64) bool {
	if subject == nil {
		return false
	}
	p := map[string]any{"subject": subject, "tier": optStr(tier)}
	if budgetOverride != nil {
		if !finiteNum(*budgetOverride) {
			return false
		}
		p["budgetOverride"] = *budgetOverride
	}
	ok, err := rcallBool("time_quality_permits", map[string]any{"params": p})
	return err == nil && ok
}

// ScheduleProblem says why a decay schedule's steps are invalid, or "": steps
// must be a non-empty list of {maxStalenessEpochs: int >= 0, physicalScope},
// thresholds strictly ascending, each scope well-formed and an attenuation of
// the one before (narrow only).
func ScheduleProblem(steps any) string {
	if ms, ok := steps.([]map[string]any); ok {
		steps = anyMaps(ms)
	}
	v, err := rcallValue("schedule_problem", map[string]any{"params": map[string]any{"steps": steps}})
	if err != nil {
		return "steps must be a non-empty list"
	}
	p, _ := v.(string)
	return p
}

// BuildAutonomySchedule signs a decay schedule of attenuating steps.
func BuildAutonomySchedule(s *signer.Signer, subjectDID string, steps []map[string]any, how ...Signing) (map[string]any, error) {
	return build(s, "build_autonomy_schedule", withParams(map[string]any{
		"authorityDid": s.DID(), "subjectDid": subjectDID, "steps": anyMaps(steps),
	}), signing(how))
}

// VerifyAutonomySchedule verifies a decay schedule: the authority's bound
// proof, that it governs expectedSubject (required), and that its steps still
// validate.
func VerifyAutonomySchedule(schedule map[string]any, authorityKeys Keys, expectedSubject string, now time.Time) (map[string]any, error) {
	if expectedSubject == "" {
		return nil, errors.New("robotics: expected_subject is required")
	}
	out, err := rcallObject("verify_autonomy_schedule", withRule(map[string]any{"now": nowArg(now), "params": map[string]any{
		"credential": jsonOrEmpty(schedule), "publicKeys": keyMap(authorityKeys, schedule), "expectedSubject": expectedSubject,
	}}, authorityKeys))
	if err != nil || out == nil {
		return nil, nil
	}
	if own, ok := schedule["credentialSubject"].(map[string]any); ok {
		return own, nil
	}
	return out, nil
}

// SelectEnvelope returns the scope for the current staleness: the first step
// whose maxStalenessEpochs >= staleness. Steps are re-validated here; a
// malformed schedule, a negative staleness, or a staleness past the last step
// gives nil (no authority) unless holdLast keeps the tightest step's scope.
func SelectEnvelope(scheduleSubject map[string]any, stalenessEpochs int64, holdLast bool) map[string]any {
	if scheduleSubject == nil {
		return nil
	}
	if ms, ok := scheduleSubject["steps"].([]map[string]any); ok {
		copied := make(map[string]any, len(scheduleSubject))
		for k, v := range scheduleSubject {
			copied[k] = v
		}
		copied["steps"] = anyMaps(ms)
		scheduleSubject = copied
	}
	out, err := rcallObject("select_envelope", map[string]any{"params": map[string]any{
		"subject": scheduleSubject, "stalenessEpochs": stalenessEpochs, "holdLast": holdLast,
	}})
	if err != nil {
		return nil
	}
	return out
}

// AutonomyPermits admits an action only if it fits the staleness-selected
// envelope.
func AutonomyPermits(scheduleSubject map[string]any, stalenessEpochs int64, action PhysicalAction, holdLast bool) bool {
	scope := SelectEnvelope(scheduleSubject, stalenessEpochs, holdLast)
	if scope == nil {
		return false
	}
	return CheckPhysicalAction(scope, action).OK
}

// BuildIntegrityRiskAttestation signs a node's cumulative key-store integrity
// risk at epoch with a one-time nonce ("" generates one).
func BuildIntegrityRiskAttestation(s *signer.Signer, cumulativeRisk float64, epoch int64, nonce string, metrics map[string]any, prevHash string, how ...Signing) (map[string]any, error) {
	if !finiteNum(cumulativeRisk) {
		return nil, errors.New("robotics: cumulative_risk must be finite and non-negative")
	}
	if nonce == "" {
		u, err := uuidV4()
		if err != nil {
			return nil, err
		}
		nonce = u
	}
	return build(s, "build_integrity_risk_attestation", withParams(map[string]any{
		"signerDid": s.DID(), "cumulativeRisk": cumulativeRisk, "epoch": epoch, "nonce": nonce,
		"metrics": jsonOrEmpty(metrics), "prevHash": optStr(prevHash),
	}), signing(how))
}

// IntegrityAttestationHash is the multibase SHA-256 of the JCS form of a
// signed integrity attestation (the prevHash link).
func IntegrityAttestationHash(att map[string]any) (string, error) {
	v, err := rcallValue("integrity_attestation_hash", map[string]any{"params": map[string]any{"attestation": jsonOrEmpty(att)}})
	if err != nil {
		return "", errors.New("robotics: " + err.Error())
	}
	h, _ := v.(string)
	return h, nil
}

// VerifyIntegrityRiskAttestation verifies an integrity-risk attestation with
// the same binding, epoch and nonce rules as VerifyTimeQualityAttestation; the
// risk must be finite and non-negative.
func VerifyIntegrityRiskAttestation(att map[string]any, keys Keys, replay *Replay, expectedSubject string, now time.Time) (map[string]any, error) {
	if replay == nil {
		return nil, errors.New("robotics: replay rules are required")
	}
	return replayed("verify_integrity_risk_attestation", replay, now, map[string]any{
		"credential": jsonOrEmpty(att), "publicKeys": keyMap(keys, att), "expectedSubject": optStr(expectedSubject),
	}, keys)
}

// VerifyIntegrityChain verifies an ordered history of integrity attestations
// from one node: every link verifies, is about expectedSubject (its issuer),
// carries a strictly increasing epoch and a non-decreasing cumulative risk,
// and each link after the first names the previous one by
// IntegrityAttestationHash as its prevHash. The newest link meets the
// epoch-gap rule. Returns the latest subject on success. A verifier that has
// seen this node before should use VerifyIntegrityChainSince.
func VerifyIntegrityChain(atts []map[string]any, keys Keys, verifierEpoch int64, expectedSubject, tier string, maxEpochGap *int64, now time.Time) (map[string]any, error) {
	return VerifyIntegrityChainSince(atts, keys, verifierEpoch, expectedSubject, tier, maxEpochGap, "", nil, now)
}

// VerifyIntegrityChainSince is VerifyIntegrityChain for a verifier that
// remembers this node. A chain alone cannot show it is the whole history: a
// node could present a fresh one-link chain with zero risk. priorHead (when
// not "") is the IntegrityAttestationHash of the last link the verifier
// accepted, and the chain must start at that link, so the risk can only carry
// on from there. seenEpoch (when non-nil) is that link's epoch; a link older
// than it is refused. With no key source, a did:key node verifies only as
// expectedSubject.
func VerifyIntegrityChainSince(atts []map[string]any, keys Keys, verifierEpoch int64, expectedSubject, tier string, maxEpochGap *int64, priorHead string, seenEpoch *int64, now time.Time) (map[string]any, error) {
	if len(atts) == 0 {
		return nil, nil
	}
	params := map[string]any{
		"attestations": anyMaps(atts), "publicKeys": keyMap(keys, atts...), "verifierEpoch": verifierEpoch,
		"expectedSubject": expectedSubject, "tier": optStr(tier), "priorHead": optStr(priorHead),
	}
	if maxEpochGap != nil {
		params["maxEpochGap"] = *maxEpochGap
	}
	if seenEpoch != nil {
		params["seenEpoch"] = *seenEpoch
	}
	out, err := rcallObject("verify_integrity_chain", withRule(map[string]any{"now": nowArg(now), "params": params}, keys))
	if err != nil {
		return nil, errors.New("robotics: " + err.Error())
	}
	if out == nil {
		return nil, nil
	}
	if own, ok := atts[len(atts)-1]["credentialSubject"].(map[string]any); ok {
		return own, nil
	}
	return out, nil
}

// IntegrityAuthorityLevel maps cumulative risk to an authority level; a
// non-finite or negative risk is suspect.
func IntegrityAuthorityLevel(cumulativeRisk, narrowThreshold, suspectThreshold float64) string {
	if !finiteNum(cumulativeRisk) || !finiteNum(narrowThreshold) || !finiteNum(suspectThreshold) {
		return IntegritySuspect
	}
	v, err := rcallValue("integrity_authority_level", map[string]any{"params": map[string]any{
		"cumulativeRisk": cumulativeRisk, "narrowThreshold": narrowThreshold, "suspectThreshold": suspectThreshold,
	}})
	if err != nil {
		return IntegritySuspect
	}
	level, _ := v.(string)
	return level
}

// ---- PAD-122/123: perception consensus + mesh -----------------------------

// BuildPerceptionClaim signs a node's perception of a shared feature.
func BuildPerceptionClaim(s *signer.Signer, sceneNonce, feature string, value any, epoch int64, how ...Signing) (map[string]any, error) {
	return build(s, "build_perception_claim", withParams(map[string]any{
		"signerDid": s.DID(), "sceneNonce": sceneNonce, "feature": feature, "value": value, "epoch": epoch,
	}), signing(how))
}

// VerifyPerceptionClaim verifies a perception claim bound to its issuer (the
// subject id must be the issuer).
func VerifyPerceptionClaim(claim map[string]any, keys Keys, now time.Time) map[string]any {
	return dtnSubject("verify_perception_claim", claim, keys, now)
}

// CrossCheckPerception cross-checks signed perception claims of one shared
// feature. claims are SharedPerceptionClaim credentials the core verifies;
// a claim counts for its verified issuer only, and only when its subject id is
// that issuer. All claims must be for the same scene and feature (sceneNonce /
// feature when not "", else the first claim's); a claim whose sceneNonce or
// feature is not a non-empty string never takes part. A node that signed two
// different values is flagged (equivocation). A node is corroborated when at
// least threshold OTHER non-equivocating signers agree within tolerance.
// Returns (corroborated, flagged), each sorted.
func CrossCheckPerception(claims Evidence, tolerance float64, threshold int, sceneNonce, feature string) ([]string, []string, error) {
	if !finiteNum(tolerance) {
		return nil, nil, errors.New("robotics: tolerance must be a finite non-negative number")
	}
	res, err := rcallObject("cross_check_perception", claims.request("claims", map[string]any{
		"tolerance": tolerance, "threshold": threshold, "sceneNonce": optStr(sceneNonce), "feature": optStr(feature),
	}))
	if err != nil {
		return nil, nil, errors.New("robotics: " + err.Error())
	}
	corr, flag := toStrSlice(res["corroborated"]), toStrSlice(res["flagged"])
	if corr == nil {
		corr = []string{}
	}
	if flag == nil {
		flag = []string{}
	}
	return corr, flag, nil
}

// BuildInteractionAttestation signs a pairwise interaction attestation.
func BuildInteractionAttestation(s *signer.Signer, peerDID, outcome string, epoch int64, how ...Signing) (map[string]any, error) {
	return build(s, "build_interaction_attestation", withParams(map[string]any{
		"signerDid": s.DID(), "peerDid": peerDID, "outcome": outcome, "epoch": epoch,
	}), signing(how))
}

// VerifyInteractionAttestation verifies an interaction attestation bound to
// the attestor as issuer.
func VerifyInteractionAttestation(att map[string]any, attestorKeys Keys, now time.Time) map[string]any {
	return dtnSubject("verify_interaction_attestation", att, attestorKeys, now)
}

// NodeStanding is a node's cluster standing: the decay-weighted sum of the
// freshest positive interaction attestation from each DISTINCT neighbor.
// attestations are InteractionAttestation credentials the core verifies; an
// attestation counts only when its signer is in memberDIDs, names itself as
// attestor, and is not the node itself (no self-attestation).
func NodeStanding(attestations Evidence, nodeDID string, currentEpoch int64, halfLifeEpochs float64, memberDIDs map[string]bool, positiveOutcomes []string) float64 {
	if !finiteNum(halfLifeEpochs) {
		return 0
	}
	extra := map[string]any{
		"nodeDid": nodeDID, "currentEpoch": currentEpoch, "halfLifeEpochs": halfLifeEpochs,
		"memberDids": setList(memberDIDs),
	}
	if positiveOutcomes != nil {
		extra["positiveOutcomes"] = strsToAny(positiveOutcomes)
	}
	v, err := rcallValue("node_standing", attestations.request("attestations", extra))
	if err != nil {
		return 0
	}
	f, _ := asFloat(v)
	return f
}

// ---- PAD-124: DTN bundle custody ------------------------------------------

// BundleBindOptions configures BindCredentialToBundle. Epoch is required;
// an empty Nonce generates one; a non-zero ValidSeconds adds a window from
// ValidFrom (zero = now).
type BundleBindOptions struct {
	Epoch        int64
	Nonce        string
	ValidSeconds int
	ValidFrom    time.Time
	// PostQuantum says whether the credential carries the ML-DSA proof beside
	// the Ed25519 one. nil, the default, means yes, so the signer needs its
	// ML-DSA key. signer.Bool(false) signs with the Ed25519 key alone.
	PostQuantum *bool
}

// BindCredentialToBundle binds an originator credential and payload hash to a
// bundle, with an epoch and nonce for replay protection.
func BindCredentialToBundle(s *signer.Signer, bundleID, payloadHash string, intent map[string]any, opts BundleBindOptions) (map[string]any, error) {
	nonce := opts.Nonce
	if nonce == "" {
		u, err := uuidV4()
		if err != nil {
			return nil, err
		}
		nonce = u
	}
	if err := signer.CheckLifetime(opts.ValidSeconds); err != nil {
		return nil, err
	}
	p := map[string]any{
		"originatorDid": s.DID(), "bundleId": bundleID, "payloadHash": payloadHash,
		"intent": jsonOrEmpty(intent), "epoch": opts.Epoch, "nonce": nonce,
	}
	if opts.ValidSeconds > 0 {
		from := opts.ValidFrom
		if from.IsZero() {
			from = time.Now().UTC()
		}
		p["validWindow"] = []any{iso(from), iso(from.Add(time.Duration(opts.ValidSeconds) * time.Second))}
	}
	return build(s, "bind_credential_to_bundle", withParams(p), opts.PostQuantum)
}

// VerifyBundleTrust verifies a bundle's trust binding on arrival: the
// originator's proof bound to the issuer named as originator, any window at
// now, the bound payload hash, and the Replay epoch rule (pass the routine
// tier for slow bundles) and nonce rule (the nonce is remembered on success).
func VerifyBundleTrust(bundleCredential map[string]any, originatorKeys Keys, payloadHash string, replay *Replay, now time.Time) (map[string]any, error) {
	if replay == nil {
		return nil, errors.New("robotics: replay rules are required")
	}
	out, err := replayed("verify_bundle_trust", replay, now, map[string]any{
		"credential": jsonOrEmpty(bundleCredential), "publicKeys": keyMap(originatorKeys, bundleCredential),
		"payloadHash": payloadHash,
	}, originatorKeys)
	if out == nil {
		return nil, err
	}
	if own, ok := bundleCredential["credentialSubject"].(map[string]any); ok {
		return own, nil
	}
	return out, nil
}

// BuildBundleCustodyTransfer signs a relay's acceptance of custody.
func BuildBundleCustodyTransfer(s *signer.Signer, bundleID string, previousCustodian *string, epoch int64, how ...Signing) (map[string]any, error) {
	p := map[string]any{"relayDid": s.DID(), "bundleId": bundleID, "epoch": epoch}
	if previousCustodian != nil {
		p["previousCustodian"] = *previousCustodian
	}
	return build(s, "build_custody_transfer", withParams(p), signing(how))
}

// VerifyBundleCustodyTransfer verifies a custody transfer bound to the custodian as
// issuer.
func VerifyBundleCustodyTransfer(transfer map[string]any, custodianKeys Keys, now time.Time) map[string]any {
	return dtnSubject("verify_custody_transfer", transfer, custodianKeys, now)
}

// BundleCustodyChainOk confirms verified custody transfers form an unbroken chain
// for bundleID. transfers are BundleCustodyTransfer credentials, in chain order, that the
// core verifies. Every
// link must be signed by the custodian it names; the first previousCustodian
// is the originator, each later one the prior custodian, and epochs strictly
// increase.
func BundleCustodyChainOk(transfers Evidence, bundleID, originator string) bool {
	ok, err := rcallBool("custody_chain_ok", transfers.request("transfers", map[string]any{
		"bundleId": bundleID, "originator": originator,
	}))
	return err == nil && ok
}
