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
	"crypto/sha256"
	"errors"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/timefmt"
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

func tierOrCritical(t string) string {
	switch t {
	case ConsequenceRoutine, ConsequenceSensitive, ConsequenceCritical:
		return t
	default:
		return ConsequenceCritical
	}
}

func signSubject(s *signer.Signer, credType string, subject map[string]any) (map[string]any, error) {
	cred := map[string]any{
		"@context":          []any{vcContextV2, vouchContextV1},
		"type":              []any{"VerifiableCredential", credType},
		"issuer":            s.DID(),
		"credentialSubject": subject,
	}
	return s.AttachProof(cred)
}

// boundTypedDTN verifies a DTN credential through VerifyRoboticsCredential
// with an optional window (each present bound enforced) at now.
func boundTypedDTN(cred map[string]any, keys Keys, credType string, now time.Time) VerifyResult {
	return verifyBound(cred, keys, credType, WindowIfPresent, now)
}

// boundSubject is boundTypedDTN returning the subject, or nil.
func boundSubject(cred map[string]any, keys Keys, credType string, now time.Time) map[string]any {
	r := boundTypedDTN(cred, keys, credType, now)
	if !r.OK {
		return nil
	}
	return r.Subject
}

// boundRole is boundSubject where the subject's role field must name the issuer.
func boundRole(cred map[string]any, keys Keys, credType string, now time.Time, role string) map[string]any {
	r := boundTypedDTN(cred, keys, credType, now)
	if !r.OK {
		return nil
	}
	if s, ok := r.Subject[role].(string); !ok || s != r.Issuer {
		return nil
	}
	return r.Subject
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

func asVec3(v any) ([3]float64, bool) {
	arr, ok := v.([]any)
	if !ok || len(arr) != 3 {
		return [3]float64{}, false
	}
	var out [3]float64
	for i := 0; i < 3; i++ {
		f, ok := asFloat(arr[i])
		if !ok {
			return [3]float64{}, false
		}
		out[i] = f
	}
	return out, true
}

func vec3Slice(v [3]float64) []any { return []any{v[0], v[1], v[2]} }

// ---- PAD-106: bounded-staleness revocation --------------------------------

// DefaultStalenessBudgetSeconds returns the default max snapshot age per tier.
func DefaultStalenessBudgetSeconds(tier string) int64 {
	switch tierOrCritical(tier) {
	case ConsequenceRoutine:
		return 30 * 24 * 60 * 60
	case ConsequenceSensitive:
		return 24 * 60 * 60
	default:
		return 60 * 60
	}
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

func snapshotAsOf(snapshot map[string]any, nowEpoch int64) (int64, bool) {
	// Unusable (treated as absent): a missing or malformed validFrom, a
	// malformed validUntil, dated after now, or past its own validUntil.
	t, ok := TimeOf(snapshot["validFrom"])
	if !ok {
		return 0, false
	}
	var vu *time.Time
	if raw, present := snapshot["validUntil"]; present && raw != nil {
		vt, ok := TimeOf(raw)
		if !ok {
			return 0, false
		}
		vu = &vt
	}
	if timefmt.WindowState(time.Unix(nowEpoch, 0).UTC(), &t, vu, 0) != timefmt.WindowOK {
		return 0, false
	}
	return t.Unix(), true
}

// EvaluateFreshness decides whether a locally-held revocation snapshot is fresh
// enough for the given consequence tier, at now. Fails closed on ambiguity.
// A nil snapshot means the verifier holds no revocation view. budgetOverride is
// used when non-nil.
func EvaluateFreshness(tier string, snapshot map[string]any, now time.Time, budgetOverride *int64) FreshnessVerdict {
	t := tierOrCritical(tier)
	budget := DefaultStalenessBudgetSeconds(t)
	if budgetOverride != nil {
		budget = *budgetOverride
	}
	nowEpoch := now.UTC().Unix()
	var asOf int64
	var ok bool
	if snapshot != nil {
		asOf, ok = snapshotAsOf(snapshot, nowEpoch)
	}
	if !ok {
		if t == ConsequenceRoutine {
			return FreshnessVerdict{Allow: true, Tier: t, Reason: "no usable revocation snapshot; routine tier tolerates it", BudgetSeconds: budget}
		}
		return FreshnessVerdict{Allow: false, Tier: t, Reason: "no usable revocation snapshot; " + t + " tier fails closed", BudgetSeconds: budget}
	}
	staleness := nowEpoch - asOf
	allow := staleness <= budget
	return FreshnessVerdict{Allow: allow, Tier: t, Reason: "snapshot age evaluated", StalenessSecond: staleness, HasStaleness: true, BudgetSeconds: budget}
}

// ---- PAD-107 / 119: freshness token + graded decay ------------------------

// DefaultMaxEpochGap returns the default acceptable epoch gap per tier.
func DefaultMaxEpochGap(tier string) int64 {
	switch tierOrCritical(tier) {
	case ConsequenceRoutine:
		return 100
	case ConsequenceSensitive:
		return 10
	default:
		return 1
	}
}

// BuildFreshnessToken issues subjectDID a token proving recent contact at epoch.
func BuildFreshnessToken(s *signer.Signer, subjectDID string, epoch int64, nonce string) (map[string]any, error) {
	if epoch < 0 {
		return nil, errors.New("robotics: epoch must be non-negative")
	}
	return signSubject(s, FreshnessTokenType, map[string]any{"id": subjectDID, "epoch": epoch, "nonce": nonce})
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

func (r *Replay) nonceOK(nonce any) (bool, error) {
	return NonceAcceptable(nonce, r.ExpectedNonce, r.SeenNonces)
}

func (r *Replay) epochOK(epoch any) (bool, error) {
	return EpochAcceptable(epoch, r.VerifierEpoch, r.Tier, r.MaxEpochGap, r.SeenEpoch)
}

func (r *Replay) remember(subject map[string]any) {
	if r.SeenNonces == nil {
		return
	}
	if n, ok := subject["nonce"].(string); ok {
		r.SeenNonces[n] = true
	}
}

// EpochGapBudget is the allowed epoch gap: an explicit non-negative gap, else
// the tier default.
func EpochGapBudget(tier string, maxEpochGap *int64) (int64, error) {
	if maxEpochGap != nil {
		if *maxEpochGap < 0 {
			return 0, errors.New("robotics: max_epoch_gap must be non-negative")
		}
		return *maxEpochGap, nil
	}
	return DefaultMaxEpochGap(tier), nil
}

// EpochAcceptable is the shared epoch rule: the artifact's epoch is a
// non-negative integer (never a boolean), not ahead of verifierEpoch, at most
// the gap behind it, and not older than seenEpoch. Errors on a negative
// verifierEpoch.
func EpochAcceptable(epoch any, verifierEpoch int64, tier string, maxEpochGap, seenEpoch *int64) (bool, error) {
	if verifierEpoch < 0 {
		return false, errors.New("robotics: verifier_epoch must be a non-negative integer")
	}
	e, ok := StrictInt(epoch)
	if !ok || e < 0 {
		return false, nil
	}
	if seenEpoch != nil && e < *seenEpoch {
		return false, nil
	}
	budget, err := EpochGapBudget(tier, maxEpochGap)
	if err != nil {
		return false, err
	}
	gap := verifierEpoch - e
	return gap >= 0 && gap <= budget, nil
}

// NonceAcceptable is the shared nonce rule: a non-empty string nonce that
// equals expectedNonce (when not "") and is not in seenNonces (when non-nil).
// At least one of the two is required (an error otherwise).
func NonceAcceptable(nonce any, expectedNonce string, seenNonces map[string]bool) (bool, error) {
	if expectedNonce == "" && seenNonces == nil {
		return false, errors.New("robotics: pass an expected nonce or a seen-nonce set (replay protection)")
	}
	n, ok := nonce.(string)
	if !ok || n == "" {
		return false, nil
	}
	if expectedNonce != "" && expectedNonce != n {
		return false, nil
	}
	return !seenNonces[n], nil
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
	subject := boundSubject(token, relayKeys, FreshnessTokenType, now)
	if subject == nil || subject["id"] != expectedSubject {
		return nil, nil
	}
	if ok, err := replay.nonceOK(subject["nonce"]); err != nil || !ok {
		return nil, err
	}
	if ok, err := replay.epochOK(subject["epoch"]); err != nil || !ok {
		return nil, err
	}
	replay.remember(subject)
	return subject, nil
}

// DecayWeight returns a continuously-decaying trust weight in [0,1].
func DecayWeight(elapsedEpochs int64, halfLifeEpochs float64, form string) (float64, error) {
	if elapsedEpochs < 0 {
		return 0, errors.New("robotics: elapsedEpochs must be non-negative")
	}
	if halfLifeEpochs <= 0 {
		return 0, errors.New("robotics: halfLifeEpochs must be positive")
	}
	e := float64(elapsedEpochs)
	switch form {
	case "exponential":
		return math.Pow(0.5, e/halfLifeEpochs), nil
	case "linear":
		return math.Max(0, 1-e/(2*halfLifeEpochs)), nil
	default:
		return 0, errors.New("robotics: unknown decay form")
	}
}

// DefaultWeightThreshold returns the default minimum trust weight per tier.
func DefaultWeightThreshold(tier string) float64 {
	switch tierOrCritical(tier) {
	case ConsequenceRoutine:
		return 0.1
	case ConsequenceSensitive:
		return 0.5
	default:
		return 0.9
	}
}

// DecayPermits admits an action only if the decayed weight meets the tier threshold.
func DecayPermits(elapsedEpochs int64, halfLifeEpochs float64, tier, form string, thresholdOverride *float64) (bool, error) {
	w, err := DecayWeight(elapsedEpochs, halfLifeEpochs, form)
	if err != nil {
		return false, err
	}
	need := DefaultWeightThreshold(tier)
	if thresholdOverride != nil {
		need = *thresholdOverride
	}
	return w >= need, nil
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
	gap := math.Abs(measuredRangeM - ExpectedRangeM(verifierPosition, claimedPeerPosition))
	return !math.IsNaN(gap) && !math.IsInf(gap, 0) && !math.IsNaN(toleranceM) && !math.IsInf(toleranceM, 0) && gap <= toleranceM
}

func finiteVec3(v any) ([3]float64, bool) {
	arr, ok := v.([]any)
	if !ok || len(arr) != 3 {
		return [3]float64{}, false
	}
	var out [3]float64
	for i, x := range arr {
		f, ok := FiniteNumber(x)
		if !ok {
			return [3]float64{}, false
		}
		out[i] = f
	}
	return out, true
}

func finite3(v [3]float64) bool {
	for _, x := range v {
		if math.IsNaN(x) || math.IsInf(x, 0) {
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
}

// BuildPresenceAttestation builds a signed channel-geometry presence attestation.
func BuildPresenceAttestation(s *signer.Signer, opts BuildPresenceOptions) (map[string]any, error) {
	geometry := map[string]any{
		"claimedPosition": vec3Slice(opts.ClaimedPosition),
		"measuredRangeM":  opts.MeasuredRangeM,
		"toleranceM":      opts.ToleranceM,
	}
	if opts.ClaimedVelocity != nil {
		geometry["claimedVelocity"] = vec3Slice(*opts.ClaimedVelocity)
	}
	return signSubject(s, PresenceAttestationType, map[string]any{"id": opts.PeerDID, "nonce": opts.Nonce, "geometry": geometry})
}

// VerifyPresenceAttestation verifies a presence attestation: the proof bound
// to its issuer, the Replay nonce rule, and that the measured range agrees with
// the claimed position relative to verifierPosition, within the smaller of the
// signed tolerance and maxToleranceM (0 = DefaultMaxToleranceM). All geometry
// must be finite. On success the nonce is remembered.
func VerifyPresenceAttestation(att map[string]any, keys Keys, verifierPosition [3]float64, maxToleranceM float64, replay *Replay, now time.Time) (map[string]any, error) {
	if maxToleranceM == 0 {
		maxToleranceM = DefaultMaxToleranceM
	}
	if math.IsNaN(maxToleranceM) || math.IsInf(maxToleranceM, 0) {
		return nil, errors.New("robotics: max_tolerance_m must be a finite number")
	}
	if replay == nil {
		return nil, errors.New("robotics: replay rules are required")
	}
	subject := boundSubject(att, keys, PresenceAttestationType, now)
	if subject == nil {
		return nil, nil
	}
	if ok, err := replay.nonceOK(subject["nonce"]); err != nil || !ok {
		return nil, err
	}
	geometry, ok := subject["geometry"].(map[string]any)
	if !ok {
		return nil, nil
	}
	claimed, ok := finiteVec3(geometry["claimedPosition"])
	if !ok || !finite3(verifierPosition) {
		return nil, nil
	}
	measured, ok := FiniteNumber(geometry["measuredRangeM"])
	if !ok {
		return nil, nil
	}
	tolerance, ok := FiniteNumber(geometry["toleranceM"])
	if !ok || tolerance < 0 {
		return nil, nil
	}
	// The signed tolerance never widens past the verifier's own limit.
	if !CheckPresence(verifierPosition, claimed, measured, math.Min(tolerance, maxToleranceM)) {
		return nil, nil
	}
	replay.remember(subject)
	return subject, nil
}

// ---- PAD-109: ephemeris-scoped authority ----------------------------------

// RegionContains reports whether position lies inside the region predicate.
func RegionContains(region map[string]any, position [3]float64) (bool, error) {
	switch region["type"] {
	case "sphere":
		center, ok := asVec3(region["centerM"])
		radius, ok2 := asFloat(region["radiusM"])
		if !ok || !ok2 {
			return false, errors.New("robotics: sphere needs centerM and radiusM")
		}
		if radius < 0 {
			return false, errors.New("robotics: radiusM must be non-negative")
		}
		return ExpectedRangeM(position, center) <= radius, nil
	case "box":
		lo, ok := asVec3(region["minM"])
		hi, ok2 := asVec3(region["maxM"])
		if !ok || !ok2 {
			return false, errors.New("robotics: box needs minM and maxM")
		}
		for i := 0; i < 3; i++ {
			if position[i] < lo[i] || position[i] > hi[i] {
				return false, nil
			}
		}
		return true, nil
	case "altitudeBand":
		lo, ok := asFloat(region["minM"])
		hi, ok2 := asFloat(region["maxM"])
		if !ok || !ok2 {
			return false, errors.New("robotics: altitudeBand needs minM and maxM")
		}
		return lo <= position[2] && position[2] <= hi, nil
	default:
		return false, errors.New("robotics: unknown region type")
	}
}

// RegionAttenuates reports whether child is fully contained in parent.
func RegionAttenuates(parent, child map[string]any) (bool, error) {
	if parent["type"] != child["type"] {
		return false, nil
	}
	switch parent["type"] {
	case "sphere":
		pc, ok1 := asVec3(parent["centerM"])
		cc, ok2 := asVec3(child["centerM"])
		pr, ok3 := asFloat(parent["radiusM"])
		cr, ok4 := asFloat(child["radiusM"])
		if !ok1 || !ok2 || !ok3 || !ok4 {
			return false, nil
		}
		if pr < 0 || cr < 0 {
			return false, errors.New("robotics: radii must be non-negative")
		}
		return ExpectedRangeM(cc, pc)+cr <= pr, nil
	case "box":
		plo, o1 := asVec3(parent["minM"])
		phi, o2 := asVec3(parent["maxM"])
		clo, o3 := asVec3(child["minM"])
		chi, o4 := asVec3(child["maxM"])
		if !o1 || !o2 || !o3 || !o4 {
			return false, nil
		}
		for i := 0; i < 3; i++ {
			if plo[i] > clo[i] || chi[i] > phi[i] {
				return false, nil
			}
		}
		return true, nil
	case "altitudeBand":
		plo, o1 := asFloat(parent["minM"])
		phi, o2 := asFloat(parent["maxM"])
		clo, o3 := asFloat(child["minM"])
		chi, o4 := asFloat(child["maxM"])
		if !o1 || !o2 || !o3 || !o4 {
			return false, nil
		}
		return plo <= clo && chi <= phi, nil
	default:
		return false, errors.New("robotics: unknown region type")
	}
}

// BuildGeoscopedGrantOptions configures BuildGeoscopedGrant.
type BuildGeoscopedGrantOptions struct {
	HolderDID     string
	GrantID       string
	Region        map[string]any
	PhysicalScope map[string]any
	ParentGrantID string
}

// BuildGeoscopedGrant builds a signed EphemerisScopedGrantCredential.
func BuildGeoscopedGrant(s *signer.Signer, opts BuildGeoscopedGrantOptions) (map[string]any, error) {
	if opts.GrantID == "" {
		return nil, errors.New("robotics: grantId is required")
	}
	if _, err := RegionContains(opts.Region, [3]float64{0, 0, 0}); err != nil {
		return nil, err
	}
	subject := map[string]any{"id": opts.HolderDID, "grantId": opts.GrantID, "region": opts.Region}
	if opts.PhysicalScope != nil {
		subject["physicalScope"] = opts.PhysicalScope
	}
	if opts.ParentGrantID != "" {
		subject["parentGrantId"] = opts.ParentGrantID
	}
	return signSubject(s, GeoscopedGrantType, subject)
}

// VerifyGeoscopedGrant verifies the proof and (when parentRegion != nil) attenuation.
func VerifyGeoscopedGrant(cred map[string]any, keys Keys, parentRegion map[string]any, now time.Time) map[string]any {
	subject := boundSubject(cred, keys, GeoscopedGrantType, now)
	if subject == nil {
		return nil
	}
	region, ok := subject["region"].(map[string]any)
	if !ok {
		return nil
	}
	if parentRegion != nil {
		att, err := RegionAttenuates(parentRegion, region)
		if err != nil || !att {
			return nil
		}
	}
	return subject
}

// GeoscopePermits reports whether a verified grant permits action at position.
func GeoscopePermits(subject map[string]any, position [3]float64) bool {
	region, ok := subject["region"].(map[string]any)
	if !ok {
		return false
	}
	res, err := RegionContains(region, position)
	return err == nil && res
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
	rPred, _, err := PropagateTwoBody(priorPosition, priorVelocity, elapsedSeconds, mu)
	if err != nil {
		return false, err
	}
	return ExpectedRangeM(claimedPosition, rPred) <= maxDeltaVMps*elapsedSeconds+toleranceM, nil
}

// KinematicallyReachable dispatches on the envelope: surface, orbital ball, or two-body.
func KinematicallyReachable(priorPosition, claimedPosition [3]float64, elapsedSeconds float64, envelope map[string]any, priorVelocity *[3]float64, toleranceM float64) (bool, error) {
	if elapsedSeconds < 0 {
		return false, errors.New("robotics: elapsedSeconds must be non-negative")
	}
	if envelope["model"] == "two-body" {
		if priorVelocity == nil {
			return false, errors.New("robotics: two-body model requires priorVelocity")
		}
		mu := MuEarth
		if m, ok := asFloat(envelope["muM3S2"]); ok {
			mu = m
		}
		dv := 0.0
		if d, ok := asFloat(envelope["maxDeltaVMps"]); ok {
			dv = d
		}
		return ReachableTwoBody(priorPosition, *priorVelocity, claimedPosition, elapsedSeconds, mu, dv, toleranceM)
	}
	d := ExpectedRangeM(priorPosition, claimedPosition)
	var reach float64
	if dv, ok := asFloat(envelope["maxDeltaVMps"]); ok {
		v0 := 0.0
		if priorVelocity != nil {
			v0 = norm3(*priorVelocity)
		}
		reach = (v0 + dv) * elapsedSeconds
	} else {
		ms, _ := asFloat(envelope["maxSpeedMps"])
		reach = ms * elapsedSeconds
	}
	return d <= reach+toleranceM, nil
}

// ---- PAD-113: distributed proof of location -------------------------------

// BuildRangeObservation signs one observer's measured range to a target.
func BuildRangeObservation(s *signer.Signer, targetDID string, observerPosition [3]float64, measuredRangeM float64, nonce string, epoch int64) (map[string]any, error) {
	return signSubject(s, RangeObservationType, map[string]any{
		"id":               targetDID,
		"observer":         s.DID(),
		"observerPosition": vec3Slice(observerPosition),
		"measuredRangeM":   measuredRangeM,
		"nonce":            nonce,
		"epoch":            epoch,
	})
}

// VerifyRangeObservation verifies an observer's signed range observation.
func VerifyRangeObservation(obs map[string]any, observerKeys Keys, now time.Time) map[string]any {
	return boundRole(obs, observerKeys, RangeObservationType, now, "observer")
}

func rangeConsistent(s map[string]any, p [3]float64, toleranceM float64) bool {
	obs, ok := finiteVec3(s["observerPosition"])
	if !ok {
		return false
	}
	measured, ok := FiniteNumber(s["measuredRangeM"])
	if !ok {
		return false
	}
	gap := math.Abs(measured - ExpectedRangeM(obs, p))
	return !math.IsNaN(gap) && !math.IsInf(gap, 0) && gap <= toleranceM
}

// CountConsistent counts the DISTINCT observers whose range observation is
// consistent with claimedPosition (|measured - dist(observer, claimed)| <=
// tolerance). verified holds (issuer, subject) pairs; an observation counts
// for its verified issuer only, when it names that issuer as observer, and
// each observer counts once. When targetDID is not "", only observations of
// that target count.
func CountConsistent(verified []VerifiedPair, claimedPosition [3]float64, toleranceM float64, targetDID string) (int, error) {
	if math.IsNaN(toleranceM) || math.IsInf(toleranceM, 0) || toleranceM < 0 {
		return 0, errors.New("robotics: tolerance_m must be a finite non-negative number")
	}
	if !finite3(claimedPosition) {
		return 0, errors.New("robotics: claimed_position must be finite")
	}
	observers := map[string]bool{}
	for _, p := range wellFormedPairs(verified) {
		if o, ok := p.Subject["observer"].(string); !ok || o != p.Issuer {
			continue
		}
		if targetDID != "" && p.Subject["id"] != targetDID {
			continue
		}
		if rangeConsistent(p.Subject, claimedPosition, toleranceM) {
			observers[p.Issuer] = true
		}
	}
	return len(observers), nil
}

// LocationConfirmed reports whether at least threshold distinct observers are
// consistent with the claimed position.
func LocationConfirmed(verified []VerifiedPair, claimedPosition [3]float64, toleranceM float64, threshold int, targetDID string) (bool, error) {
	if threshold <= 0 {
		return false, errors.New("robotics: threshold must be a positive integer")
	}
	n, err := CountConsistent(verified, claimedPosition, toleranceM, targetDID)
	if err != nil {
		return false, err
	}
	return n >= threshold, nil
}

// BuildProofOfLocation issues a combiner proof-of-location credential.
func BuildProofOfLocation(s *signer.Signer, targetDID string, position [3]float64, observerDIDs []string, epoch int64) (map[string]any, error) {
	obs := make([]any, len(observerDIDs))
	for i, d := range observerDIDs {
		obs[i] = d
	}
	return signSubject(s, ProofOfLocationType, map[string]any{"id": targetDID, "position": vec3Slice(position), "observers": obs, "epoch": epoch})
}

// ---- PAD-121: narrow-beam presence ----------------------------------------

// WithinBeam reports whether peerDirection lies within half the beamwidth.
func WithinBeam(pointing, peerDirection [3]float64, beamwidthRad float64) bool {
	if beamwidthRad < 0 {
		return false
	}
	na, nb := norm3(pointing), norm3(peerDirection)
	if na == 0 || nb == 0 {
		return false
	}
	cos := dot3(pointing, peerDirection) / (na * nb)
	if cos > 1 {
		cos = 1
	} else if cos < -1 {
		cos = -1
	}
	return math.Acos(cos) <= beamwidthRad/2
}

// BuildBeamPresence signs a narrow-beam presence attestation.
func BuildBeamPresence(s *signer.Signer, peerDID, nonce string, pointing [3]float64, beamwidthRad float64) (map[string]any, error) {
	return signSubject(s, BeamPresenceType, map[string]any{"id": peerDID, "nonce": nonce, "pointing": vec3Slice(pointing), "beamwidthRad": beamwidthRad})
}

// VerifyBeamPresence verifies a beam presence attestation: the proof bound to
// its issuer, the Replay nonce rule, and that peerDirection lies within the
// smaller of the signed beam width and maxBeamwidthRad (0 =
// DefaultMaxBeamwidthRad). All geometry must be finite. On success the nonce is
// remembered.
func VerifyBeamPresence(att map[string]any, keys Keys, peerDirection [3]float64, maxBeamwidthRad float64, replay *Replay, now time.Time) (map[string]any, error) {
	if maxBeamwidthRad == 0 {
		maxBeamwidthRad = DefaultMaxBeamwidthRad
	}
	if replay == nil {
		return nil, errors.New("robotics: replay rules are required")
	}
	subject := boundSubject(att, keys, BeamPresenceType, now)
	if subject == nil {
		return nil, nil
	}
	if ok, err := replay.nonceOK(subject["nonce"]); err != nil || !ok {
		return nil, err
	}
	pointing, ok := finiteVec3(subject["pointing"])
	if !ok {
		return nil, nil
	}
	beamwidth, ok := FiniteNumber(subject["beamwidthRad"])
	if !ok || beamwidth < 0 || !finite3(peerDirection) {
		return nil, nil
	}
	// The signed beam never widens past the verifier's own limit.
	if !WithinBeam(pointing, peerDirection, math.Min(beamwidth, maxBeamwidthRad)) {
		return nil, nil
	}
	replay.remember(subject)
	return subject, nil
}

// ---- PAD-112: conditional dead-man revocation -----------------------------

// BuildConditionalRevocation pre-signs a dead-man revocation.
func BuildConditionalRevocation(s *signer.Signer, targetCredentialID, subjectDID string, deadlineEpoch int64) (map[string]any, error) {
	if targetCredentialID == "" {
		return nil, errors.New("robotics: targetCredentialId is required")
	}
	if deadlineEpoch < 0 {
		return nil, errors.New("robotics: deadlineEpoch must be non-negative")
	}
	return signSubject(s, ConditionalRevocationType, map[string]any{
		"id":                 subjectDID,
		"targetCredentialId": targetCredentialID,
		"deadlineEpoch":      deadlineEpoch,
		"renewalPredicate":   "renewal_epoch_gte_deadline",
	})
}

// VerifyConditionalRevocation verifies the authority's proof bound to the
// issuer, a string targetCredentialId, and an integer deadlineEpoch.
func VerifyConditionalRevocation(cred map[string]any, authorityKeys Keys, now time.Time) map[string]any {
	subject := boundSubject(cred, authorityKeys, ConditionalRevocationType, now)
	if subject == nil {
		return nil
	}
	if _, ok := subject["targetCredentialId"].(string); !ok {
		return nil
	}
	if _, ok := StrictInt(subject["deadlineEpoch"]); !ok {
		return nil
	}
	return subject
}

// RevocationRenewalType is a signed renewal of a dead-man revocation's target.
const RevocationRenewalType = "ConditionalRevocationRenewal"

// BuildRevocationRenewal signs a renewal of targetCredentialID at renewalEpoch,
// cancelling a dead-man revocation whose deadline is at or before it.
func BuildRevocationRenewal(s *signer.Signer, targetCredentialID, subjectDID string, renewalEpoch int64) (map[string]any, error) {
	if targetCredentialID == "" || subjectDID == "" {
		return nil, errors.New("robotics: target_credential_id and subject_did are required")
	}
	if renewalEpoch < 0 {
		return nil, errors.New("robotics: renewal_epoch must be a non-negative integer")
	}
	return signSubject(s, RevocationRenewalType, map[string]any{
		"id": subjectDID, "targetCredentialId": targetCredentialID, "renewalEpoch": renewalEpoch,
	})
}

// ConditionalRevocationActive reports whether the dead-man revocation has
// fired: the deadline passed and no renewal at or beyond the deadline was
// observed. Only verified renewals count (pairs from CollectVerified over
// RevocationRenewalType), issued by authorityDID (required when renewals are
// given), naming the same target and subject.
func ConditionalRevocationActive(subject map[string]any, currentEpoch int64, authorityDID string, verifiedRenewals []VerifiedPair) (bool, error) {
	deadline, ok := StrictInt(subject["deadlineEpoch"])
	if !ok {
		return false, errors.New("robotics: subject missing integer deadlineEpoch")
	}
	if currentEpoch <= deadline {
		return false, nil
	}
	if len(verifiedRenewals) > 0 && authorityDID == "" {
		return false, errors.New("robotics: authority_did is required to weigh renewals")
	}
	for _, p := range wellFormedPairs(verifiedRenewals) {
		if p.Issuer != authorityDID || !sameJSON(p.Subject, subject, "targetCredentialId") || !sameJSON(p.Subject, subject, "id") {
			continue
		}
		if e, ok := StrictInt(p.Subject["renewalEpoch"]); ok && e >= deadline {
			return false, nil
		}
	}
	return true, nil
}

// ---- PAD-120: dynamic revocation accumulator (sparse Merkle tree) ----------

const smtDepth = 256

func sha256sum(parts ...[]byte) [32]byte {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

var (
	emptyLeaf   [32]byte
	revokedLeaf = sha256sum([]byte("vouch:smt:revoked-leaf:v1"))
	smtDefaults [smtDepth + 1][32]byte
	smtOnce     sync.Once
)

func initDefaults() {
	smtOnce.Do(func() {
		smtDefaults[smtDepth] = emptyLeaf
		for i := smtDepth - 1; i >= 0; i-- {
			smtDefaults[i] = sha256sum(smtDefaults[i+1][:], smtDefaults[i+1][:])
		}
	})
}

func smtKey(credentialID string) [32]byte { return sha256sum([]byte(credentialID)) }

func smtBit(key [32]byte, level int) byte { return (key[level>>3] >> (7 - (level & 7))) & 1 }

func smtNode(level int, keys [][32]byte) [32]byte {
	if len(keys) == 0 {
		return smtDefaults[level]
	}
	if level == smtDepth {
		return revokedLeaf
	}
	var left, right [][32]byte
	for _, k := range keys {
		if smtBit(k, level) == 0 {
			left = append(left, k)
		} else {
			right = append(right, k)
		}
	}
	l := smtNode(level+1, left)
	r := smtNode(level+1, right)
	return sha256sum(l[:], r[:])
}

// SparseMerkleTree is a dynamic revocation accumulator over the revoked set.
type SparseMerkleTree struct {
	revoked map[[32]byte]struct{}
}

// NewSparseMerkleTree returns an empty accumulator.
func NewSparseMerkleTree() *SparseMerkleTree {
	initDefaults()
	return &SparseMerkleTree{revoked: map[[32]byte]struct{}{}}
}

// Revoke marks a credential id as revoked.
func (t *SparseMerkleTree) Revoke(credentialID string) { t.revoked[smtKey(credentialID)] = struct{}{} }

// Unrevoke clears a credential id.
func (t *SparseMerkleTree) Unrevoke(credentialID string) { delete(t.revoked, smtKey(credentialID)) }

// IsRevoked reports whether a credential id is revoked.
func (t *SparseMerkleTree) IsRevoked(credentialID string) bool {
	_, ok := t.revoked[smtKey(credentialID)]
	return ok
}

func (t *SparseMerkleTree) keys() [][32]byte {
	out := make([][32]byte, 0, len(t.revoked))
	for k := range t.revoked {
		out = append(out, k)
	}
	return out
}

// Root returns the sparse-Merkle root.
func (t *SparseMerkleTree) Root() [32]byte { return smtNode(0, t.keys()) }

// RootMultibase returns the multibase-encoded root.
func (t *SparseMerkleTree) RootMultibase() string {
	r := t.Root()
	return mb64(r[:])
}

// NonRevocationProof builds a compressed non-membership proof.
func (t *SparseMerkleTree) NonRevocationProof(credentialID string) map[string]any {
	key := smtKey(credentialID)
	keys := t.keys()
	bitmap := make([]byte, smtDepth/8)
	siblings := []any{}
	for level := 0; level < smtDepth; level++ {
		var left, right [][32]byte
		for _, k := range keys {
			if smtBit(k, level) == 0 {
				left = append(left, k)
			} else {
				right = append(right, k)
			}
		}
		var sib [32]byte
		if smtBit(key, level) == 0 {
			sib = smtNode(level+1, right)
			keys = left
		} else {
			sib = smtNode(level+1, left)
			keys = right
		}
		if sib != smtDefaults[level+1] {
			bitmap[level>>3] |= 1 << (7 - (level & 7))
			siblings = append(siblings, mb64(sib[:]))
		}
	}
	return map[string]any{"bitmap": mb64(bitmap), "siblings": siblings}
}

// VerifyNonRevocationProof verifies a non-membership proof against root.
func VerifyNonRevocationProof(credentialID string, proof map[string]any, root [32]byte) bool {
	initDefaults()
	key := smtKey(credentialID)
	bitmapStr, ok := proof["bitmap"].(string)
	if !ok {
		return false
	}
	bitmap, err := unmb64(bitmapStr)
	if err != nil || len(bitmap) != smtDepth/8 {
		return false
	}
	sibsRaw, ok := proof["siblings"].([]any)
	if !ok {
		return false
	}
	sibList := make([][32]byte, 0, len(sibsRaw))
	for _, s := range sibsRaw {
		str, ok := s.(string)
		if !ok {
			return false
		}
		b, err := unmb64(str)
		if err != nil || len(b) != 32 {
			return false
		}
		var a [32]byte
		copy(a[:], b)
		sibList = append(sibList, a)
	}
	var sibByLevel [smtDepth][32]byte
	idx := 0
	for level := 0; level < smtDepth; level++ {
		if (bitmap[level>>3]>>(7-(level&7)))&1 == 1 {
			if idx >= len(sibList) {
				return false
			}
			sibByLevel[level] = sibList[idx]
			idx++
		} else {
			sibByLevel[level] = smtDefaults[level+1]
		}
	}
	if idx != len(sibList) {
		return false
	}
	current := emptyLeaf
	for level := smtDepth - 1; level >= 0; level-- {
		sib := sibByLevel[level]
		if smtBit(key, level) == 0 {
			current = sha256sum(current[:], sib[:])
		} else {
			current = sha256sum(sib[:], current[:])
		}
	}
	return current == root
}

// BuildRevocationAccumulatorRoot signs the current accumulator root.
func BuildRevocationAccumulatorRoot(s *signer.Signer, tree *SparseMerkleTree, epoch int64) (map[string]any, error) {
	if epoch < 0 {
		return nil, errors.New("robotics: epoch must be non-negative")
	}
	return signSubject(s, RevocationAccumulatorType, map[string]any{"id": s.DID(), "epoch": epoch, "revocationRoot": tree.RootMultibase()})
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
	r := boundTypedDTN(signedRoot, authorityKeys, RevocationAccumulatorType, opts.Now)
	if !r.OK || r.Subject["id"] != r.Issuer {
		return false, 0, nil
	}
	ok, err := EpochAcceptable(r.Subject["epoch"], opts.VerifierEpoch, opts.Tier, opts.MaxEpochGap, opts.SeenEpoch)
	if err != nil || !ok {
		return false, 0, err
	}
	epoch, _ := StrictInt(r.Subject["epoch"])
	rootMb, ok := r.Subject["revocationRoot"].(string)
	if !ok {
		return false, 0, nil
	}
	b, err := unmb64(rootMb)
	if err != nil || len(b) != 32 || proof == nil {
		return false, 0, nil
	}
	var root [32]byte
	copy(root[:], b)
	if !VerifyNonRevocationProof(credentialID, proof, root) {
		return false, 0, nil
	}
	return true, epoch, nil
}

// ---- PAD-110/111/116: quarantine, quorum, key continuity ------------------

// BuildDistressAttestation signs evidence-bound distress against a target.
func BuildDistressAttestation(s *signer.Signer, targetDID, reason, evidenceRef string, epoch int64) (map[string]any, error) {
	if targetDID == "" || reason == "" || evidenceRef == "" {
		return nil, errors.New("robotics: targetDid, reason, evidenceRef required")
	}
	return signSubject(s, DistressType, map[string]any{"id": targetDID, "observer": s.DID(), "reason": reason, "evidenceRef": evidenceRef, "epoch": epoch})
}

// VerifyDistressAttestation verifies an observer's distress attestation bound
// to the observer as issuer (the subject's observer must be the issuer).
func VerifyDistressAttestation(att map[string]any, observerKeys Keys, now time.Time) map[string]any {
	return boundRole(att, observerKeys, DistressType, now, "observer")
}

// distinctByKey counts how many of dids have distinct keys (when keys maps
// DIDs to keys); a DID with no key on file stands for itself.
func distinctByKey(dids map[string]bool, keys map[string]ed25519.PublicKey) int {
	if keys == nil {
		return len(dids)
	}
	sorted := make([]string, 0, len(dids))
	for d := range dids {
		sorted = append(sorted, d)
	}
	sort.Strings(sorted)
	seen := map[string]bool{}
	count := 0
	for _, did := range sorted {
		raw := did
		if k, ok := keys[did]; ok && len(k) == ed25519.PublicKeySize {
			raw = "\x00key:" + string(k)
		}
		if !seen[raw] {
			seen[raw] = true
			count++
		}
	}
	return count
}

// IsQuarantined reports whether at least threshold distinct attested members
// signed distress against targetDID within the inclusive epoch window
// (required, so a quarantine lapses once its distress ages out). verified
// holds (issuer, subject) pairs (type DistressAttestation); the count is over
// verified issuers in memberDIDs whose subject names them as observer. When
// keys maps DIDs to keys, members that share one key count once.
func IsQuarantined(verified []VerifiedPair, targetDID string, threshold int, memberDIDs map[string]bool, window [2]int64, keys map[string]ed25519.PublicKey) (bool, error) {
	if threshold <= 0 {
		return false, errors.New("robotics: threshold must be a positive integer")
	}
	if window[0] > window[1] {
		return false, errors.New("robotics: window must be (first_epoch, last_epoch) integers")
	}
	signers := map[string]bool{}
	for _, p := range wellFormedPairs(verified) {
		if p.Subject["id"] != targetDID || p.Subject["observer"] != p.Issuer || !memberDIDs[p.Issuer] {
			continue
		}
		e, ok := StrictInt(p.Subject["epoch"])
		if !ok || e < window[0] || e > window[1] {
			continue
		}
		signers[p.Issuer] = true
	}
	return distinctByKey(signers, keys) >= threshold, nil
}

// BuildTrustStateUpdate signs an anchor's trust-state change.
func BuildTrustStateUpdate(s *signer.Signer, scope string, change map[string]any, epoch int64, failureDomain string) (map[string]any, error) {
	if scope == "" || failureDomain == "" {
		return nil, errors.New("robotics: scope and failureDomain required")
	}
	return signSubject(s, TrustStateUpdateType, map[string]any{"id": s.DID(), "scope": scope, "change": change, "epoch": epoch, "failureDomain": failureDomain})
}

// VerifyTrustStateUpdate verifies an anchor's trust-state update bound to the
// anchor as issuer (the subject id must be the issuer).
func VerifyTrustStateUpdate(update map[string]any, anchorKeys Keys, now time.Time) map[string]any {
	return boundRole(update, anchorKeys, TrustStateUpdateType, now, "id")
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
// be nil). At least threshold distinct failure domains must sign.
func AcceptTrustStateUpdate(updates []map[string]any, anchors []TrustAnchor, currentEpoch int64, threshold int, accepted map[string]bool, now time.Time) (bool, error) {
	if threshold <= 0 {
		return false, errors.New("robotics: threshold must be a positive integer")
	}
	keys := map[string]ed25519.PublicKey{}
	domainOf := map[string]string{}
	for _, a := range anchors {
		if strings.HasPrefix(a.DID, "did:") && a.FailureDomain != "" {
			keys[a.DID] = a.PublicKey
			domainOf[a.DID] = a.FailureDomain
		}
	}
	if len(keys) == 0 {
		return false, nil
	}
	agreed := ""
	var agreedSubject map[string]any
	signers := map[string]bool{}
	for _, u := range updates {
		subject := VerifyTrustStateUpdate(u, KeyMap(keys), now)
		if subject == nil {
			continue
		}
		triple := jcsKey(subject["scope"]) + "|" + jcsKey(subject["change"]) + "|" + jcsKey(subject["epoch"])
		if agreedSubject == nil {
			agreed, agreedSubject = triple, subject
		} else if triple != agreed {
			return false, nil
		}
		if id, ok := subject["id"].(string); ok {
			signers[id] = true
		}
	}
	if agreedSubject == nil {
		return false, nil
	}
	scope, ok := agreedSubject["scope"].(string)
	if !ok {
		return false, nil
	}
	epoch, ok := StrictInt(agreedSubject["epoch"])
	if !ok || epoch <= currentEpoch {
		return false, nil
	}
	key := scope + "\x00" + strconv.FormatInt(epoch, 10)
	if accepted != nil && accepted[key] {
		return false, nil
	}
	domains := map[string]bool{}
	for d := range signers {
		if fd, ok := domainOf[d]; ok {
			domains[fd] = true
		}
	}
	if len(domains) < threshold {
		return false, nil
	}
	if accepted != nil {
		accepted[key] = true
	}
	return true, nil
}

// AcceptedTrustUpdateKey is the key AcceptTrustStateUpdate records in its
// accepted set for (scope, epoch).
func AcceptedTrustUpdateKey(scope string, epoch int64) string {
	return scope + "\x00" + strconv.FormatInt(epoch, 10)
}

// jcsKey is the canonical JSON of v ("" = absent or not canonicalizable).
func jcsKey(v any) string {
	if v == nil {
		return "absent"
	}
	c, err := signer.Canonicalize(v)
	if err != nil {
		return ""
	}
	return string(c)
}

// BuildKeyContinuityPredelegation pre-delegates a threshold of members to
// re-issue missionCredentialID inside the inclusive epochWindow.
func BuildKeyContinuityPredelegation(s *signer.Signer, missionCredentialID string, memberDIDs []string, threshold int, epochWindow [2]int64) (map[string]any, error) {
	if epochWindow[0] > epochWindow[1] {
		return nil, errors.New("robotics: epoch_window must be (first_epoch, last_epoch) integers")
	}
	set := map[string]struct{}{}
	for _, m := range memberDIDs {
		set[m] = struct{}{}
	}
	members := make([]string, 0, len(set))
	for m := range set {
		members = append(members, m)
	}
	sort.Strings(members)
	if threshold <= 0 || threshold > len(members) {
		return nil, errors.New("robotics: threshold must be in 1..=len(members)")
	}
	membersAny := make([]any, len(members))
	for i, m := range members {
		membersAny[i] = m
	}
	return signSubject(s, KeyContinuityPredelType, map[string]any{
		"id": missionCredentialID, "members": membersAny, "threshold": threshold,
		"epochWindow": []any{epochWindow[0], epochWindow[1]}, "bound": "preserve_or_narrow",
	})
}

// BuildContinuityApproval signs a member's approval of a re-issuance.
func BuildContinuityApproval(s *signer.Signer, reissuanceID, supersedes string, epoch int64) (map[string]any, error) {
	return signSubject(s, ContinuityApprovalType, map[string]any{"id": reissuanceID, "member": s.DID(), "supersedes": supersedes, "epoch": epoch})
}

// KeyContinuityCheck carries the inputs of VerifyKeyContinuity.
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
	r := verifyBound(c.Predelegation, c.AuthorityKeys, KeyContinuityPredelType, WindowIfPresent, c.Now)
	if !r.OK {
		return false
	}
	pre := r.Subject
	if c.Supersedes == "" || pre["id"] != c.Supersedes {
		return false
	}
	memberList, ok := strictStrSlice(pre["members"])
	if !ok {
		return false
	}
	threshold, ok := StrictInt(pre["threshold"])
	if !ok || threshold <= 0 {
		return false
	}
	w, ok := pre["epochWindow"].([]any)
	if !ok || len(w) != 2 {
		return false
	}
	lo, ok1 := StrictInt(w[0])
	hi, ok2 := StrictInt(w[1])
	if !ok1 || !ok2 || lo > hi {
		return false
	}
	approvers := map[string]bool{}
	for _, approval := range c.Approvals {
		// The members come from the authority's verified pre-delegation, so they
		// are a named set: did:key members verify under their own keys.
		v := VerifyRoboticsCredential(approval, KeyMap(c.MemberKeys), ContinuityApprovalType, VerifyOptions{Window: WindowIfPresent, Now: c.Now, TrustedIssuers: StringSet(memberList)})
		if !v.OK || v.Subject["member"] != v.Issuer || !containsStr(memberList, v.Issuer) {
			continue
		}
		if v.Subject["id"] != c.ReissuanceID || v.Subject["supersedes"] != c.Supersedes {
			continue
		}
		e, ok := StrictInt(v.Subject["epoch"])
		if !ok || e < lo || e > hi {
			continue
		}
		approvers[v.Issuer] = true
	}
	if int64(distinctByKey(approvers, c.MemberKeys)) < threshold {
		return false
	}
	if pre["bound"] != "preserve_or_narrow" {
		return false
	}
	if c.SupersededCredential == nil || c.ReissuedCredential == nil {
		return false
	}
	if c.SupersededCredential["id"] != c.Supersedes || c.ReissuedCredential["id"] != c.ReissuanceID {
		return false
	}
	return PreservesOrNarrows(c.SupersededCredential, c.ReissuedCredential, r.Issuer)
}

// reissueFields are the top-level fields a re-issuance may change, each
// checked by its own rule in PreservesOrNarrows.
var reissueFields = map[string]bool{
	"id": true, "proof": true, "issuer": true, "type": true, "validFrom": true,
	"validUntil": true, "credentialSubject": true, "credentialStatus": true,
}

// PreservesOrNarrows reports whether reissued grants nothing original did not:
//
//   - the issuer is the original's (absent in both counts as the same), or
//     authorityDID when it is not "" (the authority that pre-delegated it);
//   - the same subject party and the same types;
//   - every field of the reissued subject exists in the original and is no
//     broader (a physicalScope must attenuate the original's, a list must be
//     a subset, anything else must be equal);
//   - credentialStatus is kept unchanged (same value, or absent in both), so
//     the re-issued credential stays revocable;
//   - when the original has a validFrom, the reissued one has one, no earlier;
//   - when the original has a validUntil, the reissued one has one, no later;
//   - no other top-level field is added or changed.
func PreservesOrNarrows(original, reissued map[string]any, authorityDID string) bool {
	oSub, ok1 := original["credentialSubject"].(map[string]any)
	rSub, ok2 := reissued["credentialSubject"].(map[string]any)
	if !ok1 || !ok2 {
		return false
	}
	if !sameJSON(oSub, rSub, "id") || !sameJSON(original, reissued, "type") {
		return false
	}
	oIss, rIss := IssuerID(original["issuer"]), IssuerID(reissued["issuer"])
	if rIss != oIss && (authorityDID == "" || rIss != authorityDID) {
		return false
	}
	if !sameJSON(original, reissued, "credentialStatus") {
		return false
	}
	for key := range original {
		if !reissueFields[key] && !sameJSON(original, reissued, key) {
			return false
		}
	}
	for key := range reissued {
		if !reissueFields[key] && !sameJSON(original, reissued, key) {
			return false
		}
	}
	if _, present := original["validFrom"]; present {
		o, ok1 := TimeOf(original["validFrom"])
		r, ok2 := TimeOf(reissued["validFrom"])
		if !ok1 || !ok2 || r.Before(o) {
			return false
		}
	}
	for key, value := range rSub {
		base, present := oSub[key]
		if !present {
			return false
		}
		if key == "physicalScope" {
			vm, ok1 := value.(map[string]any)
			bm, ok2 := base.(map[string]any)
			if !ok1 || !ok2 || !Attenuates(bm, vm) {
				return false
			}
			continue
		}
		vl, ok1 := value.([]any)
		bl, ok2 := base.([]any)
		if ok1 && ok2 {
			have := map[string]bool{}
			for _, b := range bl {
				have[jcsKey(b)] = true
			}
			for _, v := range vl {
				if !have[jcsKey(v)] {
					return false
				}
			}
			continue
		}
		if jcsKey(value) != jcsKey(base) {
			return false
		}
	}
	if _, present := original["validUntil"]; present {
		o, ok1 := TimeOf(original["validUntil"])
		r, ok2 := TimeOf(reissued["validUntil"])
		if !ok1 || !ok2 || r.After(o) {
			return false
		}
	}
	return true
}

// ---- PAD-115/117/118: time-quality, autonomy, integrity -------------------

// DefaultTimeUncertaintyBudget returns the default max time uncertainty (s) per tier.
func DefaultTimeUncertaintyBudget(tier string) float64 {
	switch tierOrCritical(tier) {
	case ConsequenceRoutine:
		return 3600
	case ConsequenceSensitive:
		return 60
	default:
		return 1
	}
}

func checkEpochNonce(epoch int64, nonce string) error {
	if epoch < 0 {
		return errors.New("robotics: epoch must be a non-negative integer")
	}
	if nonce == "" {
		return errors.New("robotics: nonce is required")
	}
	return nil
}

func usableNum(v float64) bool { return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 }

// BuildTimeQualityAttestation signs a node's clock quality at epoch with a
// one-time nonce ("" generates one).
func BuildTimeQualityAttestation(s *signer.Signer, sourceClass string, sinceDisciplineS, uncertaintyS float64, epoch int64, nonce string) (map[string]any, error) {
	if !usableNum(uncertaintyS) || !usableNum(sinceDisciplineS) {
		return nil, errors.New("robotics: uncertainty_s and since_discipline_s must be finite and non-negative")
	}
	if nonce == "" {
		u, err := uuidV4()
		if err != nil {
			return nil, err
		}
		nonce = u
	}
	if err := checkEpochNonce(epoch, nonce); err != nil {
		return nil, err
	}
	return signSubject(s, TimeQualityType, map[string]any{
		"id": s.DID(), "sourceClass": sourceClass, "sinceDisciplineS": sinceDisciplineS,
		"uncertaintyS": uncertaintyS, "epoch": epoch, "nonce": nonce,
	})
}

// verifyNodeAttestation is the shared check for a node's self-attestation
// (time quality, integrity risk): bound proof, subject id = issuer (=
// expectedSubject when not ""), and the Replay epoch and nonce rules.
func verifyNodeAttestation(att map[string]any, keys Keys, expectedType string, replay *Replay, expectedSubject string, now time.Time) (map[string]any, error) {
	if replay == nil {
		return nil, errors.New("robotics: replay rules are required")
	}
	// A node attests about itself: with no key source, a did:key node verifies
	// only when expectedSubject names it.
	if expectedSubject != "" && keys.Pinned == "" {
		keys.Pinned = expectedSubject
	}
	r := boundTypedDTN(att, keys, expectedType, now)
	if !r.OK || r.Subject["id"] != r.Issuer {
		return nil, nil
	}
	if expectedSubject != "" && expectedSubject != r.Issuer {
		return nil, nil
	}
	if ok, err := replay.epochOK(r.Subject["epoch"]); err != nil || !ok {
		return nil, err
	}
	if ok, err := replay.nonceOK(r.Subject["nonce"]); err != nil || !ok {
		return nil, err
	}
	return r.Subject, nil
}

// VerifyTimeQualityAttestation verifies a time-quality attestation: bound to
// the node it describes, the Replay epoch and nonce rules (the nonce is
// remembered on success), and finite non-negative numbers.
func VerifyTimeQualityAttestation(att map[string]any, keys Keys, replay *Replay, expectedSubject string, now time.Time) (map[string]any, error) {
	subject, err := verifyNodeAttestation(att, keys, TimeQualityType, replay, expectedSubject, now)
	if subject == nil {
		return nil, err
	}
	u, ok1 := FiniteNumber(subject["uncertaintyS"])
	d, ok2 := FiniteNumber(subject["sinceDisciplineS"])
	if !ok1 || !ok2 || u < 0 || d < 0 {
		return nil, nil
	}
	replay.remember(subject)
	return subject, nil
}

// TimeQualityPermits admits a time-dependent decision only if uncertainty is
// within budget (finite numbers only).
func TimeQualityPermits(subject map[string]any, tier string, budgetOverride *float64) bool {
	unc, ok := FiniteNumber(subject["uncertaintyS"])
	if !ok || unc < 0 {
		return false
	}
	budget := DefaultTimeUncertaintyBudget(tier)
	if budgetOverride != nil {
		budget = *budgetOverride
	}
	return usableNum(budget) && unc <= budget
}

// ScheduleProblem says why a decay schedule's steps are invalid, or "": steps
// must be a non-empty list of {maxStalenessEpochs: int >= 0, physicalScope},
// thresholds strictly ascending, each scope well-formed and an attenuation of
// the one before (narrow only).
func ScheduleProblem(steps any) string {
	var arr []any
	switch x := steps.(type) {
	case []any:
		arr = x
	case []map[string]any:
		for _, m := range x {
			arr = append(arr, m)
		}
	}
	if len(arr) == 0 {
		return "steps must be a non-empty list"
	}
	var prevThresh int64 = -1
	var prevScope map[string]any
	for _, raw := range arr {
		st, ok := raw.(map[string]any)
		if !ok {
			return "each step must be an object"
		}
		t, ok := StrictInt(st["maxStalenessEpochs"])
		if !ok || t <= prevThresh {
			return "maxStalenessEpochs must be strictly ascending non-negative integers"
		}
		prevThresh = t
		scope, ok := st["physicalScope"].(map[string]any)
		if !ok || len(ScopeProblems(scope)) > 0 {
			return "each step needs a well-formed physicalScope object"
		}
		if prevScope != nil && !Attenuates(prevScope, scope) {
			return "each step's scope must attenuate the previous (narrow only)"
		}
		prevScope = scope
	}
	return ""
}

// BuildAutonomySchedule signs a decay schedule of attenuating steps.
func BuildAutonomySchedule(s *signer.Signer, subjectDID string, steps []map[string]any) (map[string]any, error) {
	stepsAny := make([]any, len(steps))
	for i, st := range steps {
		stepsAny[i] = st
	}
	if p := ScheduleProblem(stepsAny); p != "" {
		return nil, errors.New("robotics: " + p)
	}
	if subjectDID == "" {
		return nil, errors.New("robotics: subject_did is required")
	}
	return signSubject(s, AutonomyScheduleType, map[string]any{"id": subjectDID, "steps": stepsAny})
}

// VerifyAutonomySchedule verifies a decay schedule: the authority's bound
// proof, that it governs expectedSubject (required), and that its steps still
// validate.
func VerifyAutonomySchedule(schedule map[string]any, authorityKeys Keys, expectedSubject string, now time.Time) (map[string]any, error) {
	if expectedSubject == "" {
		return nil, errors.New("robotics: expected_subject is required")
	}
	subject := boundSubject(schedule, authorityKeys, AutonomyScheduleType, now)
	if subject == nil || subject["id"] != expectedSubject || ScheduleProblem(subject["steps"]) != "" {
		return nil, nil
	}
	return subject, nil
}

// SelectEnvelope returns the scope for the current staleness: the first step
// whose maxStalenessEpochs >= staleness. Steps are re-validated here; a
// malformed schedule, a negative staleness, or a staleness past the last step
// gives nil (no authority) unless holdLast keeps the tightest step's scope.
func SelectEnvelope(scheduleSubject map[string]any, stalenessEpochs int64, holdLast bool) map[string]any {
	if ScheduleProblem(scheduleSubject["steps"]) != "" || stalenessEpochs < 0 {
		return nil
	}
	steps, _ := scheduleSubject["steps"].([]any)
	if steps == nil {
		if ms, ok := scheduleSubject["steps"].([]map[string]any); ok {
			for _, m := range ms {
				steps = append(steps, m)
			}
		}
	}
	for _, st := range steps {
		m, _ := st.(map[string]any)
		if t, ok := StrictInt(m["maxStalenessEpochs"]); ok && stalenessEpochs <= t {
			sc, _ := m["physicalScope"].(map[string]any)
			return sc
		}
	}
	if !holdLast {
		return nil
	}
	last, _ := steps[len(steps)-1].(map[string]any)
	sc, _ := last["physicalScope"].(map[string]any)
	return sc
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
func BuildIntegrityRiskAttestation(s *signer.Signer, cumulativeRisk float64, epoch int64, nonce string, metrics map[string]any, prevHash string) (map[string]any, error) {
	if !usableNum(cumulativeRisk) {
		return nil, errors.New("robotics: cumulative_risk must be finite and non-negative")
	}
	if nonce == "" {
		u, err := uuidV4()
		if err != nil {
			return nil, err
		}
		nonce = u
	}
	if err := checkEpochNonce(epoch, nonce); err != nil {
		return nil, err
	}
	subject := map[string]any{"id": s.DID(), "cumulativeRisk": cumulativeRisk, "epoch": epoch, "nonce": nonce}
	if metrics != nil {
		subject["metrics"] = metrics
	}
	if prevHash != "" {
		subject["prevHash"] = prevHash
	}
	return signSubject(s, IntegrityRiskType, subject)
}

// IntegrityAttestationHash is the multibase SHA-256 of the JCS form of a
// signed integrity attestation (the prevHash link).
func IntegrityAttestationHash(att map[string]any) (string, error) {
	c, err := signer.Canonicalize(att)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(c)
	return mb64(sum[:]), nil
}

// VerifyIntegrityRiskAttestation verifies an integrity-risk attestation with
// the same binding, epoch and nonce rules as VerifyTimeQualityAttestation; the
// risk must be finite and non-negative.
func VerifyIntegrityRiskAttestation(att map[string]any, keys Keys, replay *Replay, expectedSubject string, now time.Time) (map[string]any, error) {
	subject, err := verifyNodeAttestation(att, keys, IntegrityRiskType, replay, expectedSubject, now)
	if subject == nil {
		return nil, err
	}
	if r, ok := FiniteNumber(subject["cumulativeRisk"]); !ok || r < 0 {
		return nil, nil
	}
	replay.remember(subject)
	return subject, nil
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
	if priorHead != "" {
		h, err := IntegrityAttestationHash(atts[0])
		if err != nil || h != priorHead {
			return nil, nil
		}
	}
	if seenEpoch != nil && *seenEpoch < 0 {
		return nil, nil
	}
	if keys.Pinned == "" {
		keys.Pinned = expectedSubject
	}
	var prevAtt, prevSub map[string]any
	for i, att := range atts {
		r := boundTypedDTN(att, keys, IntegrityRiskType, now)
		if !r.OK || r.Subject["id"] != expectedSubject || r.Issuer != expectedSubject {
			return nil, nil
		}
		risk, ok := FiniteNumber(r.Subject["cumulativeRisk"])
		if !ok || risk < 0 {
			return nil, nil
		}
		epoch, ok := StrictInt(r.Subject["epoch"])
		if !ok || epoch < 0 {
			return nil, nil
		}
		if seenEpoch != nil && epoch < *seenEpoch {
			return nil, nil
		}
		if prevSub != nil {
			pe, _ := StrictInt(prevSub["epoch"])
			pr, _ := FiniteNumber(prevSub["cumulativeRisk"])
			if epoch <= pe || risk < pr {
				return nil, nil
			}
			h, err := IntegrityAttestationHash(prevAtt)
			if err != nil || r.Subject["prevHash"] != h {
				return nil, nil
			}
		}
		if i+1 == len(atts) {
			ok, err := EpochAcceptable(r.Subject["epoch"], verifierEpoch, tier, maxEpochGap, nil)
			if err != nil || !ok {
				return nil, err
			}
		}
		prevAtt, prevSub = att, r.Subject
	}
	return prevSub, nil
}

// IntegrityAuthorityLevel maps cumulative risk to an authority level; a
// non-finite or negative risk is suspect.
func IntegrityAuthorityLevel(cumulativeRisk, narrowThreshold, suspectThreshold float64) string {
	if !usableNum(cumulativeRisk) || cumulativeRisk >= suspectThreshold {
		return IntegritySuspect
	}
	if cumulativeRisk >= narrowThreshold {
		return IntegrityNarrowed
	}
	return IntegrityFull
}

// ---- PAD-122/123: perception consensus + mesh -----------------------------

// BuildPerceptionClaim signs a node's perception of a shared feature.
func BuildPerceptionClaim(s *signer.Signer, sceneNonce, feature string, value any, epoch int64) (map[string]any, error) {
	if sceneNonce == "" || feature == "" {
		return nil, errors.New("robotics: sceneNonce and feature required")
	}
	return signSubject(s, PerceptionClaimType, map[string]any{"id": s.DID(), "sceneNonce": sceneNonce, "feature": feature, "value": value, "epoch": epoch})
}

// VerifyPerceptionClaim verifies a perception claim bound to its issuer (the
// subject id must be the issuer).
func VerifyPerceptionClaim(claim map[string]any, keys Keys, now time.Time) map[string]any {
	return boundRole(claim, keys, PerceptionClaimType, now, "id")
}

func valueDistance(a, b any) (float64, bool) {
	if fa, ok := FiniteNumber(a); ok {
		if fb, ok := FiniteNumber(b); ok {
			return math.Abs(fa - fb), true
		}
		return 0, false
	}
	aa, ok1 := a.([]any)
	bb, ok2 := b.([]any)
	if ok1 && ok2 && len(aa) == len(bb) && len(aa) > 0 {
		sum := 0.0
		for i := range aa {
			fa, o1 := FiniteNumber(aa[i])
			fb, o2 := FiniteNumber(bb[i])
			if !o1 || !o2 {
				return 0, false
			}
			sum += (fa - fb) * (fa - fb)
		}
		d := math.Sqrt(sum)
		if math.IsNaN(d) || math.IsInf(d, 0) {
			return 0, false
		}
		return d, true
	}
	return 0, false
}

// CrossCheckPerception cross-checks signed perception claims of one shared
// feature. verified holds (issuer, subject) pairs (type SharedPerceptionClaim);
// a claim counts for its verified issuer only, and only when its subject id is
// that issuer. All claims must be for the same scene and feature (sceneNonce /
// feature when not "", else the first claim's); a claim whose sceneNonce or
// feature is not a non-empty string never takes part. A node that signed two
// different values is flagged (equivocation). A node is corroborated when at
// least threshold OTHER non-equivocating signers agree within tolerance.
// Returns (corroborated, flagged), each sorted.
func CrossCheckPerception(verified []VerifiedPair, tolerance float64, threshold int, sceneNonce, feature string) ([]string, []string, error) {
	if threshold <= 0 {
		return nil, nil, errors.New("robotics: threshold must be a positive integer")
	}
	if !usableNum(tolerance) {
		return nil, nil, errors.New("robotics: tolerance must be a finite non-negative number")
	}
	sceneSet, featSet := sceneNonce != "", feature != ""
	sceneKey, featKey := jcsKey(sceneNonce), jcsKey(feature)
	byNode := map[string]map[string]any{}
	equivocating := map[string]bool{}
	for _, p := range wellFormedPairs(verified) {
		if p.Subject["id"] != p.Issuer {
			continue
		}
		// A claim with no scene or feature (missing, null, empty or not a
		// string) never takes part in the comparison.
		if nonEmptyStr(p.Subject, "sceneNonce") == "" || nonEmptyStr(p.Subject, "feature") == "" {
			continue
		}
		sn, ft := jcsKey(p.Subject["sceneNonce"]), jcsKey(p.Subject["feature"])
		if !sceneSet {
			sceneSet, sceneKey = true, sn
		}
		if !featSet {
			featSet, featKey = true, ft
		}
		if sn != sceneKey || ft != featKey {
			continue
		}
		if prior, ok := byNode[p.Issuer]; ok {
			if jcsKey(prior["value"]) != jcsKey(p.Subject["value"]) {
				equivocating[p.Issuer] = true
			}
			continue
		}
		byNode[p.Issuer] = p.Subject
	}
	corroborated, flagged := []string{}, []string{}
	for did, sub := range byNode {
		if equivocating[did] {
			flagged = append(flagged, did)
			continue
		}
		agree := 0
		for other, o := range byNode {
			if other == did || equivocating[other] {
				continue
			}
			if d, ok := valueDistance(sub["value"], o["value"]); ok && d <= tolerance {
				agree++
			}
		}
		if agree >= threshold {
			corroborated = append(corroborated, did)
		} else {
			flagged = append(flagged, did)
		}
	}
	sort.Strings(corroborated)
	sort.Strings(flagged)
	return corroborated, flagged, nil
}

// BuildInteractionAttestation signs a pairwise interaction attestation.
func BuildInteractionAttestation(s *signer.Signer, peerDID, outcome string, epoch int64) (map[string]any, error) {
	if peerDID == "" {
		return nil, errors.New("robotics: peerDid required")
	}
	return signSubject(s, InteractionAttestType, map[string]any{"id": peerDID, "attestor": s.DID(), "outcome": outcome, "epoch": epoch})
}

// VerifyInteractionAttestation verifies an interaction attestation bound to
// the attestor as issuer.
func VerifyInteractionAttestation(att map[string]any, attestorKeys Keys, now time.Time) map[string]any {
	return boundRole(att, attestorKeys, InteractionAttestType, now, "attestor")
}

// NodeStanding is a node's cluster standing: the decay-weighted sum of the
// freshest positive interaction attestation from each DISTINCT neighbor.
// verified holds (issuer, subject) pairs (type InteractionAttestation); an
// attestation counts only when its signer is in memberDIDs, names itself as
// attestor, and is not the node itself (no self-attestation).
func NodeStanding(verified []VerifiedPair, nodeDID string, currentEpoch int64, halfLifeEpochs float64, memberDIDs map[string]bool, positiveOutcomes []string) float64 {
	freshest := map[string]int64{}
	for _, p := range wellFormedPairs(verified) {
		if p.Subject["id"] != nodeDID || p.Issuer == nodeDID {
			continue
		}
		if p.Subject["attestor"] != p.Issuer || !memberDIDs[p.Issuer] {
			continue
		}
		outcome, _ := p.Subject["outcome"].(string)
		if !containsStr(positiveOutcomes, outcome) {
			continue
		}
		e, ok := StrictInt(p.Subject["epoch"])
		if !ok || e > currentEpoch {
			continue
		}
		if cur, seen := freshest[p.Issuer]; !seen || e > cur {
			freshest[p.Issuer] = e
		}
	}
	total := 0.0
	for _, e := range freshest {
		if w, err := DecayWeight(currentEpoch-e, halfLifeEpochs, "exponential"); err == nil {
			total += w
		}
	}
	return total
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
}

// BindCredentialToBundle binds an originator credential and payload hash to a
// bundle, with an epoch and nonce for replay protection.
func BindCredentialToBundle(s *signer.Signer, bundleID, payloadHash string, intent map[string]any, opts BundleBindOptions) (map[string]any, error) {
	if bundleID == "" || payloadHash == "" {
		return nil, errors.New("robotics: bundleId and payloadHash required")
	}
	nonce := opts.Nonce
	if nonce == "" {
		u, err := uuidV4()
		if err != nil {
			return nil, err
		}
		nonce = u
	}
	if err := checkEpochNonce(opts.Epoch, nonce); err != nil {
		return nil, err
	}
	cred := map[string]any{
		"@context": []any{vcContextV2, vouchContextV1},
		"type":     []any{"VerifiableCredential", BundleCredentialType},
		"issuer":   s.DID(),
		"credentialSubject": map[string]any{
			"id": bundleID, "originator": s.DID(), "payloadHash": payloadHash,
			"intent": intent, "epoch": opts.Epoch, "nonce": nonce,
		},
	}
	if err := signer.CheckLifetime(opts.ValidSeconds); err != nil {
		return nil, err
	}
	if opts.ValidSeconds > 0 {
		from := opts.ValidFrom
		if from.IsZero() {
			from = time.Now().UTC()
		}
		cred["validFrom"] = iso(from)
		cred["validUntil"] = iso(from.Add(time.Duration(opts.ValidSeconds) * time.Second))
	}
	return s.AttachProof(cred)
}

// VerifyBundleTrust verifies a bundle's trust binding on arrival: the
// originator's proof bound to the issuer named as originator, any window at
// now, the bound payload hash, and the Replay epoch rule (pass the routine
// tier for slow bundles) and nonce rule (the nonce is remembered on success).
func VerifyBundleTrust(bundleCredential map[string]any, originatorKeys Keys, payloadHash string, replay *Replay, now time.Time) (map[string]any, error) {
	if replay == nil {
		return nil, errors.New("robotics: replay rules are required")
	}
	subject := boundRole(bundleCredential, originatorKeys, BundleCredentialType, now, "originator")
	if subject == nil || subject["payloadHash"] != payloadHash {
		return nil, nil
	}
	if ok, err := replay.nonceOK(subject["nonce"]); err != nil || !ok {
		return nil, err
	}
	if ok, err := replay.epochOK(subject["epoch"]); err != nil || !ok {
		return nil, err
	}
	replay.remember(subject)
	return subject, nil
}

// BuildCustodyTransfer signs a relay's acceptance of custody.
func BuildCustodyTransfer(s *signer.Signer, bundleID string, previousCustodian *string, epoch int64) (map[string]any, error) {
	var prev any
	if previousCustodian != nil {
		prev = *previousCustodian
	}
	return signSubject(s, CustodyTransferType, map[string]any{"id": bundleID, "custodian": s.DID(), "previousCustodian": prev, "epoch": epoch})
}

// VerifyCustodyTransfer verifies a custody transfer bound to the custodian as
// issuer.
func VerifyCustodyTransfer(transfer map[string]any, custodianKeys Keys, now time.Time) map[string]any {
	return boundRole(transfer, custodianKeys, CustodyTransferType, now, "custodian")
}

// CustodyChainOk confirms verified custody transfers form an unbroken chain
// for bundleID. verified holds (issuer, subject) pairs in chain order. Every
// link must be signed by the custodian it names; the first previousCustodian
// is the originator, each later one the prior custodian, and epochs strictly
// increase.
func CustodyChainOk(verified []VerifiedPair, bundleID, originator string) bool {
	var chain []VerifiedPair
	for _, p := range wellFormedPairs(verified) {
		if p.Subject["id"] == bundleID {
			chain = append(chain, p)
		}
	}
	if len(chain) == 0 {
		return false
	}
	expectedPrev := originator
	var last *int64
	for _, p := range chain {
		if p.Subject["custodian"] != p.Issuer {
			return false
		}
		e, ok := StrictInt(p.Subject["epoch"])
		if !ok || (last != nil && e <= *last) {
			return false
		}
		last = &e
		if prev, ok := p.Subject["previousCustodian"].(string); !ok || prev != expectedPrev {
			return false
		}
		expectedPrev = p.Issuer
	}
	return true
}
