// Robot liveness heartbeat with safety-envelope conformance (Phase 5.x), Go.
//
// Mirrors vouch/robotics/liveness.py and the TypeScript SDK. A robot's identity
// and capability credentials are otherwise valid until revoked. This file makes
// robot trust living: the robot periodically re-attests that it is alive and
// that its actual motion over the last interval stayed inside the physical
// envelope its capability credential permits. A verifier then treats the robot
// as trusted only while a fresh, conformant heartbeat exists, inverting the
// model from "trusted until revoked" to "untrusted until renewed".
//
// The per-interval motion digest is the physical analogue of the agent
// behavioral digest. It carries aggregates of what the robot actually did over
// the interval (peak force, peak speed, peak speed while a human was near, count
// of zone breaches) and asserts whether those stayed inside the declared
// envelope. A RobotHeartbeatCredential is an eddsa-jcs-2022 VC carrying the
// robot DID, a session id, the interval index, the declared interval length, and
// the motion digest, signed by the robot's own key. Trust freshness is evaluated
// by IsLive, which requires both a recent heartbeat and an in-envelope digest.
package robotics

import (
	"errors"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// RobotHeartbeatType is the credential type for a robot liveness heartbeat.
const RobotHeartbeatType = "RobotHeartbeatCredential"

// DefaultGraceIntervals is the number of missed intervals tolerated before
// trust is considered stale.
const DefaultGraceIntervals = 2

// MotionError is returned for motion-collector and heartbeat failures.
type MotionError struct{ Msg string }

func (e *MotionError) Error() string { return e.Msg }

// MotionCollector accumulates per-interval motion telemetry. When given the
// robot's physical scope, each recorded sample is checked against it and
// breaches are counted. When the scope is nil, the digest still reports observed
// maxima with a zero breach count and scopeChecked false. A scope the check
// cannot read in full also gives scopeChecked false (and every sample counts
// as a breach). Only a digest with scopeChecked true and at least one sample
// counts as monitoring evidence in a conformance check.
//
// The zero value is not usable; build one with NewMotionCollector.
type MotionCollector struct {
	scope        map[string]any
	mu           sync.Mutex
	samples      int
	maxForce     float64
	maxSpeed     float64
	maxSpeedNear float64
	zoneBreaches int
	breaches     int
	notChecked   bool
}

// NewMotionCollector builds a MotionCollector. A nil scope disables conformance
// counting; the digest then reports no breaches and scopeChecked false.
func NewMotionCollector(scope map[string]any) *MotionCollector {
	return &MotionCollector{scope: scope}
}

// MotionRecord is one observed motion sample. Pointer numerics distinguish "not
// specified" from a meaningful zero, matching capability.PhysicalAction.
//
// NearHumans and NoHumansNear work as in PhysicalAction: with neither set the
// sample does not say, and it is checked as if a person were near.
type MotionRecord struct {
	ForceN       *float64
	SpeedMps     *float64
	NearHumans   bool
	Zone         string // "" = not specified
	TimeHm       string // "HH:MM" local; "" = not specified
	NoHumansNear bool
}

// coreDigest is the core's digest of samples against the collector's scope.
// A scope that cannot be sent (one with no JSON form, such as a NaN cap) can
// never be read in full: every sample then counts as a breach and the digest
// says it was not checked.
func (c *MotionCollector) coreDigest(samples []any) (map[string]any, error) {
	d, err := rcallObject("motion_digest", map[string]any{"params": map[string]any{
		"scope": jsonOrEmpty(c.scope), "samples": samples,
	}})
	if err != nil && c.scope != nil {
		return rcallObject("motion_digest", map[string]any{"params": map[string]any{
			"scope": "unreadable", "samples": samples,
		}})
	}
	return d, err
}

// digestNumber reads a number from a core digest.
func digestNumber(d map[string]any, key string) float64 {
	n, _ := FiniteNumber(d[key])
	return n
}

// digestCount reads a count from a core digest.
func digestCount(d map[string]any, key string) int {
	n, _ := d[key].(int)
	return n
}

// Record records a single observed motion sample. The core judges it now
// (its maxima, whether it is a breach, and whether the scope could be read)
// and the collector adds it to the digest.
func (c *MotionCollector) Record(r MotionRecord) error {
	sample, bad := actionJSON(PhysicalAction{ForceN: r.ForceN, SpeedMps: r.SpeedMps, NearHumans: r.NearHumans, Zone: r.Zone, TimeHm: r.TimeHm, NoHumansNear: r.NoHumansNear})
	if len(bad) > 0 {
		if strings.Contains(bad[0], "force_n") {
			return &MotionError{"force_n must be a finite non-negative number"}
		}
		return &MotionError{"speed_mps must be a finite non-negative number"}
	}
	one, err := c.coreDigest([]any{sample})
	if err != nil {
		return &MotionError{err.Error()}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.samples++
	c.maxForce = math.Max(c.maxForce, digestNumber(one, "maxForceN"))
	c.maxSpeed = math.Max(c.maxSpeed, digestNumber(one, "maxSpeedMps"))
	c.maxSpeedNear = math.Max(c.maxSpeedNear, digestNumber(one, "maxSpeedNearHumansMps"))
	c.zoneBreaches += digestCount(one, "zoneBreaches")
	c.breaches += digestCount(one, "breachCount")
	if one["scopeChecked"] != true {
		c.notChecked = true
	}
	return nil
}

// Digest returns the motionDigest object for embedding in a heartbeat
// credential: sample count, observed maxima, zone breaches, breach count,
// withinEnvelope and scopeChecked. It equals the core's digest of the
// recorded samples: the core judged each sample as it was recorded. It is nil
// only when the core cannot be reached.
func (c *MotionCollector) Digest() map[string]any {
	base, err := c.coreDigest([]any{})
	if err != nil || base == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return map[string]any{
		"samples":               c.samples,
		"maxForceN":             c.maxForce,
		"maxSpeedMps":           c.maxSpeed,
		"maxSpeedNearHumansMps": c.maxSpeedNear,
		"zoneBreaches":          c.zoneBreaches,
		"breachCount":           c.breaches,
		"withinEnvelope":        c.breaches == 0,
		"scopeChecked":          base["scopeChecked"] == true && !c.notChecked,
	}
}

// Reset clears all state. Call after submitting a heartbeat to start fresh.
func (c *MotionCollector) Reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.samples, c.maxForce, c.maxSpeed, c.maxSpeedNear = 0, 0, 0, 0
	c.zoneBreaches, c.breaches, c.notChecked = 0, 0, false
}

// ValidateMotionDigest checks the structure of a motionDigest object. It does
// not judge whether the values are acceptable; that is policy, expressed through
// IsLive and the verifier's thresholds.
func ValidateMotionDigest(digest map[string]any) error {
	if digest == nil {
		return &MotionError{"motionDigest must be an object"}
	}
	res, err := rcallObject("motion_digest_problem", withParams(map[string]any{"digest": digest}))
	if err != nil {
		return &MotionError{err.Error()}
	}
	if res["ok"] != true {
		reason, _ := res["reason"].(string)
		return &MotionError{reason}
	}
	return nil
}

// BuildHeartbeatOptions configures BuildRobotHeartbeat.
type BuildHeartbeatOptions struct {
	SessionID       string
	IntervalIndex   int
	MotionDigest    map[string]any
	IntervalSeconds int
	ValidFrom       time.Time // zero uses now
	// PostQuantum says whether the credential carries the ML-DSA proof beside
	// the Ed25519 one. nil, the default, means yes, so the signer needs its
	// ML-DSA key. signer.Bool(false) signs with the Ed25519 key alone.
	PostQuantum *bool
}

// BuildRobotHeartbeat builds a signed RobotHeartbeatCredential. The robot
// self-issues the credential with its own Vouch key. The motion digest is
// produced by a MotionCollector over the interval; IntervalSeconds is the
// declared heartbeat cadence, which a verifier uses to judge freshness.
func BuildRobotHeartbeat(robotSigner *signer.Signer, opts BuildHeartbeatOptions) (map[string]any, error) {
	if err := ValidateMotionDigest(opts.MotionDigest); err != nil {
		return nil, err
	}
	issued := opts.ValidFrom
	if issued.IsZero() {
		issued = time.Now().UTC()
	}
	cred, err := build(robotSigner, "build_robot_heartbeat", withParams(map[string]any{
		"robotDid": robotSigner.DID(), "sessionId": opts.SessionID, "intervalIndex": opts.IntervalIndex,
		"intervalSeconds": opts.IntervalSeconds, "motionDigest": opts.MotionDigest, "validFrom": iso(issued),
	}), opts.PostQuantum)
	if err != nil {
		return nil, &MotionError{strings.TrimPrefix(err.Error(), "robotics: ")}
	}
	return cred, nil
}

// VerifyRobotHeartbeat verifies a RobotHeartbeatCredential: the proof bound
// to the robot as issuer (who must also be credentialSubject.id), validFrom
// present and the window current at now (zero = host clock), and the
// structural validity of the embedded motion digest. Whether the robot is
// currently trusted is answered by IsLive. Returns (ok, subject).
func VerifyRobotHeartbeat(cred map[string]any, robotKeys Keys, now time.Time) (bool, map[string]any) {
	req, ok := singleKey(cred, robotKeys, "robotPublicKey")
	if !ok {
		return false, nil
	}
	return verifiedSubject("verify_robot_heartbeat", with(req, "credential", jsonOrEmpty(cred), "now", nowArg(now)), cred)
}

// MaxIntervalSeconds caps the cadence a heartbeat may declare for itself.
const MaxIntervalSeconds = 3600

// IsLiveOptions configures IsLive. A zero Now uses time.Now().UTC(). A zero
// IntervalSeconds falls back to the cadence the heartbeat declares, capped at
// MaxIntervalSeconds. A zero GraceIntervals uses DefaultGraceIntervals.
type IsLiveOptions struct {
	Now             time.Time
	IntervalSeconds int
	GraceIntervals  int
}

// IsLive decides whether a robot is currently trusted, given its most recent
// (already verified) heartbeat. A robot is live only if BOTH hold:
//
//  1. Freshness: the heartbeat was issued within GraceIntervals cadence periods
//     of Now. A robot that stopped sending heartbeats loses trust.
//  2. Conformance: the heartbeat's motion digest is well-formed, has at least
//     one sample, and reports both withinEnvelope true and scopeChecked true.
//     A digest built with no scope, or one that leaves scopeChecked out, is
//     not live.
//
// Malformed input returns false.
func IsLive(cred map[string]any, opts IsLiveOptions) (bool, error) {
	grace := opts.GraceIntervals
	if grace == 0 {
		grace = DefaultGraceIntervals
	}
	if grace < 1 {
		return false, errors.New("robotics: grace_intervals must be at least 1")
	}
	if cred == nil {
		return false, nil
	}
	p := map[string]any{"credential": cred, "graceIntervals": grace, "maxIntervalSeconds": MaxIntervalSeconds, "now": nowArg(opts.Now)}
	if opts.IntervalSeconds != 0 {
		p["intervalSeconds"] = opts.IntervalSeconds
	}
	live, err := rcallBool("is_live_params", withParams(p))
	if err != nil {
		return false, nil
	}
	return live, nil
}
