// Robot delegation lease (Phase 5.x), Go.
//
// Mirrors vouch/robotics/lease.py and the TypeScript SDK. A delegation lease is a
// short-lived, scope-bounded, offline-verifiable grant of authority. A robot often
// has to act where there is no connectivity, so it cannot call home to check
// whether it is still allowed to do something. A lease is a self-contained
// credential it can verify and act on entirely offline: an authority bounds what
// the robot may physically do (a physical capability scope, including the zones it
// may operate in) for a fixed, short window. The robot verifies the lease's
// signature, that the window is current, and that a proposed action fits the
// scope, with no network call.
//
// Leases nest: an authority can grant a lease, and the holder can sub-grant a
// narrower lease, each link attenuating (never widening) the one above it. This is
// the open layer: a plain, offline-verifiable lease.
package robotics

import (
	"errors"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// DelegationLeaseType is the credential type for a delegation lease.
const DelegationLeaseType = "DelegationLeaseCredential"

// BuildLeaseOptions configures BuildDelegationLease. A zero ValidFrom uses now; an
// empty ParentLeaseID omits the field (set it when sub-granting from another lease).
type BuildLeaseOptions struct {
	RobotDID      string
	LeaseID       string
	Scope         map[string]any
	ValidSeconds  int
	ValidFrom     time.Time
	ParentLeaseID string
	// PostQuantum says whether the credential carries the ML-DSA proof beside
	// the Ed25519 one. nil, the default, means yes, so the signer needs its
	// ML-DSA key. signer.Bool(false) signs with the Ed25519 key alone.
	PostQuantum *bool
}

// BuildDelegationLease builds a signed DelegationLeaseCredential granting RobotDID
// a bounded physical Scope for a fixed window. Scope is a physicalScope object (the
// same shape as a PhysicalCapabilityScope credentialSubject.physicalScope). Leases
// are short-lived by design, so ValidSeconds is required.
func BuildDelegationLease(s *signer.Signer, opts BuildLeaseOptions) (map[string]any, error) {
	if opts.ValidSeconds <= 0 {
		return nil, errors.New("robotics: valid_seconds must be positive")
	}
	p := map[string]any{
		"issuerDid": s.DID(), "robotDid": opts.RobotDID, "leaseId": opts.LeaseID,
		"scope": jsonOrEmpty(opts.Scope), "parentLeaseId": optStr(opts.ParentLeaseID),
	}
	if _, err := windowArgs(p, opts.ValidFrom, opts.ValidSeconds, "validFrom"); err != nil {
		return nil, err
	}
	return build(s, "build_delegation_lease", withParams(p), opts.PostQuantum)
}

// VerifyLeaseOptions configures VerifyDelegationLease. ExpectedRobot is
// required: the lease must be granted to that robot. A zero Now uses the
// current time; a nil ParentScope skips the attenuation check; a non-nil
// TrustedIssuers requires the issuer to be in it.
type VerifyLeaseOptions struct {
	ExpectedRobot  string
	Now            time.Time
	ParentScope    map[string]any
	TrustedIssuers map[string]bool
}

// VerifyDelegationLease verifies a DelegationLeaseCredential offline: the proof
// bound to the issuer, both window bounds present and current, the lease
// granted to ExpectedRobot with a leaseId and a well-formed scope, and (when
// ParentScope is supplied) that this lease's scope attenuates the parent. No
// network call. Returns (ok, subject).
func VerifyDelegationLease(cred map[string]any, keys Keys, opts VerifyLeaseOptions) (bool, map[string]any) {
	if opts.ExpectedRobot == "" {
		return false, nil
	}
	return paramsSubject("verify_delegation_lease_params", cred, keys, opts.Now, map[string]any{
		"expectedRobot": opts.ExpectedRobot, "parentScope": jsonOrEmpty(opts.ParentScope),
		"trustedIssuers": setList(opts.TrustedIssuers),
	})
}

// VerifyLeaseChain verifies a chain of leases from a trusted root down to
// expectedRobot (leases runs root to leaf). The root is issued by one of
// rootIssuers and has no parentLeaseId; each later lease names the previous
// leaseId as its parentLeaseId, is issued by the party the previous lease was
// granted to, has a window inside the previous window, and attenuates the
// previous scope. Every lease is current at now (zero = host clock); the leaf
// is for expectedRobot. Returns (ok, leafSubject).
func VerifyLeaseChain(leases []map[string]any, keys Keys, expectedRobot string, rootIssuers map[string]bool, now time.Time) (bool, map[string]any) {
	if len(leases) == 0 || len(rootIssuers) == 0 || expectedRobot == "" {
		return false, nil
	}
	res, err := rcallObject("verify_lease_chain", withRule(map[string]any{"now": nowArg(now), "params": map[string]any{
		"leases": anyMaps(leases), "publicKeys": keyMap(keys, leases...),
		"rootIssuers": setList(rootIssuers), "expectedRobot": expectedRobot,
	}}, keys))
	if err != nil || res["ok"] != true {
		return false, nil
	}
	leaf, _ := res["leaf"].(map[string]any)
	if own, ok := leases[len(leases)-1]["credentialSubject"].(map[string]any); ok && leaf != nil {
		return true, own
	}
	return leaf != nil, leaf
}

// LeasePermitsOptions configures LeasePermits. A zero Now uses the current
// time. Keys and TrustedIssuers are the lease issuer's key source and trusted
// set, as for VerifyDelegationLease.
type LeasePermitsOptions struct {
	Now            time.Time
	Keys           Keys
	TrustedIssuers map[string]bool
}

// LeasePermits decides whether a verified lease permits a proposed physical
// action. The full lease credential is required and is verified again here, so
// its window is read from signed data: a copy with a re-dated validUntil no
// longer verifies. Its verified subject must equal subject, its window (both
// bounds) must contain now, and the action must fit the scope.
func LeasePermits(subject map[string]any, action PhysicalAction, cred map[string]any, opts LeasePermitsOptions) bool {
	if cred == nil || subject == nil {
		return false
	}
	a, bad := actionJSON(action)
	if len(bad) > 0 {
		return false
	}
	ok, err := rcallBool("lease_permits", withRule(map[string]any{"now": nowArg(opts.Now), "params": map[string]any{
		"subject": subject, "action": a, "credential": cred,
		"publicKeys": keyMap(opts.Keys, cred), "trustedIssuers": setList(opts.TrustedIssuers),
	}}, opts.Keys))
	return err == nil && ok
}
