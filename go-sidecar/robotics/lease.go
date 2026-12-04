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
}

// BuildDelegationLease builds a signed DelegationLeaseCredential granting RobotDID
// a bounded physical Scope for a fixed window. Scope is a physicalScope object (the
// same shape as a PhysicalCapabilityScope credentialSubject.physicalScope). Leases
// are short-lived by design, so ValidSeconds is required.
func BuildDelegationLease(s *signer.Signer, opts BuildLeaseOptions) (map[string]any, error) {
	if opts.ValidSeconds <= 0 {
		return nil, errors.New("robotics: valid_seconds must be positive")
	}
	if opts.LeaseID == "" {
		return nil, errors.New("robotics: lease_id is required")
	}
	if opts.Scope == nil {
		return nil, errors.New("robotics: scope must be a physicalScope object")
	}

	issued := opts.ValidFrom
	if issued.IsZero() {
		issued = time.Now().UTC()
	}

	subject := map[string]any{
		"id":            opts.RobotDID,
		"leaseId":       opts.LeaseID,
		"physicalScope": opts.Scope,
	}
	if opts.ParentLeaseID != "" {
		subject["parentLeaseId"] = opts.ParentLeaseID
	}

	cred := map[string]any{
		"@context":          []any{vcContextV2, vouchContextV1},
		"type":              []any{"VerifiableCredential", DelegationLeaseType},
		"issuer":            s.DID(),
		"validFrom":         iso(issued),
		"validUntil":        iso(issued.Add(time.Duration(opts.ValidSeconds) * time.Second)),
		"credentialSubject": subject,
	}
	return s.AttachProof(cred)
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
	r := VerifyRoboticsCredential(cred, keys, DelegationLeaseType, VerifyOptions{
		Window: WindowRequired, Now: opts.Now, TrustedIssuers: opts.TrustedIssuers,
	})
	if !r.OK {
		return false, nil
	}
	if r.Subject["id"] != opts.ExpectedRobot || nonEmptyStr(r.Subject, "leaseId") == "" {
		return false, nil
	}
	scope, ok := r.Subject["physicalScope"].(map[string]any)
	if !ok || len(ScopeProblems(scope)) > 0 {
		return false, nil
	}
	if opts.ParentScope != nil && !Attenuates(opts.ParentScope, scope) {
		return false, nil
	}
	return true, r.Subject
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
	if now.IsZero() {
		now = time.Now().UTC()
	}
	var prevLease, prevSub map[string]any
	for i, lease := range leases {
		sub, _ := lease["credentialSubject"].(map[string]any)
		target, _ := sub["id"].(string)
		if i+1 == len(leases) {
			target = expectedRobot
		}
		if target == "" {
			return false, nil
		}
		opts := VerifyLeaseOptions{ExpectedRobot: target, Now: now}
		if prevSub != nil {
			opts.ParentScope, _ = prevSub["physicalScope"].(map[string]any)
			if opts.ParentScope == nil {
				return false, nil
			}
			// The holder the verified parent names is the only issuer for this
			// link, so a did:key holder verifies even with no key source.
			holder, _ := prevSub["id"].(string)
			opts.TrustedIssuers = map[string]bool{holder: holder != ""}
		} else {
			opts.TrustedIssuers = rootIssuers
		}
		ok, subject := VerifyDelegationLease(lease, keys, opts)
		if !ok {
			return false, nil
		}
		if prevSub != nil {
			if pid, ok := subject["parentLeaseId"].(string); !ok || pid != nonEmptyStr(prevSub, "leaseId") {
				return false, nil
			}
			if pid, _ := prevSub["id"].(string); IssuerID(lease["issuer"]) != pid {
				return false, nil
			}
			f, _ := TimeOf(lease["validFrom"])
			u, _ := TimeOf(lease["validUntil"])
			pf, _ := TimeOf(prevLease["validFrom"])
			pu, _ := TimeOf(prevLease["validUntil"])
			if f.Before(pf) || u.After(pu) {
				return false, nil
			}
		} else if _, present := subject["parentLeaseId"]; present {
			return false, nil
		}
		prevLease, prevSub = lease, subject
	}
	return true, prevSub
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
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	robot, _ := subject["id"].(string)
	if robot == "" {
		return false
	}
	ok, verified := VerifyDelegationLease(cred, opts.Keys, VerifyLeaseOptions{ExpectedRobot: robot, Now: now, TrustedIssuers: opts.TrustedIssuers})
	if !ok || !sameJSON(map[string]any{"s": verified}, map[string]any{"s": subject}, "s") {
		return false
	}
	if WindowReason(cred, WindowRequired, now, 0) != "" {
		return false
	}
	scope, ok := subject["physicalScope"].(map[string]any)
	if !ok {
		return false
	}
	return CheckPhysicalAction(scope, action).OK
}
