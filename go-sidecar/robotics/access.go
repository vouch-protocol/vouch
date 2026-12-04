// Robot-to-infrastructure bounded trust: authenticate a robot to physical
// resources, Go.
//
// Mirrors vouch/robotics/access.py and the other SDKs. A robot in a warehouse,
// hospital, or building needs to open doors, call elevators, dock at chargers,
// and operate machines. This gives it a bounded, revocable, auditable way to do
// so. The infrastructure operator issues an access grant naming a resource, the
// permitted operations, an optional zone, and a time window, signed by the
// operator. The robot presents a signed access request for a specific operation
// on a specific resource, and the resource authorizes it offline: the grant must
// be valid and operator-signed, the request valid and robot-signed, the
// operation permitted, and the moment inside the window. The grant plus the
// request is a tamper-evident, attributable record of the access.
//
// This is the open layer: signed grants and requests, an offline authorize
// decision, shrink-only attenuation, and the audit record. Hardware-enforced
// actuation in the resource and managed fleet access-policy orchestration are out
// of scope for the open layer.
package robotics

import (
	"errors"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// AccessGrantType is the infrastructure access grant credential type.
const AccessGrantType = "InfrastructureAccessGrant"

// AccessRequestType is the infrastructure access request credential type.
const AccessRequestType = "InfrastructureAccessRequest"

// ---------------------------------------------------------------------------
// Access grant (operator -> robot)
// ---------------------------------------------------------------------------

// BuildAccessGrantOptions configures BuildAccessGrant. An empty Zone omits the
// field; a zero GrantedAt uses now.
type BuildAccessGrantOptions struct {
	RobotDID     string
	Resource     string
	Operations   []string
	Zone         string
	ValidSeconds int
	GrantedAt    time.Time
}

// BuildAccessGrant builds a signed access grant: the infrastructure operator
// grants RobotDID permission to perform Operations on Resource (optionally within
// Zone) for ValidSeconds. Signed by the operator. The issuer is the operator DID.
func BuildAccessGrant(operatorSigner *signer.Signer, opts BuildAccessGrantOptions) (map[string]any, error) {
	if opts.RobotDID == "" || opts.Resource == "" {
		return nil, errors.New("robotics: robot_did and resource are required")
	}
	if len(opts.Operations) == 0 {
		return nil, errors.New("robotics: operations must be a non-empty list")
	}
	// An access grant always ends, so its lifetime has no "not set" zero.
	if opts.ValidSeconds <= 0 {
		return nil, signer.ErrInvalidValidSeconds
	}

	issued := opts.GrantedAt
	if issued.IsZero() {
		issued = time.Now().UTC()
	}

	operations := make([]any, len(opts.Operations))
	for i, op := range opts.Operations {
		operations[i] = op
	}
	subject := map[string]any{
		"id":         opts.RobotDID,
		"resource":   opts.Resource,
		"operations": operations,
	}
	if opts.Zone != "" {
		subject["zone"] = opts.Zone
	}

	cred := map[string]any{
		"@context":          []any{vcContextV2, vouchContextV1},
		"type":              []any{"VerifiableCredential", AccessGrantType},
		"issuer":            operatorSigner.DID(),
		"validFrom":         iso(issued),
		"validUntil":        iso(issued.Add(time.Duration(opts.ValidSeconds) * time.Second)),
		"credentialSubject": subject,
	}
	return operatorSigner.AttachProof(cred)
}

// VerifyAccessGrantOptions configures VerifyAccessGrant. A zero Now uses the
// current time; a non-nil TrustedOperators requires the issuer to be in it.
// With no operator key source, a did:key operator verifies only when it is in
// a non-empty TrustedOperators set.
type VerifyAccessGrantOptions struct {
	Now              time.Time
	TrustedOperators map[string]bool
}

// VerifyAccessGrant verifies an access grant: the proof bound to the operator
// as issuer, both window bounds present and current at Now, a non-empty
// resource and a non-empty list of string operations. Returns (ok, subject).
func VerifyAccessGrant(grant map[string]any, operatorKeys Keys, opts VerifyAccessGrantOptions) (bool, map[string]any) {
	r := VerifyRoboticsCredential(grant, operatorKeys, AccessGrantType, VerifyOptions{
		Window: WindowRequired, Now: opts.Now, TrustedIssuers: opts.TrustedOperators,
	})
	if !r.OK {
		return false, nil
	}
	if nonEmptyStr(r.Subject, "resource") == "" {
		return false, nil
	}
	ops, ok := r.Subject["operations"].([]any)
	if !ok || len(ops) == 0 {
		return false, nil
	}
	for _, o := range ops {
		if _, ok := o.(string); !ok {
			return false, nil
		}
	}
	return true, r.Subject
}

// ---------------------------------------------------------------------------
// Access request (robot) + authorize decision (resource, offline)
// ---------------------------------------------------------------------------

// BuildAccessRequestOptions configures BuildAccessRequest. A zero RequestedAt
// uses now; an empty Nonce generates one.
type BuildAccessRequestOptions struct {
	RobotDID    string
	Resource    string
	Operation   string
	Nonce       string
	RequestedAt time.Time
}

// BuildAccessRequest builds a signed access request: the robot requests to
// perform Operation on Resource. Signed by the robot. The issuer is RobotDID.
// The request carries a one-time nonce the resource remembers to refuse a replay.
func BuildAccessRequest(robotSigner *signer.Signer, opts BuildAccessRequestOptions) (map[string]any, error) {
	if opts.RobotDID == "" || opts.Resource == "" || opts.Operation == "" {
		return nil, errors.New("robotics: robot_did, resource, and operation are required")
	}
	issued := opts.RequestedAt
	if issued.IsZero() {
		issued = time.Now().UTC()
	}
	nonce := opts.Nonce
	if nonce == "" {
		u, err := uuidV4()
		if err != nil {
			return nil, err
		}
		nonce = u
	}
	subject := map[string]any{
		"id":        opts.RobotDID,
		"resource":  opts.Resource,
		"operation": opts.Operation,
		"nonce":     nonce,
	}
	cred := map[string]any{
		"@context":          []any{vcContextV2, vouchContextV1},
		"type":              []any{"VerifiableCredential", AccessRequestType},
		"issuer":            opts.RobotDID,
		"validFrom":         iso(issued),
		"credentialSubject": subject,
	}
	return robotSigner.AttachProof(cred)
}

// AuthorizeResult is the outcome of an offline access authorization: ok plus any
// reasons it failed.
type AuthorizeResult struct {
	Ok      bool
	Reasons []string
}

// DefaultMaxRequestAgeSeconds is how old an access request may be by default.
const DefaultMaxRequestAgeSeconds = 60

// AuthorizeAccessOptions configures AuthorizeAccess. A zero Now uses the current
// time. SeenNonces is required: a request whose nonce is in it is a replay, and
// the nonce is added when access is allowed. MaxRequestAgeSeconds (0 = 60) and
// ClockSkewSeconds (nil = 30) bound the request's age.
type AuthorizeAccessOptions struct {
	Now                  time.Time
	SeenNonces           map[string]bool
	MaxRequestAgeSeconds int64
	ClockSkewSeconds     *int64
	// TrustedOperators, when non-nil, must contain the grant's issuer. With no
	// operator key source it is the only way a did:key operator verifies.
	TrustedOperators map[string]bool
}

// AuthorizeAccess decides, offline, whether to allow the requested access. The
// grant must verify bound to the operator and be in window; the request must
// verify bound to the robot as issuer (and name it as subject), be no older than
// the age limit and not from the future, and carry an unseen nonce; the grant
// and request must name the same robot and resource; and the requested
// operation must be permitted by the grant. Returns an AuthorizeResult with the
// reasons for any refusal.
func AuthorizeAccess(grant, request map[string]any, operatorKeys, robotKeys Keys, opts AuthorizeAccessOptions) AuthorizeResult {
	reasons := []string{}
	if opts.SeenNonces == nil {
		return AuthorizeResult{Ok: false, Reasons: []string{"a seen-nonce set is required"}}
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	grantOK, grantSubject := VerifyAccessGrant(grant, operatorKeys, VerifyAccessGrantOptions{Now: now, TrustedOperators: opts.TrustedOperators})
	if !grantOK {
		return AuthorizeResult{Ok: false, Reasons: []string{"grant invalid or out of window"}}
	}
	// With no robot key, only the robot the verified grant names may sign.
	if granted, ok := grantSubject["id"].(string); ok && NoKeySource(robotKeys) && robotKeys.Pinned == "" {
		robotKeys.Pinned = granted
	}
	r := verifyBound(request, robotKeys, AccessRequestType, WindowFromRequired, now)
	if !selfAttested(r) {
		return AuthorizeResult{Ok: false, Reasons: []string{"request invalid"}}
	}
	reqSubject := r.Subject
	maxAge := opts.MaxRequestAgeSeconds
	if maxAge == 0 {
		maxAge = DefaultMaxRequestAgeSeconds
	}
	skew := int64(30)
	if opts.ClockSkewSeconds != nil {
		skew = *opts.ClockSkewSeconds
	}
	skewD := time.Duration(skew) * time.Second
	if issued, ok := TimeOf(request["validFrom"]); !ok || issued.After(now.Add(skewD)) {
		reasons = append(reasons, "request is dated in the future")
	} else if now.Sub(issued) > time.Duration(maxAge)*time.Second+skewD {
		reasons = append(reasons, "request is too old")
	}
	nonce := nonEmptyStr(reqSubject, "nonce")
	switch {
	case nonce == "":
		reasons = append(reasons, "request carries no nonce")
	case opts.SeenNonces[nonce]:
		reasons = append(reasons, "request was already used (replay)")
	}
	if len(reasons) > 0 {
		return AuthorizeResult{Ok: false, Reasons: reasons}
	}
	reqID, _ := reqSubject["id"].(string)
	if grantSubject["id"] != reqID {
		reasons = append(reasons, "grant and request name different robots")
	}
	grantResource, _ := grantSubject["resource"].(string)
	reqResource, _ := reqSubject["resource"].(string)
	if grantResource != reqResource {
		reasons = append(reasons, "grant and request name different resources")
	}
	if !operationPermitted(reqSubject["operation"], grantSubject["operations"]) {
		reasons = append(reasons, "operation not permitted by the grant")
	}
	if len(reasons) == 0 {
		opts.SeenNonces[nonce] = true
	}
	return AuthorizeResult{Ok: len(reasons) == 0, Reasons: reasons}
}

// ---------------------------------------------------------------------------
// Attenuation (a sub-grant may only narrow)
// ---------------------------------------------------------------------------

// AttenuatesGrant reports whether child is a valid attenuation of parent: the
// same resource, a subset of the operations, and the same zone (or the parent had
// no zone). A sub-grant may only narrow, never widen, the access it inherits.
func AttenuatesGrant(parent, child map[string]any) bool {
	p, _ := parent["credentialSubject"].(map[string]any)
	c, _ := child["credentialSubject"].(map[string]any)

	pResource, _ := p["resource"].(string)
	cResource, _ := c["resource"].(string)
	if pResource != cResource {
		return false
	}
	if !operationsSubset(c["operations"], p["operations"]) {
		return false
	}
	pZone, pHasZone := p["zone"].(string)
	if pHasZone && pZone != "" {
		cZone, _ := c["zone"].(string)
		if cZone != pZone {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

// operationPermitted reports whether the requested operation is one of the
// operations named by the grant.
func operationPermitted(operation any, granted any) bool {
	want, ok := operation.(string)
	if !ok {
		return false
	}
	list, _ := granted.([]any)
	for _, op := range list {
		if s, _ := op.(string); s == want {
			return true
		}
	}
	return false
}

// operationsSubset reports whether every operation in child is also in parent.
func operationsSubset(child any, parent any) bool {
	childList, _ := child.([]any)
	parentList, _ := parent.([]any)
	parentSet := make(map[string]struct{}, len(parentList))
	for _, op := range parentList {
		if s, ok := op.(string); ok {
			parentSet[s] = struct{}{}
		}
	}
	for _, op := range childList {
		s, ok := op.(string)
		if !ok {
			return false
		}
		if _, ok := parentSet[s]; !ok {
			return false
		}
	}
	return true
}
