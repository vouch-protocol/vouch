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
	// PostQuantum says whether the credential carries the ML-DSA proof beside
	// the Ed25519 one. nil, the default, means yes, so the signer needs its
	// ML-DSA key. signer.Bool(false) signs with the Ed25519 key alone.
	PostQuantum *bool
}

// BuildAccessGrant builds a signed access grant: the infrastructure operator
// grants RobotDID permission to perform Operations on Resource (optionally within
// Zone) for ValidSeconds. Signed by the operator. The issuer is the operator DID.
func BuildAccessGrant(operatorSigner *signer.Signer, opts BuildAccessGrantOptions) (map[string]any, error) {
	if opts.ValidSeconds <= 0 {
		return nil, signer.ErrInvalidValidSeconds
	}
	p := map[string]any{
		"operatorDid": operatorSigner.DID(), "robotDid": opts.RobotDID, "resource": opts.Resource,
		"operations": strsToAny(opts.Operations), "zone": optStr(opts.Zone),
	}
	if _, err := windowArgs(p, opts.GrantedAt, opts.ValidSeconds, "grantedAt"); err != nil {
		return nil, err
	}
	return build(operatorSigner, "build_access_grant", withParams(p), opts.PostQuantum)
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
	req, ok := singleKey(grant, operatorKeys, "operatorPublicKey")
	if !ok || grant == nil {
		return false, nil
	}
	wrapped := map[string]any{"grant": grant, "now": nowArg(opts.Now), "trustedOperators": setList(opts.TrustedOperators)}
	if did, ok := req["issuerDid"]; ok {
		wrapped["operatorDid"] = did
	}
	return verifiedSubject("verify_access_grant", withRule(map[string]any{
		"credential": wrapped, "operatorPublicKey": req["operatorPublicKey"], "now": nowArg(opts.Now),
	}, operatorKeys), grant)
}

// ---------------------------------------------------------------------------
// Access request (robot) + authorize decision (resource, offline)
// ---------------------------------------------------------------------------

// BuildAccessRequestOptions configures BuildAccessRequest. A zero RequestedAt
// uses now; an empty Nonce generates one; an empty Zone omits the field.
type BuildAccessRequestOptions struct {
	RobotDID    string
	Resource    string
	Operation   string
	Nonce       string
	RequestedAt time.Time
	// Zone is the zone the robot is in. A grant limited to a zone authorizes
	// only a request that names that same zone.
	Zone string
	// PostQuantum says whether the credential carries the ML-DSA proof beside
	// the Ed25519 one. nil, the default, means yes, so the signer needs its
	// ML-DSA key. signer.Bool(false) signs with the Ed25519 key alone.
	PostQuantum *bool
}

// BuildAccessRequest builds a signed access request: the robot requests to
// perform Operation on Resource (from Zone, when set). Signed by the robot. The
// issuer is RobotDID. The request carries a one-time nonce the resource
// remembers to refuse a replay.
func BuildAccessRequest(robotSigner *signer.Signer, opts BuildAccessRequestOptions) (map[string]any, error) {
	nonce := opts.Nonce
	if nonce == "" {
		u, err := uuidV4()
		if err != nil {
			return nil, err
		}
		nonce = u
	}
	issued := opts.RequestedAt
	if issued.IsZero() {
		issued = time.Now().UTC()
	}
	return build(robotSigner, "build_access_request", withParams(map[string]any{
		"robotDid": opts.RobotDID, "resource": opts.Resource, "operation": opts.Operation,
		"requestedAt": iso(issued), "nonce": nonce, "zone": optStr(opts.Zone),
	}), opts.PostQuantum)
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
// and request must name the same robot and resource; the requested operation
// must be permitted by the grant; and a grant limited to a zone needs a request
// that names that same zone (a request that names no zone is refused). Returns
// an AuthorizeResult with the reasons for any refusal.
func AuthorizeAccess(grant, request map[string]any, operatorKeys, robotKeys Keys, opts AuthorizeAccessOptions) AuthorizeResult {
	if opts.SeenNonces == nil {
		return AuthorizeResult{Ok: false, Reasons: []string{"a seen-nonce set is required"}}
	}
	op, ok := singleKey(grant, operatorKeys, "operatorPublicKey")
	if !ok || grant == nil {
		return AuthorizeResult{Ok: false, Reasons: []string{"grant invalid or out of window"}}
	}
	rb, ok := singleKey(request, robotKeys, "robotPublicKey")
	if !ok || request == nil {
		return AuthorizeResult{Ok: false, Reasons: []string{"request invalid"}}
	}
	params := map[string]any{
		"grant": grant, "request": request, "seenNonces": setList(opts.SeenNonces),
		"trustedOperators": setList(opts.TrustedOperators), "now": nowArg(opts.Now),
	}
	if d, ok := op["issuerDid"]; ok {
		params["operatorDid"] = d
	}
	if d, ok := rb["issuerDid"]; ok {
		params["robotDid"] = d
	}
	if opts.MaxRequestAgeSeconds != 0 {
		params["maxRequestAgeSeconds"] = opts.MaxRequestAgeSeconds
	}
	if opts.ClockSkewSeconds != nil {
		params["clockSkewSeconds"] = *opts.ClockSkewSeconds
	}
	res, err := rcallObject("authorize_access", withRule(map[string]any{
		"params": params, "operatorPublicKey": op["operatorPublicKey"], "robotPublicKey": rb["robotPublicKey"],
		"now": nowArg(opts.Now),
	}, operatorKeys, robotKeys))
	if err != nil {
		return AuthorizeResult{Ok: false, Reasons: []string{err.Error()}}
	}
	reasons := toStrSlice(res["reasons"])
	if reasons == nil {
		reasons = []string{}
	}
	if n, ok := res["nonce"].(string); ok && res["ok"] == true {
		opts.SeenNonces[n] = true
	}
	return AuthorizeResult{Ok: res["ok"] == true, Reasons: reasons}
}

// ---------------------------------------------------------------------------
// Attenuation (a sub-grant may only narrow)
// ---------------------------------------------------------------------------

// AttenuatesGrant reports whether child is a valid attenuation of parent: the
// same resource, a subset of the operations, and the same zone (or the parent had
// no zone). Both must be grant credentials whose credentialSubject names a
// resource and a list of string operations (the child's not empty). A zone
// that is present but not a non-empty string is never an attenuation. A
// sub-grant may only narrow, never widen, the access it inherits.
func AttenuatesGrant(parent, child map[string]any) bool {
	res, err := rcallObject("attenuates_grant", map[string]any{"params": map[string]any{"parent": parent, "child": child}})
	return err == nil && res["ok"] == true
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------
