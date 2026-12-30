package robotics

// Robotics parity with the Python reference: operating-domain (ODD)
// credentials and conformance, robot-to-human handover and its
// acknowledgement (vouch/robotics/odd.py, handover.py), the PAD-120 validity
// witness (dtn_revocation.py), the verified snapshot freshness gate and the
// signed status-list check (vouch/status_list.py, robotics/revocation.py), and
// the passport summary's verified issuer.

import (
	"errors"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

// Parity credential types.
const (
	OperatingDomainType = "OperatingDomainCredential"
	ODDConformanceType  = "ODDConformanceAttestation"
	HumanHandoverType   = "HumanHandoverCredential"
	HandoverAckType     = "HandoverAcknowledgement"
	ValidityRootType    = "ValiditySetRootCredential"
	// MaxWitnessSteps is the longest validity witness a verifier walks.
	MaxWitnessSteps = 64
)

// ---- ODD --------------------------------------------------------------------

// BuildODDCredential signs an OperatingDomainCredential: the operator (the
// signer) certifies robotDID to operate inside domain (any of allowedZones,
// maxSpeedMps, conditions, timeWindows).
func BuildODDCredential(operator *signer.Signer, robotDID string, domain map[string]any, validFrom time.Time, validSeconds int, how ...Signing) (map[string]any, error) {
	if domain == nil {
		domain = map[string]any{}
	}
	p := map[string]any{"operatorDid": operator.DID(), "robotDid": robotDID, "domain": domain}
	if _, err := windowArgs(p, validFrom, validSeconds, "validFrom"); err != nil {
		return nil, err
	}
	return build(operator, "build_odd_credential", withParams(p), signing(how))
}

// VerifyODDCredential verifies an OperatingDomainCredential bound to the
// operator as issuer, validFrom present and the window current, and (when
// given) for robotDID and from trustedOperators. Returns (ok, domain).
func VerifyODDCredential(cred map[string]any, keys Keys, robotDID string, trustedOperators map[string]bool, now time.Time) (bool, map[string]any) {
	res, err := rcallObject("verify_odd_credential", withRule(map[string]any{"now": nowArg(now), "params": map[string]any{
		"credential": jsonOrEmpty(cred), "publicKeys": keyMap(keys, cred), "robotDid": optStr(robotDID),
		"trustedOperators": setList(trustedOperators),
	}}, keys))
	if err != nil || res["ok"] != true {
		return false, nil
	}
	if sub, ok := cred["credentialSubject"].(map[string]any); ok {
		if d, ok := sub["operatingDomain"].(map[string]any); ok {
			return true, d
		}
	}
	d, _ := res["domain"].(map[string]any)
	if d == nil {
		d = map[string]any{}
	}
	return true, d
}

// ODDResult is the outcome of CheckInDomain; each reason starts with a code
// and a ":".
type ODDResult struct {
	OK      bool
	Reasons []string
}

// CheckInDomain checks observed operating parameters against a certified
// domain. Every constrained dimension must be observed; malformed domain or
// observation values are out of domain; an empty observed zone list counts as
// not observed; an empty time-window list allows no time; an absent domain
// dimension is unconstrained, but a domain must limit at least one thing: an
// empty domain (or one whose only member is an empty conditions object) is out
// of domain ("domain_malformed: the domain sets no limit"). A domain dimension
// this checker does not know is out of domain ("unknown_dimension: <key>").
func CheckInDomain(domain, observed map[string]any) ODDResult {
	if domain == nil || observed == nil {
		return ODDResult{Reasons: []string{"malformed: domain and observed must be objects"}}
	}
	res, err := rcallObject("check_in_domain", map[string]any{"params": map[string]any{"domain": domain, "observed": observed}})
	if err != nil {
		return ODDResult{Reasons: []string{"malformed: " + err.Error()}}
	}
	reasons := toStrSlice(res["reasons"])
	if reasons == nil {
		reasons = []string{}
	}
	return ODDResult{OK: res["ok"] == true, Reasons: reasons}
}

// BuildODDConformance signs an ODDConformanceAttestation: the robot (the
// signer) reports observed over intervalIndex and the in-domain verdict.
func BuildODDConformance(robot *signer.Signer, domain, observed map[string]any, intervalIndex int64, validFrom time.Time, validSeconds int, how ...Signing) (map[string]any, error) {
	p := map[string]any{
		"robotDid": robot.DID(), "domain": jsonOrEmpty(domain), "observed": jsonOrEmpty(observed),
		"intervalIndex": intervalIndex,
	}
	if _, err := windowArgs(p, validFrom, validSeconds, "validFrom"); err != nil {
		return nil, err
	}
	return build(robot, "build_odd_conformance", withParams(p), signing(how))
}

// VerifyODDConformance verifies an ODDConformanceAttestation bound to the
// robot as issuer and subject, with a boolean inDomain that recomputing
// CheckInDomain over the attested observations against domain (required, the
// certified domain) reproduces. Returns (ok, subject).
func VerifyODDConformance(cred map[string]any, keys Keys, domain map[string]any, now time.Time) (bool, map[string]any) {
	res, err := rcallObject("verify_odd_conformance", withRule(map[string]any{"now": nowArg(now), "params": map[string]any{
		"credential": jsonOrEmpty(cred), "publicKeys": keyMap(keys, cred), "domain": jsonOrEmpty(domain),
	}}, keys))
	if err != nil || res["ok"] != true {
		return false, nil
	}
	if own, ok := cred["credentialSubject"].(map[string]any); ok {
		return true, own
	}
	sub, _ := res["subject"].(map[string]any)
	return true, sub
}

// ---- Human handover ---------------------------------------------------------

// HandoverInEnvelope reports whether force and speed fit the near-human
// envelope of scope: a well-formed scope that sets both maxForceN and a speed
// cap (maxSpeedNearHumansMps or maxSpeedMps), finite non-negative values,
// force within maxForceN, and speed within the lower of the speed caps it
// sets. A scope that leaves force or speed open (or limits only zones or
// times) is never an envelope.
func HandoverInEnvelope(forceN, speedMps any, scope map[string]any) bool {
	if f, ok := forceN.(float64); ok && !finiteNum(f) {
		return false
	}
	if s, ok := speedMps.(float64); ok && !finiteNum(s) {
		return false
	}
	ok, err := rcallBool("handover_in_envelope", withParams(map[string]any{
		"forceN": forceN, "speedMps": speedMps, "scope": jsonOrEmpty(scope),
	}))
	return err == nil && ok
}

// BuildHumanHandoverOptions configures BuildHumanHandover. A nil Scope omits
// the inEnvelope verdict.
type BuildHumanHandoverOptions struct {
	Recipient    string
	ObjectID     string
	ForceN       float64
	SpeedMps     float64
	Scope        map[string]any
	HandoverAt   time.Time
	ValidSeconds int
	// PostQuantum says whether the credential carries the ML-DSA proof beside
	// the Ed25519 one. nil, the default, means yes, so the signer needs its
	// ML-DSA key. signer.Bool(false) signs with the Ed25519 key alone.
	PostQuantum *bool
}

// BuildHumanHandover signs a HumanHandoverCredential issued by the robot (the
// signer).
func BuildHumanHandover(robot *signer.Signer, opts BuildHumanHandoverOptions) (map[string]any, error) {
	if !finiteNum(opts.ForceN) || !finiteNum(opts.SpeedMps) {
		return nil, errors.New("robotics: force_n and speed_mps must be finite numbers")
	}
	p := map[string]any{
		"robotDid": robot.DID(), "recipient": opts.Recipient, "objectId": opts.ObjectID,
		"forceN": opts.ForceN, "speedMps": opts.SpeedMps, "scope": jsonOrEmpty(opts.Scope),
	}
	if _, err := windowArgs(p, opts.HandoverAt, opts.ValidSeconds, "validFrom"); err != nil {
		return nil, err
	}
	return build(robot, "build_human_handover", withParams(p), opts.PostQuantum)
}

// VerifyHumanHandover verifies a HumanHandoverCredential bound to the robot as
// issuer and subject, with finite envelope numbers, and, when scope is given,
// recomputing the envelope check reproduces the attested inEnvelope (no
// verdict must be inside). Returns (ok, subject).
func VerifyHumanHandover(cred map[string]any, keys Keys, scope map[string]any, now time.Time) (bool, map[string]any) {
	res, err := rcallObject("verify_human_handover", withRule(map[string]any{"now": nowArg(now), "params": map[string]any{
		"credential": jsonOrEmpty(cred), "publicKeys": keyMap(keys, cred), "scope": jsonOrEmpty(scope),
	}}, keys))
	if err != nil || res["ok"] != true {
		return false, nil
	}
	if own, ok := cred["credentialSubject"].(map[string]any); ok {
		return true, own
	}
	sub, _ := res["subject"].(map[string]any)
	return true, sub
}

// BuildHandoverAck signs a HandoverAcknowledgement by the recipient (the
// signer), bound to handover by its ProofReference.
func BuildHandoverAck(recipient *signer.Signer, handover map[string]any, at time.Time, how ...Signing) (map[string]any, error) {
	if at.IsZero() {
		at = time.Now().UTC()
	}
	return build(recipient, "build_handover_ack", withParams(map[string]any{
		"recipientDid": recipient.DID(), "handover": jsonOrEmpty(handover), "validFrom": iso(at),
	}), signing(how))
}

// VerifyHandoverAck verifies a HandoverAcknowledgement bound to its issuer,
// who must be its subject and the recipient handover names, and bound to
// handover by its ProofReference. Returns (ok, subject).
func VerifyHandoverAck(ack map[string]any, keys Keys, handover map[string]any, now time.Time) (bool, map[string]any) {
	res, err := rcallObject("verify_handover_ack", withRule(map[string]any{"now": nowArg(now), "params": map[string]any{
		"credential": jsonOrEmpty(ack), "publicKeys": keyMap(keys, ack), "handover": jsonOrEmpty(handover),
	}}, keys))
	if err != nil || res["ok"] != true {
		return false, nil
	}
	if own, ok := ack["credentialSubject"].(map[string]any); ok {
		return true, own
	}
	sub, _ := res["subject"].(map[string]any)
	return true, sub
}

// ---- PAD-120 validity witness -------------------------------------------------

// BuildValidityRoot signs the authority's valid set as a Merkle root (RFC 6962
// hashing over the sorted ids) at epoch.
func BuildValidityRoot(authority *signer.Signer, validIDs []string, epoch int64, how ...Signing) (map[string]any, error) {
	return build(authority, "build_validity_root", withParams(map[string]any{
		"authorityDid": authority.DID(), "validIds": strsToAny(validIDs), "epoch": epoch,
		"created": iso(time.Now().UTC()),
	}), signing(how))
}

// BuildValidityWitness builds the inclusion witness for credentialID.
func BuildValidityWitness(validIDs []string, credentialID string) (map[string]any, error) {
	w, err := rcallObject("build_validity_witness", map[string]any{"params": map[string]any{
		"validIds": strsToAny(validIDs), "credentialId": credentialID,
	}})
	if err != nil {
		return nil, errors.New("robotics: " + err.Error())
	}
	return w, nil
}

// VerifyValidityWitness verifies, offline, that credentialID is in the
// authority's signed valid set: the root bound to its issuer with subject id =
// issuer, the witness for credentialID with at most MaxWitnessSteps steps, and
// the root's epoch within the gap of verifierEpoch and not older than
// seenEpoch. Returns (ok, rootEpoch).
func VerifyValidityWitness(witness, signedRoot map[string]any, keys Keys, credentialID string, verifierEpoch int64, tier string, maxEpochGap, seenEpoch *int64, now time.Time) (bool, int64, error) {
	if credentialID == "" {
		return false, 0, errors.New("robotics: credential_id is required")
	}
	params := map[string]any{
		"witness": jsonOrEmpty(witness), "signedRoot": jsonOrEmpty(signedRoot), "publicKeys": keyMap(keys, signedRoot),
		"credentialId": credentialID, "verifierEpoch": verifierEpoch, "tier": optStr(tier),
	}
	if maxEpochGap != nil {
		params["maxEpochGap"] = *maxEpochGap
	}
	if seenEpoch != nil {
		params["seenEpoch"] = *seenEpoch
	}
	res, err := rcallObject("verify_validity_witness", withRule(map[string]any{"now": nowArg(now), "params": params}, keys))
	if err != nil {
		return false, 0, errors.New("robotics: " + err.Error())
	}
	if res["ok"] != true {
		return false, 0, nil
	}
	epoch, _ := res["epoch"].(int)
	return true, int64(epoch), nil
}

// ---- Status lists -----------------------------------------------------------

// VerifyStatusListSignature reports whether statusList is a
// BitstringStatusListCredential signed by the issuer it names: issuer a DID,
// no null validity bound, one Ed25519 proof or the Ed25519 + ML-DSA proof set
// (under keys' post-quantum rule), assertionMethod by a key of the issuer, created/expires (when present) strict with now inside (with
// clockSkew seconds), and the Ed25519 signature verifying under the issuer's
// key from keys. The list's own window is not judged here.
func VerifyStatusListSignature(statusList map[string]any, keys Keys, now time.Time, clockSkew int64) bool {
	if statusList == nil {
		return false
	}
	pk := keyMap(keys, statusList)
	if pk == nil {
		pk = map[string]any{}
	}
	ok, err := rcallBool("verify_status_list_signature", withRule(map[string]any{"now": nowArg(now), "params": map[string]any{
		"statusList": statusList, "publicKeys": pk, "clockSkewSeconds": clockSkew, "now": nowArg(now),
	}}, keys))
	return err == nil && ok
}

// EvaluateSnapshotFreshness is the verified bounded-staleness gate: a snapshot
// not from credentialIssuer or whose signature fails counts as none; a set or
// misfit status bit in the verified snapshot denies; then the age is judged by
// EvaluateFreshness.
func EvaluateSnapshotFreshness(tier string, credentialStatus, snapshot map[string]any, credentialIssuer string, keys Keys, now time.Time, budgetOverride *int64, clockSkew int64) FreshnessVerdict {
	params := map[string]any{
		"tier": tier, "credentialStatus": jsonOrEmpty(credentialStatus), "snapshot": jsonOrEmpty(snapshot),
		"credentialIssuer": credentialIssuer, "publicKeys": keyMap(keys, snapshot), "clockSkewSeconds": clockSkew,
	}
	if budgetOverride != nil {
		params["budgetSeconds"] = *budgetOverride
	}
	res, err := rcallObject("evaluate_snapshot_freshness", withRule(map[string]any{"now": nowArg(now), "params": params}, keys))
	if err != nil {
		t := tierOrCritical(tier)
		return FreshnessVerdict{Tier: t, Reason: err.Error(), BudgetSeconds: DefaultStalenessBudgetSeconds(t)}
	}
	return freshnessVerdict(res)
}

// freshnessVerdict reads the core's freshness answer.
func freshnessVerdict(res map[string]any) FreshnessVerdict {
	v := FreshnessVerdict{Allow: res["allow"] == true}
	v.Tier, _ = res["tier"].(string)
	v.Reason, _ = res["reason"].(string)
	if b, ok := res["budgetSeconds"].(int); ok {
		v.BudgetSeconds = int64(b)
	}
	if st, ok := res["stalenessSeconds"].(int); ok {
		v.StalenessSecond, v.HasStaleness = int64(st), true
	}
	return v
}

// ---- Swarm membership and collective action (port of swarm.py) -------------

// Swarm credential types.
const (
	SwarmMembershipType  = "SwarmMembershipCredential"
	CollectiveActionType = "CollectiveActionAttestation"
)

// BuildSwarmMembership signs a SwarmMembershipCredential: the coordinator (the
// signer) admits robotDID to swarmID, optionally with a role.
func BuildSwarmMembership(coordinator *signer.Signer, swarmID, robotDID, role string, validFrom time.Time, validSeconds int, how ...Signing) (map[string]any, error) {
	p := map[string]any{"coordinatorDid": coordinator.DID(), "swarmId": swarmID, "robotDid": robotDID, "role": optStr(role)}
	if _, err := windowArgs(p, validFrom, validSeconds, "validFrom"); err != nil {
		return nil, err
	}
	return build(coordinator, "build_swarm_membership", withParams(p), signing(how))
}

// VerifySwarmMembership verifies a SwarmMembershipCredential bound to the
// coordinator, with non-empty swarmId and id, and (when not "") for swarmID
// and issued by coordinatorDID. Returns (ok, subject).
//
// With no key source, a did:key coordinator verifies under its own key only
// when coordinatorDID names it.
func VerifySwarmMembership(cred map[string]any, keys Keys, swarmID, coordinatorDID string, now time.Time) (bool, map[string]any) {
	res, err := rcallObject("verify_swarm_membership", withRule(map[string]any{"now": nowArg(now), "params": map[string]any{
		"credential": jsonOrEmpty(cred), "publicKeys": keyMap(keys, cred), "swarmId": optStr(swarmID), "coordinatorDid": optStr(coordinatorDID),
	}}, keys))
	if err != nil || res["ok"] != true {
		return false, nil
	}
	if own, ok := cred["credentialSubject"].(map[string]any); ok {
		return true, own
	}
	sub, _ := res["subject"].(map[string]any)
	return true, sub
}

// BuildCollectiveAction signs a CollectiveActionAttestation: the coordinator
// records that participants took action together as swarmID.
func BuildCollectiveAction(coordinator *signer.Signer, swarmID, action string, participants []string, at time.Time, validSeconds int, how ...Signing) (map[string]any, error) {
	p := map[string]any{
		"coordinatorDid": coordinator.DID(), "swarmId": swarmID, "action": action,
		"participants": strsToAny(participants),
	}
	if _, err := windowArgs(p, at, validSeconds, "validFrom"); err != nil {
		return nil, err
	}
	return build(coordinator, "build_collective_action", withParams(p), signing(how))
}

// VerifyCollectiveAction verifies a CollectiveActionAttestation bound to the
// coordinator, with a swarm id and non-empty participant DIDs. With
// memberships (non-nil), every participant must hold a membership in the same
// swarm from the same coordinator valid at the action's validFrom. Returns
// (ok, unverified participants). With no key source the coordinator must be
// named: see VerifyCollectiveActionFor.
func VerifyCollectiveAction(cred map[string]any, keys Keys, memberships []map[string]any, now time.Time) (bool, []string) {
	return VerifyCollectiveActionFor(cred, keys, memberships, "", now)
}

// VerifyCollectiveActionFor is VerifyCollectiveAction with the coordinator
// named: when coordinatorDID is not "", the action must be issued by it, and
// with no key source a did:key coordinator verifies under its own key only
// then. Memberships are checked against the verified action issuer.
func VerifyCollectiveActionFor(cred map[string]any, keys Keys, memberships []map[string]any, coordinatorDID string, now time.Time) (bool, []string) {
	params := map[string]any{
		"credential": jsonOrEmpty(cred), "publicKeys": keyMap(keys, append([]map[string]any{cred}, memberships...)...),
		"coordinatorDid": optStr(coordinatorDID),
	}
	if memberships != nil {
		params["memberships"] = anyMaps(memberships)
	}
	res, err := rcallObject("verify_collective_action", withRule(map[string]any{"now": nowArg(now), "params": params}, keys))
	if err != nil {
		return false, []string{}
	}
	unverified := toStrSlice(res["unverified"])
	if unverified == nil {
		unverified = []string{}
	}
	return res["ok"] == true, unverified
}

// ---- Teleoperation control handoff (port of teleop.py) ----------------------

// ControlHandoffType is the control handoff credential type.
const ControlHandoffType = "ControlHandoffCredential"

// ControlModes are the modes an interoperable verifier accepts.
var ControlModes = []string{"autonomous", "teleoperated", "shared"}

// BuildControlHandoffOptions configures BuildControlHandoff. An empty
// CredentialID generates a urn:uuid.
type BuildControlHandoffOptions struct {
	RobotDID       string
	FromController string
	Mode           string
	HandoffAt      time.Time
	ValidSeconds   int
	PrevHandoffID  string
	CredentialID   string
	// PostQuantum says whether the credential carries the ML-DSA proof beside
	// the Ed25519 one. nil, the default, means yes, so the signer needs its
	// ML-DSA key. signer.Bool(false) signs with the Ed25519 key alone.
	PostQuantum *bool
}

// BuildControlHandoff signs a ControlHandoffCredential: the receiving
// controller (the signer) takes control of RobotDID under Mode.
func BuildControlHandoff(receiver *signer.Signer, opts BuildControlHandoffOptions) (map[string]any, error) {
	id, err := credentialIDOr(opts.CredentialID)
	if err != nil {
		return nil, err
	}
	p := map[string]any{
		"robotDid": opts.RobotDID, "fromController": opts.FromController, "toController": receiver.DID(),
		"mode": opts.Mode, "prevHandoffId": optStr(opts.PrevHandoffID), "credentialId": id,
	}
	if _, err := windowArgs(p, opts.HandoffAt, opts.ValidSeconds, "validFrom"); err != nil {
		return nil, err
	}
	return build(receiver, "build_control_handoff", withParams(p), opts.PostQuantum)
}

// VerifyControlHandoff verifies a control handoff bound to its issuer, who
// must be toController, with non-empty id / fromController, a known mode, and
// (when not "") for robotDID. Returns (ok, subject).
func VerifyControlHandoff(cred map[string]any, keys Keys, robotDID string, now time.Time) (bool, map[string]any) {
	res, err := rcallObject("verify_control_handoff", withRule(map[string]any{"now": nowArg(now), "params": map[string]any{
		"credential": jsonOrEmpty(cred), "publicKeys": keyMap(keys, cred), "robotDid": optStr(robotDID),
	}}, keys))
	if err != nil || res["ok"] != true {
		return false, nil
	}
	if own, ok := cred["credentialSubject"].(map[string]any); ok {
		return true, own
	}
	sub, _ := res["subject"].(map[string]any)
	return true, sub
}

// VerifyControlChain verifies an ordered list of control handoffs for
// robotDID: links verify under their receivers' keys, toController matches the
// next fromController, each later link names the previous id as
// prevHandoffId, links are in time order, the first fromController is
// originController, and each earlier link was still valid when the next began
// (the last at now). originController is required: with no known first
// controller, anyone could sign a first link taking control from themselves.
// Returns (ok, currentController).
func VerifyControlChain(handoffs []map[string]any, keys Keys, robotDID, originController string, now time.Time) (bool, string) {
	if robotDID == "" || originController == "" {
		return false, ""
	}
	res, err := rcallObject("verify_control_chain", withRule(map[string]any{"now": nowArg(now), "params": map[string]any{
		"handoffs": anyMaps(handoffs), "publicKeys": keyMap(keys, handoffs...),
		"robotDid": robotDID, "originController": originController,
	}}, keys))
	if err != nil || res["ok"] != true {
		return false, ""
	}
	c, _ := res["currentController"].(string)
	return true, c
}

// ControllerAt returns the controller in charge at protocol time at: the
// toController of the most recent handoff at or before at ("" if none).
func ControllerAt(handoffs []map[string]any, at string) string {
	res, err := rcallObject("controller_at", map[string]any{"params": map[string]any{"handoffs": anyMaps(handoffs), "at": at}})
	if err != nil {
		return ""
	}
	c, _ := res["controller"].(string)
	return c
}

// ControlSeam is one discontinuity in a control timeline.
type ControlSeam struct {
	Expected string
	Found    string
}

// CheckControlContinuity confirms each later handoff's fromController is the
// previous toController. Returns (ok, seams); every seam is both a gap and an
// overlap, as in the Python reference. A link whose subject is not an object
// makes the timeline not ok; a non-string controller counts as missing.
func CheckControlContinuity(handoffs []map[string]any) (bool, []ControlSeam) {
	res, err := rcallObject("check_control_continuity", map[string]any{"params": map[string]any{"handoffs": anyMaps(handoffs)}})
	if err != nil {
		return false, nil
	}
	var seams []ControlSeam
	list, _ := res["gaps"].([]any)
	for _, raw := range list {
		m, _ := raw.(map[string]any)
		e, _ := m["expected"].(string)
		f, _ := m["found"].(string)
		seams = append(seams, ControlSeam{Expected: e, Found: f})
	}
	return res["ok"] == true, seams
}
