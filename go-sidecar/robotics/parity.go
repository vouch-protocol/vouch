package robotics

// Robotics parity with the Python reference: operating-domain (ODD)
// credentials and conformance, robot-to-human handover and its
// acknowledgement (vouch/robotics/odd.py, handover.py), the PAD-120 validity
// witness (dtn_revocation.py), the verified snapshot freshness gate and the
// signed status-list check (vouch/status_list.py, robotics/revocation.py), and
// the passport summary's verified issuer.

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/internal/timefmt"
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

func signWindowed(s *signer.Signer, issuer, credType string, subject map[string]any, from time.Time, validSeconds int) (map[string]any, error) {
	if from.IsZero() {
		from = time.Now().UTC()
	}
	cred := map[string]any{
		"@context":          []any{vcContextV2, vouchContextV1},
		"type":              []any{"VerifiableCredential", credType},
		"issuer":            issuer,
		"validFrom":         iso(from),
		"credentialSubject": subject,
	}
	if err := signer.CheckLifetime(validSeconds); err != nil {
		return nil, err
	}
	if validSeconds > 0 {
		cred["validUntil"] = iso(from.Add(time.Duration(validSeconds) * time.Second))
	}
	return s.AttachProof(cred)
}

// ---- ODD --------------------------------------------------------------------

// BuildODDCredential signs an OperatingDomainCredential: the operator (the
// signer) certifies robotDID to operate inside domain (any of allowedZones,
// maxSpeedMps, conditions, timeWindows).
func BuildODDCredential(operator *signer.Signer, robotDID string, domain map[string]any, validFrom time.Time, validSeconds int) (map[string]any, error) {
	if robotDID == "" {
		return nil, errors.New("robotics: robot_did is required")
	}
	if domain == nil {
		domain = map[string]any{}
	}
	return signWindowed(operator, operator.DID(), OperatingDomainType, map[string]any{"id": robotDID, "operatingDomain": domain}, validFrom, validSeconds)
}

// VerifyODDCredential verifies an OperatingDomainCredential bound to the
// operator as issuer, validFrom present and the window current, and (when
// given) for robotDID and from trustedOperators. Returns (ok, domain).
func VerifyODDCredential(cred map[string]any, keys Keys, robotDID string, trustedOperators map[string]bool, now time.Time) (bool, map[string]any) {
	r := VerifyRoboticsCredential(cred, keys, OperatingDomainType, VerifyOptions{Window: WindowFromRequired, Now: now, TrustedIssuers: trustedOperators})
	if !r.OK {
		return false, nil
	}
	if robotDID != "" && r.Subject["id"] != robotDID {
		return false, nil
	}
	d, present := r.Subject["operatingDomain"]
	if !present || d == nil {
		return true, map[string]any{}
	}
	dm, ok := d.(map[string]any)
	if !ok {
		return false, nil
	}
	return true, dm
}

// ODDResult is the outcome of CheckInDomain; each reason starts with a code
// and a ":".
type ODDResult struct {
	OK      bool
	Reasons []string
}

// oddDimensions are the domain dimensions CheckInDomain evaluates.
var oddDimensions = map[string]bool{"maxSpeedMps": true, "allowedZones": true, "conditions": true, "timeWindows": true}

// CheckInDomain checks observed operating parameters against a certified
// domain. Every constrained dimension must be observed; malformed domain or
// observation values are out of domain; an empty time-window list allows no
// time; an absent domain dimension is unconstrained. A domain dimension this
// checker does not know is out of domain ("unknown_dimension: <key>").
func CheckInDomain(domain, observed map[string]any) ODDResult {
	if domain == nil || observed == nil {
		return ODDResult{Reasons: []string{"malformed: domain and observed must be objects"}}
	}
	reasons := []string{}
	// A dimension this checker does not know limits nothing if ignored, so it
	// is out of domain.
	var unknown []string
	for k := range domain {
		if !oddDimensions[k] {
			unknown = append(unknown, k)
		}
	}
	sort.Strings(unknown)
	for _, k := range unknown {
		reasons = append(reasons, "unknown_dimension: "+k)
	}
	if cap, present := domain["maxSpeedMps"]; present {
		val := observed["maxSpeedMps"]
		switch {
		case !ValidCap(cap):
			reasons = append(reasons, "domain_malformed: maxSpeedMps")
		case val == nil:
			reasons = append(reasons, "not_observed: maxSpeedMps")
		case !ValidCap(val):
			reasons = append(reasons, "observed_malformed: maxSpeedMps")
		default:
			v, _ := FiniteNumber(val)
			c, _ := FiniteNumber(cap)
			if v > c {
				reasons = append(reasons, fmt.Sprintf("speed_out_of_domain: %v > %v", v, c))
			}
		}
	}
	if raw, present := domain["allowedZones"]; present {
		allowed, ok := strictStrSlice(raw)
		zones := observed["zones"]
		switch {
		case !ok:
			reasons = append(reasons, "domain_malformed: allowedZones")
		case zones == nil:
			reasons = append(reasons, "not_observed: zones")
		default:
			seen, ok := strictStrSlice(zones)
			if !ok {
				reasons = append(reasons, "observed_malformed: zones")
			} else {
				var outside []string
				for _, z := range seen {
					if !containsStr(allowed, z) {
						outside = append(outside, z)
					}
				}
				if len(outside) > 0 {
					reasons = append(reasons, fmt.Sprintf("zone_out_of_domain: %v", outside))
				}
			}
		}
	}
	if raw, present := domain["conditions"]; present {
		bounds, ok := raw.(map[string]any)
		seen, seenOK := observed["conditions"].(map[string]any)
		switch {
		case !ok:
			reasons = append(reasons, "domain_malformed: conditions")
		case !seenOK:
			reasons = append(reasons, "not_observed: conditions")
		default:
			keys := make([]string, 0, len(bounds))
			for k := range bounds {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, key := range keys {
				upper := strings.HasPrefix(key, "max")
				if !upper && !strings.HasPrefix(key, "min") {
					reasons = append(reasons, fmt.Sprintf("domain_malformed: condition %q", key))
					continue
				}
				b, ok := FiniteNumber(bounds[key])
				if !ok {
					reasons = append(reasons, "domain_malformed: condition "+key)
					continue
				}
				val := seen[key]
				if val == nil {
					reasons = append(reasons, "not_observed: condition "+key)
					continue
				}
				x, ok := FiniteNumber(val)
				switch {
				case !ok:
					reasons = append(reasons, "observed_malformed: condition "+key)
				case upper && x > b:
					reasons = append(reasons, fmt.Sprintf("condition_out_of_domain: %s %v > %v", key, x, b))
				case !upper && x < b:
					reasons = append(reasons, fmt.Sprintf("condition_out_of_domain: %s %v < %v", key, x, b))
				}
			}
		}
	}
	if raw, present := domain["timeWindows"]; present {
		windows, ok := parseWindows(raw)
		t := observed["timeHm"]
		switch {
		case !ok:
			reasons = append(reasons, "domain_malformed: timeWindows")
		case t == nil:
			reasons = append(reasons, "not_observed: timeHm")
		default:
			ts, _ := t.(string)
			m, ok := ParseHM(ts)
			if !ok {
				reasons = append(reasons, "observed_malformed: timeHm")
			} else {
				in := false
				for _, w := range windows {
					if w.start <= m && m <= w.end {
						in = true
					}
				}
				if !in {
					reasons = append(reasons, "time_out_of_domain: "+ts)
				}
			}
		}
	}
	return ODDResult{OK: len(reasons) == 0, Reasons: reasons}
}

// BuildODDConformance signs an ODDConformanceAttestation: the robot (the
// signer) reports observed over intervalIndex and the in-domain verdict.
func BuildODDConformance(robot *signer.Signer, domain, observed map[string]any, intervalIndex int64, validFrom time.Time, validSeconds int) (map[string]any, error) {
	res := CheckInDomain(domain, observed)
	reasons := make([]any, len(res.Reasons))
	for i, r := range res.Reasons {
		reasons[i] = r
	}
	return signWindowed(robot, robot.DID(), ODDConformanceType, map[string]any{
		"id": robot.DID(), "intervalIndex": intervalIndex, "observed": observed,
		"inDomain": res.OK, "reasons": reasons,
	}, validFrom, validSeconds)
}

// VerifyODDConformance verifies an ODDConformanceAttestation bound to the
// robot as issuer and subject, with a boolean inDomain that recomputing
// CheckInDomain over the attested observations against domain (required, the
// certified domain) reproduces. Returns (ok, subject).
func VerifyODDConformance(cred map[string]any, keys Keys, domain map[string]any, now time.Time) (bool, map[string]any) {
	r := verifyBound(cred, keys, ODDConformanceType, WindowFromRequired, now)
	if !selfAttested(r) {
		return false, nil
	}
	claimed, ok := r.Subject["inDomain"].(bool)
	observed, ok2 := r.Subject["observed"].(map[string]any)
	if !ok || !ok2 || domain == nil {
		return false, nil
	}
	if CheckInDomain(domain, observed).OK != claimed {
		return false, nil
	}
	return true, r.Subject
}

// ---- Human handover ---------------------------------------------------------

// HandoverInEnvelope reports whether force and speed fit the near-human
// envelope of scope (well-formed scope, finite non-negative values, force
// within maxForceN, speed within the lower of the speed caps).
func HandoverInEnvelope(forceN, speedMps any, scope map[string]any) bool {
	if len(ScopeProblems(scope)) > 0 {
		return false
	}
	f, ok1 := FiniteNumber(forceN)
	s, ok2 := FiniteNumber(speedMps)
	if !ok1 || !ok2 || f < 0 || s < 0 {
		return false
	}
	if c, ok := scopeNum(scope, "maxForceN"); ok && f > c {
		return false
	}
	for _, k := range []string{"maxSpeedNearHumansMps", "maxSpeedMps"} {
		if c, ok := scopeNum(scope, k); ok && s > c {
			return false
		}
	}
	return true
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
}

// BuildHumanHandover signs a HumanHandoverCredential issued by the robot (the
// signer).
func BuildHumanHandover(robot *signer.Signer, opts BuildHumanHandoverOptions) (map[string]any, error) {
	if opts.Recipient == "" || opts.ObjectID == "" {
		return nil, errors.New("robotics: robot_did, recipient, and object_id are required")
	}
	subject := map[string]any{
		"id": robot.DID(), "recipient": opts.Recipient, "objectId": opts.ObjectID,
		"envelope": map[string]any{"forceN": opts.ForceN, "speedMps": opts.SpeedMps},
	}
	if opts.Scope != nil {
		subject["inEnvelope"] = HandoverInEnvelope(opts.ForceN, opts.SpeedMps, opts.Scope)
	}
	return signWindowed(robot, robot.DID(), HumanHandoverType, subject, opts.HandoverAt, opts.ValidSeconds)
}

// VerifyHumanHandover verifies a HumanHandoverCredential bound to the robot as
// issuer and subject, with finite envelope numbers, and, when scope is given,
// recomputing the envelope check reproduces the attested inEnvelope (no
// verdict must be inside). Returns (ok, subject).
func VerifyHumanHandover(cred map[string]any, keys Keys, scope map[string]any, now time.Time) (bool, map[string]any) {
	r := verifyBound(cred, keys, HumanHandoverType, WindowFromRequired, now)
	if !selfAttested(r) {
		return false, nil
	}
	env, ok := r.Subject["envelope"].(map[string]any)
	if !ok {
		return false, nil
	}
	if _, ok := FiniteNumber(env["forceN"]); !ok {
		return false, nil
	}
	if _, ok := FiniteNumber(env["speedMps"]); !ok {
		return false, nil
	}
	if scope != nil {
		claimed := true
		if raw, present := r.Subject["inEnvelope"]; present {
			b, ok := raw.(bool)
			if !ok {
				return false, nil
			}
			claimed = b
		}
		if HandoverInEnvelope(env["forceN"], env["speedMps"], scope) != claimed {
			return false, nil
		}
	}
	return true, r.Subject
}

// BuildHandoverAck signs a HandoverAcknowledgement by the recipient (the
// signer), bound to handover by its proof value.
func BuildHandoverAck(recipient *signer.Signer, handover map[string]any, at time.Time) (map[string]any, error) {
	proof, _ := handover["proof"].(map[string]any)
	ref, _ := proof["proofValue"].(string)
	if ref == "" {
		return nil, errors.New("robotics: recipient_did and a signed handover are required")
	}
	hs, _ := handover["credentialSubject"].(map[string]any)
	return signWindowed(recipient, recipient.DID(), HandoverAckType, map[string]any{
		"id": recipient.DID(), "handoverRef": ref, "objectId": hs["objectId"],
	}, at, 0)
}

// VerifyHandoverAck verifies a HandoverAcknowledgement bound to its issuer,
// who must be its subject and the recipient handover names, and bound to
// handover by its proof value. Returns (ok, subject).
func VerifyHandoverAck(ack map[string]any, keys Keys, handover map[string]any, now time.Time) (bool, map[string]any) {
	r := verifyBound(ack, keys, HandoverAckType, WindowFromRequired, now)
	if !selfAttested(r) || handover == nil {
		return false, nil
	}
	hs, ok := handover["credentialSubject"].(map[string]any)
	if !ok || hs["recipient"] != r.Issuer {
		return false, nil
	}
	proof, _ := handover["proof"].(map[string]any)
	ref, _ := proof["proofValue"].(string)
	if ref == "" || r.Subject["handoverRef"] != ref {
		return false, nil
	}
	return true, r.Subject
}

// ---- PAD-120 validity witness -------------------------------------------------

func merkleLeaf(b []byte) []byte {
	h := sha256.Sum256(append([]byte{0}, b...))
	return h[:]
}

func merkleNode(l, r []byte) []byte {
	buf := append(append([]byte{1}, l...), r...)
	h := sha256.Sum256(buf)
	return h[:]
}

func sortedValidIDs(ids []string) ([]string, error) {
	set := map[string]bool{}
	for _, i := range ids {
		set[i] = true
	}
	out := make([]string, 0, len(set))
	for i := range set {
		out = append(out, i)
	}
	sort.Strings(out)
	if len(out) == 0 {
		return nil, errors.New("robotics: valid_ids must be non-empty")
	}
	return out, nil
}

func merkleLevels(ids []string) [][][]byte {
	level := make([][]byte, len(ids))
	for i, id := range ids {
		level[i] = merkleLeaf([]byte(id))
	}
	levels := [][][]byte{level}
	for len(level) > 1 {
		var next [][]byte
		for i := 0; i < len(level); i += 2 {
			if i+1 < len(level) {
				next = append(next, merkleNode(level[i], level[i+1]))
			} else {
				next = append(next, level[i])
			}
		}
		levels = append(levels, next)
		level = next
	}
	return levels
}

// BuildValidityRoot signs the authority's valid set as a Merkle root (RFC 6962
// hashing over the sorted ids) at epoch.
func BuildValidityRoot(authority *signer.Signer, validIDs []string, epoch int64) (map[string]any, error) {
	if epoch < 0 {
		return nil, errors.New("robotics: epoch must be a non-negative integer")
	}
	ordered, err := sortedValidIDs(validIDs)
	if err != nil {
		return nil, err
	}
	levels := merkleLevels(ordered)
	return signSubject(authority, ValidityRootType, map[string]any{
		"id": authority.DID(), "epoch": epoch, "validSetRoot": mb64(levels[len(levels)-1][0]),
		"validSetSize": len(ordered),
	})
}

// BuildValidityWitness builds the inclusion witness for credentialID.
func BuildValidityWitness(validIDs []string, credentialID string) (map[string]any, error) {
	ordered, err := sortedValidIDs(validIDs)
	if err != nil {
		return nil, err
	}
	index := sort.SearchStrings(ordered, credentialID)
	if index >= len(ordered) || ordered[index] != credentialID {
		return nil, errors.New("robotics: credential_id is not in the valid set")
	}
	levels := merkleLevels(ordered)
	steps := []any{}
	i := index
	for _, level := range levels[:len(levels)-1] {
		if i%2 == 0 {
			if i+1 < len(level) {
				steps = append(steps, map[string]any{"sibling": mb64(level[i+1]), "isRight": true})
			}
		} else {
			steps = append(steps, map[string]any{"sibling": mb64(level[i-1]), "isRight": false})
		}
		i /= 2
	}
	return map[string]any{"credentialId": credentialID, "leafIndex": index, "steps": steps}, nil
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
	r := boundTypedDTN(signedRoot, keys, ValidityRootType, now)
	if !r.OK || r.Subject["id"] != r.Issuer {
		return false, 0, nil
	}
	ok, err := EpochAcceptable(r.Subject["epoch"], verifierEpoch, tier, maxEpochGap, seenEpoch)
	if err != nil || !ok {
		return false, 0, err
	}
	epoch, _ := StrictInt(r.Subject["epoch"])
	rootMb, _ := r.Subject["validSetRoot"].(string)
	root, err := unmb64(rootMb)
	if err != nil || len(root) != 32 || witness == nil {
		return false, 0, nil
	}
	if witness["credentialId"] != credentialID {
		return false, 0, nil
	}
	var steps []any
	if raw, present := witness["steps"]; present {
		list, ok := raw.([]any)
		if !ok || len(list) > MaxWitnessSteps {
			return false, 0, nil
		}
		steps = list
	}
	if i, ok := StrictInt(witness["leafIndex"]); !ok || i < 0 {
		return false, 0, nil
	}
	cur := merkleLeaf([]byte(credentialID))
	for _, raw := range steps {
		st, ok := raw.(map[string]any)
		if !ok {
			return false, 0, nil
		}
		isRight, ok := st["isRight"].(bool)
		if !ok {
			return false, 0, nil
		}
		sibS, _ := st["sibling"].(string)
		sib, err := unmb64(sibS)
		if err != nil || len(sib) != 32 {
			return false, 0, nil
		}
		if isRight {
			cur = merkleNode(cur, sib)
		} else {
			cur = merkleNode(sib, cur)
		}
	}
	if !bytes.Equal(cur, root) {
		return false, 0, nil
	}
	return true, epoch, nil
}

// ---- Status lists -----------------------------------------------------------

// VerifyStatusListSignature reports whether statusList is a
// BitstringStatusListCredential signed by the issuer it names: issuer a DID,
// no null validity bound, exactly one proof, assertionMethod by a key of the
// issuer, created/expires (when present) strict with now inside (with
// clockSkew seconds), and the Ed25519 signature verifying under the issuer's
// key from keys. The list's own window is not judged here.
func VerifyStatusListSignature(statusList map[string]any, keys Keys, now time.Time, clockSkew int64) bool {
	if statusList == nil || InputTooLarge(map[string]any(statusList), MaxCredentialBytes) != "" || timefmt.CheckSkew(clockSkew) != nil {
		return false
	}
	types, _ := statusList["type"].([]any)
	found := false
	for _, t := range types {
		if t == "BitstringStatusListCredential" {
			found = true
		}
	}
	if !found {
		return false
	}
	issuer := IssuerID(statusList["issuer"])
	if !strings.HasPrefix(issuer, "did:") {
		return false
	}
	for _, b := range []string{"validFrom", "validUntil"} {
		if v, present := statusList[b]; present && v == nil {
			return false
		}
	}
	var proof any
	switch p := statusList["proof"].(type) {
	case map[string]any:
		proof = p
	case []any:
		if len(p) != 1 {
			return false
		}
		proof = p[0]
	default:
		return false
	}
	if ProofUnboundReason(proof, issuer) != "" {
		return false
	}
	pm := proof.(map[string]any)
	var bounds [2]*time.Time
	for i, name := range []string{"created", "expires"} {
		if raw, present := pm[name]; present {
			t, ok := TimeOf(raw)
			if !ok {
				return false
			}
			bounds[i] = &t
		}
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if timefmt.WindowState(now.UTC(), bounds[0], bounds[1], clockSkew) != timefmt.WindowOK {
		return false
	}
	key, why := ResolveIssuerKey(issuer, keys)
	if key == nil || why != "" {
		return false
	}
	ok, err := signer.VerifyDataIntegrityProof(statusList, key)
	return err == nil && ok
}

// EvaluateSnapshotFreshness is the verified bounded-staleness gate: a snapshot
// not from credentialIssuer or whose signature fails counts as none; a set or
// misfit status bit in the verified snapshot denies; then the age is judged by
// EvaluateFreshness.
func EvaluateSnapshotFreshness(tier string, credentialStatus, snapshot map[string]any, credentialIssuer string, keys Keys, now time.Time, budgetOverride *int64, clockSkew int64) FreshnessVerdict {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	note := ""
	usable := snapshot
	if snapshot != nil {
		if IssuerID(snapshot["issuer"]) != credentialIssuer {
			usable, note = nil, "the snapshot is not from the credential's issuer"
		} else if !VerifyStatusListSignature(snapshot, keys, now, clockSkew) {
			usable, note = nil, "the snapshot's signature does not verify"
		}
	}
	if usable != nil && credentialStatus != nil {
		t := tierOrCritical(tier)
		budget := DefaultStalenessBudgetSeconds(t)
		if budgetOverride != nil {
			budget = *budgetOverride
		}
		set, err := signer.VerifyStatus(credentialStatus, usable)
		if err != nil {
			return FreshnessVerdict{Tier: t, Reason: "status entry does not fit the snapshot", BudgetSeconds: budget}
		}
		if set {
			return FreshnessVerdict{Tier: t, Reason: "status bit is set in the verified snapshot", BudgetSeconds: budget}
		}
	}
	v := EvaluateFreshness(tier, usable, now, budgetOverride)
	if note != "" {
		v.Reason += " (" + note + ")"
	}
	return v
}

// CheckCredentialStatusSigned is CheckCredentialStatus with the list's own
// signature checked first (VerifyStatusListSignature with keys, 30 s skew); a
// list whose signature fails is an error.
func CheckCredentialStatusSigned(cred, statusList map[string]any, statusPurpose string, keys Keys, now time.Time) (bool, error) {
	if _, err := CheckCredentialStatus(cred, statusList, statusPurpose); err != nil {
		return false, err
	}
	// Only a list the credential actually references is weighed; with no entry
	// for the purpose there is nothing to check.
	entries, _ := statusEntries(cred)
	if statusPurpose == "" {
		statusPurpose = signer.StatusPurposeRevocation
	}
	any := false
	for _, e := range entries {
		if e["statusPurpose"] == statusPurpose {
			any = true
		}
	}
	if !any {
		return false, nil
	}
	if !VerifyStatusListSignature(statusList, keys, now, 30) {
		return false, &StatusError{"the status list signature does not verify"}
	}
	return CheckCredentialStatus(cred, statusList, statusPurpose)
}

// ---- Swarm membership and collective action (port of swarm.py) -------------

// Swarm credential types.
const (
	SwarmMembershipType  = "SwarmMembershipCredential"
	CollectiveActionType = "CollectiveActionAttestation"
)

// BuildSwarmMembership signs a SwarmMembershipCredential: the coordinator (the
// signer) admits robotDID to swarmID, optionally with a role.
func BuildSwarmMembership(coordinator *signer.Signer, swarmID, robotDID, role string, validFrom time.Time, validSeconds int) (map[string]any, error) {
	if swarmID == "" || robotDID == "" {
		return nil, errors.New("robotics: swarm_id and robot_did are required")
	}
	subject := map[string]any{"id": robotDID, "swarmId": swarmID}
	if role != "" {
		subject["role"] = role
	}
	return signWindowed(coordinator, coordinator.DID(), SwarmMembershipType, subject, validFrom, validSeconds)
}

// VerifySwarmMembership verifies a SwarmMembershipCredential bound to the
// coordinator, with non-empty swarmId and id, and (when not "") for swarmID
// and issued by coordinatorDID. Returns (ok, subject).
//
// With no key source, a did:key coordinator verifies under its own key only
// when coordinatorDID names it.
func VerifySwarmMembership(cred map[string]any, keys Keys, swarmID, coordinatorDID string, now time.Time) (bool, map[string]any) {
	var trusted map[string]bool
	if coordinatorDID != "" {
		trusted = map[string]bool{coordinatorDID: true}
	}
	r := VerifyRoboticsCredential(cred, keys, SwarmMembershipType, VerifyOptions{Window: WindowFromRequired, Now: now, TrustedIssuers: trusted})
	if !r.OK || nonEmptyStr(r.Subject, "swarmId") == "" || nonEmptyStr(r.Subject, "id") == "" {
		return false, nil
	}
	if swarmID != "" && r.Subject["swarmId"] != swarmID {
		return false, nil
	}
	if coordinatorDID != "" && r.Issuer != coordinatorDID {
		return false, nil
	}
	return true, r.Subject
}

// BuildCollectiveAction signs a CollectiveActionAttestation: the coordinator
// records that participants took action together as swarmID.
func BuildCollectiveAction(coordinator *signer.Signer, swarmID, action string, participants []string, at time.Time, validSeconds int) (map[string]any, error) {
	if swarmID == "" || action == "" {
		return nil, errors.New("robotics: swarm_id and action are required")
	}
	if len(participants) == 0 {
		return nil, errors.New("robotics: participants must be a non-empty list")
	}
	return signWindowed(coordinator, coordinator.DID(), CollectiveActionType, map[string]any{
		"swarmId": swarmID, "action": action, "participants": strsToAny(participants),
	}, at, validSeconds)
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
	var trusted map[string]bool
	if coordinatorDID != "" {
		trusted = map[string]bool{coordinatorDID: true}
	}
	r := VerifyRoboticsCredential(cred, keys, CollectiveActionType, VerifyOptions{Window: WindowFromRequired, Now: now, TrustedIssuers: trusted})
	if !r.OK {
		return false, []string{}
	}
	swarmID := nonEmptyStr(r.Subject, "swarmId")
	participants, ok := strictStrSlice(r.Subject["participants"])
	if swarmID == "" || !ok || len(participants) == 0 {
		return false, []string{}
	}
	for _, p := range participants {
		if p == "" {
			return false, []string{}
		}
	}
	if memberships == nil {
		return true, []string{}
	}
	at, ok := TimeOf(cred["validFrom"])
	if !ok {
		return false, []string{}
	}
	covered := map[string]bool{}
	for _, m := range memberships {
		if ok, sub := VerifySwarmMembership(m, keys, swarmID, r.Issuer, at); ok {
			if id, _ := sub["id"].(string); id != "" {
				covered[id] = true
			}
		}
	}
	unverified := []string{}
	for _, p := range participants {
		if !covered[p] {
			unverified = append(unverified, p)
		}
	}
	return len(unverified) == 0, unverified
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
}

// BuildControlHandoff signs a ControlHandoffCredential: the receiving
// controller (the signer) takes control of RobotDID under Mode.
func BuildControlHandoff(receiver *signer.Signer, opts BuildControlHandoffOptions) (map[string]any, error) {
	if opts.RobotDID == "" || opts.FromController == "" {
		return nil, errors.New("robotics: robot_did, from_controller, and to_controller are required")
	}
	if !containsStr(ControlModes, opts.Mode) {
		return nil, errors.New("robotics: mode must be one of autonomous, teleoperated, shared")
	}
	id, err := credentialIDOr(opts.CredentialID)
	if err != nil {
		return nil, err
	}
	at := opts.HandoffAt
	if at.IsZero() {
		at = time.Now().UTC()
	}
	subject := map[string]any{"id": opts.RobotDID, "fromController": opts.FromController, "toController": receiver.DID(), "mode": opts.Mode}
	if opts.PrevHandoffID != "" {
		subject["prevHandoffId"] = opts.PrevHandoffID
	}
	cred := map[string]any{
		"@context": []any{vcContextV2, vouchContextV1}, "id": id,
		"type":   []any{"VerifiableCredential", ControlHandoffType},
		"issuer": receiver.DID(), "validFrom": iso(at), "credentialSubject": subject,
	}
	if err := signer.CheckLifetime(opts.ValidSeconds); err != nil {
		return nil, err
	}
	if opts.ValidSeconds > 0 {
		cred["validUntil"] = iso(at.Add(time.Duration(opts.ValidSeconds) * time.Second))
	}
	return receiver.AttachProof(cred)
}

// VerifyControlHandoff verifies a control handoff bound to its issuer, who
// must be toController, with non-empty id / fromController, a known mode, and
// (when not "") for robotDID. Returns (ok, subject).
func VerifyControlHandoff(cred map[string]any, keys Keys, robotDID string, now time.Time) (bool, map[string]any) {
	r := verifyBound(cred, keys, ControlHandoffType, WindowFromRequired, now)
	if !r.OK || nonEmptyStr(r.Subject, "id") == "" || nonEmptyStr(r.Subject, "fromController") == "" {
		return false, nil
	}
	if r.Subject["toController"] != r.Issuer {
		return false, nil
	}
	mode, _ := r.Subject["mode"].(string)
	if !containsStr(ControlModes, mode) {
		return false, nil
	}
	if robotDID != "" && r.Subject["id"] != robotDID {
		return false, nil
	}
	return true, r.Subject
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
	if now.IsZero() {
		now = time.Now().UTC()
	}
	expected, current, prevID := originController, originController, ""
	var prevTime *time.Time
	for i, h := range handoffs {
		at := now
		if i+1 < len(handoffs) {
			t, ok := TimeOf(handoffs[i+1]["validFrom"])
			if !ok {
				return false, ""
			}
			at = t
		}
		ok, sub := VerifyControlHandoff(h, keys, robotDID, at)
		if !ok || sub["fromController"] != expected {
			return false, ""
		}
		t, ok := TimeOf(h["validFrom"])
		if !ok || (prevTime != nil && t.Before(*prevTime)) {
			return false, ""
		}
		prevTime = &t
		if i > 0 && (prevID == "" || sub["prevHandoffId"] != prevID) {
			return false, ""
		}
		prevID = nonEmptyStr(h, "id")
		current, _ = sub["toController"].(string)
		expected = current
	}
	return true, current
}

// ControllerAt returns the controller in charge at protocol time at: the
// toController of the most recent handoff at or before at ("" if none).
func ControllerAt(handoffs []map[string]any, at string) string {
	when, ok := TimeOf(at)
	if !ok {
		return ""
	}
	holder := ""
	for _, h := range handoffs {
		sub, _ := h["credentialSubject"].(map[string]any)
		to, isStr := sub["toController"].(string)
		if sub == nil || !isStr {
			continue
		}
		if t, ok := TimeOf(h["validFrom"]); ok && !t.After(when) {
			holder = to
		}
	}
	return holder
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
	var seams []ControlSeam
	var prevTo *string
	for _, h := range handoffs {
		sub, ok := h["credentialSubject"].(map[string]any)
		if !ok {
			return false, seams
		}
		frm, frmOK := sub["fromController"].(string)
		if prevTo != nil && (!frmOK || frm != *prevTo) {
			seams = append(seams, ControlSeam{Expected: *prevTo, Found: frm})
		}
		if to, ok := sub["toController"].(string); ok {
			prevTo = &to
		} else {
			prevTo = nil
		}
	}
	return len(seams) == 0, seams
}
