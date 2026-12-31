// Cross-language interop for the disconnected-edge, DTN and quorum-trust
// functions: every case of test-vectors/robotics/edge_vector.json (inputs and
// results from the Python reference) through the Go SDK's own API. Checks and
// verifiers must return Python's result. Builders sign with the wall clock
// here, so a Go-built credential must equal Python's apart from the proof.
package robotics

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/vouch-protocol/vouch/go-sidecar/signer"
)

type edgeCase struct {
	Name   string         `json:"name"`
	Fn     string         `json:"fn"`
	Seed   *int           `json:"seed"`
	Params map[string]any `json:"params"`
	Expect any            `json:"expect"`
	// JSONNumberGrammar marks a case that needs a JSON reader keeping 9.0
	// apart from 9.
	JSONNumberGrammar bool `json:"jsonNumberGrammar"`
	// Exact marks a case whose number decides something: it must match to
	// the last bit, with no tolerance.
	Exact bool `json:"exact"`
}

type edgeDoc struct {
	Now   string     `json:"now"`
	Tol   float64    `json:"floatTolerance"`
	Cases []edgeCase `json:"cases"`
}

func edgeSame(a, b any, tol float64) bool {
	switch x := a.(type) {
	case float64:
		y, ok := b.(float64)
		return ok && math.Abs(x-y) <= tol*math.Max(math.Max(math.Abs(x), math.Abs(y)), 1)
	case []any:
		y, ok := b.([]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for i := range x {
			if !edgeSame(x[i], y[i], tol) {
				return false
			}
		}
		return true
	case map[string]any:
		y, ok := b.(map[string]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for k, v := range x {
			w, ok := y[k]
			if !ok || !edgeSame(v, w, tol) {
				return false
			}
		}
		return true
	default:
		return a == b
	}
}

// normal round-trips a Go value through JSON so it compares like the vector.
func normal(v any) any {
	data, _ := json.Marshal(v)
	var out any
	d := json.NewDecoder(bytes.NewReader(data))
	_ = d.Decode(&out)
	return out
}

type ep struct{ m map[string]any }

func (p ep) s(k string) string  { v, _ := p.m[k].(string); return v }
func (p ep) f(k string) float64 { v, _ := p.m[k].(float64); return v }
func (p ep) i(k string) int64   { return int64(p.f(k)) }
func (p ep) b(k string) bool    { v, _ := p.m[k].(bool); return v }
func (p ep) of(k string) *float64 {
	if v, ok := p.m[k].(float64); ok {
		return &v
	}
	return nil
}
func (p ep) obj(k string) map[string]any {
	v, _ := p.m[k].(map[string]any)
	return v
}
func (p ep) list(k string) []map[string]any {
	raw, _ := p.m[k].([]any)
	out := make([]map[string]any, 0, len(raw))
	for _, x := range raw {
		if m, ok := x.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}
func (p ep) strs(k string) []string {
	raw, _ := p.m[k].([]any)
	out := make([]string, 0, len(raw))
	for _, x := range raw {
		s, _ := x.(string)
		out = append(out, s)
	}
	return out
}
func (p ep) set(k string) map[string]bool {
	out := map[string]bool{}
	for _, s := range p.strs(k) {
		out[s] = true
	}
	return out
}
func (p ep) v3(k string) [3]float64 {
	raw, _ := p.m[k].([]any)
	var out [3]float64
	for i := 0; i < 3 && i < len(raw); i++ {
		out[i], _ = raw[i].(float64)
	}
	return out
}
func (p ep) ov3(k string) *[3]float64 {
	if p.m[k] == nil {
		return nil
	}
	v := p.v3(k)
	return &v
}

// obool is a true or false the case gives, or nil.
func (p ep) obool(k string) *bool {
	if v, ok := p.m[k].(bool); ok {
		return &v
	}
	return nil
}

func (p ep) oi(k string) *int64 {
	if p.m[k] == nil {
		return nil
	}
	v := p.i(k)
	return &v
}
func (p ep) pair(k string) [2]int64 {
	raw, _ := p.m[k].([]any)
	var out [2]int64
	for i := 0; i < 2 && i < len(raw); i++ {
		f, _ := raw[i].(float64)
		out[i] = int64(f)
	}
	return out
}
func (p ep) rawKeys(k string) map[string]ed25519.PublicKey {
	out := map[string]ed25519.PublicKey{}
	for d, x := range p.obj(k) {
		s, _ := x.(string)
		b, _ := base64.RawURLEncoding.DecodeString(s)
		out[d] = ed25519.PublicKey(b)
	}
	return out
}

// keys is the key source a case gives under k. The vector's credentials
// carry the Ed25519 proof alone, so its checks run with the opt-out.
func (p ep) keys(k string) Keys {
	if p.m[k] == nil {
		return Keys{RequirePostQuantum: signer.Bool(false)}
	}
	return Keys{Map: p.rawKeys(k), RequirePostQuantum: signer.Bool(false)}
}
func (p ep) replay() *Replay {
	r := &Replay{VerifierEpoch: p.i("verifierEpoch"), Tier: p.s("tier"), MaxEpochGap: p.oi("maxEpochGap"),
		SeenEpoch: p.oi("seenEpoch"), ExpectedNonce: p.s("expectedNonce")}
	if p.m["seenNonces"] != nil {
		r.SeenNonces = p.set("seenNonces")
	}
	return r
}

func edgeTree(ids []string) *SparseMerkleTree {
	t := NewSparseMerkleTree()
	for _, id := range ids {
		t.Revoke(id)
	}
	return t
}

func subjOrNil(m map[string]any) any {
	if m == nil {
		return nil
	}
	return m
}

func edgeCheck(fn string, p ep, now time.Time) (any, error) {
	keys := p.keys("publicKeys")
	// The threshold predicates take the raw credentials; the core verifies
	// them and falls back to the member list when trustedIssuers is absent.
	var trusted map[string]bool
	if p.m["trustedIssuers"] != nil {
		trusted = p.set("trustedIssuers")
	}
	evidence := func(k string) Evidence {
		return Evidence{Credentials: p.list(k), Keys: keys, TrustedIssuers: trusted, Now: now}
	}
	switch fn {
	case "verify_freshness_token":
		s, err := VerifyFreshnessToken(p.obj("credential"), keys, p.s("expectedSubject"), p.replay(), now)
		return subjOrNil(s), err
	case "epoch_gap_budget":
		return EpochGapBudget(p.s("tier"), p.oi("maxEpochGap"))
	case "epoch_acceptable":
		return EpochAcceptable(p.m["epoch"], p.i("verifierEpoch"), p.s("tier"), p.oi("maxEpochGap"), p.oi("seenEpoch"))
	case "nonce_acceptable":
		var seen map[string]bool
		if p.m["seenNonces"] != nil {
			seen = p.set("seenNonces")
		}
		return NonceAcceptable(p.m["nonce"], p.s("expectedNonce"), seen)
	case "decay_weight":
		return DecayWeight(p.i("elapsedEpochs"), p.f("halfLifeEpochs"), p.s("form"))
	case "decay_permits":
		return DecayPermits(p.i("elapsedEpochs"), p.f("halfLifeEpochs"), p.s("tier"), p.s("form"), p.of("thresholdOverride"))
	case "expected_range_m":
		return ExpectedRangeM(p.v3("a"), p.v3("b")), nil
	case "radial_velocity_mps":
		return RadialVelocityMps(p.v3("verifier"), p.v3("peer"), p.v3("peerVel")), nil
	case "expected_doppler_hz":
		return ExpectedDopplerHz(p.v3("verifier"), p.v3("peer"), p.v3("peerVel"), p.f("carrierHz"), SpeedOfLightMps), nil
	case "check_presence":
		return map[string]any{
			"ok":        CheckPresence(p.v3("verifierPosition"), p.v3("claimedPeerPosition"), p.f("measuredRangeM"), p.f("toleranceM")),
			"residualM": math.Abs(p.f("measuredRangeM") - ExpectedRangeM(p.v3("verifierPosition"), p.v3("claimedPeerPosition"))),
		}, nil
	case "verify_presence_attestation":
		s, err := VerifyPresenceAttestation(p.obj("credential"), keys, p.v3("verifierPosition"), DefaultMaxToleranceM, p.replay(), now)
		return subjOrNil(s), err
	case "region_contains":
		return RegionContains(p.obj("region"), p.v3("position"))
	case "region_attenuates":
		return RegionAttenuates(p.obj("parent"), p.obj("child"))
	case "verify_geoscoped_grant":
		return subjOrNil(VerifyGeoscopedGrant(p.obj("credential"), keys, p.obj("parentRegion"), now)), nil
	case "geoscope_permits":
		return GeoscopePermits(p.obj("subject"), p.v3("position")), nil
	case "verify_range_observation":
		return subjOrNil(VerifyRangeObservation(p.obj("credential"), keys, now)), nil
	case "count_consistent":
		return CountConsistent(evidence("observations"), p.v3("claimedPosition"), p.f("toleranceM"), p.s("targetDid"))
	case "location_confirmed":
		return LocationConfirmed(evidence("observations"), p.v3("claimedPosition"), p.f("toleranceM"), int(p.i("threshold")), p.s("targetDid"))
	case "kinematically_reachable":
		return KinematicallyReachable(p.v3("priorPosition"), p.v3("claimedPosition"), p.f("elapsedSeconds"), p.obj("envelope"), p.ov3("priorVelocity"), p.f("toleranceM"))
	case "within_beam":
		return WithinBeam(p.v3("pointing"), p.v3("peerDirection"), p.f("beamwidthRad")), nil
	case "verify_beam_presence":
		s, err := VerifyBeamPresence(p.obj("credential"), keys, p.v3("peerDirection"), DefaultMaxBeamwidthRad, p.replay(), now)
		return subjOrNil(s), err
	case "propagate_two_body":
		r, v, err := PropagateTwoBody(p.v3("r0"), p.v3("v0"), p.f("dt"), MuEarth)
		return map[string]any{"position": r, "velocity": v}, err
	case "reachable_two_body":
		return ReachableTwoBody(p.v3("priorPosition"), p.v3("priorVelocity"), p.v3("claimedPosition"), p.f("elapsedSeconds"), MuEarth, p.f("maxDeltaVMps"), p.f("toleranceM"))
	case "verify_time_quality_attestation":
		s, err := VerifyTimeQualityAttestation(p.obj("credential"), keys, p.replay(), p.s("expectedSubject"), now)
		return subjOrNil(s), err
	case "time_quality_permits":
		return TimeQualityPermits(p.obj("subject"), p.s("tier"), nil), nil
	case "schedule_problem":
		if s := ScheduleProblem(p.m["steps"]); s != "" {
			return s, nil
		}
		return nil, nil
	case "verify_autonomy_schedule":
		s, err := VerifyAutonomySchedule(p.obj("credential"), keys, p.s("expectedSubject"), now)
		return subjOrNil(s), err
	case "select_envelope":
		return subjOrNil(SelectEnvelope(p.obj("subject"), p.i("stalenessEpochs"), p.b("holdLast"))), nil
	case "autonomy_permits":
		a := p.obj("action")
		act := PhysicalAction{}
		if v, ok := a["speedMps"].(float64); ok {
			act.SpeedMps = &v
		}
		return AutonomyPermits(p.obj("subject"), p.i("stalenessEpochs"), act, p.b("holdLast")), nil
	case "integrity_attestation_hash":
		return IntegrityAttestationHash(p.obj("attestation"))
	case "verify_integrity_risk_attestation":
		s, err := VerifyIntegrityRiskAttestation(p.obj("credential"), keys, p.replay(), p.s("expectedSubject"), now)
		return subjOrNil(s), err
	case "verify_integrity_chain":
		s, err := VerifyIntegrityChainSince(p.list("attestations"), keys, p.i("verifierEpoch"), p.s("expectedSubject"), p.s("tier"), p.oi("maxEpochGap"), p.s("priorHead"), p.oi("seenEpoch"), now)
		return subjOrNil(s), err
	case "integrity_authority_level":
		return IntegrityAuthorityLevel(p.f("cumulativeRisk"), 0.3, 0.7), nil
	case "verify_perception_claim":
		return subjOrNil(VerifyPerceptionClaim(p.obj("credential"), keys, now)), nil
	case "cross_check_perception":
		c, f, err := CrossCheckPerception(evidence("claims"), p.f("tolerance"), int(p.i("threshold")), "", "")
		if c == nil {
			c = []string{}
		}
		if f == nil {
			f = []string{}
		}
		return map[string]any{"corroborated": c, "flagged": f}, err
	case "verify_interaction_attestation":
		return subjOrNil(VerifyInteractionAttestation(p.obj("credential"), keys, now)), nil
	case "node_standing":
		return NodeStanding(evidence("attestations"), p.s("nodeDid"), p.i("currentEpoch"), p.f("halfLifeEpochs"), p.set("memberDids"), []string{"ok", "success", "authenticated"}), nil
	case "verify_distress_attestation":
		return subjOrNil(VerifyDistressAttestation(p.obj("credential"), keys, now)), nil
	case "is_quarantined":
		return IsQuarantined(evidence("credentials"), p.s("targetDid"), int(p.i("threshold")), p.set("members"), p.pair("window"), p.b("dedupeByKey"))
	case "verify_trust_state_update":
		return subjOrNil(VerifyTrustStateUpdate(p.obj("credential"), keys, now)), nil
	case "accept_trust_state_update":
		var anchors []TrustAnchor
		for d, v := range p.obj("anchors") {
			m, _ := v.(map[string]any)
			x, _ := m["x"].(string)
			raw, _ := base64.RawURLEncoding.DecodeString(x)
			dom, _ := m["domain"].(string)
			anchors = append(anchors, TrustAnchor{DID: d, PublicKey: raw, FailureDomain: dom})
		}
		accepted := map[string]bool{}
		raw, _ := p.m["accepted"].([]any)
		for _, e := range raw {
			pr, _ := e.([]any)
			s, _ := pr[0].(string)
			n, _ := pr[1].(float64)
			accepted[AcceptedTrustUpdateKey(s, int64(n))] = true
		}
		ok, err := AcceptTrustStateUpdate(p.list("updates"), anchors, p.i("currentEpoch"), int(p.i("threshold")), accepted, now,
			CheckRule{RequirePostQuantum: signer.Bool(false)})
		return map[string]any{"accepted": ok, "size": len(accepted)}, err
	case "verify_key_continuity":
		return VerifyKeyContinuity(KeyContinuityCheck{
			Predelegation: p.obj("predelegation"), AuthorityKeys: p.keys("authorityKeys"), ReissuanceID: p.s("reissuanceId"),
			Supersedes: p.s("supersedes"), Approvals: p.list("approvals"), MemberKeys: p.rawKeys("memberKeys"),
			SupersededCredential: p.obj("supersededCredential"), ReissuedCredential: p.obj("reissuedCredential"), Now: now,
		}), nil
	case "preserves_or_narrows":
		return PreservesOrNarrows(p.obj("original"), p.obj("reissued"), p.s("authorityDid")), nil
	case "verify_bundle_trust":
		r := p.replay()
		if r.Tier == "" {
			r.Tier = ConsequenceRoutine
		}
		s, err := VerifyBundleTrust(p.obj("credential"), keys, p.s("payloadHash"), r, now)
		return subjOrNil(s), err
	case "verify_custody_transfer":
		return subjOrNil(VerifyBundleCustodyTransfer(p.obj("credential"), keys, now)), nil
	case "custody_chain_ok":
		return BundleCustodyChainOk(evidence("transfers"), p.s("bundleId"), p.s("originator")), nil
	case "sparse_merkle_root":
		return map[string]any{"root": edgeTree(p.strs("revokedIds")).RootMultibase()}, nil
	case "build_non_revocation_proof":
		return BuildNonRevocationProof(edgeTree(p.strs("revokedIds")), p.s("credentialId")), nil
	case "verify_non_revocation_proof":
		raw, _ := base64.RawURLEncoding.DecodeString(p.s("root")[1:])
		var root [32]byte
		copy(root[:], raw)
		return VerifyNonRevocationProof(p.s("credentialId"), p.obj("proof"), root), nil
	case "verify_non_revocation":
		ok, epoch, err := VerifyNonRevocation(p.s("credentialId"), p.obj("proof"), p.obj("signedRoot"), keys,
			VerifyNonRevocationOptions{VerifierEpoch: p.i("verifierEpoch"), Now: now})
		var e any
		if ok {
			e = epoch
		}
		return map[string]any{"ok": ok, "epoch": e}, err
	case "verify_conditional_revocation":
		return subjOrNil(VerifyConditionalRevocation(p.obj("credential"), keys, now)), nil
	case "conditional_revocation_active":
		return ConditionalRevocationActive(p.obj("subject"), p.i("currentEpoch"), p.s("authorityDid"), evidence("renewals"))
	case "provenance_attestation_id":
		return ProvenanceAttestationID(p.obj("attestation"))
	case "verify_provenance_chain":
		ok, latest := VerifyProvenanceChain(p.list("attestations"), keys, p.s("robotDid"), now)
		if !ok {
			return nil, nil
		}
		return latest, nil
	case "verify_robot_identity_chain":
		raw, _ := base64.RawURLEncoding.DecodeString(p.s("robotPublicKey"))
		r := VerifyRobotIdentityChain(p.obj("authorityIdentity"), p.obj("recognizedIssuerCredential"), p.obj("robotHardwareCredential"),
			VerifyRobotIdentityChainOptions{TrustedRoot: p.s("trustedRoot"), RobotPublicKey: raw, RootCredential: p.obj("rootCredential"),
				RequirePostQuantum: p.obool("requirePostQuantum")})
		var reason any
		if r.Reason != "" {
			reason = r.Reason
		}
		return map[string]any{"ok": r.Ok, "reason": reason}, nil
	case "verify_chain_against_head":
		return map[string]any{"ok": VerifyChainAgainstHead(p.list("entries"), p.m["head"], p.m["count"], "").OK}, nil
	case "validate_safety_summary":
		return map[string]any{"ok": ValidateSafetySummary(p.obj("summary")) == nil}, nil
	}
	return nil, fmt.Errorf("no Go check for %s", fn)
}

func edgeBuild(fn string, s *signer.Signer, p ep) (map[string]any, error) {
	// A builder case says postQuantum false: the Ed25519 proof alone.
	pq := p.obool("postQuantum")
	how := Signing{PostQuantum: pq}
	switch fn {
	case "build_freshness_token":
		return BuildFreshnessToken(s, p.s("subjectDid"), p.i("epoch"), p.s("nonce"), how)
	case "build_presence_attestation":
		return BuildPresenceAttestation(s, BuildPresenceOptions{PeerDID: p.s("peerDid"), Nonce: p.s("nonce"),
			ClaimedPosition: p.v3("claimedPosition"), MeasuredRangeM: p.f("measuredRangeM"), ToleranceM: p.f("toleranceM"),
			ClaimedVelocity: p.ov3("claimedVelocity"), PostQuantum: pq})
	case "build_geoscoped_grant":
		var from time.Time
		if created := p.s("created"); created != "" {
			from, _ = TimeOf(created)
		}
		return BuildGeoscopedGrant(s, BuildGeoscopedGrantOptions{HolderDID: p.s("holderDid"), GrantID: p.s("grantId"),
			Region: p.obj("region"), ValidSeconds: int(p.i("validSeconds")), ValidFrom: from,
			PhysicalScope: p.obj("physicalScope"), ParentGrantID: p.s("parentGrantId"), PostQuantum: pq})
	case "build_range_observation":
		return BuildRangeObservation(s, p.s("targetDid"), p.v3("observerPosition"), p.f("measuredRangeM"), p.s("nonce"), p.i("epoch"), how)
	case "build_proof_of_location":
		return BuildProofOfLocation(s, p.s("targetDid"), p.v3("position"), p.strs("observerDids"), p.i("epoch"), how)
	case "build_beam_presence":
		return BuildBeamPresence(s, p.s("peerDid"), p.s("nonce"), p.v3("pointing"), p.f("beamwidthRad"), how)
	case "build_time_quality_attestation":
		return BuildTimeQualityAttestation(s, p.s("sourceClass"), p.f("sinceDisciplineS"), p.f("uncertaintyS"), p.i("epoch"), p.s("nonce"), how)
	case "build_autonomy_schedule":
		return BuildAutonomySchedule(s, p.s("subjectDid"), p.list("steps"), how)
	case "build_integrity_risk_attestation":
		return BuildIntegrityRiskAttestation(s, p.f("cumulativeRisk"), p.i("epoch"), p.s("nonce"), p.obj("metrics"), p.s("prevHash"), how)
	case "build_perception_claim":
		return BuildPerceptionClaim(s, p.s("sceneNonce"), p.s("feature"), p.m["value"], p.i("epoch"), how)
	case "build_interaction_attestation":
		return BuildInteractionAttestation(s, p.s("peerDid"), p.s("outcome"), p.i("epoch"), how)
	case "build_distress_attestation":
		return BuildDistressAttestation(s, p.s("targetDid"), p.s("reason"), p.s("evidenceRef"), p.i("epoch"), how)
	case "build_trust_state_update":
		return BuildTrustStateUpdate(s, p.s("scope"), p.obj("change"), p.i("epoch"), p.s("failureDomain"), how)
	case "build_key_continuity_predelegation":
		return BuildKeyContinuityPredelegation(s, p.s("missionCredentialId"), p.strs("memberDids"), int(p.i("threshold")), p.pair("epochWindow"), how)
	case "build_continuity_approval":
		return BuildContinuityApproval(s, p.s("reissuanceId"), p.s("supersedes"), p.i("epoch"), how)
	case "bind_credential_to_bundle":
		return BindCredentialToBundle(s, p.s("bundleId"), p.s("payloadHash"), p.obj("intent"), BundleBindOptions{Epoch: p.i("epoch"), Nonce: p.s("nonce"), PostQuantum: pq})
	case "build_custody_transfer":
		var prev *string
		if v, ok := p.m["previousCustodian"].(string); ok {
			prev = &v
		}
		return BuildBundleCustodyTransfer(s, p.s("bundleId"), prev, p.i("epoch"), how)
	case "build_revocation_accumulator_root":
		return BuildRevocationAccumulatorRoot(s, edgeTree(p.strs("revokedIds")), p.i("epoch"), how)
	case "build_conditional_revocation":
		return BuildConditionalRevocation(s, p.s("targetCredentialId"), p.s("subjectDid"), p.i("deadlineEpoch"), how)
	case "build_revocation_renewal":
		return BuildRevocationRenewal(s, p.s("targetCredentialId"), p.s("subjectDid"), p.i("renewalEpoch"), how)
	case "build_robot_identity":
		t, _ := time.Parse(time.RFC3339, p.s("validFrom"))
		return BuildRobotIdentityCredential(s, BuildRobotIdentityCredentialOptions{RobotDID: p.s("robotDid"), HardwareKeyMultibase: p.s("hardwareKeyMultibase"),
			Attributes: p.obj("attributes"), ValidSeconds: int(p.i("validSeconds")), ValidFrom: t, Created: t,
			CredentialID: p.s("credentialId"), HardwareRootKeyMultibase: p.s("hardwareRootKeyMultibase"),
			// As the shared case: both proofs with the ML-DSA keys it gives,
			// else the Ed25519 proof alone.
			PostQuantum: signer.Bool(p.s("mldsaSecretKey") != "")})
	}
	return nil, fmt.Errorf("no Go builder for %s", fn)
}

var edgeSignerField = map[string]string{
	"build_freshness_token": "relayDid", "build_presence_attestation": "issuerDid", "build_geoscoped_grant": "issuerDid",
	"build_range_observation": "observerDid", "build_proof_of_location": "combinerDid", "build_beam_presence": "issuerDid",
	"build_time_quality_attestation": "signerDid", "build_autonomy_schedule": "authorityDid",
	"build_integrity_risk_attestation": "signerDid", "build_perception_claim": "signerDid",
	"build_interaction_attestation": "signerDid", "build_distress_attestation": "observerDid",
	"build_trust_state_update": "anchorDid", "build_key_continuity_predelegation": "authorityDid",
	"build_continuity_approval": "memberDid", "bind_credential_to_bundle": "originatorDid",
	"build_custody_transfer": "relayDid", "build_revocation_accumulator_root": "authorityDid",
	"build_conditional_revocation": "authorityDid", "build_revocation_renewal": "authorityDid",
}

func edgeProject(fn string, want any) any {
	w, _ := want.(map[string]any)
	switch fn {
	case "accept_trust_state_update":
		rec, _ := w["recorded"].([]any)
		return map[string]any{"accepted": w["accepted"], "size": float64(len(rec))}
	case "verify_robot_identity_chain":
		return map[string]any{"ok": w["ok"], "reason": w["reason"]}
	case "verify_chain_against_head", "validate_safety_summary":
		return map[string]any{"ok": w["ok"]}
	}
	return want
}

func TestEdgeVectorMatchesPython(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "test-vectors", "robotics", "edge_vector.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc edgeDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Cases) < 170 {
		t.Fatalf("edge vector has %d cases", len(doc.Cases))
	}
	defNow, _ := time.Parse(time.RFC3339, doc.Now)
	for _, c := range doc.Cases {
		p := ep{c.Params}
		if c.JSONNumberGrammar {
			// encoding/json reads 9.0 and 9 as the same float64, so Go cannot
			// see the JSON grammar this case is about (JCS signs both the same
			// way). Python and Rust refuse the integral float.
			t.Logf("%s: skipped, Go float64 cannot tell 9.0 from 9", c.Name)
			continue
		}
		now := defNow
		if s := p.s("now"); s != "" {
			now, _ = time.Parse(time.RFC3339, s)
		}
		if c.Seed != nil {
			want, _ := c.Expect.(map[string]any)
			did := p.s(edgeSignerField[c.Fn])
			if c.Fn == "build_robot_identity" {
				did, _ = want["issuer"].(string)
			}
			cfg := signer.Config{DID: did, Ed25519Seed: bytes.Repeat([]byte{byte(*c.Seed)}, 32)}
			if secret := p.s("mldsaSecretKey"); secret != "" {
				raw, err := base64.StdEncoding.DecodeString(secret)
				if err != nil {
					t.Fatalf("%s: mldsaSecretKey: %v", c.Name, err)
				}
				if cfg.MLDSAPrivateKey, err = signer.ParseMLDSAPrivateKey(raw); err != nil {
					t.Fatalf("%s: mldsaSecretKey: %v", c.Name, err)
				}
			}
			s, err := signer.New(cfg)
			if err != nil {
				t.Fatalf("%s: signer: %v", c.Name, err)
			}
			got, err := edgeBuild(c.Fn, s, p)
			if err != nil {
				t.Errorf("%s: %v", c.Name, err)
				continue
			}
			g, _ := normal(got).(map[string]any)
			delete(g, "proof")
			w := map[string]any{}
			for k, v := range want {
				if k != "proof" {
					w[k] = v
				}
			}
			if !edgeSame(g, w, doc.Tol) {
				t.Errorf("%s: built %v\nwant %v", c.Name, g, w)
			}
			continue
		}
		got, err := edgeCheck(c.Fn, p, now)
		if err != nil {
			t.Errorf("%s: %v", c.Name, err)
			continue
		}
		tol := doc.Tol
		if c.Exact {
			tol = 0
		}
		if !edgeSame(normal(got), edgeProject(c.Fn, c.Expect), tol) {
			t.Errorf("%s: got %v want %v", c.Name, normal(got), c.Expect)
		}
	}
}
