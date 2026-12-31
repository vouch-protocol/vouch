import Foundation
import XCTest

@testable import VouchCore

/// A JSON value that keeps integers, floats and booleans apart, so vector
/// inputs round-trip into the core unchanged and results compare by value.
enum VJ: Codable, Equatable {
    case null, bool(Bool), int(Int64), num(Double), str(String), arr([VJ]), obj([String: VJ])

    init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        if c.decodeNil() { self = .null }
        else if let b = try? c.decode(Bool.self) { self = .bool(b) }
        else if let i = try? c.decode(Int64.self) { self = .int(i) }
        else if let d = try? c.decode(Double.self) { self = .num(d) }
        else if let s = try? c.decode(String.self) { self = .str(s) }
        else if let a = try? c.decode([VJ].self) { self = .arr(a) }
        else { self = .obj(try c.decode([String: VJ].self)) }
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        switch self {
        case .null: try c.encodeNil()
        case .bool(let b): try c.encode(b)
        case .int(let i): try c.encode(i)
        case .num(let d): try c.encode(d)
        case .str(let s): try c.encode(s)
        case .arr(let a): try c.encode(a)
        case .obj(let o): try c.encode(o)
        }
    }

    static func parse(_ s: String) throws -> VJ { try JSONDecoder().decode(VJ.self, from: Data(s.utf8)) }
    var text: String { String(data: try! JSONEncoder().encode(self), encoding: .utf8)! }
    subscript(_ k: String) -> VJ? { if case .obj(let o) = self { return o[k] } else { return nil } }
    var string: String? { if case .str(let s) = self { return s } else { return nil } }
    var array: [VJ] { if case .arr(let a) = self { return a } else { return [] } }
    var object: [String: VJ] { if case .obj(let o) = self { return o } else { return [:] } }
    var number: Double? {
        switch self { case .int(let i): return Double(i); case .num(let d): return d; default: return nil }
    }

    /// Structural equality with a relative tolerance on numbers, the rule the
    /// JVM and WASM vector runners use.
    static func same(_ a: VJ?, _ b: VJ?, _ tol: Double) -> Bool {
        let a = a ?? .null, b = b ?? .null
        if let x = a.number, let y = b.number { return abs(x - y) <= tol * max(abs(x), abs(y), 1.0) }
        switch (a, b) {
        case (.arr(let x), .arr(let y)): return x.count == y.count && zip(x, y).allSatisfy { same($0, $1, tol) }
        case (.obj(let x), .obj(let y)):
            return x.count == y.count && x.allSatisfy { k, v in y[k] != nil && same(v, y[k], tol) }
        default: return a == b
        }
    }
}

/// Runs the shared robotics vectors (Python-signed inputs with the Python
/// reference's results) through the Swift wrapper: the parity vector, the edge
/// vector (every disconnected-edge, DTN and quorum-trust function) and the
/// issuer-binding vector (the threshold predicates and chains the core exposes).
final class VouchRoboticsVectorTests: XCTestCase {
    private static let defaultNow = VJ.str("2026-01-01T00:02:00Z")

    private func vector(_ name: String) throws -> VJ {
        // Walk up from this file to the repository's test-vectors directory.
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<8 {
            let candidate = dir.appendingPathComponent("test-vectors/robotics/\(name)")
            if FileManager.default.fileExists(atPath: candidate.path) {
                return try VJ.parse(String(contentsOf: candidate, encoding: .utf8))
            }
            dir = dir.deletingLastPathComponent()
        }
        throw NSError(domain: "VouchRoboticsVectorTests", code: 1, userInfo: [NSLocalizedDescriptionKey: "missing \(name)"])
    }

    private func p(_ kv: KeyValuePairs<String, VJ?>) -> String {
        var o: [String: VJ] = [:]
        for (k, v) in kv { o[k] = v ?? .null }
        return VJ.obj(o).text
    }

    private func b64url(_ s: String) -> Data {
        var b = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while b.count % 4 != 0 { b += "=" }
        return Data(base64Encoded: b)!
    }

    private func runParity(_ c: VJ) throws -> VJ {
        let now = c["now"].flatMap { $0 == .null ? nil : $0 } ?? Self.defaultNow
        switch c["kind"]?.string ?? "" {
        case "odd_credential":
            return try VJ.parse(VouchRobotics.verifyOddCredential(paramsJson: p(["credential": c["credential"], "publicKeys": c["keys"],
                "robotDid": c["robotDid"], "trustedOperators": c["trustedOperators"], "now": now]), postQuantumJson: Classical.rule))
        case "check_in_domain":
            let r = try VJ.parse(VouchRobotics.checkInDomain(paramsJson: p(["domain": c["domain"], "observed": c["observed"]])))
            let codes = r["reasons"]!.array.map { VJ.str(String($0.string!.split(separator: ":", maxSplits: 1)[0])) }
            return .obj(["ok": r["ok"] ?? .null, "codes": .arr(codes)])
        case "odd_conformance":
            let r = try VJ.parse(VouchRobotics.verifyOddConformance(paramsJson: p(["credential": c["credential"], "publicKeys": c["keys"],
                "domain": c["domain"], "now": now]), postQuantumJson: Classical.rule))
            return .obj(["ok": r["ok"] ?? .null, "inDomain": r["subject"]?["inDomain"] ?? .null])
        case "human_handover":
            return try VJ.parse(VouchRobotics.verifyHumanHandover(paramsJson: p(["credential": c["credential"], "publicKeys": c["keys"],
                "scope": c["scope"], "now": now]), postQuantumJson: Classical.rule))
        case "handover_ack":
            return try VJ.parse(VouchRobotics.verifyHandoverAck(paramsJson: p(["credential": c["credential"], "publicKeys": c["keys"],
                "handover": c["handover"], "now": now]), postQuantumJson: Classical.rule))
        case "validity_witness":
            return try VJ.parse(VouchRobotics.verifyValidityWitness(paramsJson: p(["witness": c["witness"], "signedRoot": c["signedRoot"],
                "publicKeys": c["keys"], "credentialId": c["credentialId"], "verifierEpoch": c["verifierEpoch"], "tier": c["tier"],
                "maxEpochGap": c["maxEpochGap"], "seenEpoch": c["seenEpoch"], "now": Self.defaultNow]), postQuantumJson: Classical.rule))
        case "snapshot_freshness":
            return try VJ.parse(VouchRobotics.evaluateSnapshotFreshness(paramsJson: p(["tier": c["tier"],
                "credentialStatus": c["credentialStatus"], "snapshot": c["snapshot"], "credentialIssuer": c["credentialIssuer"],
                "publicKeys": c["keys"], "now": now]), postQuantumJson: Classical.rule))
        case "status_check":
            var o: [String: VJ] = ["credential": c["credential"] ?? .null, "statusList": c["statusList"] ?? .null, "now": now]
            if let k = c["keys"], k != .null { o["publicKeys"] = k }
            do {
                let r = try VJ.parse(VouchRobotics.checkCredentialStatusSigned(paramsJson: VJ.obj(o).text, postQuantumJson: Classical.rule))
                return .obj(["result": r["result"] ?? .null, "error": .bool(false)])
            } catch {
                return .obj(["result": .null, "error": .bool(true)])
            }
        case "pq_mldsa_map":
            let (did, x) = c["edKeys"]!.object.first!
            let ml = c["mldsaKeys"]!.string ?? c["mldsaKeys"]!.text
            let ok = try VouchRobotics.verifyRobotCredential(c["credential"]!.text, ed25519Public: b64url(x.string!),
                mldsaPublic: Data(ml.utf8), issuerDid: did)
            return .obj(["ok": .bool(ok)])
        case "passport_issuer":
            let r = try VJ.parse(VouchRobotics.verifyPassportSummary(paramsJson: p(["passport": c["credential"], "publicKeys": c["keys"], "now": now]), postQuantumJson: Classical.rule))
            return .obj(["ok": r["ok"] ?? .null, "issuer": r["summary"]?["issuer"] ?? .null])
        case "swarm_membership":
            return try VJ.parse(VouchRobotics.verifySwarmMembership(paramsJson: p(["credential": c["credential"], "publicKeys": c["keys"],
                "swarmId": c["swarmId"], "coordinatorDid": c["coordinatorDid"], "now": now]), postQuantumJson: Classical.rule))
        case "collective_action":
            return try VJ.parse(VouchRobotics.verifyCollectiveAction(paramsJson: p(["credential": c["credential"], "publicKeys": c["keys"],
                "memberships": c["memberships"], "now": now]), postQuantumJson: Classical.rule))
        case "control_chain":
            var r = try VJ.parse(VouchRobotics.verifyControlChain(paramsJson: p(["handoffs": c["handoffs"], "publicKeys": c["keys"],
                "robotDid": c["robotDid"], "originController": c["originController"], "now": now]), postQuantumJson: Classical.rule)).object
            r["controllerAt"] = try VJ.parse(VouchRobotics.controllerAt(paramsJson: p(["handoffs": c["handoffs"],
                "at": .str("2026-01-01T00:00:10Z")])))["controller"] ?? .null
            r["continuous"] = try VJ.parse(VouchRobotics.checkControlContinuity(paramsJson: p(["handoffs": c["handoffs"]])))["ok"] ?? .null
            return .obj(r)
        default:
            throw NSError(domain: "VouchRoboticsVectorTests", code: 2, userInfo: [NSLocalizedDescriptionKey: c["kind"]?.text ?? "?"])
        }
    }

    func testEveryParityCaseMatchesPython() throws {
        let cases = try vector("parity_vector.json")["cases"]!.array
        XCTAssertGreaterThanOrEqual(cases.count, 60)
        var bad: [String] = []
        for c in cases {
            let name = c["name"]?.string ?? "?"
            guard let got = try? runParity(c) else { bad.append("\(name): threw"); continue }
            for (k, want) in c["expect"]!.object where !VJ.same(want, got[k], 0) {
                bad.append("\(name): \(k) = \((got[k] ?? .null).text)")
            }
        }
        XCTAssertEqual(bad, [])
    }

    func testFullSurfaceEntryPointsMatchPython() throws {
        XCTAssertEqual(try VouchRobotics.configHash(configJson: "{\"b\":1,\"a\":[2,\"x\"]}"),
                       "uu7jnZnVYqG02Itr8xA6oRgXRg1qHsG7kfqitrEi-jXo")
        XCTAssertFalse(try VouchRobotics.isPostQuantum(credentialJson: "{\"proof\":{\"cryptosuite\":\"eddsa-jcs-2022\"}}"))
    }

    private static let seeded: [String: (Data, String) throws -> String] = [
        "build_freshness_token": { try VouchRobotics.buildFreshnessToken(seed: $0, paramsJson: Classical.params($1)) },
        "build_presence_attestation": { try VouchRobotics.buildPresenceAttestation(seed: $0, paramsJson: Classical.params($1)) },
        "build_geoscoped_grant": { try VouchRobotics.buildGeoscopedGrant(seed: $0, paramsJson: Classical.params($1)) },
        "build_range_observation": { try VouchRobotics.buildRangeObservation(seed: $0, paramsJson: Classical.params($1)) },
        "build_proof_of_location": { try VouchRobotics.buildProofOfLocation(seed: $0, paramsJson: Classical.params($1)) },
        "build_beam_presence": { try VouchRobotics.buildBeamPresence(seed: $0, paramsJson: Classical.params($1)) },
        "build_time_quality_attestation": { try VouchRobotics.buildTimeQualityAttestation(seed: $0, paramsJson: Classical.params($1)) },
        "build_autonomy_schedule": { try VouchRobotics.buildAutonomySchedule(seed: $0, paramsJson: Classical.params($1)) },
        "build_integrity_risk_attestation": { try VouchRobotics.buildIntegrityRiskAttestation(seed: $0, paramsJson: Classical.params($1)) },
        "build_perception_claim": { try VouchRobotics.buildPerceptionClaim(seed: $0, paramsJson: Classical.params($1)) },
        "build_interaction_attestation": { try VouchRobotics.buildInteractionAttestation(seed: $0, paramsJson: Classical.params($1)) },
        "build_distress_attestation": { try VouchRobotics.buildDistressAttestation(seed: $0, paramsJson: Classical.params($1)) },
        "build_trust_state_update": { try VouchRobotics.buildTrustStateUpdate(seed: $0, paramsJson: Classical.params($1)) },
        "build_key_continuity_predelegation": { try VouchRobotics.buildKeyContinuityPredelegation(seed: $0, paramsJson: Classical.params($1)) },
        "build_continuity_approval": { try VouchRobotics.buildContinuityApproval(seed: $0, paramsJson: Classical.params($1)) },
        "bind_credential_to_bundle": { try VouchRobotics.bindCredentialToBundle(seed: $0, paramsJson: Classical.params($1)) },
        "build_custody_transfer": { try VouchRobotics.buildBundleCustodyTransfer(seed: $0, paramsJson: Classical.params($1)) },
        "build_revocation_accumulator_root": { try VouchRobotics.buildRevocationAccumulatorRoot(seed: $0, paramsJson: Classical.params($1)) },
        "build_conditional_revocation": { try VouchRobotics.buildConditionalRevocation(seed: $0, paramsJson: Classical.params($1)) },
        "build_revocation_renewal": { try VouchRobotics.buildRevocationRenewal(seed: $0, paramsJson: Classical.params($1)) },
        "build_robot_identity": { try VouchRobotics.buildRobotIdentityCredential(seed: $0, paramsJson: $1) },
    ]
    private static let unseeded: [String: (String) throws -> String] = [
        "verify_freshness_token": { try VouchRobotics.verifyFreshnessToken(paramsJson: $0, postQuantumJson: Classical.rule) },
        "epoch_gap_budget": { try VouchRobotics.epochGapBudget(paramsJson: $0) },
        "epoch_acceptable": { try VouchRobotics.epochAcceptable(paramsJson: $0) },
        "nonce_acceptable": { try VouchRobotics.nonceAcceptable(paramsJson: $0) },
        "decay_weight": { try VouchRobotics.decayWeight(paramsJson: $0) },
        "decay_permits": { try VouchRobotics.decayPermits(paramsJson: $0) },
        "expected_range_m": { try VouchRobotics.expectedRangeM(paramsJson: $0) },
        "radial_velocity_mps": { try VouchRobotics.radialVelocityMps(paramsJson: $0) },
        "expected_doppler_hz": { try VouchRobotics.expectedDopplerHz(paramsJson: $0) },
        "check_presence": { try VouchRobotics.checkPresence(paramsJson: $0) },
        "verify_presence_attestation": { try VouchRobotics.verifyPresenceAttestation(paramsJson: $0, postQuantumJson: Classical.rule) },
        "region_contains": { try VouchRobotics.regionContains(paramsJson: $0) },
        "region_attenuates": { try VouchRobotics.regionAttenuates(paramsJson: $0) },
        "verify_geoscoped_grant": { try VouchRobotics.verifyGeoscopedGrant(paramsJson: $0, postQuantumJson: Classical.rule) },
        "geoscope_permits": { try VouchRobotics.geoscopePermits(paramsJson: $0) },
        "verify_range_observation": { try VouchRobotics.verifyRangeObservation(paramsJson: $0, postQuantumJson: Classical.rule) },
        "count_consistent": { try VouchRobotics.countConsistent(paramsJson: $0, postQuantumJson: Classical.rule) },
        "location_confirmed": { try VouchRobotics.locationConfirmed(paramsJson: $0, postQuantumJson: Classical.rule) },
        "kinematically_reachable": { try VouchRobotics.kinematicallyReachable(paramsJson: $0) },
        "within_beam": { try VouchRobotics.withinBeam(paramsJson: $0) },
        "verify_beam_presence": { try VouchRobotics.verifyBeamPresence(paramsJson: $0, postQuantumJson: Classical.rule) },
        "propagate_two_body": { try VouchRobotics.propagateTwoBody(paramsJson: $0) },
        "reachable_two_body": { try VouchRobotics.reachableTwoBody(paramsJson: $0) },
        "verify_time_quality_attestation": { try VouchRobotics.verifyTimeQualityAttestation(paramsJson: $0, postQuantumJson: Classical.rule) },
        "time_quality_permits": { try VouchRobotics.timeQualityPermits(paramsJson: $0) },
        "schedule_problem": { try VouchRobotics.scheduleProblem(paramsJson: $0) },
        "verify_autonomy_schedule": { try VouchRobotics.verifyAutonomySchedule(paramsJson: $0, postQuantumJson: Classical.rule) },
        "select_envelope": { try VouchRobotics.selectEnvelope(paramsJson: $0) },
        "autonomy_permits": { try VouchRobotics.autonomyPermits(paramsJson: $0) },
        "integrity_attestation_hash": { try VouchRobotics.integrityAttestationHash(paramsJson: $0) },
        "verify_integrity_risk_attestation": { try VouchRobotics.verifyIntegrityRiskAttestation(paramsJson: $0, postQuantumJson: Classical.rule) },
        "verify_integrity_chain": { try VouchRobotics.verifyIntegrityChain(paramsJson: $0, postQuantumJson: Classical.rule) },
        "integrity_authority_level": { try VouchRobotics.integrityAuthorityLevel(paramsJson: $0) },
        "verify_perception_claim": { try VouchRobotics.verifyPerceptionClaim(paramsJson: $0, postQuantumJson: Classical.rule) },
        "cross_check_perception": { try VouchRobotics.crossCheckPerception(paramsJson: $0, postQuantumJson: Classical.rule) },
        "verify_interaction_attestation": { try VouchRobotics.verifyInteractionAttestation(paramsJson: $0, postQuantumJson: Classical.rule) },
        "node_standing": { try VouchRobotics.nodeStanding(paramsJson: $0, postQuantumJson: Classical.rule) },
        "verify_distress_attestation": { try VouchRobotics.verifyDistressAttestation(paramsJson: $0, postQuantumJson: Classical.rule) },
        "is_quarantined": { try VouchRobotics.isQuarantined(paramsJson: $0, postQuantumJson: Classical.rule) },
        "verify_trust_state_update": { try VouchRobotics.verifyTrustStateUpdate(paramsJson: $0, postQuantumJson: Classical.rule) },
        "accept_trust_state_update": { try VouchRobotics.acceptTrustStateUpdate(paramsJson: $0, postQuantumJson: Classical.rule) },
        "preserves_or_narrows": { try VouchRobotics.preservesOrNarrows(paramsJson: $0) },
        "verify_key_continuity": { try VouchRobotics.verifyKeyContinuity(paramsJson: $0, postQuantumJson: Classical.rule) },
        "verify_bundle_trust": { try VouchRobotics.verifyBundleTrust(paramsJson: $0, postQuantumJson: Classical.rule) },
        "verify_custody_transfer": { try VouchRobotics.verifyBundleCustodyTransfer(paramsJson: $0, postQuantumJson: Classical.rule) },
        "custody_chain_ok": { try VouchRobotics.bundleCustodyChainOk(paramsJson: $0, postQuantumJson: Classical.rule) },
        "sparse_merkle_root": { try VouchRobotics.sparseMerkleRoot(paramsJson: $0) },
        "build_non_revocation_proof": { try VouchRobotics.buildNonRevocationProof(paramsJson: $0) },
        "verify_non_revocation_proof": { try VouchRobotics.verifyNonRevocationProof(paramsJson: $0) },
        "verify_non_revocation": { try VouchRobotics.verifyNonRevocation(paramsJson: $0, postQuantumJson: Classical.rule) },
        "verify_conditional_revocation": { try VouchRobotics.verifyConditionalRevocation(paramsJson: $0, postQuantumJson: Classical.rule) },
        "conditional_revocation_active": { try VouchRobotics.conditionalRevocationActive(paramsJson: $0, postQuantumJson: Classical.rule) },
        "verify_robot_identity_chain": { try VouchRobotics.verifyRobotIdentityChain(paramsJson: $0) },
        "provenance_attestation_id": { try VouchRobotics.provenanceAttestationId(paramsJson: $0) },
        "verify_provenance_chain": { try VouchRobotics.verifyProvenanceChain(paramsJson: $0, postQuantumJson: Classical.rule) },
        "verify_chain_against_head": { try VouchRobotics.verifyChainAgainstHead(paramsJson: $0) },
        "validate_safety_summary": { try VouchRobotics.validateSafetySummary(paramsJson: $0) },
    ]

    func testEdgeVectorMatchesPython() throws {
        let doc = try vector("edge_vector.json")
        let tol = doc["floatTolerance"]!.number!
        let cases = doc["cases"]!.array
        XCTAssertGreaterThanOrEqual(cases.count, 130, "edge vector too small")
        var failures: [String] = []
        for c in cases {
            let name = c["name"]?.string ?? "?"
            let fn = c["fn"]!.string!
            var params = c["params"]!.object
            if params["created"] == nil && params["now"] == nil { params["now"] = doc["now"] }
            // JSONEncoder writes 9.0 as 9, so an integral float cannot reach the
            // core from here; the Rust tests check that case (the core refuses it).
            if c["jsonNumberGrammar"] == .bool(true) { continue }
            let got: VJ
            do {
                let out: String
                if let seed = c["seed"]?.number {
                    guard let f = Self.seeded[fn] else { failures.append("\(name): no wrapper for \(fn)"); continue }
                    out = try f(Data(repeating: UInt8(seed), count: 32), VJ.obj(params).text)
                } else {
                    guard let f = Self.unseeded[fn] else { failures.append("\(name): no wrapper for \(fn)"); continue }
                    out = try f(VJ.obj(params).text)
                }
                got = try VJ.parse(out)
            } catch {
                failures.append("\(name): \(error)")
                continue
            }
            let want = c["expect"]
            let ok = fn == "validate_safety_summary" || fn == "verify_chain_against_head"
                ? VJ.same(got["ok"], want?["ok"], 0)
                // An `exact` case's number decides something: no tolerance.
                : VJ.same(got, want, c["exact"] == .bool(true) ? 0 : tol)
            if !ok { failures.append("\(name): got \(got.text)") }
        }
        XCTAssertEqual(failures, [])
    }

    // Binding vector kinds the core exposes as one call. The generic
    // "credential" kind exercises an internal verifier with no wrapper entry.
    private func runBinding(_ c: VJ) throws -> VJ? {
        let now = c["now"].flatMap { $0 == .null ? nil : $0 } ?? Self.defaultNow
        let trusted = c["trustedIssuers"]
        switch c["kind"]?.string ?? "" {
        case "quarantine":
            // Through the facade the member list is also the member set, so "no
            // keys and no member set" cannot be expressed here; the native ports
            // run that case and the edge vector covers the facade's rule.
            if (c["keys"]?.object.isEmpty ?? true) && trusted == nil { return nil }
            return .obj(["quarantined": try VJ.parse(VouchRobotics.isQuarantined(paramsJson: p(["credentials": c["credentials"],
                "publicKeys": c["keys"], "targetDid": c["targetDid"], "threshold": c["threshold"], "members": c["members"],
                "window": c["window"], "dedupeByKey": c["dedupeByKey"], "trustedIssuers": trusted, "now": now]), postQuantumJson: Classical.rule))])
        case "trust_update":
            let r = try VJ.parse(VouchRobotics.acceptTrustStateUpdate(paramsJson: p(["updates": c["updates"], "anchors": c["anchors"],
                "currentEpoch": c["currentEpoch"], "threshold": c["threshold"], "accepted": .arr([]), "now": now]), postQuantumJson: Classical.rule))
            return .obj(["accepted": r["accepted"] ?? .null])
        case "key_continuity":
            return .obj(["confirmed": try VJ.parse(VouchRobotics.verifyKeyContinuity(paramsJson: p(["predelegation": c["predelegation"],
                "authorityKeys": c["authorityKeys"], "reissuanceId": c["reissuanceId"], "supersedes": c["supersedes"],
                "approvals": c["approvals"], "memberKeys": c["memberKeys"], "supersededCredential": c["supersededCredential"],
                "reissuedCredential": c["reissuedCredential"], "now": now]), postQuantumJson: Classical.rule))])
        case "perception_cross_check":
            return try VJ.parse(VouchRobotics.crossCheckPerception(paramsJson: p(["claims": c["claims"], "publicKeys": c["keys"],
                "tolerance": c["tolerance"], "threshold": c["threshold"], "trustedIssuers": trusted, "now": now]), postQuantumJson: Classical.rule))
        case "location":
            let prm = p(["observations": c["observations"], "publicKeys": c["keys"], "claimedPosition": c["claimedPosition"],
                "toleranceM": c["toleranceM"], "threshold": c["threshold"], "targetDid": c["targetDid"],
                "trustedIssuers": trusted, "now": now])
            return .obj(["confirmed": try VJ.parse(VouchRobotics.locationConfirmed(paramsJson: prm, postQuantumJson: Classical.rule)),
                         "count": try VJ.parse(VouchRobotics.countConsistent(paramsJson: p([
                             "observations": c["observations"], "publicKeys": c["keys"],
                             "claimedPosition": c["claimedPosition"], "toleranceM": c["toleranceM"],
                             "targetDid": c["targetDid"], "trustedIssuers": trusted, "now": now]), postQuantumJson: Classical.rule))])
        case "bundle_custody":
            return .obj(["ok": try VJ.parse(VouchRobotics.bundleCustodyChainOk(paramsJson: p(["transfers": c["transfers"],
                "publicKeys": c["keys"], "bundleId": c["bundleId"], "originator": c["originator"],
                "trustedIssuers": trusted, "now": now]), postQuantumJson: Classical.rule))])
        case "physical_quorum":
            return try VJ.parse(VouchRobotics.verifyActionAuthorization(paramsJson: p(["approvals": c["approvals"],
                "actionId": c["actionId"], "robotDid": c["robotDid"], "approverKeys": c["keys"], "threshold": c["threshold"],
                "approverSet": c["approverSet"], "now": now]), postQuantumJson: Classical.rule))
        case "handoff_chain":
            return try VJ.parse(VouchRobotics.verifyHandoffChain(paramsJson: p(["handoffs": c["handoffs"], "publicKeys": c["keys"],
                "taskId": c["taskId"], "originActor": c["originActor"], "requireRelease": c["requireRelease"], "now": now]), postQuantumJson: Classical.rule))
        case "ownership_chain":
            return try VJ.parse(VouchRobotics.verifyOwnershipChain(paramsJson: p(["transfers": c["transfers"], "publicKeys": c["keys"],
                "robotDid": c["robotDid"], "originOwner": c["originOwner"], "custodyHead": c["custodyHead"],
                "historyOnly": c["historyOnly"], "now": now]), postQuantumJson: Classical.rule))
        case "key_rotation":
            let r = try VouchRobotics.verifyKeyRotation(credentialJson: c["credential"]!.text, oldPublicKey: b64url(c["trustedKey"]!.string!),
                robotDid: c["robotDid"]?.string, nowIso: now.string, postQuantumJson: Classical.rule)
            return .obj(["ok": .bool(r != "null")])
        case "blackbox_head":
            let (did, x) = c["keys"]!.object.first!
            let r = try VJ.parse(VouchRobotics.verifyBlackboxHead(paramsJson: p(["head": c["head"], "entries": c["entries"]]),
                publicKey: b64url(x.string!), issuerDid: did, nowIso: now.string, postQuantumJson: Classical.rule))
            return .obj(["ok": r["ok"] ?? .null])
        case "authority":
            // An authority credential signed by a freshly minted did:key, checked
            // with an empty key: refused unless the trusted list names the issuer.
            let cred = c["credential"]!.text
            let t = trusted?.text
            let n = now.string
            let r: String
            switch c["fn"]?.string ?? "" {
            case "killswitch":
                r = try VouchRobotics.verifyKillswitchCredential(credentialJson: cred, publicKey: Data(), trustedAuthoritiesJson: t,
                    issuerDid: nil, nowIso: n, postQuantumJson: Classical.rule)
            case "decommission":
                r = try VouchRobotics.verifyDecommission(credentialJson: cred, publicKey: Data(), trustedAuthoritiesJson: t,
                    issuerDid: nil, nowIso: n, postQuantumJson: Classical.rule)
            case "access_grant":
                r = try VouchRobotics.verifyAccessGrant(credentialJson: p(["grant": c["credential"], "trustedOperators": trusted,
                    "now": now]), operatorPublicKey: Data(), postQuantumJson: Classical.rule)
            case "lease" where t == nil:
                r = try VouchRobotics.verifyDelegationLease(credentialJson: cred, publicKey: Data(), nowIso: n, parentScopeJson: nil,
                    issuerDid: nil, expectedRobot: c["robotDid"]!.string!, postQuantumJson: Classical.rule)
            default:
                return nil
            }
            return .obj(["ok": .bool(r != "null")])
        case "blackbox_open":
            do {
                let payload = try VJ.parse(VouchRobotics.blackboxOpenEntry(entryJson: c["entry"]!.text, key: b64url(c["aesKeyB64Url"]!.string!)))
                return .obj(["opens": .bool(true), "payload": payload])
            } catch {
                return .obj(["opens": .bool(false)])
            }
        default:
            return nil
        }
    }

    func testBindingVectorPredicatesMatchPython() throws {
        let cases = try vector("binding_vector.json")["cases"]!.array
        var bad: [String] = []
        var ran = 0
        for c in cases {
            let name = c["name"]?.string ?? "?"
            let got: VJ?
            do { got = try runBinding(c) } catch { bad.append("\(name): threw \(error)"); continue }
            guard let got = got else { continue }
            ran += 1
            for (k, want) in c["expect"]!.object where !VJ.same(want, got[k], 0) {
                bad.append("\(name): \(k) = \((got[k] ?? .null).text)")
            }
        }
        XCTAssertGreaterThanOrEqual(ran, 40)
        XCTAssertEqual(bad, [])
    }
}
