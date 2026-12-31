import Foundation
import XCTest

@testable import VouchCore

final class LimitPacingTests: XCTestCase {
    private struct Quorum {
        let holders: [AgentIdentity]
        let policy: QuorumPolicy
        let keys: [String: String]

        /// The JSON text of one candidate, endorsed by the first `signers` holders.
        func candidate(_ record: String, signers: Int = 2) throws -> String {
            let endorsements = try holders.prefix(signers).map { try Pacing.endorseEpoch($0, record: record) }
            return "{\"record\":\(record),\"endorsements\":[\(endorsements.joined(separator: ","))]}"
        }
    }

    private func quorum() throws -> Quorum {
        let holders = try (0..<3).map { _ in try AgentIdentity.create() }
        var keys: [String: String] = [:]
        for holder in holders { keys[holder.did] = try Multikey.encodeEd25519Public(holder.publicKey) }
        return Quorum(holders: holders, policy: try QuorumPolicy(holders: holders.map(\.did), minimum: 2), keys: keys)
    }

    private func epoch(_ number: Int, _ rate: Double) throws -> String {
        try Pacing.paceEpoch(epoch: number, paceLambda: rate, effectiveFrom: Date(timeIntervalSinceNow: -60))
    }

    private func rate(_ pace: String?) throws -> Double {
        try Pacing.effectiveLambda(try XCTUnwrap(pace))
    }

    func testKeeperKeepsTheStricterPaceAfterARestart() throws {
        let quorum = try quorum()
        let path = limitFile()
        defer { try? FileManager.default.removeItem(atPath: path) }
        func keeper() -> PaceKeeper {
            PaceKeeper(quorum.policy, holderPublicKeys: quorum.keys, store: FileLimitStore(path), newKeeper: true)
        }
        let old = try quorum.candidate(try epoch(1, 0.001))
        let new = try quorum.candidate(try epoch(2, 0.5))
        XCTAssertEqual(try rate(try keeper().accept([old]).pace), 0.001)
        let second = try keeper().accept([new])
        XCTAssertTrue(second.allowed)
        XCTAssertTrue(second.changed)

        // After a restart the older pace is replayed: the newer one stays.
        let replayed = try keeper().accept([old])
        XCTAssertEqual(try rate(replayed.pace), 0.5)
        XCTAssertFalse(replayed.changed)

        // A higher epoch that only one holder signed, and one signed by a stranger.
        let thin = try quorum.candidate(try epoch(3, 0), signers: 1)
        let stranger = try self.quorum()
        let forged = try stranger.candidate(try epoch(4, 0))
        let refused = try keeper().accept([thin, forged, "not json"])
        XCTAssertEqual(try rate(refused.pace), 0.5)
        XCTAssertEqual(refused.candidates[0], ["quorum_not_met"])
        XCTAssertFalse(refused.candidates[1].isEmpty)
        XCTAssertEqual(refused.candidates[2], ["malformed_candidate"])

        // An endorsement of one record moved to another.
        let moved = new.replacingOccurrences(of: "\"paceLambda\":0.5", with: "\"paceLambda\":0.0")
        XCTAssertNotEqual(moved, new)
        XCTAssertEqual(try rate(try keeper().accept([moved]).pace), 0.5)
    }

    func testKeeperMustBeToldWhereItStarts() throws {
        let quorum = try quorum()
        let keeper = PaceKeeper(quorum.policy, holderPublicKeys: quorum.keys, store: MemoryLimitStore())
        let answer = try keeper.accept([try quorum.candidate(try epoch(1, 0.1))])
        XCTAssertFalse(answer.allowed)
        XCTAssertNil(answer.pace)
        XCTAssertFalse(answer.reasons.isEmpty)
        let zero = PaceKeeper(
            quorum.policy, holderPublicKeys: quorum.keys, store: MemoryLimitStore(), floorEpoch: 0)
        XCTAssertThrowsError(try zero.accept([]))
    }

    func testEpochRules() throws {
        let quorum = try quorum()
        let record = try epoch(2, 0.25)
        let endorsements = try quorum.holders.prefix(2).map { try Pacing.endorseEpoch($0, record: record) }
        XCTAssertEqual(
            try Pacing.verifyEpoch(
                record, endorsements: endorsements, policy: quorum.policy, holderPublicKeys: quorum.keys), [])
        XCTAssertEqual(
            try Pacing.verifyEpoch(
                try epoch(3, 0.25), endorsements: endorsements, policy: quorum.policy,
                holderPublicKeys: quorum.keys
            ).last, "quorum_not_met")
        XCTAssertTrue(try Pacing.epochDigest(record).hasPrefix("u"))
        XCTAssertEqual(try rate(try Pacing.selectEpoch([try epoch(1, 0.1), record])), 0.25)
        XCTAssertNil(try Pacing.selectEpoch([]))
        XCTAssertThrowsError(try Pacing.effectiveLambda(nil))
        XCTAssertThrowsError(try QuorumPolicy(holders: ["did:a", "did:a"], minimum: 1))
        let start = Date(timeIntervalSince1970: 1_000_000)
        XCTAssertEqual(
            try Pacing.effectiveStanding(anchoredAt: start, initialStanding: 1, paceLambda: 0, at: start), 1)
        XCTAssertEqual(try Pacing.permittedClasses(0.6), ["routine", "elevated"])
        XCTAssertTrue(try Pacing.permits("routine", standing: 0.6))
        XCTAssertFalse(try Pacing.permits("irreversible", standing: 0.6))
        XCTAssertThrowsError(try Pacing.permits("unknown", standing: 1))
        XCTAssertEqual(try Pacing.halfLifeSeconds(0), .infinity)
        XCTAssertEqual(try Pacing.halfLifeSeconds(log(2.0)), 1, accuracy: 1e-9)
        XCTAssertThrowsError(try Pacing.halfLifeSeconds(.nan))
    }

    func testLoadAuthorization() throws {
        let quorum = try quorum()
        let tensors = [(name: "w", bytes: Data([1, 2, 3]))]
        let identifier = try Pacing.identifierFor(tensors)
        XCTAssertEqual(
            identifier, try Pacing.deriveWeightIdentifier(try Pacing.canonicalTensorDigest(tensors)))
        let record = try Pacing.loadAuthorization(
            weightIdentifier: identifier, envelope: "{\"maxConsequenceClass\":\"elevated\",\"maxCalls\":10}",
            decayLambda: 0)
        XCTAssertTrue(try Pacing.authorizationDigest(record).hasPrefix("u"))
        let endorsements = try quorum.holders.prefix(2).map { try Pacing.endorseAuthorization($0, record: record) }
        func check(_ tensors: [(name: String, bytes: Data)], _ deployment: String) throws -> LoadDecision {
            try Pacing.checkLoad(
                record: record, endorsements: endorsements, policy: quorum.policy,
                holderPublicKeys: quorum.keys, tensors: tensors, deploymentClass: deployment)
        }
        XCTAssertTrue(try check(tensors, "routine").admitted)
        XCTAssertFalse(try check(tensors, "irreversible").admitted)
        XCTAssertEqual(try check([(name: "w", bytes: Data([1, 2, 4]))], "routine").reasons, ["weight_identifier_mismatch"])
        let envelope = "{\"maxCalls\":10}"
        let half = try Pacing.attenuateEnvelope(envelope, standing: 0.5)
        XCTAssertEqual(half, "{\"maxCalls\":5}")
        XCTAssertTrue(try Pacing.isAttenuation(half, authorized: envelope))
        XCTAssertFalse(try Pacing.isAttenuation(envelope, authorized: half))
        let runtime = try Pacing.runtimeAttestation(
            quorum.holders[0], runtimeClass: "edge", configuration: "{\"v\":1}")
        XCTAssertTrue(runtime.contains("VouchRuntimeAttestation"))
    }
}
