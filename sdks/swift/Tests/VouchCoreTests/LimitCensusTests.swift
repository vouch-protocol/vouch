import Foundation
import XCTest

@testable import VouchCore

final class LimitCensusTests: XCTestCase {
    private func word(_ value: Json?) throws -> String { try XCTUnwrap(value?.string) }

    private func number(_ value: Json?) throws -> Int { try Limits.int(value) }

    private func texts(_ value: Json?) throws -> [String] { try XCTUnwrap(value?.strings) }

    private func records(_ value: Json?) -> [String] { limitList(value).map(\.text) }

    private func same(_ one: Json, _ got: CensusAnswer) throws {
        XCTAssertEqual(got.reasons, try texts(one["reasons"]))
        let wanted = try XCTUnwrap(one["census"])
        if wanted.isNull {
            XCTAssertNil(got.census)
        } else {
            XCTAssertEqual(got.census, try Census(wanted))
        }
    }

    func testSharedCensusCases() throws {
        let vector = try XCTUnwrap(try limitVector("pacing")["census"])
        var keys: [String: String] = [:]
        for member in try XCTUnwrap(vector["publicKeys"]?.members) { keys[member.name] = try word(member.value) }
        for one in limitList(vector["build"]) {
            try same(
                one,
                Pacing.buildCensus(
                    try word(one["operator"]), enrollments: records(one["enrollments"]), publicKeys: keys))
        }
        for one in limitList(vector["chain"]) {
            try same(
                one,
                Pacing.chainCensus(
                    try Census(try XCTUnwrap(one["prior"])), period: try word(one["period"]),
                    enrollments: records(one["enrollments"]), decommissions: records(one["decommissions"]),
                    priorEnrollments: records(one["priorEnrollments"]), publicKeys: keys))
            XCTAssertEqual(try Pacing.censusDeviceDids(records(one["enrollments"])), try texts(one["deviceDids"]))
        }
    }

    func testSignedRecordsBuildAndChainACensus() throws {
        let owner = try VouchAgent.create()
        let keys = [owner.did: try Multikey.encodeEd25519Public(owner.publicKey)]
        let record = try Pacing.enrollCensusDevice(
            owner, deviceDid: "did:web:gpu.example", deviceId: "serial-1", hardwareAttestation: "{\"quote\":\"q\"}")
        let census = try XCTUnwrap(try Pacing.buildCensus(owner.did, enrollments: [record], publicKeys: keys).census)
        XCTAssertTrue(census.contains("did:web:gpu.example"))
        let gone = try Pacing.decommissionCensusDevice(
            owner, deviceDid: "did:web:gpu.example", period: "2027-01", reason: "retired",
            censusCommitment: census.commitmentDigest)
        let next = try Pacing.chainCensus(
            census, period: "2027-01", enrollments: [], decommissions: [gone], priorEnrollments: [record],
            publicKeys: keys)
        XCTAssertEqual(next.reasons, [])
        XCTAssertEqual(next.census?.cardinality, 0)
    }

    func testSealedAmountsMatchTheSharedCases() throws {
        let vector = try XCTUnwrap(try limitVector("pacing")["commit"])
        for one in limitList(vector["commit"]) {
            let made = try Pacing.commitMagnitude(try number(one["magnitude"]), blinding: try word(one["blinding"]))
            XCTAssertEqual(made.commitment, try word(one["commitment"]))
            XCTAssertEqual(made.blinding, try word(one["blinding"]))
        }
        for one in limitList(vector["refused"]) {
            XCTAssertThrowsError(
                try Pacing.commitMagnitude(try number(one["magnitude"]), blinding: try word(one["blinding"])))
        }
        let sum = try XCTUnwrap(vector["aggregate"])
        XCTAssertEqual(try Pacing.aggregateCommitments(try texts(sum["commitments"])), try word(sum["commitment"]))
        XCTAssertEqual(try Pacing.aggregateBlindings(try texts(sum["blindings"])), try word(sum["blinding"]))
        for one in limitList(vector["openings"]) {
            let valid = try Pacing.verifyOpening(
                try word(one["commitment"]), magnitude: try number(one["magnitude"]),
                blinding: try word(one["blinding"]), recordCount: try number(one["recordCount"]))
            guard case .bool(let wanted)? = one["valid"] else { return XCTFail("valid") }
            XCTAssertEqual(valid, wanted, one["name"]?.string ?? "")
        }
        let fresh = try Pacing.commitMagnitude(7)
        XCTAssertTrue(try Pacing.verifyOpening(fresh.commitment, magnitude: 7, blinding: fresh.blinding))
        XCTAssertFalse(try Pacing.verifyOpening(fresh.commitment, magnitude: 8, blinding: fresh.blinding))
    }
}
