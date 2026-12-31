import Foundation
import XCTest

@testable import VouchCore

/// How a check reads these signers' two proofs: their ML-DSA keys, as JSON text.
func twoProofs(_ signers: [AgentIdentity]) throws -> String {
    let keys = try signers.map { one in
        Json.Member(one.did, .string(try Multikey.encodeMldsaPublic(try XCTUnwrap(one.mldsaPublicKey))))
    }
    return Json.object([Json.Member("mldsaKeys", .object(keys))]).text
}

final class LimitCensusTests: XCTestCase {
    private func word(_ value: Json?) throws -> String { try XCTUnwrap(value?.string) }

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
        let owner = try AgentIdentity.create()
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
}
