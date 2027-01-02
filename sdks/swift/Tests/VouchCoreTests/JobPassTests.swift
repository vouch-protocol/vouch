import Foundation
import XCTest

@testable import VouchCore

/// Job passes and session proofs: a call under a card counted at a vitals
/// service needs that card's job pass and a proof by the session key it names.
/// The rules are the core's; this plays the shared vectors through the core
/// call, the `Job` wrappers and the guard.
final class JobPassTests: XCTestCase {
    private static let withBoth = "the call has its job pass and a session proof"

    private func vector(_ resource: String) throws -> VJ {
        let url = try XCTUnwrap(Bundle.module.url(forResource: resource, withExtension: "json"))
        return try VJ.parse(String(contentsOf: url, encoding: .utf8))
    }

    private func request(_ what: String) throws -> VJ {
        let cases = try vector("job-pass")["cases"]!.array
        return try XCTUnwrap(cases.first { $0["what"]?.string == what }?["request"])
    }

    private func seed(_ hex: String) -> Data {
        let digits = Array(hex)
        return Data(stride(from: 0, to: digits.count, by: 2).map { UInt8(String(digits[$0...$0 + 1]), radix: 16)! })
    }

    func testTheCoreGivesEachVectorItsCode() throws {
        for c in try vector("job-pass")["cases"]!.array {
            let what = c["what"]!.string!
            let answer = try VJ.parse(guardSessionRefusal(requestJson: c["request"]!.text))
            let refusal = try XCTUnwrap(answer["refusal"], what)
            if c["code"]!.string == nil {
                XCTAssertEqual(refusal, c["code"], what)
            } else {
                XCTAssertEqual(refusal["code"], c["code"], what)
            }
        }
    }

    func testTheSessionProofIsMadeByteForByte() throws {
        let v = try vector("job-session-proof")
        let seed = seed(v["sessionSeed"]!.string!)
        let call = v["call"]!.text
        let proof = try Job.sessionProof(call, sessionSeed: seed, created: v["created"]!.string!, postQuantum: false)
        XCTAssertEqual(try VJ.parse(proof), v["oneSignature"])
        XCTAssertEqual(try Job.sessionKeyOf(seed), v["sessionKey"]!.string!)
        XCTAssertThrowsError(try Job.sessionProof(call, sessionSeed: seed.prefix(31), postQuantum: false))
        XCTAssertThrowsError(try Job.sessionKeyOf(seed.prefix(31)))
        // Made and checked at the clock's time, with both signatures.
        let pair = MlDsaKeyPair(
            secretKey: try XCTUnwrap(Data(base64Encoded: v["mldsaSecretKey"]!.string!)),
            publicKey: try XCTUnwrap(Data(base64Encoded: v["mldsaPublicKey"]!.string!)))
        XCTAssertNil(
            try Job.sessionProofProblem(
                Job.sessionProof(call, sessionSeed: seed, mldsaKey: pair), call: call,
                sessionKey: Job.sessionKeyOf(seed), sessionMldsaKey: v["sessionMldsaKey"]!.string!))
        // Without the session's ML-DSA key it is refused, naming the fix.
        XCTAssertThrowsError(try Job.sessionProof(call, sessionSeed: seed)) { error in
            let said = "\(error)"
            XCTAssertTrue(said.contains("mldsaKey") && said.contains("postQuantum: false"), said)
        }
    }

    func testEachSessionProofCheck() throws {
        let v = try vector("job-session-proof")
        for check in v["checks"]!.array {
            let problem = try Job.sessionProofProblem(
                check["sessionProof"]!.text, call: check["call"]!.text, sessionKey: v["sessionKey"]!.string!,
                now: check["now"]!.string!, sessionMldsaKey: v["sessionMldsaKey"]!.string!)
            XCTAssertEqual(VJ.bool(problem == nil), check["ok"], check["what"]!.string!)
        }
    }

    func testThePassContextNamesTheCardsVitals() throws {
        let request = try request(JobPassTests.withBoth)
        let context = try VJ.parse(try XCTUnwrap(Job.passContext(request["call"]!.text)))
        XCTAssertEqual(context["vitals"], request["job"]!["vitals"])
        XCTAssertEqual(context["cardDigest"], request["job"]!["cardDigest"])
        XCTAssertEqual(Job.sessionProofMetaKey, "com.vouch-protocol/session-proof")
    }

    private func gate(_ credential: VJ) throws -> Guard {
        let parent = credential["credentialSubject"]!["delegationChain"]!.array[0]["parentCredential"]!
        let owner = try XCTUnwrap(parent["issuer"]?.string ?? parent["issuer"]?["id"]?.string)
        let policy = """
            {"version":1,"target":"acme-dev","trust":{"roots":["\(owner)"]},"credential":{"requirePostQuantum":false},"checks":{"revocation":false},
             "rules":[{"did":"*","allow":[{"action":"run_tests","resource":"job:*/*"}]}]}
            """
        return try Guard(
            Policy.parse(policy), replayStore: MemoryReplayStore(),
            clock: { Date(timeIntervalSince1970: 1_798_452_000) },  // 2026-12-28T10:00:00Z
            log: { _ in }, audit: .off, jobStore: try MemoryJobStore())
    }

    private func code(_ livePass: VJ?, _ sessionProof: VJ?) throws -> String? {
        let credential = try request(JobPassTests.withBoth)["call"]!
        let resource = credential["credentialSubject"]!["intent"]!["resource"]!.string!
        let call = Call(
            "run_tests", resource, livePass: livePass?.text, arguments: "{}", sessionProof: sessionProof?.text)
        return try gate(credential).check(credential.text, call).code
    }

    func testTheGuardWantsTheJobPassAndTheSessionProof() throws {
        let pass = try request(JobPassTests.withBoth)["livePass"]!
        let proof = try request(JobPassTests.withBoth)["sessionProof"]!
        // With both, the session step passes, and the job step goes on to the
        // counter: here a memory store, not the card's vitals.
        XCTAssertEqual(try code(pass, proof), "job_wrong_store")
        XCTAssertEqual(try code(pass, nil), "job_session_proof_missing")
        XCTAssertEqual(try code(nil, proof), "job_pass_missing")
        XCTAssertEqual(
            try code(request("a pass from another vitals service")["livePass"]!, proof), "job_pass_wrong_vitals")
        XCTAssertEqual(
            try code(pass, request("a session proof by another key")["sessionProof"]!), "job_session_proof_invalid")
    }

    private func toolCode(withProof: Bool) throws -> String? {
        let request = try request(JobPassTests.withBoth)
        var meta: [String: VJ] = [
            "com.vouch-protocol/credential": request["call"]!,
            "com.vouch-protocol/live-pass": request["livePass"]!,
        ]
        if withProof { meta[Job.sessionProofMetaKey] = request["sessionProof"]! }
        let params = VJ.obj(["name": .str("run_tests"), "arguments": .obj([:]), "_meta": .obj(meta)])
        return try gate(request["call"]!).checkToolCall(params.text).code
    }

    func testAnMcpToolCallCarriesTheSessionProofInMeta() throws {
        XCTAssertEqual(try toolCode(withProof: true), "job_wrong_store")
        XCTAssertEqual(try toolCode(withProof: false), "job_session_proof_missing")
    }
}
