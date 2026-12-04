import Foundation
import XCTest

@testable import VouchCore

/// The verifier's decision, the reference issuer, authority state and reasoned
/// actions through the UniFFI binding, the same JSON entry points as every
/// other SDK.
final class VouchDecisionTests: XCTestCase {
    private func now() -> String {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime]
        return f.string(from: Date())
    }

    private func issue(_ kp: Ed25519KeyPair, resource: String = "https://x/y") throws -> String {
        let request = """
            {"issuer":"\(kp.didKey)","intent":{"action":"read","target":"t","resource":"\(resource)"},\
            "now":"\(now())","validSeconds":300,"verificationMethod":"\(kp.didKey)#key-1",\
            "ed25519Seed":"\(kp.seed.base64EncodedString())"}
            """
        return try Vouch.issueCredential(request)
    }

    private func object(_ text: String) throws -> [String: Any] {
        try JSONSerialization.jsonObject(with: Data(text.utf8)) as! [String: Any]
    }

    func testIssueThenDecide() throws {
        let kp = try Vouch.generateEd25519()
        let credential = try issue(kp)
        let good = try object(try Vouch.verifyDecision("{\"credential\":\(credential),\"now\":\"\(now())\",\"clockSkewSeconds\":30}"))
        XCTAssertEqual(good["valid"] as? Bool, true)
        let tampered = credential.replacingOccurrences(of: "https://x/y", with: "https://x/z")
        let bad = try object(try Vouch.verifyDecision("{\"credential\":\(tampered),\"now\":\"\(now())\",\"clockSkewSeconds\":30}"))
        XCTAssertEqual(bad["valid"] as? Bool, false)
        let plan = try object(try Vouch.verifyInputsNeeded("{\"credential\":\(credential),\"now\":\"\(now())\",\"phase\":\"documents\"}"))
        XCTAssertTrue(plan["refusal"] is NSNull)
        let replay = try object(try Vouch.replayIdentity("{\"credential\":\(credential),\"now\":\"\(now())\",\"clockSkewSeconds\":30}"))
        XCTAssertNotNil(replay["key"] as? String)
    }

    func testMalformedRequestsThrow() {
        XCTAssertThrowsError(try Vouch.verifyDecision("{\"now\": 1}"))
        XCTAssertThrowsError(try Vouch.issueCredential("not json"))
        XCTAssertThrowsError(try Vouch.reasoningRules("{\"fn\": \"nope\"}"))
        XCTAssertThrowsError(try Vouch.signAuthorityState("{}"))
    }

    func testAuthorityStateSignsAndVerifies() throws {
        let kp = try Vouch.generateEd25519()
        let request = """
            {"issuerDid":"\(kp.didKey)","credentialId":"urn:uuid:00000000-0000-4000-8000-000000000001",\
            "authorityEpoch":3,"status":"active","validFrom":"2026-12-04T00:00:00Z",\
            "validUntil":"2026-12-04T01:00:00Z","seed":"\(kp.seed.base64EncodedString())",\
            "verificationMethod":"\(kp.didKey)#key-1","created":"2026-12-04T00:00:00Z"}
            """
        let state = try Vouch.signAuthorityState(request)
        let stateText = String(data: try JSONSerialization.data(withJSONObject: [state], options: [.fragmentsAllowed]), encoding: .utf8)!
        let quoted = String(stateText.dropFirst().dropLast())
        let verdict = try object(try Vouch.authorityStateRules(
            "{\"fn\":\"verify\",\"credential\":\(quoted),\"publicKey\":\"\(kp.publicKey.base64EncodedString())\",\"now\":\"2026-12-04T00:30:00Z\",\"clockSkewSeconds\":30}"))
        XCTAssertEqual(verdict["valid"] as? Bool, true)
        XCTAssertThrowsError(try Vouch.signAuthorityState(request.replacingOccurrences(of: "\"authorityEpoch\":3", with: "\"authorityEpoch\":-1")))
        XCTAssertNotNil(try Vouch.voucherAuthorityProblem("{\"authorityStatus\":\"active\"}"))
        XCTAssertNil(try Vouch.voucherAuthorityProblem("{\"id\":\"did:key:x\"}"))
    }

    func testReasoningRulesPulseWindowAndRequirement() throws {
        let window = try object(try Vouch.reasoningRules(
            "{\"fn\":\"pulseWindow\",\"lastPulse\":\"2026-12-04T00:00:00Z\",\"intervalSeconds\":60,\"execTime\":\"2026-12-04T00:00:30Z\"}"))
        XCTAssertEqual(window["inWindow"] as? Bool, true)
        let requirement = try object(try Vouch.reasoningRules("{\"fn\":\"defaultRequirement\",\"tier\":3}"))
        XCTAssertEqual(requirement["requireFreshSeal"] as? Bool, true)
    }
}
