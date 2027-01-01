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
        // The credential carries the Ed25519 proof alone, so the check opts out.
        let good = try object(try Vouch.verifyDecision(
            "{\"credential\":\(credential),\"now\":\"\(now())\",\"clockSkewSeconds\":30,\"requirePostQuantum\":false}"))
        XCTAssertEqual(good["valid"] as? Bool, true)
        let tampered = credential.replacingOccurrences(of: "https://x/y", with: "https://x/z")
        let strict = try object(try Vouch.verifyDecision("{\"credential\":\(credential),\"now\":\"\(now())\",\"clockSkewSeconds\":30}"))
        XCTAssertEqual(strict["valid"] as? Bool, false, "a post-quantum proof is required by default")
        let bad = try object(try Vouch.verifyDecision(
            "{\"credential\":\(tampered),\"now\":\"\(now())\",\"clockSkewSeconds\":30,\"requirePostQuantum\":false}"))
        XCTAssertEqual(bad["valid"] as? Bool, false)
        let plan = try object(try Vouch.verifyInputsNeeded("{\"credential\":\(credential),\"now\":\"\(now())\",\"phase\":\"documents\"}"))
        XCTAssertTrue(plan["refusal"] is NSNull)
        let replay = try object(try Vouch.replayIdentity("{\"credential\":\(credential),\"now\":\"\(now())\",\"clockSkewSeconds\":30}"))
        XCTAssertNotNil(replay["key"] as? String)
    }

    func testAGrantThatWasChangedIsRefused() throws {
        let boss = try Vouch.generateEd25519()
        let agent = try Vouch.generateEd25519()
        let grant = try Vouch.issueCredential("""
            {"issuer":"\(boss.didKey)","intent":{"action":"read","target":"t","resource":"files",\
            "delegatee":"\(agent.didKey)"},"now":"\(now())","validSeconds":300,\
            "ed25519Seed":"\(boss.seed.base64EncodedString())"}
            """)
        func check(_ parent: String) throws -> [String: Any] {
            try object(try Vouch.checkParentGrants("{\"parentCredential\":\(parent),\"now\":\"\(now())\"}"))
        }
        XCTAssertTrue(try check(grant)["refusal"] is NSNull)
        let wide = grant.replacingOccurrences(of: "\"files\"", with: "\"everything\"")
        let refusal = try XCTUnwrap(try check(wide)["refusal"] as? String)
        XCTAssertTrue(refusal.contains("the parent grant's signature does not verify"), refusal)
    }

    func testARealCoreRefusalHasItsCode() throws {
        let boss = try Vouch.generateEd25519()
        let agent = try Vouch.generateEd25519()
        let other = try Vouch.generateEd25519()
        let grant = try Vouch.issueCredential("""
            {"issuer":"\(boss.didKey)","intent":{"action":"read","target":"t","resource":"files",\
            "delegatee":"\(other.didKey)"},"now":"\(now())","validSeconds":300,\
            "ed25519Seed":"\(boss.seed.base64EncodedString())"}
            """)
        let request = """
            {"issuer":"\(agent.didKey)","intent":{"action":"read","target":"t","resource":"files"},\
            "now":"\(now())","validSeconds":60,"ed25519Seed":"\(agent.seed.base64EncodedString())",\
            "parentCredential":\(grant)}
            """
        // The core's refusal starts with its error kind, and still has the code of the words after it.
        XCTAssertThrowsError(try Vouch.issueCredential(request)) { error in
            guard let refused = error as? VouchError else { return XCTFail("\(error)") }
            XCTAssertEqual(refused.code, "subject_issuer_mismatch")
        }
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
            "verificationMethod":"\(kp.didKey)#key-1","created":"2026-12-04T00:00:00Z","postQuantum":false}
            """
        let state = try Vouch.signAuthorityState(request)
        let stateText = String(data: try JSONSerialization.data(withJSONObject: [state], options: [.fragmentsAllowed]), encoding: .utf8)!
        let quoted = String(stateText.dropFirst().dropLast())
        let verdict = try object(try Vouch.authorityStateRules(
            "{\"fn\":\"verify\",\"credential\":\(quoted),\"publicKey\":\"\(kp.publicKey.base64EncodedString())\",\"now\":\"2026-12-04T00:30:00Z\",\"clockSkewSeconds\":30,\"requirePostQuantum\":false}"))
        XCTAssertEqual(verdict["valid"] as? Bool, true)
        XCTAssertThrowsError(try Vouch.signAuthorityState(request.replacingOccurrences(of: "\"authorityEpoch\":3", with: "\"authorityEpoch\":-1")))
        XCTAssertNotNil(try Vouch.livePassAuthorityProblem("{\"authorityStatus\":\"active\"}"))
        XCTAssertNil(try Vouch.livePassAuthorityProblem("{\"id\":\"did:key:x\"}"))
    }

    /// A justification is signed only for the action it names.
    func testAJustificationIsSignedOnlyForItsAction() throws {
        let kp = try Vouch.generateEd25519()
        let ml = try Vouch.generateMldsa()
        func sign(_ named: String) throws -> String {
            try Vouch.reasoningRules("""
                {"fn":"signReasonedAction","seed":"\(kp.seed.base64EncodedString())",\
                "issuerDid":"\(kp.didKey)","verificationMethod":"\(kp.didKey)#key-1",\
                "mldsaSecretKey":"\(ml.secretKey.base64EncodedString())",\
                "mldsaPublicKey":"\(ml.publicKey.base64EncodedString())",\
                "validFrom":"2026-12-24T10:00:00Z","credentialId":"urn:uuid:1",\
                "intent":{"action":"pay","target":"acme","resource":"invoice/7"},\
                "justification":{"intent":\(named),"evidenceAnchors":[{"claim":"it is due"}]}}
                """)
        }
        XCTAssertNoThrow(try sign("{\"resource\":\"invoice/7\",\"target\":\"acme\",\"action\":\"pay\"}"))
        for named in [
            "{\"action\":\"read\",\"target\":\"acme\",\"resource\":\"invoice/7\"}",
            "{\"action\":\"pay\",\"target\":\"other\",\"resource\":\"invoice/7\"}",
            "{\"action\":\"pay\",\"target\":\"acme\",\"resource\":\"invoice/8\"}",
            "{\"action\":\"pay\",\"target\":\"acme\"}",
            "null",
        ] {
            XCTAssertThrowsError(try sign(named), named) { error in
                XCTAssertTrue("\(error)".contains("justification_intent_mismatch"), "\(error)")
            }
        }
    }

    func testReasoningRulesPulseWindowAndRequirement() throws {
        let window = try object(try Vouch.reasoningRules(
            "{\"fn\":\"pulseWindow\",\"lastPulse\":\"2026-12-04T00:00:00Z\",\"intervalSeconds\":60,\"execTime\":\"2026-12-04T00:00:30Z\"}"))
        XCTAssertEqual(window["inWindow"] as? Bool, true)
        let requirement = try object(try Vouch.reasoningRules("{\"fn\":\"defaultRequirement\",\"tier\":3}"))
        XCTAssertEqual(requirement["requireFreshSeal"] as? Bool, true)
    }
    func testASignedDocumentHoldsOnlyExactWholeNumbers() throws {
        let url = Bundle.module.url(forResource: "exact-numbers", withExtension: "json")!
        let v = try object(String(decoding: try Data(contentsOf: url), as: UTF8.self))
        func bytes(_ name: String) -> Data { Data(base64Encoded: v[name] as! String)! }
        let method = v["verificationMethod"] as! String
        for c in v["cases"] as! [[String: Any]] {
            let name = c["name"] as! String
            let document = c["document"] as! String
            let unsigned = c["unsigned"] as! String
            func sign() throws -> String {
                try VouchCore.sign(credentialJson: unsigned, seed: bytes("seedB64"),
                                   verificationMethod: method, created: "2026-12-24T00:00:00Z")
            }
            func refused(_ error: Error) {
                XCTAssertTrue("\(error)".contains(c["message"] as! String), "\(name): \(error)")
            }
            if c["accepted"] as! Bool {
                XCTAssertTrue(try Vouch.verifyProof(document, publicKey: bytes("publicKeyB64")), name)
                XCTAssertTrue(try Vouch.verifyProof(try sign(), publicKey: bytes("publicKeyB64")), name)
                continue
            }
            XCTAssertThrowsError(try Vouch.verifyProof(document, publicKey: bytes("publicKeyB64")), name, refused)
            if c["proofOnly"] == nil {
                XCTAssertThrowsError(try sign(), name, refused)
            }
        }
        for p in v["passportUris"] as! [[String: Any]] {
            let uri = p["uri"] as! String
            if p["accepted"] as! Bool {
                XCTAssertTrue(try VouchRobotics.decodePassport(uri: uri).hasPrefix("{"), p["name"] as! String)
                continue
            }
            XCTAssertThrowsError(try VouchRobotics.decodePassport(uri: uri), p["name"] as! String) { error in
                XCTAssertTrue("\(error)".contains(p["message"] as! String), "\(error)")
            }
        }
    }
}
