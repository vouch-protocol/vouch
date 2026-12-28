import Foundation
import XCTest

@testable import VouchCore

/// What AgentIdentity.load and AgentIdentity.verify answer, from the cases every SDK
/// runs (test-vectors/agent-verify/vector.json).
final class AgentIdentityVerifyTests: XCTestCase {
    private func cases(_ name: String) throws -> [[String: Any]] {
        try XCTUnwrap(vector()[name] as? [[String: Any]])
    }

    private func vector() throws -> [String: Any] {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "agent-verify", withExtension: "json"))
        return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
    }

    private func text(_ c: [String: Any], _ name: String) throws -> String {
        try XCTUnwrap(c[name] as? String, name)
    }

    func testWhichKeysMakeAnIdentity() throws {
        for c in try cases("load") {
            let name = try text(c, "name")
            // Swift takes the public key as bytes, so text that is not base64,
            // or is not the one base64 text of its bytes, cannot be handed over.
            let keyText = try text(c, "publicKeyB64")
            guard let publicKey = Data(base64Encoded: keyText), publicKey.base64EncodedString() == keyText else {
                XCTAssertFalse(try XCTUnwrap(c["loads"] as? Bool), name)
                continue
            }
            let agent = AgentIdentity.load(
                did: try text(c, "did"),
                seed: try XCTUnwrap(Data(base64Encoded: try text(c, "seedB64"))),
                publicKey: publicKey)
            if try XCTUnwrap(c["loads"] as? Bool) {
                // The core does not take every DID as a trusted name, so the
                // credential is checked under the agent's own key, and it signs
                // nothing for a DID no verifier takes.
                do {
                    let signed = try agent.sign(
                        action: "read", target: "t", resource: "r", options: SignOptions(postQuantum: false))
                    XCTAssertTrue(try Vouch.verifyWithKeys(signed, publicKey: agent.publicKey, requirePostQuantum: false).valid, name)
                } catch {
                    XCTAssertTrue("\(error)".contains("is not one a verifier takes"), "\(name): \(error)")
                }
                continue
            }
            // load itself does not throw, so nothing it gives back signs or verifies.
            let good = try AgentIdentity.create()
            agent.trust(did: good.did, publicKey: good.publicKey, mldsaPublicKey: good.mldsaPublicKey)
            let credential = try good.sign(action: "read", target: "t", resource: "r")
            let attempts: [() throws -> Any] = [
                { try agent.sign(action: "read", target: "t", resource: "r") },
                { try agent.verify(credential) },
                { try agent.verify(credential, status: .byCaller) },
                {
                    try VouchFleet.enrollDevice(
                        root: agent, deviceDid: good.did, action: "read", target: "t", resource: "r")
                },
            ]
            for attempt in attempts {
                XCTAssertThrowsError(try attempt(), name) { error in
                    guard case VouchError.Core(let message) = error else { return XCTFail("\(name): \(error)") }
                    XCTAssertEqual(message, "the DID, the seed and the public key do not belong together", name)
                }
            }
        }
    }

    func testTrustTakesOnlyADidAndA32ByteKey() throws {
        let other = try AgentIdentity.create()
        for (did, key) in [("did:web:other.example", Data()), ("did:web:other.example", Data(count: 31)),
                           ("did:web:other.example", Data(count: 33)), ("", other.publicKey)] {
            let agent = try AgentIdentity.create()
            agent.trust(did: did, publicKey: key)
            let credential = try agent.sign(action: "read", target: "t", resource: "r")
            for attempt in [{ try agent.verify(credential) as Any }, { try agent.verify(credential, status: .byCaller) as Any }] {
                XCTAssertThrowsError(try attempt()) { error in
                    guard case VouchError.Core(let message) = error else { return XCTFail("\(error)") }
                    XCTAssertEqual(message, "trust needs a DID and its 32-byte Ed25519 public key")
                }
            }
            // A copy shares what was trusted, so it refuses too.
            let copy = agent
            XCTAssertThrowsError(try copy.verify(credential))
        }
        let agent = try AgentIdentity.create()
        agent.trust(did: "did:web:other.example", publicKey: other.publicKey)
        XCTAssertTrue(try agent.verify(try agent.sign(action: "read", target: "t", resource: "r")))
    }

    func testWhatVerifySaysAboutAStatusList() throws {
        let trusted = try XCTUnwrap(vector()["trusted"] as? [String: String])
        for c in try cases("status") {
            let name = try text(c, "name")
            let agent = try AgentIdentity.create()
            for (did, key) in trusted { agent.trust(did: did, publicKey: try XCTUnwrap(Data(base64Encoded: key))) }
            let credential = try text(c, "credential")
            let check = try text(c, "check")
            let status: StatusCheck =
                check == "byCaller" ? .byCaller : .lists(c["statusLists"] as? [String: String] ?? [:])
            // The credentials carry the Ed25519 proof alone; each case says
            // whether the post-quantum proof is required (left out: it is).
            let requirePq = (c["requirePostQuantum"] as? Bool) ?? true
            let outcome = try agent.verify(credential, status: status, requirePostQuantum: requirePq)
            let expect = try XCTUnwrap(c["expect"] as? [String: Any])
            XCTAssertEqual(outcome.valid, expect["valid"] as? Bool, "\(name): \(outcome.reason ?? "")")
            XCTAssertEqual(outcome.reason, expect["reason"] as? String, name)
            if check == "none" {
                XCTAssertEqual(try agent.verify(credential), (expect["valid"] as? Bool ?? false) && requirePq, name)
            }
        }
    }

    func testWhichAnswersOfTheCoreAreAYes() throws {
        for c in try cases("answers") {
            let name = try text(c, "name")
            let agent = try AgentIdentity.create()
            let outcome = agent.accept(try text(c, "answer"))
            XCTAssertEqual(outcome.valid, c["valid"] as? Bool, name)
            if !outcome.valid {
                XCTAssertEqual(outcome.reason, c["reason"] as? String ?? "credential did not verify", name)
                XCTAssertFalse(agent.accept(try text(c, "answer")).valid, name)
            }
        }
    }

    func testARefusalOverTheStatusDoesNotUseUpTheCredential() throws {
        let kp = try Vouch.generateEd25519()
        let agent = AgentIdentity.load(did: kp.didKey, seed: kp.seed, publicKey: kp.publicKey)
        let credential = try Vouch.issueCredential(
            """
            {"issuer":"\(kp.didKey)","intent":{"action":"read","target":"t","resource":"r"},\
            "now":"\(AgentIdentity.iso(Date()))","validSeconds":300,\
            "ed25519Seed":"\(kp.seed.base64EncodedString())",\
            "credentialStatus":{"id":"https://a.example/1#7","type":"BitstringStatusListEntry",\
            "statusPurpose":"revocation","statusListIndex":"7","statusListCredential":"https://a.example/1"}}
            """)
        // It carries the Ed25519 proof alone, so these opt out.
        XCTAssertFalse(try agent.verify(credential, status: .lists([:]), requirePostQuantum: false).valid)
        XCTAssertFalse(try agent.verify(credential, status: .byCaller).valid)
        XCTAssertTrue(try agent.verify(credential, status: .byCaller, requirePostQuantum: false).valid)
        let copy = agent
        let again = try copy.verify(credential, status: .byCaller, requirePostQuantum: false)
        XCTAssertFalse(again.valid)
        XCTAssertEqual(again.reason, "this credential was already used")
    }

    func testManyThreadsOneCredentialOneYes() throws {
        let agent = try AgentIdentity.create()
        let credential = try agent.sign(action: "read", target: "t", resource: "r")
        let lock = NSLock()
        var yes = 0
        DispatchQueue.concurrentPerform(iterations: 16) { _ in
            let good = (try? agent.verify(credential)) == true
            lock.lock()
            if good { yes += 1 }
            lock.unlock()
        }
        XCTAssertEqual(yes, 1)
    }

    func testAnAnswerThatEndsNowIsNotRememberedTooShort() throws {
        // The core reads the time in whole seconds. A credential in its last
        // second still counts as used, or is refused. The core's expiresAt is
        // validUntil plus the largest skew (120 s), and this agent allows 30 s,
        // so the credential's last second for this agent ends 90 s before it.
        let agent = try AgentIdentity.create()
        let end = Date().timeIntervalSince1970.rounded(.down) + 1
        let answer = #"{"valid":true,"reason":null,"replay":{"key":"k","expiresAt":\#(end + 90),"singleUse":true}}"#
        XCTAssertTrue(agent.accept(answer).valid)
        while Date().timeIntervalSince1970 < end + 0.2 {
            XCTAssertFalse(agent.accept(answer).valid)
            Thread.sleep(forTimeInterval: 0.05)
        }
    }

    func testAnIdentityThatOnlySignsIsMadeAsBefore() throws {
        // create takes any domain: the keys are its own.
        XCTAssertEqual(try AgentIdentity.create(domain: "agent.example/x").did, "did:web:agent.example/x")
    }

    func testTextThatIsNotACredentialIsRefused() throws {
        let agent = try AgentIdentity.create()
        for text in ["", "null", "[]", "{", "\0", "\"},\"checkStatus\":false,\"x\":\""] {
            XCTAssertFalse(try agent.verify(text))
            let outcome = try agent.verify(text, status: .lists(["u": text]))
            XCTAssertFalse(outcome.valid)
            XCTAssertFalse((outcome.reason ?? "").isEmpty)
        }
    }

    func testAListThatCannotBeReadIsLeftOut() throws {
        let agent = try AgentIdentity.create()
        for odd in ["", "\0", #"{"a":"\ud800"}"#, String(repeating: "[", count: 100_000)] {
            let outcome = try agent.verify(
                try agent.sign(action: "read", target: "t", resource: "r"), status: .lists(["u": odd]))
            XCTAssertTrue(outcome.valid, outcome.reason ?? "")
        }
    }
}
