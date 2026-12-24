import XCTest

@testable import VouchCore

final class VouchAgentTests: XCTestCase {
    func testDidWebMintSignVerify() throws {
        let agent = try VouchAgent.create(domain: "agent.example")
        XCTAssertEqual(agent.did, "did:web:agent.example")
        let signed = try agent.sign(action: "read", target: "did:web:files", resource: "https://files/x")
        XCTAssertTrue(try agent.verify(signed))

        let c = VouchCredentials.Credential(signed)
        XCTAssertEqual(c.action, "read")
        XCTAssertEqual(c.target, "did:web:files")
        XCTAssertEqual(c.resource, "https://files/x")
        XCTAssertEqual(c.issuer, "did:web:agent.example")
    }

    func testDidKeyWhenNoDomain() throws {
        let agent = try VouchAgent.create()
        XCTAssertTrue(agent.did.hasPrefix("did:key:"))
        let signed = try agent.sign(action: "write", target: "t", resource: "r")
        XCTAssertTrue(try agent.verify(signed))
    }

    func testDidKeyResolutionAcrossIssuers() throws {
        let a = try VouchAgent.create()
        let b = try VouchAgent.create()
        let signedByB = try b.sign(action: "read", target: "t", resource: "https://x/y")
        // A did:key carries its key, but carrying a key is not being trusted.
        XCTAssertFalse(try a.verify(signedByB))
        a.trust(did: b.did, publicKey: b.publicKey)
        XCTAssertTrue(try a.verify(signedByB))
        // A short-lived credential is accepted once.
        XCTAssertFalse(try a.verify(signedByB))
    }

    func testVerifyRefusesForgedTamperedAndExpired() throws {
        let a = try VouchAgent.create()
        let b = try VouchAgent.create(domain: "b.example")
        let mallory = try VouchAgent.create(domain: "b.example")
        a.trust(did: b.did, publicKey: b.publicKey)
        XCTAssertFalse(try a.verify(try mallory.sign(action: "read", target: "t", resource: "https://x/y")))
        let good = try b.sign(action: "read", target: "t", resource: "https://x/y")
        XCTAssertFalse(try a.verify(good.replacingOccurrences(of: "https://x/y", with: "https://x/z")))
        XCTAssertFalse(try a.verify(try b.sign(action: "read", target: "t", resource: "https://x/old", validSeconds: -120)))
        XCTAssertFalse(try a.verify("not json"))
        XCTAssertFalse(try a.verify("{}"))
    }

    func testWrongKeyFails() throws {
        let a = try VouchAgent.create(domain: "a.example")
        let b = try VouchAgent.create(domain: "b.example")
        let signed = try a.sign(action: "read", target: "t", resource: "https://x/y")
        XCTAssertFalse(try VouchAgent.verifyWith(signed, publicKey: b.publicKey))
    }

    func testVerifyWithOwnKey() throws {
        let agent = try VouchAgent.create(domain: "agent.example")
        let signed = try agent.sign(action: "read", target: "t", resource: "https://x/y")
        XCTAssertTrue(try VouchAgent.verifyWith(signed, publicKey: agent.publicKey))
    }

    func testMissingIntentFieldThrows() {
        XCTAssertThrowsError(
            try VouchCredentials.build(
                issuerDid: "did:web:a", action: "", target: "t", resource: "https://x/y",
                validFrom: "2026-01-01T00:00:00Z", validUntil: "2026-01-01T00:05:00Z",
                credentialId: "urn:uuid:1"))
    }

    // VouchAgentIdentity is the clearer name for VouchAgent: the same type (a
    // type alias), so code written with VouchAgent keeps working unchanged.
    func testVouchAgentIdentityIsTheSameType() throws {
        XCTAssertTrue(VouchAgentIdentity.self == VouchAgent.self)
        let kp = try Vouch.generateEd25519()
        let made = VouchAgentIdentity.load(did: kp.didKey, seed: kp.seed, publicKey: kp.publicKey)
        let old = VouchAgent.load(did: kp.didKey, seed: kp.seed, publicKey: kp.publicKey)
        XCTAssertEqual(made.did, old.did)
        XCTAssertEqual(made.publicKey, old.publicKey)
        let signedOld = try old.sign(action: "read", target: "reports-api", resource: "reports/q3")
        XCTAssertTrue(try VouchAgentIdentity.verifyWith(signedOld, publicKey: made.publicKey))
        let signedNew = try made.sign(action: "read", target: "reports-api", resource: "reports/q3")
        XCTAssertTrue(try VouchAgent.verifyWith(signedNew, publicKey: old.publicKey))
        let fresh: VouchAgent = try VouchAgentIdentity.create()
        XCTAssertTrue(fresh.did.hasPrefix("did:key:"))
    }
}
