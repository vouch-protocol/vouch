import XCTest

@testable import VouchCore

final class AgentIdentityTests: XCTestCase {
    func testDidWebMintSignVerify() throws {
        let agent = try AgentIdentity.create(domain: "agent.example")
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
        let agent = try AgentIdentity.create()
        XCTAssertTrue(agent.did.hasPrefix("did:key:"))
        let signed = try agent.sign(action: "write", target: "t", resource: "r")
        XCTAssertTrue(try agent.verify(signed))
    }

    func testDidKeyResolutionAcrossIssuers() throws {
        let a = try AgentIdentity.create()
        let b = try AgentIdentity.create()
        let signedByB = try b.sign(action: "read", target: "t", resource: "https://x/y")
        // A did:key carries its key, but carrying a key is not being trusted.
        XCTAssertFalse(try a.verify(signedByB))
        // The DID names only the Ed25519 key: the ML-DSA key is pinned too.
        a.trust(did: b.did, publicKey: b.publicKey)
        XCTAssertFalse(try a.verify(signedByB))
        a.trust(did: b.did, publicKey: b.publicKey, mldsaPublicKey: b.mldsaPublicKey)
        XCTAssertTrue(try a.verify(signedByB))
        // A short-lived credential is accepted once.
        XCTAssertFalse(try a.verify(signedByB))
    }

    func testACredentialThatEndsWhileItIsCheckedIsRefusedAndNotKept() throws {
        let agent = try AgentIdentity.create()
        let signed = try agent.sign(action: "read", target: "t", resource: "https://x/y")
        // The mark reads a clock past the end: 300 s of life and 30 s of skew.
        let real = agent.markClock
        agent.markClock = { Date().timeIntervalSince1970 + 400 }
        XCTAssertFalse(try agent.verify(signed))
        agent.markClock = real
        // It was not kept as used: in time, it is accepted once.
        XCTAssertTrue(try agent.verify(signed))
        XCTAssertFalse(try agent.verify(signed))
    }

    func testVerifyRefusesForgedTamperedAndExpired() throws {
        let a = try AgentIdentity.create()
        let b = try AgentIdentity.create(domain: "b.example")
        let mallory = try AgentIdentity.create(domain: "b.example")
        a.trust(did: b.did, publicKey: b.publicKey, mldsaPublicKey: b.mldsaPublicKey)
        XCTAssertFalse(try a.verify(try mallory.sign(action: "read", target: "t", resource: "https://x/y")))
        let good = try b.sign(action: "read", target: "t", resource: "https://x/y")
        XCTAssertFalse(try a.verify(good.replacingOccurrences(of: "https://x/y", with: "https://x/z")))
        // A lifetime that has already ended is refused at signing.
        XCTAssertThrowsError(try b.sign(action: "read", target: "t", resource: "https://x/old", validSeconds: -120))
        XCTAssertFalse(try a.verify("not json"))
        XCTAssertFalse(try a.verify("{}"))
    }

    func testWrongKeyFails() throws {
        let a = try AgentIdentity.create(domain: "a.example")
        let b = try AgentIdentity.create(domain: "b.example")
        let signed = try a.sign(action: "read", target: "t", resource: "https://x/y")
        XCTAssertFalse(try AgentIdentity.verifyWith(signed, publicKey: b.publicKey, mldsaPublicKey: b.mldsaPublicKey))
    }

    func testVerifyWithOwnKey() throws {
        let agent = try AgentIdentity.create(domain: "agent.example")
        let signed = try agent.sign(action: "read", target: "t", resource: "https://x/y")
        XCTAssertTrue(try AgentIdentity.verifyWith(signed, publicKey: agent.publicKey, mldsaPublicKey: agent.mldsaPublicKey))
    }

    func testMissingIntentFieldThrows() {
        XCTAssertThrowsError(
            try VouchCredentials.build(
                issuerDid: "did:web:a", action: "", target: "t", resource: "https://x/y",
                validFrom: "2026-01-01T00:00:00Z", validUntil: "2026-01-01T00:05:00Z",
                credentialId: "urn:uuid:1"))
    }

    // Loading by the key texts gives the same identity each time.
    func testLoadingGivesTheSameIdentity() throws {
        let kp = try Vouch.generateEd25519()
        let first = AgentIdentity.load(did: kp.didKey, seed: kp.seed, publicKey: kp.publicKey)
        let second = AgentIdentity.load(did: kp.didKey, seed: kp.seed, publicKey: kp.publicKey)
        XCTAssertEqual(first.did, second.did)
        XCTAssertEqual(first.publicKey, second.publicKey)
        // Loaded from the Ed25519 key alone, it holds no ML-DSA key: it signs
        // with the Ed25519 key once told to.
        XCTAssertNil(second.mldsaPublicKey)
        XCTAssertThrowsError(try second.sign(action: "read", target: "reports-api", resource: "reports/q3")) {
            XCTAssertTrue("\($0)".contains("postQuantum: false"), "\($0)")
        }
        let signed = try second.sign(
            action: "read", target: "reports-api", resource: "reports/q3", options: SignOptions(postQuantum: false))
        XCTAssertFalse(try AgentIdentity.verifyWith(signed, publicKey: first.publicKey), "Ed25519 alone is refused by default")
        XCTAssertTrue(try Vouch.verifyWithKeys(signed, publicKey: first.publicKey, requirePostQuantum: false).valid)
        XCTAssertTrue(try first.verify(signed, status: .lists([:]), requirePostQuantum: false).valid)
        XCTAssertFalse(try second.verify(
            second.sign(action: "read", target: "reports-api", resource: "reports/q4", options: SignOptions(postQuantum: false))))
        let fresh = try AgentIdentity.create()
        XCTAssertTrue(fresh.did.hasPrefix("did:key:"))
        let web = try AgentIdentity.create(domain: "agent.example")
        XCTAssertEqual(web.did, "did:web:agent.example")
    }

    // Two identities verify each other through trust and the core's decision,
    // and the usual refusals hold.
    func testTwoIdentitiesVerifyEachOther() throws {
        let oneName = try AgentIdentity.create(domain: "one.example")
        let otherName = try AgentIdentity.create(domain: "other.example")
        let fromOne = try oneName.sign(action: "read", target: "t", resource: "https://x/new")
        let fromOther = try otherName.sign(action: "read", target: "t", resource: "https://x/old")
        // Not trusted yet: refused.
        XCTAssertFalse(try otherName.verify(fromOne))
        XCTAssertFalse(try oneName.verify(fromOther))
        otherName.trust(did: oneName.did, publicKey: oneName.publicKey, mldsaPublicKey: oneName.mldsaPublicKey)
        oneName.trust(did: otherName.did, publicKey: otherName.publicKey, mldsaPublicKey: otherName.mldsaPublicKey)
        XCTAssertTrue(try otherName.verify(fromOne))
        XCTAssertTrue(try oneName.verify(fromOther))
        // Accepted once.
        XCTAssertFalse(try otherName.verify(fromOne))
        XCTAssertFalse(try oneName.verify(fromOther))
        // Tampered, and signed under the other's key: refused.
        let again = try oneName.sign(action: "read", target: "t", resource: "https://x/a")
        XCTAssertFalse(try otherName.verify(again.replacingOccurrences(of: "https://x/a", with: "https://x/b")))
        XCTAssertFalse(try AgentIdentity.verifyWith(again, publicKey: otherName.publicKey, mldsaPublicKey: otherName.mldsaPublicKey))
        let impostor = try AgentIdentity.create(domain: "one.example")
        XCTAssertFalse(try otherName.verify(try impostor.sign(action: "read", target: "t", resource: "https://x/c")))
    }

    // Identities enroll devices and check their chains through VouchFleet.
    func testAgentIdentityWorksWithVouchFleet() throws {
        let root: AgentIdentity = try AgentIdentity.create(domain: "root.example")
        let device: AgentIdentity = try AgentIdentity.create()
        let grant = try VouchFleet.enrollDevice(
            root: root, deviceDid: device.did, action: "charge", target: "api.bank",
            resource: "https://api.bank/invoices")
        // Every grant is made before the action, so the action's dates sit
        // inside each grant's dates even when the clock ticks over a second.
        let otherRoot = try AgentIdentity.create(domain: "other-root.example")
        let otherGrant = try VouchFleet.enrollDevice(
            root: otherRoot, deviceDid: device.did, action: "charge", target: "api.bank",
            resource: "https://api.bank/invoices")
        // Both proofs on every credential; the verifier pins each ML-DSA key.
        let action = try device.sign(action: "charge", target: "api.bank", resource: "https://api.bank/invoices/42")
        var pins: [String: Data] = [:]
        for one in [root, otherRoot, device] { pins[one.did] = one.mldsaPublicKey }
        let result = VouchFleet.verifyDelegatedChain(
            [grant, action], trustedRoot: [root.did: root.publicKey], mldsaKeys: pins)
        XCTAssertTrue(result.ok, result.reason ?? "")
        XCTAssertEqual(result.rootDid, root.did)
        // A grant from a second root also starts a chain for the device.
        let mixed = VouchFleet.verifyDelegatedChain(
            [otherGrant, action], trustedRoot: [otherRoot.did: otherRoot.publicKey], mldsaKeys: pins)
        XCTAssertTrue(mixed.ok, mixed.reason ?? "")
        // The chain is refused when the root is not trusted, or without the ML-DSA keys.
        XCTAssertFalse(VouchFleet.verifyDelegatedChain([grant, action], trustedRoot: [:], mldsaKeys: pins).ok)
        XCTAssertFalse(VouchFleet.verifyDelegatedChain([grant, action], trustedRoot: [root.did: root.publicKey]).ok)
    }
}
