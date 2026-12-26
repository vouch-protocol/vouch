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

    func testACredentialThatEndsWhileItIsCheckedIsRefusedAndNotKept() throws {
        let agent = try VouchAgent.create()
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

    // AgentIdentity is the clearer name for VouchAgent: the same type (a type
    // alias), so code written with VouchAgent keeps working unchanged.
    func testAgentIdentityIsTheSameType() throws {
        XCTAssertTrue(AgentIdentity.self == VouchAgent.self)
        let kp = try Vouch.generateEd25519()
        let made: AgentIdentity = AgentIdentity.load(did: kp.didKey, seed: kp.seed, publicKey: kp.publicKey)
        let old = VouchAgent.load(did: kp.didKey, seed: kp.seed, publicKey: kp.publicKey)
        XCTAssertEqual(made.did, old.did)
        XCTAssertEqual(made.publicKey, old.publicKey)
        let signedOld = try old.sign(action: "read", target: "reports-api", resource: "reports/q3")
        XCTAssertTrue(try AgentIdentity.verifyWith(signedOld, publicKey: made.publicKey))
        let signedNew = try made.sign(action: "read", target: "reports-api", resource: "reports/q3")
        XCTAssertTrue(try VouchAgent.verifyWith(signedNew, publicKey: old.publicKey))
        let fresh: VouchAgent = try AgentIdentity.create()
        XCTAssertTrue(fresh.did.hasPrefix("did:key:"))
        let web: AgentIdentity = try AgentIdentity.create(domain: "agent.example")
        XCTAssertEqual(web.did, "did:web:agent.example")
    }

    // Each name verifies what the other signed, through trust and the core's
    // decision, and the usual refusals still hold.
    func testAgentIdentityAndVouchAgentVerifyEachOther() throws {
        let newName = try AgentIdentity.create(domain: "new.example")
        let oldName = try VouchAgent.create(domain: "old.example")
        let fromNew = try newName.sign(action: "read", target: "t", resource: "https://x/new")
        let fromOld = try oldName.sign(action: "read", target: "t", resource: "https://x/old")
        // Not trusted yet: refused.
        XCTAssertFalse(try oldName.verify(fromNew))
        XCTAssertFalse(try newName.verify(fromOld))
        oldName.trust(did: newName.did, publicKey: newName.publicKey)
        newName.trust(did: oldName.did, publicKey: oldName.publicKey)
        XCTAssertTrue(try oldName.verify(fromNew))
        XCTAssertTrue(try newName.verify(fromOld))
        // Accepted once.
        XCTAssertFalse(try oldName.verify(fromNew))
        XCTAssertFalse(try newName.verify(fromOld))
        // Tampered, and signed under the other name's key: refused.
        let again = try newName.sign(action: "read", target: "t", resource: "https://x/a")
        XCTAssertFalse(try oldName.verify(again.replacingOccurrences(of: "https://x/a", with: "https://x/b")))
        XCTAssertFalse(try VouchAgent.verifyWith(again, publicKey: oldName.publicKey))
        let impostor = try AgentIdentity.create(domain: "new.example")
        XCTAssertFalse(try oldName.verify(try impostor.sign(action: "read", target: "t", resource: "https://x/c")))
    }

    // An AgentIdentity is taken wherever a VouchAgent is, such as VouchFleet.
    func testAgentIdentityWorksWithVouchFleet() throws {
        let root: AgentIdentity = try AgentIdentity.create(domain: "root.example")
        let device: AgentIdentity = try AgentIdentity.create()
        let grant = try VouchFleet.enrollDevice(
            root: root, deviceDid: device.did, action: "charge", target: "api.bank",
            resource: "https://api.bank/invoices")
        // Every grant is made before the action, so the action's dates sit
        // inside each grant's dates even when the clock ticks over a second.
        let oldRoot = try VouchAgent.create(domain: "old-root.example")
        let oldGrant = try VouchFleet.enrollDevice(
            root: oldRoot, deviceDid: device.did, action: "charge", target: "api.bank",
            resource: "https://api.bank/invoices")
        let action = try device.sign(action: "charge", target: "api.bank", resource: "https://api.bank/invoices/42")
        let result = VouchFleet.verifyDelegatedChain([grant, action], trustedRoots: [root.did: root.publicKey])
        XCTAssertTrue(result.ok, result.reason ?? "")
        XCTAssertEqual(result.rootDid, root.did)
        // A grant from an old-name root also starts a chain for a new-name device.
        let mixed = VouchFleet.verifyDelegatedChain(
            [oldGrant, action], trustedRoots: [oldRoot.did: oldRoot.publicKey])
        XCTAssertTrue(mixed.ok, mixed.reason ?? "")
        // The chain is refused when the root is not trusted.
        XCTAssertFalse(VouchFleet.verifyDelegatedChain([grant, action], trustedRoots: [:]).ok)
    }
}
