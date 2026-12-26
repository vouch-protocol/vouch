import XCTest

@testable import VouchCore

/// AgentIdentity: the saved identity, a key held elsewhere, spending, delegating
/// and checking from a trusted root.
final class AgentIdentityParityTests: XCTestCase {
    func testTheSavedIdentityOpensAgain() throws {
        let folder = FileManager.default.temporaryDirectory
            .appendingPathComponent("vouch-swift-\(UUID().uuidString)")
        try FileManager.default.createDirectory(
            at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let names = ["VOUCH_DIR", "VOUCH_KEY", "VOUCH_DID", "VOUCH_GRANT", "VOUCH_KEY_PASSPHRASE"]
        let before = names.map { name in getenv(name).map { String(cString: $0) } }
        names.forEach { unsetenv($0) }
        defer {
            for (name, value) in zip(names, before) {
                if let value = value { setenv(name, value, 1) } else { unsetenv(name) }
            }
            try? FileManager.default.removeItem(at: folder)
        }
        setenv("VOUCH_DIR", folder.path, 1)
        XCTAssertThrowsError(try AgentIdentity.load(did: nil))
        let me = try AgentIdentity.create()
        try me.save(passphrase: "pass")
        XCTAssertThrowsError(try AgentIdentity.load(did: nil))
        setenv("VOUCH_KEY_PASSPHRASE", "wrong", 1)
        XCTAssertThrowsError(try AgentIdentity.load(did: nil))
        setenv("VOUCH_KEY_PASSPHRASE", "pass", 1)
        let again = try AgentIdentity.load()
        XCTAssertEqual(again.did, me.did)
        XCTAssertEqual(again.publicKey, me.publicKey)
        let signed = try again.sign(action: "read", target: "files", resource: "a")
        XCTAssertTrue(try me.verify(signed, options: AgentVerifyOptions()).valid)
        XCTAssertThrowsError(try AgentIdentity.load(did: "did:web:other.example"))
        try AgentIdentity.create().save(passphrase: "pass")
        XCTAssertThrowsError(try AgentIdentity.load(did: nil))
        XCTAssertEqual(try AgentIdentity.load(did: me.did).did, me.did)
    }

    func testAKeyHeldElsewhereSignsAndAWrongOneIsRefused() throws {
        let pair = try Vouch.generateEd25519()
        let multikey = String(pair.didKey.dropFirst("did:key:".count))
        let sign: (Data) throws -> Data = { try ed25519Sign(seed: pair.seed, message: $0) }

        let held = try AgentIdentity.fromBackend(did: pair.didKey, publicKey: multikey, sign: sign)
        XCTAssertTrue(try held.verify(held.sign(action: "read", target: "files", resource: "a")))
        XCTAssertThrowsError(try held.save())
        XCTAssertThrowsError(
            try held.sign(action: "read", target: "files", resource: "a", options: SignOptions(postQuantum: true)))
        XCTAssertFalse(try held.delegate(
            to: AgentIdentity.create().did, action: "read", target: "files", resource: "reports").isEmpty)

        let other = String(try AgentIdentity.create().did.dropFirst("did:key:".count))
        let wrong: [(String, String, (Data) throws -> Data)] = [
            ("did:web:a.example", other, sign),
            (pair.didKey, multikey, { _ in Data(count: 64) }),
            (pair.didKey, multikey, { _ in throw CoreError.Core(message: "down") }),
        ]
        for (did, key, signer) in wrong {
            XCTAssertThrowsError(
                try AgentIdentity.fromBackend(did: did, publicKey: key, sign: signer)
                    .sign(action: "read", target: "files", resource: "a"))
        }
        XCTAssertThrowsError(try AgentIdentity.fromBackend(did: pair.didKey, publicKey: "nonsense", sign: sign))
    }

    func testAChainIsCheckedFromTheRootYouName() throws {
        let boss = try AgentIdentity.create()
        let helper = try AgentIdentity.create()
        let checker = try AgentIdentity.create()
        let grant = try boss.delegate(
            to: helper.did, action: "pay", target: "bank", resource: "accounts/7",
            options: DelegateOptions(maxSpend: 50))
        func pay(_ amount: Double, _ resource: String = "accounts/7", parent: String? = nil) throws -> String {
            try helper.sign(
                action: "pay", target: "bank", resource: resource,
                options: SignOptions(amount: amount, parentCredential: parent ?? grant))
        }
        XCTAssertThrowsError(try pay(80))
        XCTAssertThrowsError(try pay(20, "accounts/8"))
        XCTAssertThrowsError(try pay(1, parent: "not json"))
        let credential = try pay(20)

        XCTAssertFalse(try checker.verify(
            credential, options: AgentVerifyOptions(trustedRoot: [checker.did])).valid)
        let from = AgentVerifyOptions(trustedRoot: [boss.did])
        XCTAssertFalse(try checker.verify(
            credential.replacingOccurrences(of: "accounts\\/7", with: "accounts\\/8")
                .replacingOccurrences(of: "accounts/7", with: "accounts/8"), options: from).valid)
        XCTAssertTrue(try checker.verify(credential, options: from).valid)
        XCTAssertEqual(try checker.verify(credential, options: from).reason, "this credential was already used")
        XCTAssertFalse(try checker.verify(
            pay(20), options: AgentVerifyOptions(trustedRoot: [boss.did], requirePostQuantum: true)).valid)
        XCTAssertFalse(try checker.verify("not json", options: from).valid)
    }

    func testCheckStructureOnly() throws {
        let signed = try AgentIdentity.create().sign(action: "read", target: "files", resource: "a")
        XCTAssertTrue(AgentIdentity.checkStructureOnly(signed, expectedResource: "a").valid)
        XCTAssertFalse(AgentIdentity.checkStructureOnly(signed, expectedResource: "b").valid)
        for bad in ["not json", "[]", "{}", "{\"a\":1,\"a\":2}", signed + "{}"] {
            XCTAssertFalse(AgentIdentity.checkStructureOnly(bad).valid, bad)
        }
    }
}
