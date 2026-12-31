import XCTest

@testable import VouchCore

/// AgentIdentity: the saved identity, a key held elsewhere, spending, delegating
/// and checking from a trusted root.
final class AgentIdentityParityTests: XCTestCase {
    // No test reaches this computer's real OS vault (the Keychain) unless it
    // asks for the stand-in one: a save that forgets gets "no vault" instead.
    override class func setUp() {
        super.setUp()
        if getenv("VOUCH_TEST_REAL_VAULT").map({ String(cString: $0) }) != "1" {
            setenv("VOUCH_VAULT", "none", 1)
        }
    }

    // With no passphrase the lock goes to the OS vault, here the stand-in
    // secret-tool of test-vectors/fake-vault, and the identity opens again
    // with nothing to type. With no vault and no passphrase nothing is saved.
    func testWithNoPassphraseTheLockGoesToTheVault() throws {
        let folder = FileManager.default.temporaryDirectory
            .appendingPathComponent("vouch-swift-vault-\(UUID().uuidString)")
        let tools = folder.appendingPathComponent("tools")
        try FileManager.default.createDirectory(at: tools, withIntermediateDirectories: true)
        var root = URL(fileURLWithPath: #filePath)
        for _ in 0..<5 { root.deleteLastPathComponent() }
        for tool in ["secret-tool", "systemd-creds"] {
            let to = tools.appendingPathComponent(tool)
            try FileManager.default.copyItem(
                at: root.appendingPathComponent("test-vectors/fake-vault/\(tool)"), to: to)
            try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: to.path)
        }
        let names = [
            "VOUCH_DIR", "VOUCH_KEY", "VOUCH_DID", "VOUCH_GRANT", "VOUCH_KEY_PASSPHRASE", "VOUCH_VAULT",
            "PATH", "DBUS_SESSION_BUS_ADDRESS",
        ]
        let before = names.map { name in getenv(name).map { String(cString: $0) } }
        defer {
            for (name, value) in zip(names, before) {
                if let value = value { setenv(name, value, 1) } else { unsetenv(name) }
            }
            try? FileManager.default.removeItem(at: folder)
        }
        names.prefix(5).forEach { unsetenv($0) }
        setenv("VOUCH_DIR", folder.appendingPathComponent("vouch").path, 1)
        setenv("PATH", tools.path + ":" + (before[6] ?? "/usr/bin:/bin"), 1)
        setenv("VOUCH_VAULT", "secret-service", 1)
        setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent-test-bus", 1)
        let me = try AgentIdentity.create()
        XCTAssertTrue(try me.save().contains("locked by the Secret Service"))
        XCTAssertEqual(try AgentIdentity.load().did, me.did)
        setenv("VOUCH_VAULT", "none", 1)
        XCTAssertThrowsError(
            try AgentIdentity.create().save(keyDir: folder.appendingPathComponent("other").path)
        ) { error in
            XCTAssertTrue("\(error)".contains("--no-passphrase"), "\(error)")
        }
    }

    // The identity signs post-quantum, and the proofs verify against its own keys.
    private func signsPostQuantum(_ agent: AgentIdentity) throws {
        let credential = try agent.sign(
            action: "read", target: "files", resource: "a", options: SignOptions(postQuantum: true))
        let outcome = try agent.verify(credential, options: AgentVerifyOptions(requirePostQuantum: true))
        XCTAssertTrue(outcome.valid, outcome.reason ?? "")
    }

    // A file the Python reference saved opens here and signs post-quantum.
    private func aPythonFileOpens(_ folder: URL) throws {
        var root = URL(fileURLWithPath: #filePath)
        for _ in 0..<5 { root.deleteLastPathComponent() }
        let data = try Data(contentsOf: root.appendingPathComponent("test-vectors/saved-identity/vector.json"))
        let vector = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        let scenarios = try XCTUnwrap(vector["scenarios"] as? [[String: Any]])
        let scenario = try XCTUnwrap(scenarios.first {
            $0["name"] as? String == "one saved identity, with its post-quantum key"
        })
        let file = try XCTUnwrap((scenario["files"] as? [[String: Any]])?.first)
        let path = folder.appendingPathComponent(
            String(try XCTUnwrap(file["path"] as? String).dropFirst(".vouch/".count)))
        try FileManager.default.createDirectory(
            at: path.deletingLastPathComponent(), withIntermediateDirectories: true)
        try XCTUnwrap(file["text"] as? String).write(to: path, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: path.path)
        setenv("VOUCH_DIR", folder.path, 1)
        let theirs = try AgentIdentity.load()
        XCTAssertEqual(theirs.did, (scenario["expect"] as? [String: Any])?["did"] as? String)
        try signsPostQuantum(theirs)
    }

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
        try signsPostQuantum(me)
        try signsPostQuantum(again)
        XCTAssertThrowsError(try AgentIdentity.load(did: "did:web:other.example"))
        try AgentIdentity.create().save(passphrase: "pass")
        XCTAssertThrowsError(try AgentIdentity.load(did: nil))
        XCTAssertEqual(try AgentIdentity.load(did: me.did).did, me.did)
        unsetenv("VOUCH_KEY_PASSPHRASE")
        try aPythonFileOpens(folder.appendingPathComponent("python"))
    }

    func testAKeyHeldElsewhereSignsAndAWrongOneIsRefused() throws {
        let pair = try Vouch.generateEd25519()
        let multikey = String(pair.didKey.dropFirst("did:key:".count))
        let sign: (Data) throws -> Data = { try ed25519Sign(seed: pair.seed, message: $0) }

        let held = try AgentIdentity.fromBackend(did: pair.didKey, publicKey: multikey, sign: sign)
        // A key held elsewhere signs with the Ed25519 key alone, once told to.
        let classical = SignOptions(postQuantum: false)
        XCTAssertTrue(try held.verify(
            held.sign(action: "read", target: "files", resource: "a", options: classical),
            status: .lists([:]), requirePostQuantum: false).valid)
        XCTAssertThrowsError(try held.save())
        XCTAssertThrowsError(try held.sign(action: "read", target: "files", resource: "a"))
        XCTAssertThrowsError(
            try held.sign(action: "read", target: "files", resource: "a", options: SignOptions(postQuantum: true)))
        XCTAssertThrowsError(try held.delegate(
            to: AgentIdentity.create().did, action: "read", target: "files", resource: "reports"))
        XCTAssertFalse(try held.delegate(
            to: AgentIdentity.create().did, action: "read", target: "files", resource: "reports",
            options: DelegateOptions(postQuantum: false)).isEmpty)

        let other = String(try AgentIdentity.create().did.dropFirst("did:key:".count))
        let wrong: [(String, String, (Data) throws -> Data)] = [
            ("did:web:a.example", other, sign),
            (pair.didKey, multikey, { _ in Data(count: 64) }),
            (pair.didKey, multikey, { _ in throw VouchError.Core(message: "down") }),
        ]
        for (did, key, signer) in wrong {
            XCTAssertThrowsError(
                try AgentIdentity.fromBackend(did: did, publicKey: key, sign: signer)
                    .sign(action: "read", target: "files", resource: "a", options: classical))
        }
        XCTAssertThrowsError(try AgentIdentity.fromBackend(did: pair.didKey, publicKey: "nonsense", sign: sign))
    }

    func testAChainIsCheckedFromTheRootYouName() throws {
        let boss = try AgentIdentity.create()
        let helper = try AgentIdentity.create()
        let checker = try AgentIdentity.create()
        // A DID names only the Ed25519 key: the checker pins each ML-DSA key.
        checker.trust(did: boss.did, publicKey: boss.publicKey, mldsaPublicKey: boss.mldsaPublicKey)
        checker.trust(did: helper.did, publicKey: helper.publicKey, mldsaPublicKey: helper.mldsaPublicKey)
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
        // A chain signed with the Ed25519 keys alone is refused, by default and
        // under the opt-out too, as the checker knows both ML-DSA keys.
        let classicalGrant = try boss.delegate(
            to: helper.did, action: "pay", target: "bank", resource: "accounts/7",
            options: DelegateOptions(maxSpend: 50, postQuantum: false))
        func classicalPay() throws -> String {
            try helper.sign(
                action: "pay", target: "bank", resource: "accounts/7",
                options: SignOptions(amount: 20, parentCredential: classicalGrant, postQuantum: false))
        }
        XCTAssertFalse(try checker.verify(classicalPay(), options: from).valid)
        XCTAssertFalse(try checker.verify(
            classicalPay(), options: AgentVerifyOptions(trustedRoot: [boss.did], requirePostQuantum: false)).valid)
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
