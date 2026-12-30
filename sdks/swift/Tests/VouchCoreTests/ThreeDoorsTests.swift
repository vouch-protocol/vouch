import Foundation
import XCTest

@testable import VouchCore

/// Replica identities, live authority co-signs and did:webvh create, against
/// the shared answers of the Python reference, and what each refuses.
final class ThreeDoorsTests: XCTestCase {
    private func vector(_ name: String) throws -> [String: Any] {
        let url = try XCTUnwrap(Bundle.module.url(forResource: name, withExtension: "json"))
        return try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
    }

    private func cases(_ file: [String: Any], _ name: String) throws -> [[String: Any]] {
        try XCTUnwrap(file[name] as? [[String: Any]], name)
    }

    /// One value written with its members in name order, to compare two values.
    private func sorted(_ value: Any) -> String {
        let data = try! JSONSerialization.data(withJSONObject: value, options: [.sortedKeys, .fragmentsAllowed])
        return String(decoding: data, as: UTF8.self)
    }

    private func object(_ text: String) throws -> [String: Any] {
        try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
    }

    private func message(_ error: Error) -> String {
        if case VouchError.Core(let message) = error { return message }
        return "\(error)"
    }

    private func seed(_ n: UInt64) -> Data {
        var bytes = [UInt8](repeating: 0, count: 32)
        for i in 0..<8 { bytes[31 - i] = UInt8((n >> (8 * UInt64(i))) & 0xff) }
        return Data(bytes)
    }

    // MARK: Replica identities

    func testEverySharedReplicaCase() throws {
        let file = try vector("replica-identity")
        XCTAssertEqual(file["replicaOf"] as? String, "replicaOf")
        let all = try cases(file, "issue") + cases(file, "act")
        XCTAssertEqual(all.count, 8)
        for test in all {
            let name = test["name"] as? String ?? "?"
            let request = try XCTUnwrap(test["request"] as? [String: Any])
            let expect = try XCTUnwrap(test["expect"] as? [String: Any])
            let ask = { try VouchCore.identityRules(requestJson: AgentIdentity.jsonText(request)) }
            if let words = expect["error"] as? String {
                XCTAssertThrowsError(try ask(), name) { XCTAssertTrue(self.message($0).hasSuffix(words), name) }
                continue
            }
            var made = try XCTUnwrap(try object(ask())["credential"] as? [String: Any], name)
            let keys = try XCTUnwrap(request["keys"] as? [String: Any])
            let key = try XCTUnwrap(Data(base64Encoded: keys["ed25519PublicKey"] as! String))
            XCTAssertTrue(try Vouch.verifyProof(try AgentIdentity.jsonText(made), publicKey: key), name)
            made["id"] = NSNull()
            var proof = try XCTUnwrap(made["proof"] as? [String: Any])
            proof["proofValue"] = NSNull()
            made["proof"] = proof
            XCTAssertEqual(sorted(made), sorted(try XCTUnwrap(expect["credential"])), name)
        }
    }

    func testAReplicaActsInsideItsGrantAndNoFurther() throws {
        let parent = try AgentIdentity.create()
        let (copy, grant) = try parent.issueReplica(action: "read", target: "crm", resource: "customers")
        XCTAssertNotEqual(copy.did, parent.did)
        let intent = try XCTUnwrap(
            (try object(grant)["credentialSubject"] as? [String: Any])?["intent"] as? [String: Any])
        XCTAssertEqual(intent["replicaOf"] as? String, parent.did)
        XCTAssertEqual(intent["delegatee"] as? String, copy.did)

        let under = SignOptions(parentCredential: grant)
        let action = try copy.sign(action: "read", target: "crm", resource: "customers/7", options: under)
        let verifier = try AgentIdentity.create()
        verifier.trust(did: parent.did, publicKey: parent.publicKey, mldsaPublicKey: parent.mldsaPublicKey)
        verifier.trust(did: copy.did, publicKey: copy.publicKey, mldsaPublicKey: copy.mldsaPublicKey)
        XCTAssertTrue(try verifier.verify(action, status: .byCaller).valid)

        // Wider than the grant, handed on, or signed by someone else: refused.
        XCTAssertThrowsError(try copy.sign(action: "read", target: "crm", resource: "salaries/7", options: under))
        XCTAssertThrowsError(try copy.sign(action: "delete", target: "crm", resource: "customers/7", options: under))
        let other = try AgentIdentity.create()
        XCTAssertThrowsError(try copy.delegate(
            to: other.did, action: "read", target: "crm", resource: "customers",
            options: DelegateOptions(parentCredential: grant))) {
            XCTAssertTrue(self.message($0).contains("replica_chain_too_long"))
        }
        XCTAssertThrowsError(try other.sign(action: "read", target: "crm", resource: "customers/7", options: under))

        // A grant changed after it was signed is refused.
        let tampered = grant.replacingOccurrences(of: "\"customers\"", with: "\"salaries\"")
        XCTAssertNotEqual(tampered, grant)
        XCTAssertThrowsError(try copy.sign(
            action: "read", target: "crm", resource: "salaries/7", options: SignOptions(parentCredential: tampered)))
    }

    func testAReplicaWithTheParentsDidOrABadStatusIsRefused() throws {
        let parent = try AgentIdentity.create()
        let same = AgentIdentity.load(did: parent.did, seed: try parent.seedData, publicKey: parent.publicKey)
        XCTAssertThrowsError(try parent.issueReplica(
            action: "read", target: "crm", resource: "customers", options: ReplicaOptions(replica: same))) {
            XCTAssertEqual(self.message($0), "a replica needs a DID of its own")
        }
        XCTAssertThrowsError(try parent.issueReplica(
            action: "read", target: "crm", resource: "customers", options: ReplicaOptions(credentialStatus: "7")))
        let status = #"{"id":"https://s.example.com/l#1","type":"BitstringStatusListEntry","statusPurpose":"revocation","statusListIndex":"1","statusListCredential":"https://s.example.com/l"}"#
        let (_, grant) = try parent.issueReplica(
            action: "read", target: "crm", resource: "customers",
            options: ReplicaOptions(validSeconds: 600, credentialStatus: status))
        let made = try object(grant)
        XCTAssertEqual((made["credentialStatus"] as? [String: Any])?["statusListIndex"] as? String, "1")
    }

    func testAReplicaGrantFromAKeyHeldElsewhere() throws {
        let held = try AgentIdentity.create()
        let seedData = try held.seedData
        let remote = try AgentIdentity.fromBackend(
            did: held.did, publicKey: Multikey.encodeEd25519Public(held.publicKey),
            sign: { try Vouch.sign(seed: seedData, message: $0) })
        // A key held elsewhere signs the grant with the Ed25519 key alone, once told to.
        XCTAssertThrowsError(try remote.issueReplica(action: "read", target: "crm", resource: "customers")) {
            XCTAssertTrue("\($0)".contains("postQuantum: false"), "\($0)")
        }
        let (copy, grant) = try remote.issueReplica(
            action: "read", target: "crm", resource: "customers", options: ReplicaOptions(postQuantum: false))
        XCTAssertNoThrow(try copy.sign(
            action: "read", target: "crm", resource: "customers/1", options: SignOptions(parentCredential: grant)))
    }

    // MARK: Live authority co-signs

    func testEverySharedLiveCosignCase() throws {
        let file = try vector("live-cosign")
        for list in ["prepare", "verify"] {
            for test in try cases(file, list) {
                let name = test["name"] as? String ?? "?"
                let request = try XCTUnwrap(test["request"] as? [String: Any])
                let expect = try XCTUnwrap(test["expect"] as? [String: Any])
                let ask = { try Vouch.authorityStateRules(AgentIdentity.jsonText(request)) }
                if let words = expect["error"] as? String {
                    XCTAssertThrowsError(try ask(), name) { XCTAssertTrue(self.message($0).hasSuffix(words), name) }
                } else {
                    XCTAssertEqual(sorted(try object(ask())), sorted(expect), name)
                }
            }
        }
        // The typed door gives the same answers.
        for test in try cases(file, "verify") {
            let name = test["name"] as? String ?? "?"
            let request = try XCTUnwrap(test["request"] as? [String: Any])
            let expect = try XCTUnwrap(test["expect"] as? [String: Any])
            guard let max = request["maxAgeSeconds"] as? Int, Double(max) == request["maxAgeSeconds"] as? Double,
                  let key = Data(base64Encoded: request["groupPublicKey"] as! String)
            else { continue }
            let now = try XCTUnwrap(ISO8601DateFormatter.withFraction.date(from: request["now"] as! String), name)
            let cosign = sorted(try XCTUnwrap(request["cosign"]))
            let got = LiveCosign.verify(
                cosign, groupPublicKey: key, expectedNonce: request["expectedNonce"] as! String,
                maxAgeSeconds: Int64(max), now: now)
            XCTAssertEqual(got.ok, expect["ok"] as? Bool, name)
            XCTAssertEqual(got.reason, expect["reason"] as? String, name)
            XCTAssertEqual(got.authorityEpoch, (expect["authorityEpoch"] as? NSNumber)?.int64Value, name)
        }
    }

    func testEverySharedLiveCosignBuild() throws {
        for test in try cases(try vector("live-cosign"), "build") {
            let name = test["name"] as? String ?? "?"
            let seed = try XCTUnwrap(Data(base64Encoded: test["seed"] as! String))
            let created = try XCTUnwrap(ISO8601DateFormatter().date(from: test["created"] as! String))
            let made = try LiveCosign.build(
                authority: test["authority"] as! String,
                epoch: (test["authorityEpoch"] as! NSNumber).int64Value,
                status: test["status"] as! String, nonce: test["nonce"] as? String, created: created,
                sign: { try Vouch.sign(seed: seed, message: $0) })
            XCTAssertEqual(sorted(try object(made)), sorted(try XCTUnwrap(test["expect"])), name)
        }
    }

    func testACosignIsGoodOnlyForItsNonceItsWindowAndItsGroup() throws {
        let groupIdentity = try AgentIdentity.create()
        let group = try groupIdentity.seedData
        let groupKey = groupIdentity.publicKey
        let created = Date(timeIntervalSince1970: 1_785_000_000)
        let made = try LiveCosign.build(
            authority: "did:web:a.example", epoch: 4, nonce: "action-1", created: created,
            sign: { try Vouch.sign(seed: group, message: $0) })
        let at = { (s: Double) in created.addingTimeInterval(s) }
        XCTAssertTrue(LiveCosign.verify(made, groupPublicKey: groupKey, expectedNonce: "action-1", now: at(1)).ok)
        XCTAssertEqual(
            LiveCosign.verify(made, groupPublicKey: groupKey, expectedNonce: "action-2", now: at(1)).reason,
            "cosign_nonce_mismatch")
        XCTAssertEqual(
            LiveCosign.verify(made, groupPublicKey: groupKey, expectedNonce: "action-1", now: at(31)).reason,
            "cosign_stale:age=31s>30s")
        let outsider = try AgentIdentity.create().publicKey
        XCTAssertEqual(
            LiveCosign.verify(made, groupPublicKey: outsider, expectedNonce: "action-1", now: at(1)).reason,
            "cosign_signature_invalid")
        let changed = made.replacingOccurrences(of: "\"authorityEpoch\":4", with: "\"authorityEpoch\":5")
        XCTAssertNotEqual(changed, made)
        XCTAssertFalse(LiveCosign.verify(changed, groupPublicKey: groupKey, expectedNonce: "action-1", now: at(1)).ok)
        XCTAssertEqual(
            LiveCosign.verify("not json", groupPublicKey: groupKey, expectedNonce: "action-1").reason,
            "cosign_malformed")
        // The core reads the caller's own text: an epoch written 4.0 and a
        // member named twice (even with the same value) are a no, and text
        // after the co-sign cannot join the request.
        let float = made.replacingOccurrences(of: "\"authorityEpoch\":4", with: "\"authorityEpoch\":4.0")
        XCTAssertNotEqual(float, made)
        XCTAssertEqual(
            LiveCosign.verify(float, groupPublicKey: groupKey, expectedNonce: "action-1", now: at(1)).reason,
            "cosign_bad_epoch")
        let twice = "{\"status\":\"active\"," + made.dropFirst()
        XCTAssertEqual(
            LiveCosign.verify(twice, groupPublicKey: groupKey, expectedNonce: "action-1", now: at(1)).reason,
            "cosign_malformed")
        XCTAssertEqual(
            LiveCosign.verify(made + ",\"expectedNonce\":\"action-1\"", groupPublicKey: groupKey,
                              expectedNonce: "action-1", now: at(1)).reason,
            "cosign_malformed")
    }

    func testASigningFunctionThatFailsOrGivesNoSignatureIsRefused() throws {
        struct NoQuorum: Error {}
        XCTAssertThrowsError(try LiveCosign.build(authority: "did:web:a.example", epoch: 1, sign: { _ in throw NoQuorum() }))
        XCTAssertThrowsError(try LiveCosign.build(authority: "did:web:a.example", epoch: 1, sign: { _ in Data(count: 10) }))
        XCTAssertThrowsError(try LiveCosign.build(
            authority: "did:web:a.example", epoch: 1, status: "paused", sign: { _ in Data(count: 64) }))
        XCTAssertThrowsError(try LiveCosign.build(authority: "did:web:a.example", epoch: -1, sign: { _ in Data(count: 64) }))
        // A fresh nonce each time when none is given.
        let a = try object(LiveCosign.build(authority: "d", epoch: 1, sign: { _ in Data(count: 64) }))
        let b = try object(LiveCosign.build(authority: "d", epoch: 1, sign: { _ in Data(count: 64) }))
        XCTAssertEqual((a["nonce"] as? String)?.count, 32)
        XCTAssertNotEqual(a["nonce"] as? String, b["nonce"] as? String)
    }

    // MARK: did:webvh create

    func testEverySharedCreateCase() throws {
        let file = try vector("did-webvh")
        let all = try cases(file, "create")
        XCTAssertFalse(all.isEmpty)
        for test in all {
            let name = test["name"] as? String ?? "?"
            let expect = try XCTUnwrap(test["expected"] as? [String: Any])
            let now = try XCTUnwrap(ISO8601DateFormatter().date(from: test["now"] as! String))
            let made = try DidWebvh.createLog(
                seed: seed((test["seed"] as! NSNumber).uint64Value), domain: test["domain"] as! String,
                path: test["path"] as? [String] ?? [], now: now)
            XCTAssertEqual(made.did, expect["did"] as? String, name)
            XCTAssertEqual(made.url, expect["url"] as? String, name)
            XCTAssertEqual(made.log, expect["log"] as? String, name)
        }
    }

    private func verify(_ did: String, _ log: String, _ now: String) throws -> [String: Any] {
        try object(Vouch.verifyDidWebvhLog(AgentIdentity.jsonText(["did": did, "log": log, "now": now])))
    }

    func testAChangedLogIsRefused() throws {
        let now = try XCTUnwrap(ISO8601DateFormatter().date(from: "2026-01-01T00:00:00Z"))
        let made = try DidWebvh.createLog(seed: seed(7), domain: "example.com", now: now)
        XCTAssertNil(try verify(made.did, made.log, "2026-01-01T00:00:00Z")["error"])

        var entry = try object(made.log)
        let versionId = try XCTUnwrap(entry["versionId"] as? String)
        entry["versionId"] = String(versionId.dropLast()) + (versionId.hasSuffix("a") ? "b" : "a")
        let badHash = try AgentIdentity.jsonText(entry) + "\n"
        XCTAssertNotNil(try verify(made.did, badHash, "2026-01-01T00:00:00Z")["error"])

        var second = try object(made.log)
        second["versionId"] = "2-QmUni12HE8NGkk9eSmijWiRnJKQqRh7A3mCQQanpKCa6hq"
        second["versionTime"] = "2026-01-01T00:00:01Z"
        let broken = made.log + (try AgentIdentity.jsonText(second)) + "\n"
        XCTAssertNotNil(try verify(made.did, broken, "2026-01-01T00:00:02Z")["error"])

        let otherKey = try DidWebvh.createLog(seed: seed(8), domain: "example.com", now: now)
        XCTAssertNotNil(try verify(made.did, otherKey.log, "2026-01-01T00:00:00Z")["error"])
    }

    func testBadDomainsAndKeysAreRefused() throws {
        for domain in ["localhost", "127.0.0.1", "example", "exa/mple.com", "a.com:1:2"] {
            XCTAssertThrowsError(try DidWebvh.createLog(seed: seed(1), domain: domain), domain) {
                XCTAssertEqual(($0 as? DidWebvh.Refused)?.code.isEmpty, false, domain)
            }
        }
        XCTAssertThrowsError(try DidWebvh.createLog(seed: seed(1), domain: "example.com", path: ["..", "x"]))
        XCTAssertThrowsError(try DidWebvh.createLog(seed: Data(count: 31), domain: "example.com"))
        let identity = try AgentIdentity.create()
        let a = try DidWebvh.createLog(identity: identity, domain: "example.com", path: ["dids", "me"])
        XCTAssertTrue(a.url.hasSuffix("/dids/me/did.jsonl"))
        XCTAssertTrue(a.log.contains(try Multikey.encodeEd25519Public(identity.publicKey)))
    }
}

extension ISO8601DateFormatter {
    static let withFraction: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return f
    }()
}
