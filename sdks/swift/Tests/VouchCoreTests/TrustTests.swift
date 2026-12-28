import Foundation
import XCTest

@testable import VouchCore

/// The trust data calls against the shared answers, and what they refuse.
final class TrustTests: XCTestCase {
    private func load(_ name: String) throws -> Json {
        let url = try XCTUnwrap(Bundle.module.url(forResource: name, withExtension: "json"))
        return try JsonReader.read(String(decoding: Data(contentsOf: url), as: UTF8.self))
    }

    private func at(_ value: Json?, _ name: String) throws -> Json { try XCTUnwrap(value?[name], name) }

    private func text(_ value: Json?, _ name: String) throws -> String { try XCTUnwrap(value?[name]?.string, name) }

    private func list(_ value: Json?, _ name: String) throws -> [Json] {
        guard case .array(let items) = try at(value, name) else { throw JsonReader.NotJson() }
        return items
    }

    private func number(_ value: Json?) throws -> Int64 {
        guard case .number(let digits) = try XCTUnwrap(value) else { throw JsonReader.NotJson() }
        return try XCTUnwrap(Int64(digits))
    }

    private func bytes(_ value: Json?, _ name: String) throws -> Data {
        try XCTUnwrap(Data(base64Encoded: text(value, name)))
    }

    /// One value with the members of every object in name order.
    private func sorted(_ value: Json) -> String {
        let object = try! JSONSerialization.jsonObject(with: Data(value.text.utf8), options: .fragmentsAllowed)
        let data = try! JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .fragmentsAllowed])
        return String(decoding: data, as: UTF8.self)
    }

    private func refuses(_ message: String, _ run: () throws -> Void) {
        XCTAssertThrowsError(try run()) { XCTAssertEqual(($0 as? LocalizedError)?.errorDescription, message) }
    }

    func testKeysReadAsTheReferenceWritesThem() throws {
        let vectors = try load("trust-wrappers")
        let multikey = try at(vectors, "multikey")
        let encoders: [(String, (Data) throws -> String)] = [
            ("ed25519", Multikey.encodeEd25519Public), ("mldsa", Multikey.encodeMldsaPublic),
            ("slhdsa128", Multikey.encodeSlhdsa128Public),
        ]
        for (name, encode) in encoders {
            let key = try bytes(at(multikey, name), "publicKey")
            let encoded = try encode(key)
            XCTAssertEqual(encoded, try text(at(multikey, name), "text"))
            XCTAssertEqual(try Multikey.decode(encoded).publicKey, key)
        }
        for refused in try list(multikey, "refused") {
            let message = try text(refused, "error")
            refuses(message) { _ = try Multikey.decode(try self.text(refused, "text")) }
        }
        let didKey = try at(vectors, "did_key")
        let public_ = try bytes(didKey, "publicKey")
        XCTAssertEqual(try DidKey.didKeyFromEd25519Public(public_), try text(didKey, "did"))
        XCTAssertEqual(try DidKey.ed25519PublicFromDidKey(text(didKey, "did")), public_)
        XCTAssertThrowsError(try DidKey.didKeyFromEd25519Public(Data(count: 32)))
        refuses("Ed25519 public key must be 32 bytes") { _ = try DidKey.didKeyFromEd25519Public(Data(count: 31)) }
        refuses("not a did:key identifier") { _ = try DidKey.ed25519PublicFromDidKey("did:web:a.example") }
    }

    func testTimesReadOneWay() throws {
        let time = try load("time")
        for c in try list(time, "parse") {
            let input = try text(c, "input")
            guard case .bool(let valid) = try at(c, "valid") else { return XCTFail(input) }
            XCTAssertEqual(ProtocolTime.isProtocolTime(input), valid, input)
            guard valid else { continue }
            let instant = try ProtocolTime.parseProtocolTime(input)
            XCTAssertEqual(instant.epochSeconds, try number(c["epoch_seconds"]))
            XCTAssertEqual(Int64(instant.nanos), try number(c["nanos"]))
        }
        for c in try list(time, "window") {
            let skew = try c["clockSkewSeconds"].map { try number($0) } ?? 0
            XCTAssertEqual(
                try ProtocolTime.windowState(
                    now: text(c, "now"), validFrom: c["validFrom"]?.string, validUntil: c["validUntil"]?.string,
                    clockSkewSeconds: skew),
                try text(c, "expected"))
        }
        XCTAssertEqual(ProtocolTime.formatProtocolTime(Date(timeIntervalSince1970: 0)), "1970-01-01T00:00:00Z")
        XCTAssertThrowsError(try ProtocolTime.checkClockSkew(121))
        XCTAssertThrowsError(try ProtocolTime.parseProtocolTime("2026-01-01T00:00:00Z\n"))
    }

    func testStatusListsMatchAndRefuse() throws {
        let v = try at(load("trust-wrappers"), "status_list")
        let id = try text(v, "id")
        let statusList = try StatusList(id)
        for i in try list(v, "set") { try statusList.revoke(number(i)) }
        for i in try list(v, "allocated") { XCTAssertEqual(try statusList.allocateIndex(), try number(i)) }
        XCTAssertEqual(sorted(try JsonReader.read(statusList.toStateDict())), sorted(try at(v, "state")))
        let issuer = try text(at(v, "credential"), "issuer")
        let built = try buildStatusListCredential(
            issuerDid: issuer, statusList: statusList,
            validFrom: ProtocolTime.parseProtocolTime(text(v, "validFrom")).date)
        XCTAssertEqual(sorted(try JsonReader.read(built)), sorted(try at(v, "credential")))
        let entry = try buildStatusListEntry(statusListCredential: id, statusListIndex: 7)
        XCTAssertEqual(sorted(try JsonReader.read(entry)), sorted(try at(v, "entry")))

        let again = try StatusList.fromStateDict(at(v, "state").text)
        XCTAssertTrue(try again.isSet(131071))
        XCTAssertFalse(try again.isSet(131070))
        XCTAssertEqual(try again.allocateIndex(), 3)
        try again.reinstate(0)
        XCTAssertFalse(try again.getStatus(0))

        let e = try at(v, "errors")
        refuses(try text(e, "purpose")) { _ = try StatusList(id, statusPurpose: "other") }
        refuses(try text(e, "short")) { _ = try StatusList(id, length: 8) }
        refuses(try text(e, "odd")) { _ = try StatusList(id, length: 131073) }
        refuses(try text(e, "noId")) { _ = try StatusList("") }
        refuses(try text(e, "index")) { try statusList.revoke(131072) }
        refuses(try text(e, "negative")) { try statusList.revoke(-1) }
        refuses(try text(e, "entryIndex")) {
            _ = try buildStatusListEntry(statusListCredential: id, statusListIndex: -1)
        }
        refuses(try text(e, "entryUrl")) {
            _ = try buildStatusListEntry(statusListCredential: "", statusListIndex: 1)
        }
        refuses(try text(e, "validSeconds")) {
            _ = try buildStatusListCredential(issuerDid: issuer, statusList: statusList, validSeconds: 0)
        }
        XCTAssertThrowsError(try StatusList.decode("junk", statusListId: id))
        refuses("state must be a dict") { _ = try StatusList.fromStateDict("[]") }

        let shared = try load("status-list")
        let other = try StatusList(text(shared, "status_list_id"))
        for i in try list(shared, "revoked_indices") { try other.revoke(number(i)) }
        XCTAssertEqual(try other.encode(), try text(shared, "expected_encoded_list"))
    }

    func testLivePassesMatchTheReference() throws {
        let v = try at(load("trust-wrappers"), "livePass")
        for c in try list(v, "cases") {
            let key = try text(c, "key")
            let got = try LivePass.verify(
                at(c, "livePass").text, vitalsKey: key.isEmpty ? nil : key,
                at: ProtocolTime.parseProtocolTime(text(c, "now")).date)
            guard case .bool(let ok) = try at(c, "ok") else { return XCTFail() }
            let name = try text(c, "name")
            XCTAssertEqual(got, LivePass.Check(ok: ok, reason: try text(c, "reason")), name)
        }
        let q = try at(v, "quorum")
        let dids = try XCTUnwrap(at(q, "vitals").strings)
        let livePass = try at(q, "livePass").text
        let now = try ProtocolTime.parseProtocolTime(text(q, "now")).date
        XCTAssertEqual(
            try LivePass.verifyQuorum(livePass, vitalsServices: dids, threshold: 2, at: now),
            LivePass.Check(ok: false, reason: try text(q, "reason")))
        XCTAssertTrue(try LivePass.verifyQuorum(livePass, vitalsServices: dids, threshold: 1, at: now).ok)
        refuses("threshold must be a whole number from 1 to 2") {
            _ = try LivePass.verifyQuorum(livePass, vitalsServices: dids, threshold: 3)
        }
        XCTAssertEqual(
            try LivePass.verify("{", vitalsKey: dids[0]).reason, "live_pass_malformed:not plain JSON")

        let t = try at(v, "trust")
        let trust = try LivePass.evaluateTrust(
            at(t, "livePass").text, threshold: 0.5, at: ProtocolTime.parseProtocolTime(text(t, "now")).date)
        guard case .number(let want) = try at(t, "trust"), case .bool(let passed) = try at(t, "passed") else {
            return XCTFail()
        }
        XCTAssertEqual(trust.trust, try XCTUnwrap(Double(want)), accuracy: 1e-12)
        XCTAssertEqual(trust.passed, passed)
        XCTAssertThrowsError(try LivePass.evaluateTrust("{}", threshold: 0.5))
        XCTAssertThrowsError(try LivePass.evaluateTrust(at(t, "livePass").text, threshold: -1))
    }

    func testNarrowingGivesTheSharedVerdicts() throws {
        // The reader refuses deeper nesting than these cases hold, so read them loosely.
        let url = try XCTUnwrap(Bundle.module.url(forResource: "attenuation", withExtension: "json"))
        let file = try XCTUnwrap(
            JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
        for c in try XCTUnwrap(file["cases"] as? [[String: Any]]) where c["inflate"] == nil {
            let name = c["name"] as? String ?? ""
            let request: String
            if let raw = c["requestJson"] as? String {
                request = raw
            } else {
                request = String(
                    decoding: try JSONSerialization.data(withJSONObject: try XCTUnwrap(c["request"])), as: UTF8.self)
            }
            let got = try XCTUnwrap(
                JSONSerialization.jsonObject(with: Data(Attenuation.validateChainJson(request).utf8))
                    as? [String: Any])
            for (field, want) in try XCTUnwrap(c["expect"] as? [String: Any]) {
                XCTAssertEqual(got[field].map { "\($0)" }, "\(want)", "\(name): \(field)")
            }
        }
        var options = Attenuation.Options()
        options.nowIso = "2026-07-01T00:00:00Z"
        XCTAssertFalse(Attenuation.validateChain([], options: options).valid)
        XCTAssertEqual(
            Attenuation.validateChain(["{\"a\":1},{\"b\":2}"], options: options).code, "malformed_delegation")
        XCTAssertEqual(
            Attenuation.validateChain(["{\"issuer\":\"a\",\"issuer\":\"b\"}"], options: options).code,
            "malformed_delegation")
    }

    func testTheRootOfTrustChainHoldsAndAnActionIsUsedOnce() throws {
        let v = try load("root-of-trust")
        let root = try text(v, "trustedRoot")
        let identity = try at(v, "agentIdentity").text
        let recognized = try at(v, "recognizedIssuer").text
        func check(_ id: String, _ rec: String, _ pinned: String, _ options: RootOfTrust.ChainOptions = .init())
            throws -> RootOfTrust.ChainResult
        {
            try RootOfTrust.verifyIdentityChain(
                identityCredential: id, recognizedIssuerCredential: rec, trustedRoot: pinned, options: options)
        }
        let got = try check(identity, recognized, root)
        XCTAssertTrue(got.ok, got.reason ?? "")
        XCTAssertEqual(got.rootDid, root)
        XCTAssertFalse(try check(identity, recognized, "did:key:z6Mkother").ok)
        XCTAssertFalse(try check(identity, recognized, "").ok)
        XCTAssertFalse(try check(recognized, identity, root).ok)
        XCTAssertEqual(try check("{", recognized, root).reason, "malformed_request")
        XCTAssertTrue(identity.contains("shopping"))
        XCTAssertFalse(
            try check(identity.replacingOccurrences(of: "shopping", with: "shipping"), recognized, root).ok)

        let rootKey = try RootOfTrust.generateDidKeyIdentity()
        let issuer = try RootOfTrust.generateDidKeyIdentity()
        let agent = try RootOfTrust.generateDidKeyIdentity()
        XCTAssertTrue(try RootOfTrust.buildRootOfTrust(rootKey, name: "Test root").contains("proof"))
        let rec = try RootOfTrust.buildRecognizedIssuer(rootKey, issuerDid: issuer.did)
        let id = try RootOfTrust.buildAgentIdentityCredential(
            issuer, subjectDid: agent.did, attributesJson: "{\"owner\":\"Acme\"}")
        var options = RootOfTrust.ChainOptions()
        // The chain checks the action with a post-quantum proof required, and
        // it knows no ML-DSA key for the agent: the action is refused.
        let chain = try check(id, rec, rootKey.did)
        XCTAssertTrue(chain.ok, chain.reason ?? "")
        XCTAssertEqual(chain.agentDid, agent.did)
        XCTAssertEqual(chain.issuerDid, issuer.did)
        options.actionCredential = try agent.sign(action: "read", target: "crm", resource: "customers/1")
        XCTAssertEqual(try check(id, rec, rootKey.did, options).reason, "action_proof_invalid")
        options.replay = false
        options.actionCredential = try agent.sign(
            action: "read", target: "crm", resource: "customers/1", options: SignOptions(postQuantum: false))
        XCTAssertEqual(try check(id, rec, rootKey.did, options).reason, "action_proof_invalid")
        options.actionCredential = try issuer.sign(action: "read", target: "crm", resource: "customers/1")
        XCTAssertFalse(try check(id, rec, rootKey.did, options).ok)
        var revoked = RootOfTrust.ChainOptions()
        revoked.isRevoked = { $0 == id }
        XCTAssertFalse(try check(id, rec, rootKey.did, revoked).ok)
        XCTAssertFalse(try check(id, rec, agent.did).ok)
        var none = RootOfTrust.BuildOptions()
        none.validSeconds = 0
        XCTAssertThrowsError(try RootOfTrust.buildRecognizedIssuer(rootKey, issuerDid: issuer.did, options: none))
        XCTAssertThrowsError(
            try RootOfTrust.buildAgentIdentityCredential(issuer, subjectDid: issuer.did, attributesJson: "{\"a\":1}"))
        XCTAssertThrowsError(
            try RootOfTrust.buildAgentIdentityCredential(issuer, subjectDid: agent.did, attributesJson: "{}"))
    }

    func testTheRulesAloneAnswerAndRefuse() throws {
        let policy = try Policy.parse(
            #"{"version":1,"target":"crm","rules":[{"did":"*","allow":[{"action":"read","resource":"a/**"}]}]}"#)
        XCTAssertTrue(policy.checkRules(did: "did:key:a", action: "read", target: "crm", resource: "a/b").allow)
        let refused = policy.checkRules(did: "did:key:a", action: "delete", target: "crm", resource: "a/b")
        XCTAssertFalse(refused.allow)
        XCTAssertNotNil(refused.reason)
        XCTAssertFalse(policy.checkRules(did: "did:key:a", action: "read", target: "other", resource: "a/b").allow)
        XCTAssertFalse(policy.checkRules(did: "did:key:a", action: "read", target: "crm", resource: "../x").allow)
    }
}
