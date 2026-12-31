import Foundation
import XCTest

@testable import VouchCore

/// Post-quantum by default for calls, signed functions, fleets, media
/// identities and the rules: both proofs are made, both are needed, and each
/// place has its opt-out.
final class PqGapsTests: XCTestCase {
    private func proofs(_ credential: String) throws -> Int {
        if case .array(let set)? = try JsonReader.read(credential)["proof"] { return set.count }
        return 1
    }

    // An identity whose Ed25519 key is held elsewhere: here a seed the test keeps.
    private func heldElsewhere() throws -> AgentIdentity {
        let pair = try Vouch.generateEd25519()
        return try AgentIdentity.fromBackend(
            did: pair.didKey, publicKey: String(pair.didKey.dropFirst("did:key:".count)),
            sign: { try ed25519Sign(seed: pair.seed, message: $0) })
    }

    private func ed25519Only() throws -> AgentIdentity {
        try AgentIdentity.create(postQuantumSuite: "")
    }

    private func message(_ error: Error) -> String {
        if case VouchError.Core(let said) = error { return said }
        return "\(error)"
    }

    func testCallsCarryBothProofsAndSayHowToOptOut() throws {
        var sent: [ToolRequest] = []
        let page = #"{"tools":[{"name":"read","inputSchema":{"type":"object"},"#
            + #""_meta":{"com.vouch-protocol/intent":{"resource":"customers"}}}]}"#
        let session = McpSession(listTools: { _ in page }, callTool: { sent.append($0); return "{}" })
        func lastProofs() throws -> Int {
            try proofs(try JsonReader.read(sent.last!.meta)["com.vouch-protocol/credential"]!.text)
        }
        let agent = try AgentIdentity.create()
        _ = try agent.call(session, "read", target: "crm")
        XCTAssertEqual(try lastProofs(), 2)
        _ = try agent.call(session, "read", target: "crm", postQuantum: false)
        XCTAssertEqual(try lastProofs(), 1)
        for who in [try ed25519Only(), try heldElsewhere()] {
            let before = sent.count
            XCTAssertThrowsError(try who.call(session, "read", target: "crm")) { error in
                XCTAssertTrue("\(error)".contains("postQuantum: false"), "\(error)")
            }
            XCTAssertEqual(sent.count, before)
            _ = try who.call(session, "read", target: "crm", postQuantum: false)
            XCTAssertEqual(try lastProofs(), 1)
        }

        // Signed functions: the same rule, and a refused call does not run.
        var ran = 0
        var credential = ""
        func tools(_ who: AgentIdentity, _ postQuantum: Bool) -> [String: (String) throws -> String] {
            VouchTools.signTools(
                who, ["read": { _, signed in ran += 1; credential = signed; return "" }],
                options: SignToolsOptions(target: "crm", resource: "customers", postQuantum: postQuantum))
        }
        _ = try tools(agent, true)["read"]!("{}")
        XCTAssertEqual(try proofs(credential), 2)
        _ = try tools(agent, false)["read"]!("{}")
        XCTAssertEqual(try proofs(credential), 1)
        for who in [try ed25519Only(), try heldElsewhere()] {
            let before = ran
            XCTAssertThrowsError(try tools(who, true)["read"]!("{}")) { error in
                XCTAssertTrue(error is SigningRefused, "\(error)")
                XCTAssertTrue("\(error)".contains("postQuantum: false"), "\(error)")
            }
            XCTAssertEqual(ran, before)
            _ = try tools(who, false)["read"]!("{}")
            XCTAssertEqual(ran, before + 1)
        }
    }

    func testFleetChainsNeedTheirPinnedMldsaKeys() throws {
        let root = try AgentIdentity.create()
        let device = try AgentIdentity.create()
        let grant = try VouchFleet.enrollDevice(
            root: root, deviceDid: device.did, action: "read", target: "depot", resource: "shelves")
        let action = try device.sign(
            action: "read", target: "depot", resource: "shelves/3", options: SignOptions(parentCredential: grant))
        XCTAssertEqual(try proofs(grant), 2)
        XCTAssertEqual(try proofs(action), 2)
        let roots: TrustedRoot = [root.did: root.publicKey]
        let pins = [root.did: root.mldsaPublicKey!, device.did: device.mldsaPublicKey!]
        func chain(_ g: String, _ a: String, _ keys: [String: Data]?, require: Bool = true) -> VouchFleet.ChainResult {
            VouchFleet.verifyDelegatedChain([g, a], trustedRoot: roots, mldsaKeys: keys, requirePostQuantum: require)
        }

        let good = chain(grant, action, pins)
        XCTAssertTrue(good.ok, good.reason ?? "")
        XCTAssertEqual(chain(grant, action, nil).reason, "credential 0 needs an ML-DSA key")
        XCTAssertFalse(chain(grant, action, nil, require: false).ok)
        // The wrong ML-DSA key for the device.
        var crossed = pins
        crossed[device.did] = root.mldsaPublicKey
        XCTAssertFalse(chain(grant, action, crossed).ok)
        // The ML-DSA proof stripped from the action: refused while the device's
        // key is known, with the opt-out too.
        let parsed = try JsonReader.read(action)
        guard case .array(let set)? = parsed["proof"] else { return XCTFail("no proof set") }
        let cut = parsed.with("proof", set[0]).text
        XCTAssertFalse(chain(grant, cut, pins).ok)
        XCTAssertFalse(chain(grant, cut, pins, require: false).ok)
        // A pin that is not an ML-DSA key is refused.
        XCTAssertFalse(chain(grant, action, [root.did: Data([0, 0, 0]), device.did: device.mldsaPublicKey!]).ok)

        // Ed25519 alone: refused by default, accepted with the opt-out.
        let grant1 = try VouchFleet.enrollDevice(
            root: root, deviceDid: device.did, action: "read", target: "depot", resource: "shelves", postQuantum: false)
        let action1 = try device.sign(
            action: "read", target: "depot", resource: "shelves/3",
            options: SignOptions(parentCredential: grant1, postQuantum: false))
        XCTAssertEqual(try proofs(grant1), 1)
        XCTAssertFalse(chain(grant1, action1, nil).ok)
        XCTAssertTrue(chain(grant1, action1, nil, require: false).ok)

        // A root that cannot add the ML-DSA proof is told how to opt out.
        for who in [try ed25519Only(), try heldElsewhere()] {
            XCTAssertThrowsError(
                try VouchFleet.enrollDevice(
                    root: who, deviceDid: device.did, action: "read", target: "depot", resource: "shelves")
            ) { error in
                XCTAssertTrue(self.message(error).contains("postQuantum: false"), self.message(error))
            }
        }
        XCTAssertEqual(
            try proofs(
                try VouchFleet.enrollDevice(
                    root: try ed25519Only(), deviceDid: device.did, action: "read", target: "depot",
                    resource: "shelves", postQuantum: false)), 1)
    }

    func testRulesPinEachKeyOnce() throws {
        let boss = try AgentIdentity.create()
        let helper = try AgentIdentity.create()
        let ml = try Multikey.encodeMldsaPublic(boss.mldsaPublicKey!)
        let ed = String(boss.did.dropFirst("did:key:".count))
        func pin(_ rules: Rules) throws -> Json? {
            try JsonReader.read(rules.json)["trust"]?["keys"]?[boss.did]
        }
        let one = try pin(try Rules(target: "crm").trustKey(boss.did, ed25519: ed, mldsa: ml))
        XCTAssertEqual(one?["ed25519"]?.string, ed)
        XCTAssertEqual(one?["mldsa"]?.string, ml)
        XCTAssertEqual(try pin(try Rules(target: "crm").trustKey(boss))?.text, one?.text)
        XCTAssertNil(try pin(try Rules(target: "crm").trustKey(boss.did, ed25519: ed))?["mldsa"])
        XCTAssertThrowsError(try Rules(target: "crm").trustKey(boss.did, ed25519: ed, mldsa: ml).trustKey(boss)) {
            error in
            XCTAssertEqual("\(error)", "the keys of \(boss.did) are pinned twice: pin them once")
        }

        // The README's guard: the caller's ML-DSA key pinned, the call runs.
        let call = Call("read_customer", "customers/7")
        let gate = try Guard(
            try Rules(target: "crm", issuers: [helper.did]).trustKey(helper)
                .allow("read_customer", resource: "customers/**"),
            replayStore: MemoryReplayStore(), log: { _ in })
        let allowed = gate.check(try helper.sign(action: "read_customer", target: "crm", resource: "customers/7"), call)
        XCTAssertTrue(allowed.allowed, allowed.reason ?? "")
        // Without the pin the post-quantum proof cannot be checked.
        let bare = try Guard(
            try Rules(target: "crm", issuers: [helper.did]).allow("read_customer", resource: "customers/**"),
            replayStore: MemoryReplayStore(), log: { _ in })
        XCTAssertFalse(
            bare.check(try helper.sign(action: "read_customer", target: "crm", resource: "customers/7"), call).allowed)
        // A grant from a trusted root: both keys pinned.
        let grant = try boss.delegate(to: helper.did, action: "read_customer", target: "crm", resource: "customers")
        let under = SignOptions(parentCredential: grant)
        let rooted = try Guard(
            try Rules(target: "crm", trustedRoot: boss.did).trustKey(boss).trustKey(helper)
                .allow("read_customer", resource: "customers/**"),
            replayStore: MemoryReplayStore(), log: { _ in })
        let ok = rooted.check(
            try helper.sign(action: "read_customer", target: "crm", resource: "customers/7", options: under), call)
        XCTAssertTrue(ok.allowed, ok.reason ?? "")
        // The root's ML-DSA key pinned wrong: refused.
        let wrong = try Multikey.encodeMldsaPublic(helper.mldsaPublicKey!)
        let crossed = try Guard(
            try Rules(target: "crm", trustedRoot: boss.did).trustKey(boss.did, ed25519: ed, mldsa: wrong)
                .trustKey(helper).allow("read_customer", resource: "customers/**"),
            replayStore: MemoryReplayStore(), log: { _ in })
        XCTAssertFalse(
            crossed.check(
                try helper.sign(action: "read_customer", target: "crm", resource: "customers/7", options: under), call
            ).allowed)
    }

    private func members() -> Members {
        ["displayName": "Asha", "media": "audio", "claimSigner": "sha256:" + String(repeating: "0", count: 64),
         "title": "voice"]
    }

    private func assertionProofs(_ bound: Members) throws -> Int {
        let assertion = try JsonReader.read(bound["assertion"] as! String)
        return try proofs(assertion["data"]!["vouch_credential"]!.text)
    }

    func testMediaIdentitiesBindBothProofsAndChecksNeedThem() throws {
        let agent = try AgentIdentity.create()
        XCTAssertEqual(try assertionProofs(try VouchMedia.bindMediaIdentity(agent, members())), 2)
        XCTAssertEqual(try assertionProofs(try VouchMedia.bindMediaIdentity(agent, members(), postQuantum: false)), 1)
        // An identity with no ML-DSA key: refused, and told how to opt out.
        let plain = try ed25519Only()
        XCTAssertThrowsError(try VouchMedia.bindMediaIdentity(plain, members())) { error in
            XCTAssertTrue(self.message(error).contains("holds no post-quantum key"), self.message(error))
            XCTAssertTrue(self.message(error).contains("\"postQuantum\": false"), self.message(error))
        }
        XCTAssertEqual(try assertionProofs(try VouchMedia.bindMediaIdentity(plain, members(), postQuantum: false)), 1)
        // A key held elsewhere signs the Ed25519 proof alone: it needs the
        // opt-out, and then its key signs where it is held.
        let held = try heldElsewhere()
        XCTAssertThrowsError(try VouchMedia.bindMediaIdentity(held, members())) { error in
            XCTAssertTrue(self.message(error).contains("post_quantum: false"), self.message(error))
        }
        XCTAssertEqual(try assertionProofs(try VouchMedia.bindMediaIdentity(held, members(), postQuantum: false)), 1)

        // The members by hand: the seed alone is refused, half a key too.
        let pair = try Vouch.generateEd25519()
        var bySeed = members()
        bySeed["did"] = pair.didKey
        bySeed["seedB64"] = pair.seed.base64EncodedString()
        XCTAssertThrowsError(try VouchMedia.bindMediaIdentity(bySeed)) { error in
            XCTAssertTrue(self.message(error).contains("\"postQuantum\": false"), self.message(error))
        }
        var half = bySeed
        half["mldsaPublicKey"] = agent.mldsaPublicKey!.base64EncodedString()
        XCTAssertThrowsError(try VouchMedia.bindMediaIdentity(half))

        // The check takes the post-quantum rule and the pinned keys, strictly.
        let step: Members = [
            "report": NSNull(), "readError": "unreadable", "mime": "audio/wav", "media": "audio",
            "canFetch": false, "checkStatus": true, "answers": [String: Any](),
        ]
        _ = try VouchMedia.c2paStep(step)
        var pinned = step
        pinned["requirePostQuantum"] = false
        pinned["mldsaKeys"] = [agent.did: try Multikey.encodeMldsaPublic(agent.mldsaPublicKey!)]
        _ = try VouchMedia.c2paStep(pinned)
        let bad: [(String, Any)] = [
            ("requirePostQuantum", "no"), ("mldsaKeys", [Any]()),
            ("mldsaKeys", [agent.did: String(agent.did.dropFirst("did:key:".count))]),
        ]
        for (name, value) in bad {
            var wrong = step
            wrong[name] = value
            XCTAssertThrowsError(try VouchMedia.c2paStep(wrong), name)
        }
    }
}
