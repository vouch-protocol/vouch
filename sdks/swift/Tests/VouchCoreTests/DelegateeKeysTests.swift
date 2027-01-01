import Foundation
import XCTest

@testable import VouchCore

private extension Json {
    var bool: Bool? {
        if case .bool(let yes) = self { return yes }
        return nil
    }
}

/// Grants that name the post-quantum keys of the agent they are for, through the
/// identity, the guard and a replica. The shared vector is
/// test-vectors/delegatee-keys.
final class DelegateeKeysTests: XCTestCase {
    private let docs = Call("read", "docs/q3")

    private func namedBy(_ decision: Decision) throws -> String? {
        try JsonReader.read(XCTUnwrap(decision.passport))["keyNamedBy"]?.string
    }

    private func why(_ decision: Decision) -> String {
        "\(decision.reason ?? "") \(decision.detail ?? "")"
    }

    /// Most of these are under a job card, where the core answers without the
    /// names: a guard that forgets to send them allows a call it must refuse.
    func testTheSharedGuardsGetTheSameAnswers() throws {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "delegatee-keys", withExtension: "json"))
        let vector = try JsonReader.read(String(contentsOf: url, encoding: .utf8))
        guard case .array(let guards)? = vector["guards"], !guards.isEmpty else {
            return XCTFail("the vector has no guards")
        }
        for given in guards {
            let name = try XCTUnwrap(given["name"]?.string)
            let now = try ProtocolTime.parseProtocolTime(XCTUnwrap(given["now"]?.string)).date
            var fetch: Guard.Fetch?
            if let documents = given["documents"] {
                fetch = { did in try XCTUnwrap(documents[did]).text }
            }
            var fetchLog: Guard.Fetch?
            if let bodies = given["bodies"] {
                fetch = { did in try XCTUnwrap(bodies[did]?.string) }
            }
            if let logs = given["logs"] {
                fetchLog = { did in logs[did]?.string }
            }
            let gate = try Guard(
                Policy.parse(XCTUnwrap(given["policy"]).text), replayStore: MemoryReplayStore(),
                fetchDocument: fetch, fetchDidLog: fetchLog, clock: { now },
                log: { _ in }, audit: .off, jobStore: MemoryJobStore(storeId: XCTUnwrap(given["storeId"]?.string)))
            var members: [Json.Member] = []
            for member in ["action", "arguments", "credential"] {
                members.append(Json.Member(member, try XCTUnwrap(given[member])))
            }
            guard case .array(let named)? = given["callersByName"] else { return XCTFail("\(name): no names") }
            let decision = gate.checkCall(Json.object(members).text, callersByName: named.compactMap(\.string))
            let expect = try XCTUnwrap(given["expect"])
            XCTAssertEqual(decision.allowed, expect["allowed"]?.bool, "\(name): \(why(decision))")
            if decision.allowed {
                XCTAssertEqual(try namedBy(decision), expect["keyNamedBy"]?.string, name)
            } else {
                XCTAssertEqual(decision.reason, expect["reason"]?.string, name)
            }
        }
    }

    /// The keys of the vitals service a card is counted at.
    func testTheSharedVitalsKeysGetTheSameAnswers() throws {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "delegatee-keys", withExtension: "json"))
        let vector = try JsonReader.read(String(contentsOf: url, encoding: .utf8))
        guard case .array(let entries)? = vector["vitalsKeys"], !entries.isEmpty else {
            return XCTFail("the vector has no vitals keys")
        }
        for entry in entries {
            let name = try XCTUnwrap(entry["name"]?.string)
            let request = try XCTUnwrap(entry["request"])
            let expect = try XCTUnwrap(entry["expect"])
            let card = try XCTUnwrap(request["card"]).text
            // A null in the vector is no key given.
            var given = request["given"]?.text
            if case .null? = request["given"] { given = nil }
            func ask() throws -> String {
                try Job.vitalsKeys(
                    card, ownerMldsaPublicKey: request["ownerMldsaPublicKey"]?.string, given: given)
            }
            if expect["error"] != nil {
                XCTAssertThrowsError(try ask(), name)
                continue
            }
            let got = try JsonReader.read(ask())
            for member in ["vitals", "namedBy", "problem"] {
                XCTAssertEqual(got[member]?.string, expect[member]?.string, "\(name): \(member)")
            }
            for member in ["mldsa", "slhdsa128"] {
                XCTAssertEqual(got["keys"]?[member]?.string, expect["keys"]?[member]?.string, "\(name): \(member)")
            }
        }
    }

    /// A DID with a role is one the server names itself: the webhook tells the core.
    func testTheSharedWebhooksGetTheSameAnswers() throws {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "delegatee-keys", withExtension: "json"))
        let vector = try JsonReader.read(String(contentsOf: url, encoding: .utf8))
        guard case .array(let webhooks)? = vector["webhooks"], !webhooks.isEmpty else {
            return XCTFail("the vector has no webhooks")
        }
        for given in webhooks {
            let name = try XCTUnwrap(given["name"]?.string)
            let now = try ProtocolTime.parseProtocolTime(XCTUnwrap(given["now"]?.string)).date
            let gate = try Guard(
                Policy.parse(XCTUnwrap(given["policy"]).text), replayStore: MemoryReplayStore(), clock: { now },
                log: { _ in }, audit: .off)
            let hook = try HasuraWebhook(
                gate, resource: XCTUnwrap(given["resource"]?.string), roles: XCTUnwrap(given["roles"]).text)
            var lines: [(String, String)] = []
            guard case .array(let headers)? = given["headers"] else { return XCTFail("\(name): no headers") }
            for case .array(let line) in headers {
                lines.append((try XCTUnwrap(line[0].string), try XCTUnwrap(line[1].string)))
            }
            let got = hook.authenticate(lines)
            XCTAssertEqual(got.allowed, given["expect"]?["allowed"]?.bool, "\(name): \(got.body)")
            XCTAssertEqual(try JsonReader.read(got.body)["X-Hasura-Role"]?.string, given["expect"]?["role"]?.string, name)
        }
    }

    /// A policy that trusts the owner with both keys; `ruled` has rules of its own.
    private func gate(_ owner: AgentIdentity, pinned: [AgentIdentity] = [], ruled: String? = nil) throws -> Guard {
        let allow = #","allow":[{"action":"read","resource":"**"}]}"#
        let rules = #"{"did":"*""# + allow + (ruled.map { #",{"did":""# + $0 + #"""# + allow } ?? "")
        let policy = #"{"version":1,"target":"acme","trust":{"roots":[""# + owner.did + #""],"keys":"#
            + (try PinnedKeys.text([owner] + pinned)) + #"},"rules":["# + rules + "]}"
        return try Guard(Policy.parse(policy), replayStore: MemoryReplayStore(), log: { _ in }, audit: .off)
    }

    private func read(_ agent: AgentIdentity, _ grant: String, postQuantum: Bool = true) throws -> String {
        try agent.sign(
            action: "read", target: "acme", resource: "docs/q3",
            options: SignOptions(parentCredential: grant, postQuantum: postQuantum))
    }

    func testAGrantThatNamesTheKeyNeedsOnlyTheOwnersPin() throws {
        let owner = try AgentIdentity.create()
        let helper = try AgentIdentity.create()
        let line = try helper.agentLine()
        let grant = try owner.delegate(to: line, action: "read", target: "acme", resource: "docs")
        let intent = try JsonReader.read(grant)["credentialSubject"]?["intent"]
        XCTAssertEqual(intent?["delegatee"]?.string, helper.did)
        XCTAssertEqual(line, helper.did + "=" + (intent?["delegateeKeys"]?["mldsa"]?.string ?? ""))
        let gate = try gate(owner)
        let decision = gate.check(try read(helper, grant), docs)
        XCTAssertTrue(decision.allowed, why(decision))
        XCTAssertEqual(try namedBy(decision), owner.did)
        // One signature alone, and a grant that names no key, are both refused.
        XCTAssertFalse(gate.check(try read(helper, grant, postQuantum: false), docs).allowed)
        let bare = try owner.delegate(to: helper.did, action: "read", target: "acme", resource: "docs")
        XCTAssertFalse(gate.check(try read(helper, bare), docs).allowed)
    }

    /// Below the owner's grant, an agent the server names itself needs a pinned key.
    func testAnAgentTheServerNamesNeedsItsOwnPin() throws {
        let owner = try AgentIdentity.create()
        let lead = try AgentIdentity.create()
        let helper = try AgentIdentity.create()
        let first = try owner.delegate(to: lead.agentLine(), action: "read", target: "acme", resource: "docs")
        let second = try lead.delegate(
            to: helper.agentLine(), action: "read", target: "acme", resource: "docs",
            options: DelegateOptions(parentCredential: first))
        let chain = second.hasPrefix("[") ? second : "[\(first),\(second)]"
        var byCode = docs
        byCode.callersByName = [helper.did]
        XCTAssertTrue(try gate(owner).check(read(helper, chain), docs).allowed)
        XCTAssertFalse(try gate(owner).check(read(helper, chain), byCode).allowed)
        XCTAssertFalse(try gate(owner, ruled: helper.did).check(read(helper, chain), docs).allowed)
        XCTAssertTrue(try gate(owner, pinned: [helper], ruled: helper.did).check(read(helper, chain), byCode).allowed)

        // An identity that checks the same call itself has no policy to name anybody.
        let server = try AgentIdentity.create()
        try server.trust(did: owner.did, publicKey: owner.publicKey, mldsaPublicKey: owner.mldsaPublicKey)
        let outcome = try server.verify(read(helper, chain), options: AgentVerifyOptions(trustedRoot: [owner.did]))
        XCTAssertTrue(outcome.valid, outcome.reason ?? "")
    }

    func testAReplicasGrantNamesItsKey() throws {
        let agent = try AgentIdentity.create()
        let (copy, grant) = try agent.issueReplica(action: "read", target: "acme", resource: "docs")
        XCTAssertTrue(grant.contains("\"delegateeKeys\""))
        let decision = try gate(agent).check(read(copy, grant), docs)
        XCTAssertTrue(decision.allowed, why(decision))
        let classical = try agent.issueReplica(
            action: "read", target: "acme", resource: "docs", options: ReplicaOptions(postQuantum: false))
        XCTAssertFalse(classical.grant.contains("\"delegateeKeys\""))
    }
}
