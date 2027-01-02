import Foundation
import XCTest

@testable import VouchCore

/// The guard's extras: the shared vectors, and the ways to get round each check.
final class GuardExtrasTests: XCTestCase {
    private struct Boom: Error {}

    private final class Box<T>: @unchecked Sendable {
        var value: T
        init(_ value: T) { self.value = value }
    }

    private struct Store: ReplayStore {
        let says: String
        let marked: Box<[(String, Double)]>

        func checkAndMark(key: String, expiresAt: Date, now: Date) throws -> Bool {
            marked.value.append((key, expiresAt.timeIntervalSince1970))
            if says == "error" { throw Boom() }
            return says == "first"
        }
    }

    /// One case: its guard, and everything the guard did.
    private struct Case {
        let gate: Guard
        let lines: Box<[String]>
        let marked: Box<[(String, Double)]>
        let asked: Box<[String: [String]]>
        let versions: SeenVersions
    }

    private func leftOut(_ item: Json) -> Bool {
        item["languages"]?.strings?.contains("swift") == false || item["notYet"]?.strings?.contains("swift") == true
    }

    private func date(_ text: Json?) -> Date {
        let reader = ISO8601DateFormatter()
        if let whole = reader.date(from: text!.string!) { return whole }
        reader.formatOptions.insert(.withFractionalSeconds)
        return reader.date(from: text!.string!)!
    }

    private func makeCase(_ item: Json, spiffe: SpiffeBindings? = nil) throws -> Case {
        let folder = try TestFolder()
        addTeardownBlock { folder.remove() }
        try folder.write("vouch-revoked.json", #"{"version":1,"revoked":[]}"#)
        let listed = item["revokedList"]?.string
        let list = listed == nil ? nil : RevokedList(policyFile: folder.path("vouch-policy.json"), named: nil)
        let given = try Policy.parse(item["policy"]!.string!, source: "<vector>")
        let policy = Policy(
            json: given.json, source: given.source, text: given.text, replayStore: given.replayStore,
            fetchBudget: given.fetchBudget, revokedList: list, trusted: given.trusted)

        var bindings = spiffe
        if bindings == nil, let w = item["workspace"], !w.isNull {
            guard case .array(let all)? = w["bindings"], case .number(let skew)? = w["clockSkewSeconds"],
                case .bool(let presented)? = w["acceptPresented"]
            else { throw Boom() }
            bindings = try SpiffeBindings(
                bindings: all.map(\.text), trustDomains: w["trustDomains"]?.strings, acceptPresented: presented,
                clockSkewSeconds: Int(skew)!)
        }

        let lines = Box<[String]>([])
        let marked = Box<[(String, Double)]>([])
        let asked = Box<[String: [String]]>([:])
        let versions = SeenVersions()
        let answers = item["answers"]
        var kinds = item["can"]?.strings ?? []
        kinds.removeAll { $0 == "amount" }
        let sources: [Guard.Source] = kinds.map { kind in
            (kind, { name, _ in
                asked.value[kind, default: []].append(name)
                return answers?[kind]?[name] ?? .null
            })
        }
        let now = date(item["now"])
        let gate = try Guard(
            policy: policy, core: GuardCore(), replayStore: Store(says: item["store"]?.string ?? "first", marked: marked),
            sources: sources, versions: versions, escrowKey: item["escrowKey"]?.string, spiffe: bindings,
            clock: { now }, log: { lines.value.append($0) })
        if let listed = listed { try folder.write("vouch-revoked.json", listed) }
        return Case(gate: gate, lines: lines, marked: marked, asked: asked, versions: versions)
    }

    private func checkReplayAndAsked(_ item: Json, _ made: Case, _ name: String) throws {
        XCTAssertEqual(made.marked.value.first?.0, item["replay"]?["key"]?.string, name)
        if case .number(let ends)? = item["replay"]?["expiresAt"] {
            XCTAssertEqual(made.marked.value.first?.1 ?? 0, Double(ends)!, accuracy: 0.001, name)
        }
        var asked = made.asked.value
        // The registry is asked about all at once: what the vector asked comes first.
        if let wanted = item["asked"]?["registry"]?.strings, let got = asked["registry"] {
            asked["registry"] = Array(got.prefix(wanted.count))
        }
        let got = Json.object(asked.map { Json.Member($0.key, .array($0.value.map(Json.string))) })
        XCTAssertTrue(
            try VJ.same(VJ.parse(got.text), VJ.parse(item["asked"]?.text ?? "{}"), 0), "\(name): asked \(got.text)")
    }

    private func decisions(_ file: String) throws -> Int {
        var ran = 0
        var out = 0
        for item in try JsonReader.read(sharedVector(file))["cases"]!.array {
            let name = item["name"]!.string!
            if leftOut(item) {
                out += 1
                continue
            }
            let made = try makeCase(item)
            let decision: Decision
            if let card = item["card"]?.string {
                decision = made.gate.checkAgentCard(card, singleUse: item["singleUse"]?.text == "true")
            } else {
                var amount: (() -> Double?)?
                if item["can"]?.strings?.contains("amount") == true {
                    amount = {
                        made.asked.value["amount", default: []].append("call")
                        if case .number(let n)? = item["answers"]?["amount"]?["call"] { return Double(n) }
                        return nil
                    }
                }
                decision = made.gate.settled {
                    try made.gate.decide(item["credential"]?.string, item["call"]!, amount: amount)
                }
            }
            let wrong = try difference(
                decision, made.lines.value.last ?? "", item["expect"]!, freeNote: item["freeNote"] != nil)
            XCTAssertEqual(wrong, [], name)
            XCTAssertEqual(made.lines.value.count, 1, name)
            try checkReplayAndAsked(item, made, name)
            for member in item["seen"]?.members ?? [] {
                XCTAssertEqual(made.versions.version(of: member.name), member.value.string, name)
            }
            ran += 1
        }
        print("\(file): \(ran) ran, \(out) left out")
        return ran
    }

    func testEveryLateCheckOfTheSharedVectors() throws {
        XCTAssertGreaterThan(try decisions("guard-late/vector.json"), 85)
    }

    func testEveryAgentCardOfTheSharedVectors() throws {
        XCTAssertGreaterThan(try decisions("agent-card/vector.json"), 195)
        let named = try JsonReader.read(sharedVector("agent-card/vector.json"))["extension"]
        XCTAssertEqual(named?.string, Guard.a2aExtensionURI)
        for item in try JsonReader.read(sharedVector("agent-card/vector.json"))["unreadable"]!.array {
            let made = try makeCase(item)
            XCTAssertFalse(made.gate.checkAgentCard(item["card"]!.string!).allowed, item["name"]!.string!)
        }
    }

    /// A signed card with `credential` in place of its own, and what its own says.
    private func swapped(_ card: String, _ credential: String) throws -> (card: String, intent: String) {
        var whole = try JSONSerialization.jsonObject(with: Data(card.utf8)) as! [String: Any]
        let standIn = try JSONSerialization.jsonObject(with: Data(credential.utf8))
        func intent(_ holder: [String: Any]) throws -> String {
            let subject = (holder["vouchCredential"] as! [String: Any])["credentialSubject"] as! [String: Any]
            return try AgentIdentity.jsonText(subject["intent"]!)
        }
        if whole["vouchCredential"] != nil {
            let said = try intent(whole)
            whole["vouchCredential"] = standIn
            return (try AgentIdentity.jsonText(whole), said)
        }
        var capabilities = whole["capabilities"] as! [String: Any]
        var entries = capabilities["extensions"] as! [[String: Any]]
        let at = entries.firstIndex { $0["uri"] as? String == Guard.a2aExtensionURI }!
        var params = entries[at]["params"] as! [String: Any]
        let said = try intent(params)
        params["vouchCredential"] = standIn
        entries[at]["params"] = params
        capabilities["extensions"] = entries
        whole["capabilities"] = capabilities
        return (try AgentIdentity.jsonText(whole), said)
    }

    func testACardIsSignedAsTheVectorSays() throws {
        for item in try JsonReader.read(sharedVector("agent-card/vector.json"))["signing"]!.array {
            let name = item["name"]!.string!
            let agent = AgentIdentity.load(
                did: item["issuer"]!.string!, seed: Data(base64Encoded: item["seed"]!.string!)!,
                publicKey: Data(base64Encoded: item["publicKey"]!.string!)!)
            let parent = item["parentCredential"]!.members == nil && item["parentCredential"]!.array.isEmpty
                ? nil : item["parentCredential"]!.text
            let options = AgentCardOptions(parentCredential: parent, postQuantum: false)
            if let error = item["error"]?.string {
                XCTAssertThrowsError(try agent.signAgentCard(item["card"]!.string!, options: options), name) {
                    guard case VouchError.Core(let message) = $0 else { return XCTFail(name) }
                    XCTAssertEqual(message, error, name)
                }
                continue
            }
            let got = try swapped(
                agent.signAgentCard(item["card"]!.string!, options: options), #"{"id":"urn:example:credential"}"#)
            XCTAssertTrue(try VJ.same(VJ.parse(got.intent), VJ.parse(item["intent"]!.text), 0), name)
            XCTAssertTrue(try VJ.same(VJ.parse(got.card), VJ.parse(item["signed"]!.string!), 0), name)
        }
    }

    func testTheGuardTakesASignedCardAndRefusesAChangedOne() throws {
        let agent = try AgentIdentity.create()
        let company = try AgentIdentity.create()
        func trusting(_ trust: String) throws -> Guard {
            let policy = "{\"version\":1,\"target\":\"files\",\"trust\":{\(trust)},"
                + #""rules":[{"did":"*","allow":[{"action":"operate","target":"*","resource":"a2a:agent-card"}]}]}"#
            return try Guard(
                Policy.parse(policy, source: "<test>"), replayStore: MemoryReplayStore(), log: { _ in })
        }
        let peer = try trusting("\"keys\":\(try PinnedKeys.text(agent))")
        let rooted = try trusting(
            "\"keys\":\(try PinnedKeys.text(company)),\"roots\":[\"\(company.did)\"]")
        let url = "https://agents.acme.example/a2a"
        let under = AgentCardOptions(
            parentCredential: try company.delegate(
                // The grant names the agent's second key, so the guard knows the company alone.
                to: agent.agentLine(), action: "operate", target: url, resource: "a2a:agent-card"))
        let anotherKey = agent.did + String(try company.agentLine().dropFirst(company.did.count))
        let another = AgentCardOptions(
            parentCredential: try company.delegate(
                to: anotherKey, action: "operate", target: url, resource: "a2a:agent-card"))
        XCTAssertThrowsError(try agent.signAgentCard("{\"url\":\"\(url)\"}", options: another)) {
            XCTAssertTrue(said($0).contains("key"), said($0))
        }
        let declares = "{\"url\":\"\(url)\",\"capabilities\":{\"extensions\":[{\"uri\":\"\(Guard.a2aExtensionURI)\"}]}}"
        for card in ["{\"url\":\"\(url)\"}", declares] {
            let both = [
                (peer, try agent.signAgentCard(card)), (rooted, try agent.signAgentCard(card, options: under)),
            ]
            for (gate, signed) in both {
                XCTAssertTrue(gate.checkAgentCard(signed).allowed)
                let changed = try JsonReader.read(signed).with("name", .string("Other")).text
                XCTAssertFalse(gate.checkAgentCard(changed).allowed)
            }
        }
    }

    func testOpenAICallsOfTheSharedVectors() throws {
        let vectors = try JsonReader.read(sharedVector("other-calls/vector.json"))
        var ran = 0
        for item in vectors["openai"]!.array where !leftOut(item) {
            let name = item["name"]!.string!
            let made = try makeCase(item)
            let decision = made.gate.checkOpenAIToolCall(
                item["toolCall"]!.text, credential: item["credential"]?.string, resource: item["resource"]?.string,
                amount: item["amount"]?.string)
            let wrong = try difference(
                decision, made.lines.value.last ?? "", item["expect"]!, freeNote: item["freeNote"] != nil)
            XCTAssertEqual(wrong, [], name)
            XCTAssertEqual(made.marked.value.first?.0, item["replay"]?["key"]?.string, name)
            let want = decision.allowed ? item["arguments"]!.text : "null"
            XCTAssertTrue(try VJ.same(VJ.parse(decision.arguments ?? "null"), VJ.parse(want), 0), name)
            ran += 1
        }
        for item in vectors["noFunction"]!.array {
            let made = try makeCase(item)
            XCTAssertFalse(
                made.gate.checkOpenAIToolCall(item["toolCall"]!.text, credential: item["credential"]?.string).allowed,
                item["name"]!.string!)
            ran += 1
        }
        print("other-calls openai: \(ran) ran")
        XCTAssertGreaterThan(ran, 50)
    }

    func testHasuraRequestsOfTheSharedVectors() throws {
        var ran = 0
        for item in try JsonReader.read(sharedVector("other-calls/vector.json"))["hasura"]!.array where !leftOut(item) {
            let name = item["name"]!.string!
            let made = try makeCase(item)
            let roles = item["roles"].flatMap { $0.isNull ? nil : $0.text }
            let hook = try HasuraWebhook(
                made.gate, resource: item["resource"]!.string!, roles: roles, header: item["header"]?.string)
            let got = hook.authenticate(item["headers"]!.array.map { ($0.strings![0], $0.strings![1]) })
            XCTAssertEqual(String(got.status), item["status"]!.text, name)
            XCTAssertEqual(got.allowed, got.status == 200, name)
            let body = item["body"]!.string ?? item["body"]!.text
            XCTAssertTrue(try VJ.same(VJ.parse(got.body), VJ.parse(body), 0), "\(name): \(got.body)")
            // The decision itself is in the log line, and the mark in the store.
            if item["freeNote"] == nil {
                XCTAssertEqual(made.lines.value.last, item["expect"]?["log"]?.string, name)
            }
            XCTAssertEqual(made.marked.value.first?.0, item["replay"]?["key"]?.string, name)
            ran += 1
        }
        print("other-calls hasura: \(ran) ran")
        XCTAssertGreaterThan(ran, 20)
    }

    func testTheRegistryListsOfTheSharedVectors() throws {
        let vectors = try JsonReader.read(sharedVector("did-registry/vector.json"))
        var ran = 0
        for item in vectors["addresses"]!.array where !leftOut(item) {
            let name = item["name"]!.string!
            let fetched = Box<[String]>([])
            let registry = RevocationRegistry(domainLists: { url in
                fetched.value.append(url)
                return (404, Data())
            })
            let did = item["did"]!.string!
            if item["answer"]?.string == "refuse" {
                XCTAssertThrowsError(try registry.isRevoked(did), name)
            } else {
                XCTAssertFalse(try registry.isRevoked(did), name)
            }
            XCTAssertEqual(fetched.value, item["answer"]?.string == "ask" ? [item["url"]!.string!] : [], name)
            ran += 1
        }
        for item in vectors["lists"]!.array where !leftOut(item) {
            let now = date(item["now"])
            let registry = RevocationRegistry(
                domainLists: { _ in
                    if item["fetched"]?.string == "failed" { throw Boom() }
                    if item["fetched"]?.string == "notFound" { return (404, Data()) }
                    let listed = item["list"]!
                    var body = listed["b64"]?.string.map { Data(base64Encoded: $0)! } ?? Data(listed["text"]!.string!.utf8)
                    if case .number(let size)? = listed["padTo"] {
                        body.append(Data(repeating: 0x20, count: Int(size)! - body.count))
                    }
                    return (200, body)
                }, clock: { now })
            let got = try? registry.isRevoked(item["did"]!.string!)
            XCTAssertEqual(got.map { String($0) } ?? "null", item["revoked"]!.text, item["name"]!.string!)
            ran += 1
        }
        print("did-registry: \(ran) ran")
        XCTAssertGreaterThan(ran, 80)
    }

    /// Your own store, answering as the case says.
    private struct SaidStore: RevocationStore {
        let says: Json
        let asked: Box<[String]>

        func isRevoked(_ did: String) throws -> Bool {
            asked.value.append("own")
            guard case .bool(let yes) = says else { throw Boom() }
            return yes
        }
        func revoke(_ did: String, effectiveFrom: Date?) throws {}
        func reinstate(_ did: String) throws {}
    }

    func testYourOwnStoreAndTheDomainTogether() throws {
        let did = "did:web:agent.example"
        let cases = try JsonReader.read(sharedVector("did-registry/vector.json"))["together"]!.array
        XCTAssertGreaterThanOrEqual(cases.count, 9)
        for item in cases {
            let asked = Box<[String]>([])
            let registry = RevocationRegistry(
                domainLists: { _ in
                    asked.value.append("domain")
                    let says = item["domain"]?.text
                    if says == "false" { return (404, Data()) }
                    if says != "true" { throw Boom() }
                    let body =
                        #"{"revocations":[{"did":"did:web:agent.example","revoked_at":1796119200,"reason":"lost"}],"updated_at":1796119200}"#
                    return (200, Data(body.utf8))
                }, store: SaidStore(says: item["own"] ?? .null, asked: asked))
            let got = try? registry.isRevoked(did)
            XCTAssertEqual(got.map { String($0) } ?? "null", item["revoked"]!.text, item["name"]!.string!)
            XCTAssertEqual(asked.value, item["asked"]!.strings!, item["name"]!.string!)
        }
    }

    private func object(_ text: String) throws -> NSDictionary {
        try JSONSerialization.jsonObject(with: Data(text.utf8)) as! NSDictionary
    }

    func testSpansOfSigningAndCheckingAsTheVectorSays() throws {
        let spans = Box<[String]>([])
        Telemetry.enable { spans.value.append($0) }
        defer { Telemetry.disable() }
        var ran = 0
        for item in try JsonReader.read(sharedVector("telemetry-span/vector.json"))["spans"]!.array {
            let kind = item["kind"]!.string!
            spans.value = []
            if kind == "sign" || kind == "delegate" {
                let intent = item["intent"]!
                let credential = item["credential"].flatMap { $0.isNull ? nil : $0.text }
                Telemetry.signed(
                    did: item["did"]!.string!, action: intent["action"]?.string,
                    delegatee: intent["delegatee"]?.string, credential: credential)
            } else if kind == "verify" {
                var request = [Json.Member("credential", item["credential"]!), Json.Member("now", item["now"]!)]
                if let roots = item["trustedRoot"], !roots.isNull {
                    request.append(Json.Member("trustedRoot", roots))
                }
                if let pq = item["requirePostQuantum"], !pq.isNull {
                    request.append(Json.Member("requirePostQuantum", pq))
                }
                let answer = try Vouch.verifyDecision(Json.object(request).text)
                let said = try JsonReader.read(answer)
                let valid = said["valid"]?.text == "true"
                Telemetry.verified(
                    answer: valid ? answer : nil, reason: said["reason"]?.string,
                    credential: item["credential"]!.string!)
            } else if kind == "live_pass.verify" {
                _ = try checkLivePass(item)
            } else {
                continue  // guard spans are checked through the guard
            }
            ran += 1
            XCTAssertEqual(spans.value.count, 1, item["name"]!.string!)
            if let span = spans.value.first {
                XCTAssertEqual(try object(span), try object(item["span"]!.text), item["name"]!.string!)
            }
        }
        XCTAssertGreaterThan(ran, 10)

        // A real grant and a real check give one span each.
        let agent = try AgentIdentity.create()
        let helper = try AgentIdentity.create()
        spans.value = []
        _ = try agent.delegate(to: helper.did, action: "read", target: "files", resource: "reports")
        XCTAssertEqual(spans.value.count, 1)
        XCTAssertEqual(try object(spans.value.first ?? "{}")["name"] as? String, "vouch.delegate")
        let session = try XCTUnwrap(
            JsonReader.read(sharedVector("telemetry-span/vector.json"))["spans"]!.array
                .first { $0["name"]?.string == "a session" })
        spans.value = []
        XCTAssertTrue(try checkLivePass(session).ok)
        XCTAssertEqual(spans.value.count, 1)
        XCTAssertEqual(try object(spans.value.first ?? "{}")["name"] as? String, "vouch.live_pass.verify")
    }

    private func checkLivePass(_ item: Json) throws -> LivePass.Check {
        try LivePass.verify(
            item["livePass"]!.text, vitalsKey: item["vitalsKey"]!.string!,
            at: ProtocolTime.parseProtocolTime(item["now"]!.string!).date,
            // The shared live pass has the Ed25519 signature alone.
            requirePostQuantum: false)
    }

    // MARK: Ways round, on the real core

    private func rules(_ agent: AgentIdentity) throws -> Rules {
        try Rules(target: "crm", issuers: [agent.did], sections: PinnedKeys.sections(agent)).allow("read", resource: "a/**")
    }

    private func signed(_ agent: AgentIdentity, _ resource: String = "a/1") throws -> String {
        try agent.sign(action: "read", target: "crm", resource: resource)
    }

    func testARevokedDidIsRefusedAndNotKnowingIsNotANo() throws {
        let agent = try AgentIdentity.create()
        let registry = RevocationRegistry()
        let gate = try Guard(
            rules(agent), replayStore: MemoryReplayStore(), revocationRegistry: registry.isRevoked, log: { _ in })
        let call = Call("read", "a/1")
        XCTAssertTrue(gate.check(try signed(agent), call).allowed)
        try registry.revoke(agent.did)
        XCTAssertEqual(gate.check(try signed(agent), call).reason, GuardReason.revoked)
        try registry.reinstate(agent.did)
        XCTAssertTrue(gate.check(try signed(agent), call).allowed)
        try registry.revoke(agent.did, effectiveFrom: Date().addingTimeInterval(3600))
        XCTAssertTrue(gate.check(try signed(agent), call).allowed)
        let asks: [(String) throws -> Bool?] = [{ _ in throw Boom() }, { _ in nil }]
        for ask in asks {
            let broken = try Guard(
                rules(agent), replayStore: MemoryReplayStore(), revocationRegistry: ask, log: { _ in })
            XCTAssertEqual(broken.check(try signed(agent), call).reason, GuardReason.statusUnavailable)
        }
    }

    func testAnAmountIsAskedForOnlyWhenAllElsePassed() throws {
        let agent = try AgentIdentity.create()
        let gate = try Guard(rules(agent), replayStore: MemoryReplayStore(), log: { _ in })
        let credential = try signed(agent)
        var asked = 0
        let five: () -> Double? = {
            asked += 1
            return 5
        }
        XCTAssertFalse(gate.checkWithAmount(credential, Call("read", "a/2"), amount: five).allowed)
        XCTAssertFalse(gate.checkWithAmount("not json", Call("read", "a/1"), amount: five).allowed)
        XCTAssertEqual(asked, 0)
        // Signed with no amount, and the tool says 5.
        XCTAssertEqual(gate.checkWithAmount(credential, Call("read", "a/1"), amount: five).reason, GuardReason.mismatch)
        XCTAssertEqual(asked, 1)
        for bad in [nil, Double.nan, Double.infinity] {
            let decision = gate.checkWithAmount(credential, Call("read", "a/1", amount: 5), amount: { bad })
            XCTAssertEqual(decision.reason, GuardReason.mismatch)
        }
        // A refused call did not use the credential up.
        XCTAssertTrue(gate.check(credential, Call("read", "a/1")).allowed)
    }

    func testAnAgentCardThatWasChangedIsRefused() throws {
        let cases = try JsonReader.read(sharedVector("agent-card/vector.json"))["cases"]!.array
        let good = cases.first { !leftOut($0) && $0["expect"]?["allowed"]?.text == "true" }!
        let card = good["card"]!.string!
        let gate = try makeCase(good).gate
        XCTAssertTrue(gate.checkAgentCard(card).allowed)
        let read = try JsonReader.read(card)
        XCTAssertFalse(gate.checkAgentCard(read.with("url", .string("https://evil.example/a2a")).text).allowed)
        XCTAssertEqual(gate.checkAgentCard(read.with("vouchCredential", .null).text).reason, GuardReason.noCredential)
        XCTAssertFalse(gate.checkAgentCard("").allowed)
    }

    func testAnOpenAICallThatWasChangedOrShownTwiceIsRefused() throws {
        let agent = try AgentIdentity.create()
        let other = try AgentIdentity.create()
        let gate = try Guard(
            Rules(target: "crm", issuers: [agent.did], sections: PinnedKeys.sections(agent)).allow("read", resource: "**"), replayStore: MemoryReplayStore(),
            log: { _ in })
        let toolCall = #"{"function":{"name":"read","arguments":"{\"id\":7}"}}"#
        let credential = try signed(agent, "a/7")
        func check(_ call: String, _ credential: String?) -> Decision {
            gate.checkOpenAIToolCall(call, credential: credential, resource: "a/{id}")
        }
        let changed = check(toolCall.replacingOccurrences(of: "7", with: "8"), credential)
        XCTAssertFalse(changed.allowed)
        XCTAssertNil(changed.arguments)
        XCTAssertFalse(check(toolCall, try signed(other, "a/7")).allowed)
        let first = check(toolCall, credential)
        XCTAssertTrue(first.allowed, first.reason ?? "")
        XCTAssertEqual(first.arguments, #"{"id":7}"#)
        XCTAssertEqual(check(toolCall, credential).reason, GuardReason.alreadyUsed)
        for bad in ["", "nope", "[]", "{}"] {
            XCTAssertFalse(check(bad, try signed(agent, "a/7")).allowed, bad)
        }
    }

    func testTheWebhookTakesOneGoodCredentialOnce() throws {
        let agent = try AgentIdentity.create()
        let gate = try Guard(
            Rules(target: "hasura", issuers: [agent.did], sections: PinnedKeys.sections(agent)).allow("hasura.request", resource: "gql"),
            replayStore: MemoryReplayStore(), log: { _ in })
        let hook = try HasuraWebhook(gate, resource: "gql")
        let credential = try agent.sign(action: "hasura.request", target: "hasura", resource: "gql")
        let header = ("vouch-credential", credential)
        XCTAssertEqual(hook.authenticate([header, header]).status, 401)
        XCTAssertEqual(hook.authenticate([]).status, 401)
        let other = try HasuraWebhook(gate, resource: "gql", header: "X-Other")
        XCTAssertEqual(other.authenticate([header]).status, 401)
        let ok = hook.authenticate([header])
        XCTAssertTrue(ok.allowed, ok.body)
        XCTAssertEqual(try JsonReader.read(ok.body)["X-Hasura-Role"]?.string, "agent_minimal")
        XCTAssertEqual(hook.authenticate([header]).status, 401)
        XCTAssertThrowsError(try HasuraWebhook(gate, resource: ""))
        XCTAssertThrowsError(try HasuraWebhook(gate, resource: "gql", roles: #"{"didRoles":1}"#))
        XCTAssertThrowsError(try HasuraWebhook(gate, resource: "gql", roles: "not json"))
    }

    private func state(_ authority: Ed25519KeyPair, _ subject: String, _ epoch: Int) throws -> String {
        let stamp = ISO8601DateFormatter()
        let now = Date()
        let request = Json.object([
            Json.Member("issuerDid", .string(authority.didKey)), Json.Member("subjectDid", .string(subject)),
            Json.Member("credentialId", .string("urn:uuid:00000000-0000-4000-8000-000000000001")),
            Json.Member("authorityEpoch", .number(String(epoch))), Json.Member("status", .string("active")),
            Json.Member("validFrom", .string(stamp.string(from: now.addingTimeInterval(-60)))),
            Json.Member("validUntil", .string(stamp.string(from: now.addingTimeInterval(600)))),
            Json.Member("seed", .string(authority.seed.base64EncodedString())),
            Json.Member(
                "verificationMethod", .string("\(authority.didKey)#\(authority.didKey.dropFirst("did:key:".count))")),
            Json.Member("created", .string(stamp.string(from: now))),
            Json.Member("postQuantum", .bool(false)),
        ])
        return try Vouch.signAuthorityState(request.text)
    }

    func testAnEpochNeedsATrustedAuthorityAndNeverGoesDown() throws {
        let authority = try Vouch.generateEd25519()
        let second = try Vouch.generateEd25519()
        let stranger = try Vouch.generateEd25519()
        XCTAssertThrowsError(try AuthorityEpochs(trusted: [String]()))
        XCTAssertThrowsError(try AuthorityEpochs(trusted: [String: String?]()))
        XCTAssertThrowsError(try AuthorityEpochs(trusted: ["did:web:no.key.example"]))
        let epochs = try AuthorityEpochs(
            trusted: [authority.didKey, second.didKey], requirePostQuantum: false)
        let subject = "did:web:agent.example"
        XCTAssertNil(epochs.epoch(subject))
        let five = try state(authority, subject, 5)
        XCTAssertThrowsError(try epochs.publish(state(stranger, subject, 9)))
        XCTAssertThrowsError(
            try epochs.publish(five.replacingOccurrences(of: #""authorityEpoch":5"#, with: #""authorityEpoch":9"#)))
        for bad in ["", "{}", "not json", "[1]"] { XCTAssertThrowsError(try epochs.publish(bad), bad) }
        XCTAssertNil(epochs.epoch(subject))
        XCTAssertEqual(try epochs.publish(five), 5)
        XCTAssertEqual(try epochs.publish(state(authority, subject, 2)), 5)
        XCTAssertEqual(try epochs.publish(state(second, subject, 3)), 5)
        XCTAssertEqual(epochs.said(subject), [authority.didKey: 5, second.didKey: 3])
    }

    func testAWorkloadIsRefusedWithoutItsBinding() throws {
        let agent = try AgentIdentity.create()
        let named = Call("read", "a/1", peerSpiffeId: "spiffe://example.org/agent")
        let none = try Guard(rules(agent), replayStore: MemoryReplayStore(), log: { _ in })
        XCTAssertEqual(none.check(try signed(agent), named).reason, GuardReason.untrustedIssuer)
        let folder = try TestFolder()
        addTeardownBlock { folder.remove() }
        let file = folder.path("bindings.json")
        let gate = try Guard(
            rules(agent), replayStore: MemoryReplayStore(), spiffe: SpiffeBindings(file: file), log: { _ in })
        for content in ["", "not json", "[1]", #"{"a":1,"a":2}"#, "[{}]"] {
            try folder.write("bindings.json", content)
            XCTAssertFalse(gate.check(try signed(agent), named).allowed, content)
        }

        // The file of a good case counts as soon as it is written, and no longer once it is broken.
        let cases = try JsonReader.read(sharedVector("guard-late/vector.json"))["cases"]!.array
        let good = cases.first {
            !leftOut($0) && $0["expect"]?["allowed"]?.text == "true"
                && $0["workspace"]?["bindings"]?.array.isEmpty == false
        }!
        let w = good["workspace"]!
        try folder.write("bindings.json", "\u{FEFF}" + w["bindings"]!.text)
        let fromFile = try makeCase(good, spiffe: SpiffeBindings(file: file, trustDomains: w["trustDomains"]?.strings))
        let decide = { fromFile.gate.settled { try fromFile.gate.decide(good["credential"]?.string, good["call"]!) } }
        XCTAssertTrue(decide().allowed, good["name"]!.string!)
        try folder.write("bindings.json", "[")
        XCTAssertFalse(decide().allowed, good["name"]!.string!)
    }

    func testASpanSaysTheDecisionAndNeverChangesIt() throws {
        let agent = try AgentIdentity.create()
        let spans = Box<[String]>([])
        let gate = try Guard(
            rules(agent), replayStore: MemoryReplayStore(), onSpan: { spans.value.append($0) }, log: { _ in })
        XCTAssertFalse(gate.check(nil, Call("read", "a/secret-name")).allowed)
        XCTAssertTrue(gate.check(try signed(agent), Call("read", "a/1")).allowed)
        XCTAssertEqual(spans.value.count, 2)
        XCTAssertEqual(try JsonReader.read(spans.value[0])["name"]?.string, "vouch.guard")
        XCTAssertFalse(spans.value.joined().contains("secret-name"))
        let failing = try Guard(
            rules(agent), replayStore: MemoryReplayStore(), onSpan: { _ in throw Boom() }, log: { _ in })
        XCTAssertTrue(failing.check(try signed(agent), Call("read", "a/1")).allowed)
        let badPartner = try Guard(
            rules(agent), replayStore: MemoryReplayStore(), onSpan: { _ in }, spanPartners: ["not a did"],
            log: { _ in })
        XCTAssertTrue(badPartner.check(try signed(agent), Call("read", "a/1")).allowed)
    }
}
