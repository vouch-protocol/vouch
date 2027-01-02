import Foundation
import XCTest

@testable import VouchCore

/// Wrapped tools and MCP calls under a job card: `VouchTools.signTools`,
/// `AgentIdentity.call`, and what a guard with its default settings says to
/// them. Mirrors tests/test_job_card_wrappers.py.
final class JobToolsTests: XCTestCase {
    private static let body = """
        {"title":"Look up 2 customers","endsIn":3600,"lines":[
        {"action":"crm_lookup","different":"customer_id","max":2},
        {"action":"send_email","max":1,"where":{"to":{"value":"asha@acme.com"}}}]}
        """
    private let mail = #"{"to":"asha@acme.com"}"#

    private struct Family {
        let owner: AgentIdentity
        let lead: AgentIdentity
        let card: String
        let gate: Guard
        let policy: String
        let store: MemoryJobStore

        func helper(_ actions: String...) throws -> AgentIdentity {
            try lead.helper(actions, options: HelperOptions(parentCredential: card))
        }

        func check(_ name: String, _ arguments: String, _ credential: String) -> Decision {
            gate.checkCall("{\"action\":\"\(name)\",\"arguments\":\(arguments),\"credential\":\(credential)}")
        }
    }

    override func setUp() {
        super.setUp()
        unsetenv("VOUCH_GRANT")
    }

    override func tearDown() {
        unsetenv("VOUCH_GRANT")
        super.tearDown()
    }

    /// The default settings, with the owner alone pinned.
    private func family() throws -> Family {
        let store = try MemoryJobStore()
        let owner = try AgentIdentity.create()
        let lead = try AgentIdentity.create()
        let card = try JobGuardTests.issue(owner, try lead.agentLine(), JobToolsTests.body, storeId: store.storeId)
        let policy = #"{"version":1,"target":"acme-dev","trust":{"roots":[""# + owner.did + #""],"keys":"#
            + (try PinnedKeys.text(owner)) + #"},"checks":{"revocation":false},"#
            + #""rules":[{"did":"*","allow":[{"action":"*","resource":"**"}]}]}"#
        let gate = try defaultGuard(policy, store)
        return Family(owner: owner, lead: lead, card: card, gate: gate, policy: policy, store: store)
    }

    private func defaultGuard(_ policy: String, _ store: MemoryJobStore,
                              _ used: MemoryReplayStore = MemoryReplayStore()) throws -> Guard {
        try Guard(Policy.parse(policy), replayStore: used, log: { _ in }, audit: .off, jobStore: store)
    }

    private func customer(_ id: String) -> String { "{\"customer_id\":\"\(id)\"}" }

    private func proofs(_ credential: String) throws -> Int {
        guard case .array(let set)? = try JsonReader.read(credential)["proof"] else { return 1 }
        return set.count
    }

    private func intent(_ credential: String, _ name: String) throws -> String? {
        try JsonReader.read(credential)["credentialSubject"]?["intent"]?[name]?.string
    }

    /// Run one wrapped tool: the credential it was given.
    private func run(_ agent: AgentIdentity, _ name: String, _ arguments: String,
                     _ options: SignToolsOptions = SignToolsOptions()) throws -> String {
        let tools = VouchTools.signTools(agent, [name: { _, credential in credential }], options: options)
        return try XCTUnwrap(tools[name])(arguments)
    }

    private func assertRefused(_ why: String, _ agent: AgentIdentity, _ name: String, _ arguments: String,
                               _ options: SignToolsOptions = SignToolsOptions(), line: UInt = #line) {
        XCTAssertThrowsError(try run(agent, name, arguments, options), line: line) { error in
            let said = (error as? SigningRefused)?.message ?? "\(error)"
            XCTAssertTrue(said.contains(why), said, line: line)
        }
    }

    private func code(_ decision: Decision) -> String {
        decision.allowed ? "allowed" : decision.code ?? decision.detail ?? decision.reason ?? ""
    }

    func testALeadAndItsHelpersShareOneLimit() throws {
        let job = try family()
        let lead = try run(job.lead, "crm_lookup", customer("C1"), SignToolsOptions(parentCredential: job.card))
        XCTAssertEqual(try intent(lead, "target"), "acme-dev")
        let cardResource = try XCTUnwrap(intent(job.card, "resource"))
        XCTAssertTrue(try XCTUnwrap(intent(lead, "resource")).hasPrefix(cardResource + "/sha256:"))
        XCTAssertEqual(try proofs(lead), 2)
        XCTAssertEqual(code(job.check("crm_lookup", customer("C1"), lead)), "allowed")
        // A template says nothing under a card: the call signs its own arguments.
        let helper = try run(job.helper("crm_lookup"), "crm_lookup", customer("C2"),
                             SignToolsOptions(resource: "customers/{customer_id}"))
        XCTAssertEqual(code(job.check("crm_lookup", customer("C2"), helper)), "allowed")
        let over = try run(job.helper("crm_lookup"), "crm_lookup", customer("C3"))
        XCTAssertEqual(code(job.check("crm_lookup", customer("C3"), over)), "job_full")
    }

    func testACallOutsideTheCardOrTheGrantDoesNotRun() throws {
        let job = try family()
        let under = SignToolsOptions(parentCredential: job.card)
        let helper = try job.helper("crm_lookup")
        assertRefused("outside the job card", job.lead, "deploy", "{}", under)
        assertRefused("outside the job card", job.lead, "send_email", #"{"to":"eve@evil.com"}"#, under)
        assertRefused("it cannot be signed under the grant", helper, "send_email", mail)
        // Adversarial: the lead's own, wider grant is for the lead alone.
        assertRefused("it cannot be signed under the grant", helper, "send_email", mail, under)
        assertRefused("it cannot be signed under the grant", helper, "crm_lookup", customer("C1"),
                      SignToolsOptions(target: "prod"))
    }

    /// At a guard that pins the card's owner and checks the caller's workload,
    /// the binding is held to the rule the call was checked under: both proofs,
    /// with the lead's ML-DSA key named by the card, pinned, or published in its
    /// DID document. A lead whose ML-DSA key nothing names is refused.
    func testACallUnderAPinnedCardIsCheckedAgainstItsWorkload() throws {
        let binding = "the SPIFFE binding did not verify"
        let call = "signature, issuer binding, or validity window failed"
        for (known, bothOnBinding, bothOnCall, workload, detail) in [
            ("no", true, true, "lead", call),
            ("named", true, true, "lead", nil), ("named", false, true, "lead", binding),
            ("named", true, false, "lead", call),
            ("named", true, true, "other", "the mTLS peer SPIFFE ID does not match the binding"),
            ("pinned", true, true, "lead", nil), ("pinned", false, true, "lead", binding),
            ("pinned", true, false, "lead", call), ("published", true, true, "lead", nil),
            ("published", false, true, "lead", binding), ("published", true, false, "lead", call),
        ] as [(String, Bool, Bool, String, String?)] {
            let decision = try atWorkload(known, bothOnBinding, bothOnCall, workload)
            XCTAssertEqual(decision.allowed, detail == nil, known)
            XCTAssertEqual(decision.detail, detail, known)
        }
    }

    /// What the guard says. `known` is how it knows the lead's ML-DSA key. The
    /// binding and the call each carry both proofs, or the Ed25519 one alone.
    private func atWorkload(
        _ known: String, _ bothOnBinding: Bool, _ bothOnCall: Bool, _ workload: String
    ) throws -> Decision {
        let store = try MemoryJobStore()
        let owner = try AgentIdentity.create()
        let lead = try AgentIdentity.create(domain: known == "published" ? "lead.example.com" : nil)
        let did = lead.did
        let card = try JobGuardTests.issue(
            owner, known == "named" ? try lead.agentLine() : did, JobToolsTests.body, storeId: store.storeId)
        let call = try run(lead, "crm_lookup", customer("C1"), SignToolsOptions(parentCredential: card))
        XCTAssertEqual(try proofs(call), 2)

        let now = Guard.protocolTime(Date())
        let until = Guard.protocolTime(Date().addingTimeInterval(3600))
        let own = try XCTUnwrap(lead.mldsaKeys)
        let binding = try VouchRobotics.signRobotPostQuantum(
            """
            {"@context":["https://www.w3.org/ns/credentials/v2","https://vouch-protocol.com/contexts/v1"],\
            "type":["VerifiableCredential","VouchSpiffeBinding"],"id":"urn:uuid:5f0c6f5e-8d2a-4f7e-9a51-0b6f2c1d7e42",\
            "issuer":"\(did)","validFrom":"\(now)","validUntil":"\(until)",\
            "credentialSubject":{"id":"\(did)","spiffeId":"spiffe://example.org/lead","trustDomain":"example.org"}}
            """,
            ed25519Seed: lead.seedData, mldsaSecret: XCTUnwrap(Data(base64Encoded: own.secret)),
            mldsaPublic: XCTUnwrap(Data(base64Encoded: own.publicKey)), created: now)

        let keys = [
            try Multikey.encodeEd25519Public(lead.publicKey), try Multikey.encodeMldsaPublic(XCTUnwrap(lead.mldsaPublicKey)),
        ]
        let methods = keys.enumerated().map {
            "{\"id\":\"\(did)#key-\($0.offset + 1)\",\"type\":\"Multikey\",\"controller\":\"\(did)\",\"publicKeyMultibase\":\"\($0.element)\"}"
        }
        let document = """
            {"id":"\(did)","verificationMethod":[\(methods.joined(separator: ","))],\
            "assertionMethod":["\(did)#key-1","\(did)#key-2"]}
            """
        let pins = known == "pinned" ? try PinnedKeys.text(owner, lead) : try PinnedKeys.text(owner)
        let policy = """
            {"version":1,"target":"acme-dev","trust":{"roots":["\(owner.did)"],"keys":\(pins)},\
            "checks":{"revocation":false},"rules":[{"did":"*","allow":[{"action":"*","resource":"**"}]}]}
            """
        let gate = try Guard(
            Policy.parse(policy), replayStore: MemoryReplayStore(),
            fetchDocument: known == "published" ? { _ in document } : nil,
            spiffe: SpiffeBindings(bindings: [bothOnBinding ? binding : firstProofAlone(binding)]),
            log: { _ in }, audit: .off, jobStore: store)
        let sent = bothOnCall ? call : try firstProofAlone(call)
        return gate.checkCall(
            "{\"action\":\"crm_lookup\",\"arguments\":\(customer("C1")),\"credential\":\(sent)}",
            peerSpiffeId: "spiffe://example.org/\(workload)")
    }

    private func firstProofAlone(_ signed: String) throws -> String {
        guard case .object(let members) = try JsonReader.read(signed) else { throw VouchError.Core(message: "no object") }
        return Json.object(members.map { $0.name == "proof" ? Json.Member("proof", $0.value.array[0]) : $0 }).text
    }

    func testAChangedArgumentIsRefused() throws {
        let job = try family()
        let call = try run(job.helper("crm_lookup"), "crm_lookup", customer("C1"))
        let decision = job.check("crm_lookup", customer("C9"), call)
        XCTAssertFalse(decision.allowed)
        XCTAssertEqual(decision.detail, "intent.resource does not match these arguments")
    }

    func testBothSignaturesUnlessToldOneAndWithNoCard() throws {
        let job = try family()
        let both = try run(job.helper("crm_lookup"), "crm_lookup", customer("C1"))
        XCTAssertEqual(try proofs(both), 2)
        let one = try run(job.helper("crm_lookup"), "crm_lookup", customer("C1"), SignToolsOptions(postQuantum: false))
        XCTAssertEqual(try proofs(one), 1)
        let ordinary = try run(job.owner, "crm_lookup", #"{"id":"r/1"}"#)
        XCTAssertEqual(try proofs(ordinary), 2)
        XCTAssertEqual(try intent(ordinary, "target"), "agent:tool-call")
        XCTAssertEqual(try intent(ordinary, "resource"), "r/1")
    }

    func testTheGrantHeldComesBeforeTheOneVouchGrantNames() throws {
        let job = try family()
        let helper = try job.helper("crm_lookup")
        let other = try job.owner.delegate(to: helper.did, action: "crm_lookup", target: "elsewhere", resource: "db")
        let file = FileManager.default.temporaryDirectory.appendingPathComponent("grant-\(UUID().uuidString).json")
        XCTAssertTrue(FileManager.default.createFile(
            atPath: file.path, contents: Data(other.utf8), attributes: [.posixPermissions: 0o600]))
        defer { try? FileManager.default.removeItem(at: file) }
        setenv("VOUCH_GRANT", file.path, 1)
        let held = try run(helper, "crm_lookup", customer("C1"))
        XCTAssertEqual(code(job.check("crm_lookup", customer("C1"), held)), "allowed")
        let given = try run(helper, "crm_lookup", customer("C1"),
                            SignToolsOptions(resource: "db/{customer_id}", parentCredential: other))
        XCTAssertEqual(try intent(given, "resource"), "db/C1")
        XCTAssertEqual(try proofs(given), 2)
    }

    /// A card is signed under the grant given or none: never under the chain an
    /// identity holds, nor the one VOUCH_GRANT names, which are for calls.
    func testAnAgentCardIsSignedUnderNoGrantItHolds() throws {
        let job = try family()
        let helper = try job.helper("crm_lookup")
        let other = try job.owner.delegate(to: helper.did, action: "operate", target: "elsewhere", resource: "a2a:agent-card")
        let file = FileManager.default.temporaryDirectory.appendingPathComponent("card-grant-\(UUID().uuidString).json")
        XCTAssertTrue(FileManager.default.createFile(
            atPath: file.path, contents: Data(other.utf8), attributes: [.posixPermissions: 0o600]))
        defer { try? FileManager.default.removeItem(at: file) }
        setenv("VOUCH_GRANT", file.path, 1)
        let signed = try helper.signAgentCard(#"{"name":"Billing","url":"https://agents.acme.example/a2a"}"#)
        let card = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(signed.utf8)) as? [String: Any])
        let credential = String(decoding: try JSONSerialization.data(
            withJSONObject: try XCTUnwrap(card["vouchCredential"])), as: UTF8.self)
        XCTAssertFalse(credential.contains("parentGrantDigest"), credential)
        XCTAssertFalse(credential.contains("delegationChain"), credential)
    }

    func testTheGuardGivenCountsEachCallHere() throws {
        let job = try family()
        var here = SignToolsOptions()
        here.guard = job.gate
        let first = try job.helper("crm_lookup")
        _ = try run(first, "crm_lookup", customer("C1"), here)
        _ = try run(job.helper("crm_lookup"), "crm_lookup", customer("C2"), here)
        assertRefused("the guard refused it: job limit reached", first, "crm_lookup", customer("C3"), here)
        assertRefused("this call is under none", job.owner, "crm_lookup", customer("C4"), here)
    }

    func testAHelpersMcpCallIsSignedUnderItsCard() throws {
        let job = try family()
        let schema = #"{"type":"object","properties":{"customer_id":{"type":"string"},"#
            + #""fields":{"type":"string","default":"all"}}}"#
        var codes: [String] = []
        var signatures: [Int] = []
        func session(_ name: String) -> McpSession {
            McpSession(
                listTools: { _ in
                    "{\"tools\":[{\"name\":\"\(name)\",\"inputSchema\":\(schema),"
                        + #""_meta":{"com.vouch-protocol/intent":{"resource":"customers/{customer_id}"}}}]}"#
                },
                callTool: { request in
                    let sent = try XCTUnwrap(JsonReader.read(request.meta)["com.vouch-protocol/credential"])
                    signatures.append(try self.proofs(sent.text))
                    let call = "{\"name\":\"\(request.name)\",\"arguments\":\(request.arguments),\"_meta\":\(request.meta)}"
                    let decision: Decision = job.gate.checkToolCall(
                        call, resource: "customers/{customer_id}", inputSchema: schema)
                    codes.append(self.code(decision))
                    return "{}"
                })
        }
        let helper = try job.helper("crm_lookup")
        // The target comes from the card, so nobody has to say it.
        for id in ["C1", "C2", "C3"] {
            _ = try helper.call(session("crm_lookup"), "crm_lookup", arguments: customer(id))
        }
        XCTAssertEqual(codes, ["allowed", "allowed", "job_full"])
        _ = try helper.call(session("crm_lookup"), "crm_lookup", arguments: customer("C1"), postQuantum: false)
        XCTAssertEqual(signatures, [2, 2, 2, 1])
        XCTAssertThrowsError(try helper.call(session("send_email"), "send_email", arguments: customer("C1"))) {
            XCTAssertTrue($0 is CallNotSent, "\($0)")
        }
        XCTAssertEqual(codes.count, 4)
    }

    func testAnOpenAICallUnderACardIsCounted() throws {
        let job = try family()
        let helper = try job.helper("crm_lookup")
        var codes: [String] = []
        for id in ["C1", "C2", "C3"] {
            let asked = Json.object([Json.Member("function", .object([
                Json.Member("name", .string("crm_lookup")), Json.Member("arguments", .string(customer(id))),
            ]))])
            codes.append(code(job.gate.checkOpenAIToolCall(
                asked.text, credential: try run(helper, "crm_lookup", customer(id)))))
        }
        XCTAssertEqual(codes, ["allowed", "allowed", "job_full"])
    }

    func testAToolWrappedTwiceKeepsEachSignerAndGrant() throws {
        let job = try family()
        let tools: [String: (String, String) throws -> String] = ["crm_lookup": { _, credential in credential }]
        var options = SignToolsOptions(parentCredential: job.card)
        let first = VouchTools.signTools(job.lead, tools, options: options)
        options.parentCredential = nil
        let second = VouchTools.signTools(job.owner, tools, options: options)
        let other = try XCTUnwrap(second["crm_lookup"])(customer("C1"))
        let call = try XCTUnwrap(first["crm_lookup"])(customer("C1"))
        XCTAssertEqual(try JsonReader.read(other)["issuer"]?.string, job.owner.did)
        XCTAssertEqual(try JsonReader.read(call)["issuer"]?.string, job.lead.did)
        XCTAssertEqual(code(job.check("crm_lookup", customer("C1"), call)), "allowed")
    }

    func testTheToolRunsWithEveryArgumentThatWasSigned() throws {
        let job = try family()
        let given = #"{"_private":"p","customer_id":"C1","self":"s","target":"t"}"#
        let helper = try job.helper("crm_lookup")
        var got = ""
        var credential = ""
        let tools = VouchTools.signTools(helper, ["crm_lookup": { arguments, signed in
            (got, credential) = (arguments, signed)
            return ""
        }])
        _ = try XCTUnwrap(tools["crm_lookup"])(given)
        XCTAssertEqual(got, given)
        let cardId = String(try XCTUnwrap(intent(job.card, "resource")).dropFirst("job:".count))
        XCTAssertEqual(try intent(credential, "resource"), try Job.callResource(cardId: cardId, arguments: got))
        // An argument that cannot be signed: the call does not run.
        for bad in [#""credential":"x""#, #""n":1e300"#, #""Customer_ID":"C2""#] {
            XCTAssertThrowsError(try run(helper, "crm_lookup", "{\"customer_id\":\"C1\",\(bad)}"), bad)
        }
    }

    func testALeadSignsUnderTheCardItKeeps() throws {
        let job = try family()
        _ = try job.helper("crm_lookup")
        // What is not on the card does not run, and is not signed.
        assertRefused("outside the job card", job.lead, "deploy", #"{"id":"r/1"}"#)
        XCTAssertThrowsError(try job.lead.sign(action: "read", target: "db", resource: "r/1"))
        XCTAssertThrowsError(try job.lead.delegate(to: job.owner.did, action: "read", target: "db", resource: "r"))
        let call = try run(job.lead, "crm_lookup", customer("C1"))
        XCTAssertEqual(try proofs(call), 2)
        XCTAssertEqual(code(job.check("crm_lookup", customer("C1"), call)), "allowed")
        // Its next helper and signed call need no card.
        _ = try job.lead.helper(["crm_lookup"])
        XCTAssertEqual(code(job.gate.checkCall(try job.lead.signCall("crm_lookup", arguments: customer("C1")))), "allowed")
        // The same agent, loaded again, holds no card: it signs an ordinary call.
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("vouch-\(UUID().uuidString)")
        setenv("VOUCH_DIR", folder.path, 1)
        setenv("VOUCH_KEY_PASSPHRASE", "pass", 1)
        defer {
            unsetenv("VOUCH_DIR")
            unsetenv("VOUCH_KEY_PASSPHRASE")
            try? FileManager.default.removeItem(at: folder)
        }
        _ = try job.lead.save(passphrase: "pass")
        let own = try run(AgentIdentity.load(did: job.lead.did), "deploy", #"{"id":"r/1"}"#)
        XCTAssertEqual(try JsonReader.read(own)["issuer"]?.string, job.lead.did)
        XCTAssertEqual(try intent(own, "resource"), "r/1")
        XCTAssertEqual(try proofs(own), 2)
    }

    func testAReplicasToolsSignUnderItsGrant() throws {
        let replica = try AgentIdentity.create().issueReplica(action: "read", target: "crm", resource: "customers").replica
        let call = try run(replica, "read", #"{"id":"customers/7"}"#)
        XCTAssertEqual(try intent(call, "target"), "crm")
        XCTAssertEqual(try intent(call, "resource"), "customers/7")
        XCTAssertNotNil(try JsonReader.read(call)["credentialSubject"]?["delegationChain"])
        XCTAssertEqual(try proofs(call), 2)
        assertRefused("was not run", replica, "read", #"{"id":"orders/1"}"#)
        assertRefused("was not run", replica, "delete", #"{"id":"customers/7"}"#)
    }

    private func schema(_ names: [String]) -> String {
        Json.object([
            Json.Member("type", .string("object")),
            Json.Member("properties", .object(names.map { Json.Member($0, .object([])) })),
        ]).text
    }

    func testACallUnderACardFitsTheToolTheServerLists() throws {
        let job = try family()
        let helper = try job.helper("crm_lookup")
        let extra = #"{"customer_id":"C1","note":"n"}"#
        let notTaken = "the call has an argument this tool does not take"
        let notListed = "this tool takes any argument, and the call has one that the tool does not list"
        func send(_ arguments: String, _ names: [String]) throws {
            let session = McpSession(
                listTools: { _ in
                    "{\"tools\":[{\"name\":\"crm_lookup\",\"inputSchema\":\(self.schema(names)),"
                        + #""_meta":{"com.vouch-protocol/intent":{"arguments":"all"}}}]}"#
                },
                callTool: { _ in "{}" })
            _ = try helper.call(session, "crm_lookup", arguments: arguments)
        }
        XCTAssertThrowsError(try send(extra, ["customer_id"])) {
            XCTAssertTrue(($0 as? CallNotSent)?.message.contains(notTaken) ?? false, "\($0)")
        }
        XCTAssertThrowsError(try send(#"{"client":"C1"}"#, ["client", "note"])) {
            XCTAssertTrue(($0 as? CallNotSent)?.message.contains("the call has no 'customer_id', which the job card rules on") ?? false, "\($0)")
        }
        try send(extra, ["customer_id", "note"])

        // The guard holds a call signed elsewhere to the same.
        func checked(_ schema: String?) throws -> Decision {
            let request = try JsonReader.read(helper.signCall("crm_lookup", arguments: extra))
            let credential = try XCTUnwrap(request["credential"]).text
            return job.gate.checkToolCall(
                "{\"name\":\"crm_lookup\",\"arguments\":\(extra),"
                    + "\"_meta\":{\"com.vouch-protocol/credential\":\(credential)}}", inputSchema: schema)
        }
        // A tool that takes any argument gets only what it lists.
        func open(_ others: String) -> String {
            "{\"additionalProperties\":\(others)," + schema(["customer_id"]).dropFirst()
        }
        let cases: [(String?, String)] = [
            (schema(["customer_id"]), notTaken), (schema(["client", "note"]), notTaken), (schema([]), notTaken),
            (#"{"type":"object"}"#, notTaken),
            (open("true"), notListed), (open("{}"), notListed), (nil, notListed),
        ]
        for (takes, detail) in cases {
            let decision = try checked(takes)
            XCTAssertEqual(code(decision), "job_outside")
            XCTAssertEqual(decision.detail, detail, takes ?? "no schema")
        }
        XCTAssertEqual(code(try checked(schema(["customer_id", "note"]))), "allowed")
        // A function given a guard here does not say what it takes either.
        var here = SignToolsOptions()
        here.guard = job.gate
        assertRefused(notListed, helper, "crm_lookup", extra, here)
    }

    // A helper, and the lead that keeps its card, hand on a part of it: the
    // whole chain comes back, and the worker signs with it.
    func testAPartOfACardIsHandedOnAsAChain() throws {
        let job = try family()
        let helper = try job.helper("crm_lookup")
        let onCard = try XCTUnwrap(try intent(job.card, "resource"))
        func last(_ chain: String) throws -> String {
            guard case .array(let grants) = try JsonReader.read(chain), let grant = grants.last else {
                XCTFail("not a chain: \(chain)")
                return "{}"
            }
            return grant.text
        }
        for who in [helper, job.lead] {
            let worker = try AgentIdentity.create()
            let chain = try who.delegate(to: try worker.agentLine(), action: "crm_lookup", target: "acme-dev", resource: onCard)
            XCTAssertEqual(try proofs(try last(chain)), 2)
            let call = try worker.signCall(
                "crm_lookup", arguments: customer("C1"), options: SignCallOptions(parentCredential: chain))
            XCTAssertEqual(code(job.gate.checkCall(call)), "allowed")
        }
        XCTAssertThrowsError(
            try helper.delegate(to: job.owner.did, action: "send_email", target: "acme-dev", resource: onCard))
    }

    func testACountedCallThatFailsGivesTheToolsOwnError() throws {
        struct Broke: Error {}
        let job = try family()
        var here = SignToolsOptions()
        here.guard = job.gate
        let tools = VouchTools.signTools(try job.helper("crm_lookup"), ["crm_lookup": { _, _ in throw Broke() }], options: here)
        XCTAssertThrowsError(try XCTUnwrap(tools["crm_lookup"])(customer("C1"))) { XCTAssertTrue($0 is Broke) }
    }

    /// A wrapper with no guard around a tool that has one: the tool's guard
    /// still checks and counts each call.
    func testAWrapperAroundAGuardedToolLeavesItsGuardInPlace() throws {
        let job = try family()
        let helper = try job.helper("crm_lookup")
        var here = SignToolsOptions()
        here.guard = job.gate
        var runs = 0
        let inner = VouchTools.signTools(helper, ["crm_lookup": { _, _ in
            runs += 1
            return ""
        }], options: here)
        let outer = try XCTUnwrap(VouchTools.signTools(helper, ["crm_lookup": { given, _ in
            try XCTUnwrap(inner["crm_lookup"])(given)
        }])["crm_lookup"])
        _ = try outer(customer("C1"))
        _ = try outer(customer("C2"))
        XCTAssertThrowsError(try outer(customer("C3"))) {
            XCTAssertTrue("\($0)".contains("job limit reached"), "\($0)")
        }
        XCTAssertEqual(runs, 2)
    }

    private final class Runs { var count = 0 }

    /// A tool signed with one guard, inside one signed with another. It calls
    /// the inner one a number of times, and `runs` says how often the tool ran.
    private func nested(_ agent: AgentIdentity, _ name: String, _ outer: Guard, _ inner: Guard,
                        times: Int = 1, _ runs: Runs) throws -> (String) throws -> String {
        var (around, inside) = (SignToolsOptions(), SignToolsOptions())
        (around.guard, inside.guard) = (outer, inner)
        let tool = try XCTUnwrap(VouchTools.signTools(agent, [name: { _, _ in
            runs.count += 1
            return ""
        }], options: inside)[name])
        return try XCTUnwrap(VouchTools.signTools(agent, [name: { given, _ in
            for _ in 0..<times { _ = try tool(given) }
            return ""
        }], options: around)[name])
    }

    func testTheSameGuardTwiceChecksAndCountsOnce() throws {
        var job = try family()
        var runs = Runs()
        var send = try nested(job.helper("send_email"), "send_email", job.gate, job.gate, runs)
        _ = try send(mail)
        XCTAssertEqual(runs.count, 1)
        XCTAssertThrowsError(try send(mail))
        XCTAssertEqual(runs.count, 1)
        // Adversarial: a second call inside the first one counts.
        job = try family()
        runs = Runs()
        send = try nested(job.helper("send_email"), "send_email", job.gate, job.gate, times: 2, runs)
        XCTAssertThrowsError(try send(mail)) { XCTAssertTrue("\($0)".contains("job limit reached"), "\($0)") }
        XCTAssertEqual(runs.count, 1)
    }

    private let stillCounts = ". Another guard let it through first, so the call still counts"

    func testTwoGuardsBothCheck() throws {
        let job = try family()
        let helper = try job.helper("crm_lookup")
        let refuses = try defaultGuard(job.policy, MemoryJobStore())
        let runs = Runs()
        for (outer, inner) in [(refuses, job.gate), (job.gate, refuses)] {
            let look = try nested(helper, "crm_lookup", outer, inner, runs)
            XCTAssertThrowsError(try look(customer("C1"))) {
                XCTAssertTrue("\($0)".contains("the guard refused it"), "\($0)")
                XCTAssertEqual("\($0)".contains(stillCounts), inner === refuses, "\($0)")
            }
            XCTAssertEqual(runs.count, 0)
        }
    }

    func testTwoGuardsWithOneStoreCountTheCallOnce() throws {
        for (sameReplay, times) in [(true, 1), (false, 1), (true, 2), (false, 2)] {
            let job = try family()
            let used = MemoryReplayStore()
            let first = try defaultGuard(job.policy, job.store, used)
            let second = try defaultGuard(job.policy, job.store, sameReplay ? used : MemoryReplayStore())
            let runs = Runs()
            let send = try nested(job.helper("send_email"), "send_email", first, second, times: times, runs)
            if times == 1 { _ = try send(mail) }
            // Adversarial: the next call, inside the first one or after it, counts.
            XCTAssertThrowsError(try send(mail)) { XCTAssertTrue("\($0)".contains("job limit reached"), "\($0)") }
            XCTAssertEqual(runs.count, 1)
        }
    }

    func testTwoGuardsWithAStoreEachCountInEach() throws {
        let job = try family()
        let helper = try job.helper("send_email")
        let other = try defaultGuard(job.policy, MemoryJobStore(storeId: job.store.storeId))
        let runs = Runs()
        _ = try nested(helper, "send_email", job.gate, other, runs)(mail)
        XCTAssertEqual(runs.count, 1)
        for gate in [job.gate, other] {
            let next = try helper.signCall("send_email", arguments: mail)
            XCTAssertEqual(gate.checkCall(next).reason, "job limit reached")
        }
    }

    /// One tool, signed with a guard.
    private func guarded(_ agent: AgentIdentity, _ name: String, _ gate: Guard,
                         _ run: @escaping (String, String) throws -> String) throws -> (String) throws -> String {
        var options = SignToolsOptions()
        options.guard = gate
        return try XCTUnwrap(VouchTools.signTools(agent, [name: run], options: options)[name])
    }

    /// Adversarial: the credential was shown to a guard before the tool's second
    /// guard sees it, so a store that only the second one has knows it.
    func testASecondGuardRefusesACredentialUsedOrCountedElsewhere() throws {
        for sameReplay in [false, true] {
            let job = try family()
            let helper = try job.helper("send_email")
            let used = MemoryReplayStore()
            let alike = try MemoryJobStore(storeId: job.store.storeId)
            let shown = try defaultGuard(job.policy, alike)
            let second = sameReplay ? try defaultGuard(job.policy, alike, used) : shown
            let runs = Runs()
            let inner = try guarded(helper, "send_email", second) { _, _ in
                runs.count += 1
                return ""
            }
            let outer = try guarded(helper, "send_email", defaultGuard(job.policy, job.store, used)) {
                given, credential in
                let seen = shown.checkCall(
                    "{\"action\":\"send_email\",\"arguments\":\(given),\"credential\":\(credential)}")
                XCTAssertTrue(seen.allowed)
                return try inner(given)
            }
            XCTAssertThrowsError(try outer(mail)) {
                XCTAssertTrue("\($0)".contains("the guard refused it"), "\($0)")
            }
            XCTAssertEqual(runs.count, 0)
        }
    }

    func testAToolThatHidesARefusalGivesNoAnswer() throws {
        let job = try family()
        let helper = try job.helper("crm_lookup")
        let refuses = try defaultGuard(job.policy, MemoryJobStore())
        let inner = try guarded(helper, "crm_lookup", refuses) { _, _ in
            XCTFail("the tool ran")
            return ""
        }
        let outer = try guarded(helper, "crm_lookup", job.gate) { given, _ in
            XCTAssertThrowsError(try inner(given))
            return "an answer"
        }
        XCTAssertThrowsError(try outer(customer("C1"))) {
            XCTAssertTrue("\($0)".contains(stillCounts), "\($0)")
        }
    }

    private final class Itself { var call: ((String) throws -> String)? }

    func testAToolThatCallsItselfCountsEachTime() throws {
        let job = try family()
        let (itself, runs) = (Itself(), Runs())
        let send = try guarded(job.helper("send_email"), "send_email", job.gate) { given, _ in
            runs.count += 1
            guard runs.count < 4, let again = itself.call else { return "" }
            return try again(given)
        }
        itself.call = send
        XCTAssertThrowsError(try send(mail)) { XCTAssertTrue("\($0)".contains("job limit reached"), "\($0)") }
        XCTAssertEqual(runs.count, 1)
    }

    private final class Seen { var credentials: [String] = [] }

    func testANewCallMadeInsideAToolIsSignedAndCounted() throws {
        let job = try family()
        let (itself, seen) = (Itself(), Seen())
        let look = try guarded(job.helper("crm_lookup"), "crm_lookup", job.gate) { _, credential in
            XCTAssertFalse(seen.credentials.contains(credential))
            seen.credentials.append(credential)
            guard seen.credentials.count < 4, let again = itself.call else { return "" }
            return try again("{\"customer_id\":\"C\(seen.credentials.count + 1)\"}")
        }
        itself.call = look
        // Adversarial: the card allows two customers, and the third is refused.
        XCTAssertThrowsError(try look(customer("C1"))) {
            XCTAssertTrue("\($0)".contains("job limit reached"), "\($0)")
        }
        XCTAssertEqual(seen.credentials.count, 2)
    }
}
