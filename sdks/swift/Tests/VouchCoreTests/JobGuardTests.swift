import Foundation
import XCTest

@testable import VouchCore

/// The Swift guard counts calls under a job card through the core's guard loop:
/// the core says each step (mark, late checks, take, answer), the guard only
/// marks and asks the store, and a refused call takes no slot.
final class JobGuardTests: XCTestCase {
    private static let body = """
        {"title":"Look up 2 customers","endsIn":3600,"lines":[
        {"action":"crm_lookup","different":"customer_id","max":2},
        {"action":"run_tests"},
        {"action":"deploy","ask":true},
        {"action":"send_email","max":1,"where":{"to":{"value":"asha@acme.com"}}}]}
        """

    private struct Family {
        let owner: AgentIdentity
        let agent: AgentIdentity
        let card: String
        let cardId: String
        let gate: Guard

        func sign(_ action: String, _ arguments: String, card: String? = nil) throws -> String {
            try agent.sign(
                action: action, target: "acme-dev",
                resource: Job.callResource(cardId: cardId, arguments: arguments),
                options: SignOptions(parentCredential: card ?? self.card))
        }

        func check(_ action: String, _ arguments: String, _ credential: String) throws -> Decision {
            gate.check(
                credential,
                Call(action, try Job.callResource(cardId: cardId, arguments: arguments), arguments: arguments))
        }

        /// Sign a call and check it: `allowed`, or the refusal's code.
        func code(_ action: String, _ arguments: String) throws -> String {
            let decision = try check(action, arguments, try sign(action, arguments))
            return decision.allowed ? "allowed" : decision.code ?? decision.reason ?? "?"
        }
    }

    /// The owner signs the card, as `issueJobCard` does in the other SDKs.
    static func issue(_ owner: AgentIdentity, _ agentDid: String, _ body: String, storeId: String) throws -> String {
        let now = Guard.protocolTime(Date())
        // An owner with an ML-DSA key names it on the card and signs with both.
        let named = try owner.mldsaPublicKey.map { #""mldsaPublicKey":"\#(try Multikey.encodeMldsaPublic($0))","# } ?? ""
        let issued = try JsonReader.read(
            Job.rule(
                "job.issue",
                """
                {\(named)"body":\(body),"cardId":"\(try Job.newIds().cardId)","storeId":"\(storeId)","nowIso":"\(now)",\
                "ownerDid":"\(owner.did)","agentDid":"\(agentDid)","target":"acme-dev"}
                """))
        return try owner.signRoot(
            intent: issued["intent"]!, now: now, validFrom: issued["validFrom"]!.string!,
            validSeconds: issued["validSeconds"]!)
    }

    private func family(_ store: JobStore?, storeId: String? = nil, audit: Audit = .off) throws -> Family {
        let owner = try AgentIdentity.create()
        let agent = try AgentIdentity.create()
        let card = try JobGuardTests.issue(
            owner, agent.did, JobGuardTests.body, storeId: try storeId ?? store?.storeId ?? Job.newIds().storeId)
        let resource = try XCTUnwrap(JsonReader.read(card)["credentialSubject"]?["intent"]?["resource"]?.string)
        return try family(owner: owner, agent: agent, card: card, resource: resource, store: store, audit: audit)
    }

    private func family(
        owner: AgentIdentity, agent: AgentIdentity, card: String, resource: String, store: JobStore?,
        audit: Audit = .off
    ) throws -> Family {
        let policy = """
            {"version":1,"target":"acme-dev","trust":{"roots":["\(owner.did)"],"keys":\(try PinnedKeys.text(owner, agent))},"checks":{"revocation":false},
             "rules":[{"did":"*","allow":[{"action":"*","resource":"**"}]}]}
            """
        let gate = try Guard(
            Policy.parse(policy), replayStore: MemoryReplayStore(), log: { _ in }, audit: audit, jobStore: store)
        return Family(owner: owner, agent: agent, card: card, cardId: String(resource.dropFirst(4)), gate: gate)
    }

    func testAnOwnerWithAnMldsaKeySignsTheCardTheYesAndTheStopWithTwoProofs() throws {
        let store = try MemoryJobStore()
        let owner = try AgentIdentity.create()
        let agent = try AgentIdentity.create()
        let tools = """
            [{"name":"crm_lookup","arguments":["customer_id"]},{"name":"run_tests"},{"name":"deploy"},\
            {"name":"send_email","arguments":["to"]}]
            """
        let card = try owner.jobCard(
            "Look up 2 customers", to: agent.did, tools: tools, target: "acme-dev",
            options: JobCardOptions(store: store, approve: { _, _ in true }, suggest: { _ in JobGuardTests.body }))
        let parsed = try VJ.parse(card)
        let proofs = try XCTUnwrap(parsed["proof"]).array
        XCTAssertEqual(proofs.map { $0["cryptosuite"]?.string }, ["eddsa-jcs-2022", "mldsa44-jcs-2024"])
        let intent = try XCTUnwrap(parsed["credentialSubject"]?["intent"])
        let key = try XCTUnwrap(intent["policy"]?["job"]?["mldsaPublicKey"]?.string)
        XCTAssertEqual(try Multikey.algorithmOf(key), "ML-DSA-44")
        let resource = try XCTUnwrap(intent["resource"]?.string)
        let job = try family(owner: owner, agent: agent, card: card, resource: resource, store: store)

        XCTAssertEqual(try job.code("crm_lookup", #"{"customer_id":"C1"}"#), "allowed")
        XCTAssertEqual(try lines(store).first?["n"], .int(1))

        let prod = #"{"env":"prod"}"#
        XCTAssertEqual(try job.code("deploy", prod), "job_ask")
        let request = try VJ.parse(store.read())["requests"]!.array[0]
        let yes = try job.owner.signJobApproval(card: card, request: request.text)
        XCTAssertEqual(try VJ.parse(yes)["proof"]?.array.count, 2)
        try store.approve(1, approval: yes, card: card)
        XCTAssertEqual(try job.code("deploy", prod), "allowed")
        XCTAssertEqual(try job.code("deploy", prod), "job_ask")

        // The same card with the Ed25519 proof alone is refused. An honest signer will
        // not sign under it, so the call is put together and signed by hand.
        var stripped = parsed.object
        stripped["proof"] = proofs[0]
        let second = #"{"customer_id":"C2"}"#
        XCTAssertThrowsError(try job.sign("crm_lookup", second, card: VJ.obj(stripped).text))
        var forged = try VJ.parse(try job.sign("crm_lookup", second)).object
        forged.removeValue(forKey: "proof")
        var subject = try XCTUnwrap(forged["credentialSubject"]).object
        var link = try XCTUnwrap(subject["delegationChain"]).array[0].object
        link["parentCredential"] = .obj(stripped)
        subject["delegationChain"] = .arr([.obj(link)])
        forged["credentialSubject"] = .obj(subject)
        // Signed again with both of the agent's keys, so only the card is wrong.
        let signed = try job.agent.signBuilt(
            VJ.obj(forged).text, created: ProtocolTime.formatProtocolTime(Date()), postQuantum: true, optOut: "")
        XCTAssertFalse(try job.check("crm_lookup", second, signed).allowed)
        XCTAssertEqual(try lines(store).first?["n"], .int(1))

        let stop = try job.owner.signJobStop(card: card)
        XCTAssertEqual(try VJ.parse(stop)["proof"]?.array.count, 2)
        try store.stop(stop, card: card, now: nil)
        XCTAssertEqual(try job.code("run_tests", "{}"), "job_stopped")
    }

    private func lines(_ store: JobStore) throws -> [VJ] { try VJ.parse(store.read())["lines"]!.array }

    func testTwoCustomersAndARepeatGoThroughAndTheThirdIsFull() throws {
        let store = try MemoryJobStore()
        let job = try family(store)
        for id in ["C1", "C2", "C1"] {
            XCTAssertEqual(try job.code("crm_lookup", #"{"customer_id":"\#(id)"}"#), "allowed", id)
        }
        XCTAssertEqual(try job.code("crm_lookup", #"{"customer_id":"C3"}"#), "job_full")
        XCTAssertEqual(try lines(store).map { $0["values"] }, [.int(2)])
        XCTAssertEqual(try VJ.parse(store.read())["requests"]!.array.map { $0["kind"] }, [.str("full")])
    }

    func testAnOffCardCallIsOutsideTheCard() throws {
        let job = try family(try MemoryJobStore())
        XCTAssertEqual(try job.code("send_email", #"{"to":"eve@evil.example"}"#), "job_outside")
        // An action that is not on the card cannot even be signed under it.
        XCTAssertThrowsError(try job.sign("delete_everything", "{}"))
    }

    func testAnOverLimitCallIsFullAndTheCountStaysAtTheLimit() throws {
        let store = try MemoryJobStore()
        let job = try family(store)
        XCTAssertEqual(try job.code("send_email", #"{"to":"asha@acme.com"}"#), "allowed")
        XCTAssertEqual(try job.code("send_email", #"{"to":"asha@acme.com"}"#), "job_full")
        XCTAssertEqual(try job.code("send_email", #"{"to":"asha@acme.com"}"#), "job_full")
        XCTAssertEqual(try lines(store).map { $0["n"] }, [.int(1)])
    }

    func testAnApprovalLetsOneCallThroughAndIsNeverUsedAgain() throws {
        let store = try MemoryJobStore()
        let job = try family(store)
        let prod = #"{"env":"prod"}"#
        let first = try job.check("deploy", prod, try job.sign("deploy", prod))
        XCTAssertEqual(first.code, "job_ask")
        let request = without(try VJ.parse(store.read())["requests"]!.array[0], ["approved", "used"])
        XCTAssertEqual(request["n"], .int(1))
        let seed = try job.owner.seedData.map { String(format: "%02x", $0) }.joined()
        let approval = try jobRule(
            "approval.build",
            [
                "card": VJ.parse(job.card), "request": request, "now": .str(Guard.protocolTime(Date())),
                "seconds": .int(300), "seed": .str(seed),
                "mldsaSecretKey": .str(try XCTUnwrap(job.owner.mldsaSecretKeyB64)),
            ])["approval"]!
        try store.approve(1, approval: approval.text, card: job.card)
        let yes = try job.sign("deploy", prod)
        XCTAssertTrue(try job.check("deploy", prod, yes).allowed)
        XCTAssertEqual(try job.check("deploy", prod, try job.sign("deploy", prod)).code, "job_ask")
        let again = try job.check("deploy", prod, yes)
        XCTAssertFalse(again.allowed)
        XCTAssertEqual(again.reason, GuardReason.alreadyUsed)
        let requests = try VJ.parse(store.read())["requests"]!.array
        XCTAssertEqual(requests.map { $0["used"] }, [.bool(true), .bool(false)])
    }

    func testATamperedCardIsRefusedAndNothingIsCounted() throws {
        let store = try MemoryJobStore()
        let job = try family(store)
        let tampered = job.card.replacingOccurrences(of: #""max":2"#, with: #""max":3"#)
        XCTAssertNotEqual(tampered, job.card)
        let arguments = #"{"customer_id":"C1"}"#
        // An honest signer does not sign under it: the card does not verify.
        XCTAssertThrowsError(try job.sign("crm_lookup", arguments, card: tampered))
        // A call made under it by hand, with a good signature of its own, is
        // refused all the same.
        let honest = try JsonReader.read(try job.sign("crm_lookup", arguments))
        let unsigned = Json.object((honest.members ?? []).filter { $0.name != "proof" }).text
        let changed = unsigned.replacingOccurrences(of: #""max":2"#, with: #""max":3"#)
        XCTAssertNotEqual(changed, unsigned)
        let forged = try job.agent.signBuilt(
            changed, created: ProtocolTime.formatProtocolTime(Date()), postQuantum: true, optOut: "")
        let decision = try job.check("crm_lookup", arguments, forged)
        XCTAssertFalse(decision.allowed)
        XCTAssertEqual(try lines(store), [])
    }

    /// A last check that refuses the first call it sees, and says what it saw.
    private final class Refuser: @unchecked Sendable {
        var left = 1
        var seen: [Decision] = []

        func last(_ pending: Decision) throws -> Decision? {
            seen.append(pending)
            guard left > 0 else { return nil }
            left -= 1
            return try Decision.refused(
                .object([Json.Member("allowed", .bool(false)), Json.Member("reason", .string("not a trusted input"))]),
                issuer: pending.issuer)
        }
    }

    func testALastCheckThatRefusesUsesNoSlot() throws {
        let store = try MemoryJobStore()
        let job = try family(store)
        let refuser = Refuser()
        let arguments = #"{"customer_id":"C1"}"#
        let resource = try Job.callResource(cardId: job.cardId, arguments: arguments)
        let call = Call("crm_lookup", resource, arguments: arguments)
        let credential = try job.sign("crm_lookup", arguments)
        let refused = job.gate.check(credential, call, last: refuser.last)
        XCTAssertFalse(refused.allowed)
        XCTAssertEqual(refused.reason, "not a trusted input")
        XCTAssertEqual(refuser.seen.count, 1)
        XCTAssertTrue(refuser.seen[0].allowed)
        XCTAssertEqual(refuser.seen[0].issuer, job.agent.did)
        XCTAssertNotNil(refuser.seen[0].passport)
        XCTAssertEqual(try VJ.parse(refuser.seen[0].arguments ?? "null"), try VJ.parse(arguments))
        let held = try VJ.parse(store.read())
        XCTAssertEqual(held["lines"], .arr([]))
        XCTAssertEqual(held["requests"], .arr([]))
        // The same credential was not used up: it goes through for a good call,
        // gets the slot, and the check ran once for it.
        XCTAssertTrue(job.gate.check(credential, call, last: refuser.last).allowed)
        XCTAssertEqual(refuser.seen.count, 2)
        XCTAssertEqual(try lines(store).map { $0["n"] }, [.int(1)])
    }

    func testARefusedAskCallFilesNoRequest() throws {
        let store = try MemoryJobStore()
        let job = try family(store)
        let prod = #"{"env":"prod"}"#
        let call = Call("deploy", try Job.callResource(cardId: job.cardId, arguments: prod), arguments: prod)
        let refused = job.gate.check(try job.sign("deploy", prod), call, last: Refuser().last)
        XCTAssertEqual(refused.reason, "not a trusted input")
        XCTAssertEqual(try VJ.parse(store.read())["requests"], .arr([]))
        XCTAssertEqual(try VJ.parse(store.read())["lines"], .arr([]))
    }

    func testAMarkedCallIsNotCountedTwice() throws {
        let store = try MemoryJobStore()
        let job = try family(store)
        let arguments = #"{"customer_id":"C1"}"#
        let credential = try job.sign("crm_lookup", arguments)
        XCTAssertTrue(try job.check("crm_lookup", arguments, credential).allowed)
        XCTAssertEqual(try job.check("crm_lookup", arguments, credential).reason, GuardReason.alreadyUsed)
        XCTAssertEqual(try lines(store).map { $0["n"] }, [.int(1)])
    }

    func testArgumentsTheCredentialDidNotSignAreRefused() throws {
        let job = try family(try MemoryJobStore())
        let credential = try job.sign("crm_lookup", #"{"customer_id":"C1"}"#)
        let decision = job.gate.check(
            credential,
            Call("crm_lookup", try Job.callResource(cardId: job.cardId, arguments: #"{"customer_id":"C1"}"#),
                 arguments: #"{"customer_id":"C2"}"#))
        XCTAssertFalse(decision.allowed)
    }

    func testAToolCallUnderACardIsCounted() throws {
        let store = try MemoryJobStore()
        let job = try family(store)
        for (id, want) in [("C1", true), ("C2", true), ("C3", false)] {
            let credential = try job.sign("crm_lookup", #"{"customer_id":"\#(id)"}"#)
            let params = #"{"name":"crm_lookup","arguments":{"customer_id":"\#(id)","credential":\#(credential)}}"#
            let decision = job.gate.checkToolCall(params, schemaDefaults: "{}")
            XCTAssertEqual(decision.allowed, want, "\(id): \(decision.reason ?? "") \(decision.note ?? "")")
            if want { XCTAssertEqual(try VJ.parse(decision.arguments ?? "null"), .obj(["customer_id": .str(id)])) }
            else { XCTAssertEqual(decision.code, "job_full") }
        }
    }

    func testWithNoStoreAndNoFolderEveryCallIsRefused() throws {
        try withVouchDir { _ in
            let job = try family(nil)
            XCTAssertEqual(try job.code("crm_lookup", #"{"customer_id":"C1"}"#), "job_store_unavailable")
            XCTAssertEqual(try job.code("run_tests", "{}"), "job_store_unavailable")
        }
    }

    func testAStoppedStoreStopsEveryCall() throws {
        let store = try MemoryJobStore()
        let job = try family(store)
        try store.stop()
        XCTAssertEqual(try job.code("run_tests", "{}"), "job_stopped")
        XCTAssertEqual(try job.code("crm_lookup", #"{"customer_id":"C1"}"#), "job_stopped")
    }

    func testWithNoJobStoreTheGuardCountsInTheCardsFolder() throws {
        try withVouchDir { folder in
            let storeId = try Job.newIds().storeId
            let made = try FileJobStore(storeId: storeId, create: true)
            XCTAssertEqual(made.folder, URL(fileURLWithPath: folder + "/jobs/" + storeId).standardizedFileURL.path)
            let job = try family(nil, storeId: storeId)
            XCTAssertEqual(try job.code("crm_lookup", #"{"customer_id":"C1"}"#), "allowed")
            XCTAssertEqual(try job.code("run_tests", "{}"), "allowed")
            XCTAssertEqual(try lines(FileJobStore(storeId: storeId)).map { $0["n"] }, [.int(1)])
        }
    }

    func testACallThatIsNoJobAsksNoStore() throws {
        final class Untouchable: JobStore {
            let storeId = "st_none"
            func take(_ check: String, arguments: String, now: String?) throws -> String { XCTFail("taken"); return "{}" }
            func free(_ check: String) throws -> String { XCTFail("freed"); return "{}" }
            func stop(_ stop: String?, card: String?, now: String?) throws {}
            func read() throws -> String { "{}" }
            func approve(_ n: Int, approval: String, card: String, now: String?) throws {}
        }
        let agent = try AgentIdentity.create()
        let policy = """
            {"version":1,"target":"crm","trust":{"issuers":["\(agent.did)"],"keys":\(try PinnedKeys.text(agent))},
             "rules":[{"did":"\(agent.did)","allow":[{"action":"read","resource":"customers/**"}]}]}
            """
        let gate = try Guard(
            Policy.parse(policy), replayStore: MemoryReplayStore(), log: { _ in }, audit: .off, jobStore: Untouchable())
        let credential = try agent.sign(action: "read", target: "crm", resource: "customers/7")
        XCTAssertTrue(gate.check(credential, Call("read", "customers/7")).allowed)
    }

    func testTheOwnerSignsAYesAndAStopWithTheirOwnIdentity() throws {
        let store = try MemoryJobStore()
        let job = try family(store)
        let prod = #"{"env":"prod"}"#
        XCTAssertEqual(try job.code("deploy", prod), "job_ask")
        let request = try VJ.parse(store.read())["requests"]!.array[0].text
        // Adversarial: the agent cannot sign the owner's yes or stop.
        XCTAssertThrowsError(
            try store.approve(1, approval: try job.agent.signJobApproval(card: job.card, request: request), card: job.card))
        try store.approve(1, approval: try job.owner.signJobApproval(card: job.card, request: request), card: job.card)
        XCTAssertEqual(try job.code("deploy", prod), "allowed")
        XCTAssertThrowsError(try store.stop(try job.agent.signJobStop(card: job.card), card: job.card, now: nil))
        try store.stop(try job.owner.signJobStop(card: job.card), card: job.card, now: nil)
        XCTAssertEqual(try job.code("run_tests", "{}"), "job_stopped")
    }

    func testACallWhoseRequiredAuditEntryCannotBeWrittenTakesNoSlot() throws {
        if getuid() == 0 { return }  // root writes anywhere
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("vouch-job-audit-\(UUID().uuidString)").path
        try FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(atPath: folder) }
        let trail = folder + "/audit.jsonl"
        let store = try MemoryJobStore()
        let job = try family(store, audit: .file(trail, required: true))
        let args = #"{"to":"asha@acme.com"}"#
        let credential = try job.sign("send_email", args)
        try? FileManager.default.removeItem(atPath: trail)
        try FileManager.default.setAttributes([.posixPermissions: 0o500], ofItemAtPath: folder)
        let first = try job.check("send_email", args, credential)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: folder)
        XCTAssertEqual(first.reason, GuardReason.auditNotWritten)
        XCTAssertEqual(try lines(store).count, 0)
        // The same credential goes through once the trail can be written.
        XCTAssertTrue(try job.check("send_email", args, credential).allowed)
        XCTAssertEqual(try lines(store).count, 1)
    }
}
