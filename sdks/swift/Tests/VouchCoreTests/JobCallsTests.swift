import Foundation
import XCTest

@testable import VouchCore

// The default policy, with the owner alone pinned with both keys: a helper's
// key is made while the job runs, so no policy can pin its ML-DSA key, and its
// calls are let through with Ed25519 alone under the card of a pinned owner.
// The lead is not pinned, and signs as a helper does.
private func pinnedOwner(_ owner: AgentIdentity) throws -> String {
    #"{"version":1,"target":"acme-dev","trust":{"roots":[""# + owner.did + #""],"keys":"#
        + (try PinnedKeys.text(owner)) + "},"
}

/// A helper in one line, a call signed in one line, and the guard's check of
/// it in one line, under one job card with one counter.
final class JobCallsTests: XCTestCase {
    private static let body = """
        {"title":"Look up 2 customers","endsIn":3600,"lines":[
        {"action":"crm_lookup","different":"customer_id","max":2},
        {"action":"send_email","max":1}]}
        """

    /// How many proofs a signed grant or credential carries.
    private func proofs(_ document: Json?) -> Int {
        guard case .array(let set)? = document?["proof"] else { return document?["proof"] == nil ? 0 : 1 }
        return set.count
    }

    func testHelperAndSignCallSignWithEd25519AloneUnlessToldOtherwise() throws {
        for postQuantum in [false, true] {
            let job = try family()
            var under = HelperOptions(parentCredential: job.card)
            var call = SignCallOptions()
            if postQuantum {
                under.postQuantum = true
                call.postQuantum = true
            }
            let helper = try job.lead.helper(["crm_lookup"], options: under)
            let request = try helper.signCall("crm_lookup", arguments: #"{"customer_id":"C1"}"#, options: call)
            let credential = try JsonReader.read(request)["credential"]
            let want = postQuantum ? 2 : 1
            XCTAssertEqual(proofs(credential), want)
            guard case .array(let links)? = credential?["credentialSubject"]?["delegationChain"] else {
                return XCTFail("no chain")
            }
            XCTAssertEqual(proofs(links.last?["parentCredential"]), want)
        }
    }

    private struct Family {
        let owner: AgentIdentity
        let lead: AgentIdentity
        let card: String
        let cardResource: String
        let gate: Guard
    }

    /// `session`: the policy needs a live pass from a vitals service on every call.
    private func family(session: Bool = false) throws -> Family {
        let store = try MemoryJobStore()
        let owner = try AgentIdentity.create()
        let lead = try AgentIdentity.create()
        let card = try JobGuardTests.issue(owner, lead.did, JobCallsTests.body, storeId: store.storeId)
        let resource = try XCTUnwrap(JsonReader.read(card)["credentialSubject"]?["intent"]?["resource"]?.string)
        let policy = """
            \(try pinnedOwner(owner))"checks":{"revocation":false},
             "rules":[{"did":"*","allow":[{"action":"*","resource":"**"}]}]\(try sessionPolicy(session))}
            """
        let gate = try Guard(
            Policy.parse(policy), replayStore: MemoryReplayStore(), log: { _ in }, audit: .off, jobStore: store)
        return Family(owner: owner, lead: lead, card: card, cardResource: resource, gate: gate)
    }

    private func sessionPolicy(_ session: Bool) throws -> String {
        guard session else { return "" }
        let vitals = try AgentIdentity.create()
        return #","freshness":{"tiers":{"routine":{"requireSession":true}}},"heartbeat":{"vitals":[""#
            + vitals.did + #""],"quorum":1}"#
    }

    private func message(_ error: Error) -> String {
        if case VouchError.Core(let said) = error { return said }
        return "\(error)"
    }

    /// Under the default policy, with only the owner pinned with both keys, a
    /// helper's call under the owner's card runs. An Ed25519-only call under
    /// no card, from a trusted did:key root with no ML-DSA pin, is refused, and
    /// so is the helper's call when the guard does not pin the owner.
    func testHelpersWorkUnderTheDefaultPolicyAndNothingElseIsEased() throws {
        let store = try MemoryJobStore()
        let owner = try AgentIdentity.create()
        let lead = try AgentIdentity.create()
        let card = try JobGuardTests.issue(owner, lead.did, JobCallsTests.body, storeId: store.storeId)
        // A root of its own, with both keys, that signs under no card.
        let root = try AgentIdentity.create()
        func guardWith(_ keys: String) throws -> Guard {
            let policy = #"{"version":1,"target":"acme-dev","trust":{"roots":[""# + owner.did + #"",""# + root.did
                + #""],"keys":"# + keys + #"},"checks":{"revocation":false},"#
                + #""rules":[{"did":"*","allow":[{"action":"*","resource":"**"}]}]}"#
            return try Guard(
                Policy.parse(policy), replayStore: MemoryReplayStore(), log: { _ in }, audit: .off, jobStore: store)
        }
        let gate = try guardWith(try PinnedKeys.text(owner))
        let helper = try lead.helper(["crm_lookup"], options: HelperOptions(parentCredential: card))
        let allowed = gate.checkCall(try helper.signCall("crm_lookup", arguments: #"{"customer_id":"C1"}"#))
        XCTAssertTrue(allowed.allowed, "\(allowed.reason ?? "") \(allowed.detail ?? "")")
        XCTAssertEqual(allowed.note, "the call under the job card is signed with Ed25519 alone")
        // An Ed25519-only call under no card, from a trusted did:key root
        // with no ML-DSA pin: refused.
        let plain = try root.sign(
            action: "crm_lookup", target: "acme-dev", resource: "db:customers", options: SignOptions(postQuantum: false))
        XCTAssertFalse(gate.check(plain, Call("crm_lookup", "db:customers")).allowed)
        // Signed with both keys and the root pinned, the same call runs: the
        // rule above is what refused it.
        let dual = try root.sign(action: "crm_lookup", target: "acme-dev", resource: "db:customers")
        let both = try guardWith(try PinnedKeys.text(owner, root)).check(dual, Call("crm_lookup", "db:customers"))
        XCTAssertTrue(both.allowed, "\(both.reason ?? "") \(both.detail ?? "")")
        // The same helper's call, when the guard does not pin the owner.
        XCTAssertFalse(
            try guardWith("{}").checkCall(try helper.signCall("crm_lookup", arguments: #"{"customer_id":"C2"}"#)).allowed)
    }

    func testARefusalPrintsInFullAgainInEachNewWindow() {
        var said: [String] = []
        var at: TimeInterval = 1000
        let lines = RepeatedLines(write: { said.append($0) }, now: { at })
        let a = "DENY   did:key:z6MkA  sha256:a  sha256:r  job limit reached"
        for _ in 0..<5 { lines.say(a) }
        // Nothing counted, and the window ends: the next five print in full.
        at += RepeatedLines.window
        for _ in 0..<6 { lines.say(a) }
        XCTAssertEqual(said.count, 10)
        // Another caller, or another resource, is another refusal.
        lines.say("DENY   did:key:z6MkB  sha256:a  sha256:r  job limit reached")
        lines.say("DENY   did:key:z6MkA  sha256:a  sha256:other  job limit reached")
        XCTAssertEqual(said.count, 12)
        lines.flush()
        XCTAssertEqual(
            said[12],
            "DENY x1  did:key:z6MkA  sha256:a  sha256:r  job limit reached"
                + "  (the same refusal again; the audit trail has each call)")
        // The count ended that window: the next prints in full again.
        lines.say(a)
        XCTAssertEqual(said[13], a)
    }

    func testOneHelperRepeatingARefusalIsCountedAndEveryOtherHelperStillShows() throws {
        let store = try MemoryJobStore()
        let owner = try AgentIdentity.create()
        let lead = try AgentIdentity.create()
        let card = try JobGuardTests.issue(owner, lead.did, JobCallsTests.body, storeId: store.storeId)
        let policy = try Policy.parse("""
            \(try pinnedOwner(owner))"checks":{"revocation":false},
             "rules":[{"did":"*","allow":[{"action":"*","resource":"**"}]}]}
            """)
        let said = NSMutableArray()
        let write: (String) -> Void = { line in said.add(line) }
        // The default log's grouping, written here in place of standard error.
        let gate = try Guard(
            policy: policy, core: .native, replayStore: MemoryReplayStore(), log: write, audit: .off,
            jobStore: store, denyLines: RepeatedLines(write: write))
        let helpers = try (0..<20).map { _ in
            try lead.helper(["crm_lookup"], options: HelperOptions(parentCredential: card))
        }
        let lines = { said.compactMap { $0 as? String } }
        let attempt = { (helper: AgentIdentity, customer: String) throws -> Bool in
            gate.checkCall(try helper.signCall("crm_lookup", arguments: #"{"customer_id":"\#(customer)"}"#)).allowed
        }
        // The card allows two customers; one helper then asks for a third
        // eight times: five lines in full, then counted.
        XCTAssertTrue(try attempt(helpers[0], "C0"))
        XCTAssertTrue(try attempt(helpers[1], "C1"))
        for _ in 0..<8 { XCTAssertFalse(try attempt(helpers[2], "C2")) }
        // Twenty helpers made in memory say nothing each.
        XCTAssertFalse(lines().contains { $0.contains("minted identity") })
        let denied = lines().filter { $0.hasPrefix("DENY   ") }
        XCTAssertEqual(denied.count, 5, "\(lines())")
        let who = String(denied[0].split(separator: " ")[1])
        // Adversarial: every other helper's refusal is its own, said in full,
        // even after the first used up its five lines.
        said.removeAllObjects()
        for i in 3..<helpers.count { XCTAssertFalse(try attempt(helpers[i], "C\(i)")) }
        XCTAssertEqual(lines().filter { $0.hasPrefix("DENY   ") }.count, 17, "\(lines())")
        // What the guard says on its own 10 seconds later, with who was refused.
        said.removeAllObjects()
        gate.denyLines?.flush()
        XCTAssertEqual(lines().count, 1)
        XCTAssertTrue(lines().first?.hasPrefix("DENY x3  \(who)  ") ?? false, "\(lines())")
        // A log of your own gets every line.
        var own: [String] = []
        let mine = try Guard(
            policy, replayStore: MemoryReplayStore(), log: { own.append($0) }, audit: .off, jobStore: store)
        XCTAssertNil(mine.denyLines)
        for (i, helper) in helpers.enumerated() {
            _ = mine.checkCall(try helper.signCall("crm_lookup", arguments: #"{"customer_id":"D\#(i)"}"#))
        }
        XCTAssertEqual(own.count, 20)
        // Left out, the guard groups its own lines.
        XCTAssertNotNil(try Guard(policy, replayStore: MemoryReplayStore(), audit: .off, jobStore: store).denyLines)
    }

    func testWhatCameWithTheCallIsCheckedToo() throws {
        let job = try family()
        let helper = try job.lead.helper(["crm_lookup"], options: HelperOptions(parentCredential: job.card))
        // Adversarial: the call states no amount, and the tool says it spends 10.
        let spent = job.gate.checkCall(
            try helper.signCall("crm_lookup", arguments: #"{"customer_id":"C1"}"#), amount: 10)
        XCTAssertFalse(spent.allowed)
        // Another target than the card's.
        let elsewhere = job.gate.checkCall(
            try helper.signCall("crm_lookup", arguments: #"{"customer_id":"C1"}"#), target: "another-app")
        XCTAssertFalse(elsewhere.allowed)
        let plain = job.gate.checkCall(try helper.signCall("crm_lookup", arguments: #"{"customer_id":"C1"}"#))
        XCTAssertTrue(plain.allowed, "\(plain.reason ?? "") \(plain.detail ?? "")")
    }

    func testAHelperSignsACallAndTheGuardCountsIt() throws {
        let job = try family()
        let helper = try job.lead.helper(["crm_lookup"], options: HelperOptions(parentCredential: job.card))
        let request = try helper.signCall("crm_lookup", arguments: #"{"customer_id":"C1"}"#)
        let read = try JsonReader.read(request)
        XCTAssertEqual(read["action"]?.string, "crm_lookup")
        XCTAssertEqual(read["arguments"]?["customer_id"]?.string, "C1")
        let first = job.gate.checkCall(request)
        XCTAssertTrue(first.allowed, "\(first.reason ?? "") \(first.detail ?? "")")

        // A helper of the helper needs no card: it remembers its chain.
        let grand = try helper.helper(["crm_lookup"])
        XCTAssertTrue(job.gate.checkCall(try grand.signCall("crm_lookup", arguments: #"{"customer_id":"C2"}"#)).allowed)
        // The card allows two different customers for the whole family.
        let third = job.gate.checkCall(try grand.signCall("crm_lookup", arguments: #"{"customer_id":"C3"}"#))
        XCTAssertFalse(third.allowed)
        // The same request twice is a replay.
        XCTAssertFalse(job.gate.checkCall(request).allowed)
    }

    func testATamperedArgumentIsRefused() throws {
        let job = try family()
        let helper = try job.lead.helper(["crm_lookup"], options: HelperOptions(parentCredential: job.card))
        let request = try helper.signCall("crm_lookup", arguments: #"{"customer_id":"C1"}"#)
        let tampered = request.replacingOccurrences(of: #""customer_id":"C1""#, with: #""customer_id":"C9""#)
        XCTAssertNotEqual(tampered, request)
        let decision = job.gate.checkCall(tampered)
        XCTAssertFalse(decision.allowed)
        XCTAssertEqual(decision.reason, GuardReason.mismatch)
        XCTAssertEqual(decision.detail, "intent.resource does not match these arguments")
        XCTAssertNotNil(decision.help)
    }

    func testGarbageIsRefusedWithoutAnError() throws {
        let job = try family()
        let signedCall = "a signed call holds a tool name, its arguments and a credential, and nothing else"
        for garbage in ["not json", "", "[]", "42", #"{"action":"crm_lookup","arguments":{}}"#,
                        #"{"action":"crm_lookup","arguments":{},"credential":"x"}"#,
                        #"{"action":"crm_lookup","arguments":{},"credential":{},"more":1}"#,
                        String(repeating: "[", count: 5000)] {
            let decision = job.gate.checkCall(garbage)
            XCTAssertFalse(decision.allowed, garbage)
            XCTAssertNotNil(decision.reason, garbage)
        }
        let notJson = job.gate.checkCall("not json")
        XCTAssertEqual(notJson.reason, GuardReason.mismatch)
        XCTAssertEqual(notJson.detail, signedCall)
        XCTAssertNotNil(notJson.help)
        XCTAssertEqual(job.gate.checkCall(#"{"action":"crm_lookup","arguments":{}}"#).reason, GuardReason.noCredential)
    }

    func testAHelperOrACallWiderThanItsGrantIsRefused() throws {
        let job = try family()
        let helper = try job.lead.helper(["crm_lookup"], options: HelperOptions(parentCredential: job.card))
        XCTAssertThrowsError(try helper.helper(["send_email"]))
        XCTAssertThrowsError(try helper.helper([])) {
            XCTAssertEqual(self.message($0), "actions must be a list of tool names")
        }
        XCTAssertThrowsError(try helper.signCall("send_email")) {
            XCTAssertTrue(self.message($0).hasPrefix("cannot sign 'send_email': "), self.message($0))
        }
        XCTAssertThrowsError(try helper.signCall("delete_all")) {
            XCTAssertTrue(self.message($0).contains("is not on this job card"), self.message($0))
        }
        XCTAssertThrowsError(
            try helper.signCall(
                "crm_lookup", arguments: #"{"customer_id":"C1"}"#, options: SignCallOptions(target: "prod")))
        XCTAssertThrowsError(try helper.signCall("crm_lookup", arguments: "not json"))
        XCTAssertThrowsError(try job.owner.signCall("crm_lookup")) {
            XCTAssertTrue(self.message($0).contains("holds no job card"), self.message($0))
        }
        XCTAssertThrowsError(try job.owner.helper(["crm_lookup"]))
    }

    func testAReplicaIsAnIdentityThatRemembersItsGrant() throws {
        // With no card: the replica signs under its grant with nothing more said.
        let parent = try AgentIdentity.create()
        let made = try parent.issueReplica(action: "read", target: "crm", resource: "customers")
        let copy: AgentIdentity = made.replica
        let action = try copy.sign(action: "read", target: "crm", resource: "customers/7")
        let verifier = try AgentIdentity.create()
        verifier.trust(did: parent.did, publicKey: parent.publicKey, mldsaPublicKey: parent.mldsaPublicKey)
        verifier.trust(did: copy.did, publicKey: copy.publicKey, mldsaPublicKey: copy.mldsaPublicKey)
        XCTAssertTrue(try verifier.verify(action, status: .byCaller).valid)
        XCTAssertThrowsError(try copy.sign(action: "read", target: "crm", resource: "salaries/7"))

        // Under a card: the replica grant is signed under the helper's chain,
        // and the replica's calls count with the family's.
        let job = try family()
        let helper = try job.lead.helper(["crm_lookup"], options: HelperOptions(parentCredential: job.card))
        let (replica, chain) = try helper.issueReplica(
            action: "crm_lookup", target: "acme-dev", resource: job.cardResource, options: ReplicaOptions(postQuantum: false))
        guard case .array(let grants) = try JsonReader.read(chain) else { return XCTFail("not a chain") }
        XCTAssertEqual(grants.count, 3)
        let call = try replica.signCall("crm_lookup", arguments: #"{"customer_id":"C1"}"#)
        XCTAssertTrue(job.gate.checkCall(call).allowed)
        // A copy may make helpers under a card, never another copy.
        XCTAssertTrue(
            job.gate.checkCall(try replica.helper(["crm_lookup"]).signCall(
                "crm_lookup", arguments: #"{"customer_id":"C2"}"#)).allowed)
        XCTAssertThrowsError(
            try replica.issueReplica(action: "crm_lookup", target: "acme-dev", resource: job.cardResource))
    }

    /// Every case of test-vectors/job/calls.json, through the core this SDK
    /// uses, and each signed call the guard cannot read through checkCall.
    func testEverySharedCallCase() throws {
        let vector = try JsonReader.read(try sharedVector("job/calls.json"))
        var ran = 0
        for list in ["callIntent", "readCall", "requests", "lookAlike"] {
            guard case .array(let cases)? = vector[list] else { return XCTFail("no \(list) in the vector") }
            for (index, item) in cases.enumerated() {
                let request = try XCTUnwrap(item["request"]?.members)
                let fn = try XCTUnwrap(item["request"]?["fn"]?.string)
                let body = Json.object(request.filter { $0.name != "fn" }).text
                if case .bool(true)? = item["refused"] {
                    XCTAssertThrowsError(try Job.rule(fn, body), "\(list) \(index)")
                } else {
                    let answer = try VJ.parse(try Job.rule(fn, body))
                    XCTAssertEqual(answer, try VJ.parse(try XCTUnwrap(item["answer"]).text), "\(list) \(index)")
                }
                ran += 1
            }
        }
        // A signed call the core refuses to read, the guard refuses the same way.
        let gate = try family().gate
        guard case .array(let reads)? = vector["readCall"] else { return XCTFail("no readCall") }
        for item in reads {
            guard let refusal = item["answer"]?["refusal"], refusal.members != nil,
                let signed = item["request"]?["request"]
            else { continue }
            let decision = gate.checkCall(signed.text)
            XCTAssertFalse(decision.allowed)
            XCTAssertEqual(decision.reason, refusal["reason"]?.string)
            XCTAssertEqual(decision.detail, refusal["detail"]?.string)
        }
        guard case .array(let rules)? = vector["replicaRule"] else { return XCTFail("no replicaRule") }
        for (index, item) in rules.enumerated() {
            let answer = try JsonReader.read(
                grantChainRules(
                    requestJson: Json.object([
                        Json.Member("fn", .string("replicaRuleBroken")),
                        Json.Member("intents", try XCTUnwrap(item["intents"])),
                    ]).text))
            XCTAssertEqual(
                try VJ.parse(try XCTUnwrap(answer["ok"]).text), try VJ.parse(try XCTUnwrap(item["answer"]).text),
                "replicaRule \(index)")
            ran += 1
        }
        XCTAssertGreaterThan(ran, 20)
    }

    func testTheLeadKeepsTheCardItIsGivenOnce() throws {
        let job = try family()
        XCTAssertNil(job.lead.held)
        _ = try job.lead.helper(["crm_lookup"], options: HelperOptions(parentCredential: job.card))
        XCTAssertNotNil(job.lead.held)
        // The second helper needs no card, and its call is allowed.
        let second = try job.lead.helper(["crm_lookup"])
        XCTAssertTrue(job.gate.checkCall(try second.signCall("crm_lookup", arguments: #"{"customer_id":"C1"}"#)).allowed)
        // signCall keeps the card the same way.
        let other = try family()
        let first = try other.lead.signCall(
            "crm_lookup", arguments: #"{"customer_id":"C1"}"#, options: SignCallOptions(parentCredential: other.card))
        XCTAssertTrue(other.gate.checkCall(first).allowed)
        XCTAssertTrue(other.gate.checkCall(try other.lead.signCall("crm_lookup", arguments: #"{"customer_id":"C2"}"#)).allowed)
        // A chain it already holds is kept, when it is given another card.
        let held = job.lead.held
        let card2 = try JobGuardTests.issue(job.owner, job.lead.did, JobCallsTests.body, storeId: Job.newIds().storeId)
        _ = try job.lead.helper(["crm_lookup"], options: HelperOptions(parentCredential: card2))
        XCTAssertEqual(job.lead.held, held)
        // A call that fails keeps nothing.
        let fresh = try family()
        XCTAssertThrowsError(
            try fresh.lead.signCall("delete_all", options: SignCallOptions(parentCredential: fresh.card)))
        XCTAssertThrowsError(try fresh.lead.helper(["delete_all"], options: HelperOptions(parentCredential: fresh.card)))
        XCTAssertNil(fresh.lead.held)
    }

    func testAHelperUnderAPlainGrantIsRefused() throws {
        let job = try family()
        let grant = try job.owner.delegate(to: job.lead.did, action: "crm_lookup", target: "acme-dev", resource: "customers")
        XCTAssertThrowsError(try job.lead.helper(["crm_lookup"], options: HelperOptions(parentCredential: grant))) {
            XCTAssertEqual(
                self.message($0),
                "this agent holds no job card: the first grant of its chain is not one. A helper is made under a "
                    + "job card (vouch job, or owner.job_card(...))")
        }
        XCTAssertNil(job.lead.held)
    }

    func testTheLivePassGoesBesideTheSignedCall() throws {
        let job = try family(session: true)
        let helper = try job.lead.helper(["crm_lookup"], options: HelperOptions(parentCredential: job.card))
        let none = job.gate.checkCall(try helper.signCall("crm_lookup", arguments: #"{"customer_id":"C1"}"#))
        XCTAssertFalse(none.allowed)
        XCTAssertEqual(none.reason, GuardReason.noSession)
        XCTAssertEqual(none.detail, "no live pass came with the call")
        // A pass that came reaches the check: this one does not verify.
        let bad = job.gate.checkCall(
            try helper.signCall("crm_lookup", arguments: #"{"customer_id":"C1"}"#), livePass: #"{"a":1}"#)
        XCTAssertFalse(bad.allowed)
        XCTAssertEqual(bad.reason, GuardReason.noSession)
        XCTAssertNotNil(bad.detail)
        XCTAssertNotEqual(bad.detail, "no live pass came with the call")
    }
}
