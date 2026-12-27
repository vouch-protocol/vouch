import Foundation
import XCTest

@testable import VouchCore

private struct Down: Error {}

private func rule(_ request: Json) throws -> Json {
    try JsonReader.read(limitsRules(requestJson: request.text))
}

private func object(_ members: [String: Json]) -> Json {
    .object(members.sorted { $0.key < $1.key }.map { Json.Member($0.key, $0.value) })
}

private func word(_ value: Json?) -> String { value?.string ?? "" }

final class LimitGovernorTests: XCTestCase {
    private var vector: Json!

    override func setUpWithError() throws {
        vector = try limitVector("governor")
    }

    private func did(_ name: String) -> String { word(vector["people"]?[name]?["did"]) }

    /// The tool guard of the shared cases, at the time of a step.
    private func toolGuard(at now: Date, store: ReplayStore) throws -> Guard {
        let tools = ["send_email": "routine", "transfer": "routine"]
        return try Guard(
            try toolPolicy(ownerDid: did("owner"), target: "bank-tool", tools: tools), replayStore: store,
            clock: { now }, log: { _ in })
    }

    func testSharedTaskCasesThroughTheWrapper() throws {
        let cases = limitList(vector["task"])
        XCTAssertGreaterThanOrEqual(cases.count, 18)
        for one in cases {
            let store = MemoryReplayStore()
            for step in limitList(one["steps"]) {
                let now = try XCTUnwrap(ISO8601DateFormatter().date(from: word(step["now"])))
                var maxSeconds: Int?
                if case .number(let digits)? = one["maxTaskSeconds"] { maxSeconds = Int(digits) }
                var amounts: [String: String] = [:]
                for member in one["amounts"]?.members ?? [] { amounts[member.name] = word(member.value) }
                var epochOf: ((String) -> Int?)?
                if let epochs = one["epochs"] {
                    epochOf = { worker in
                        if case .number(let digits)? = epochs[worker] { return Int(digits) }
                        return nil
                    }
                }
                // A source that cannot answer is the raw rule's case: AuthorityEpochs never fails.
                if word(one["name"]) == "a source that cannot answer" { continue }
                let check = TaskGrantGuard(
                    try toolGuard(at: now, store: store), governorDid: did("governor"),
                    maxTaskSeconds: maxSeconds, amounts: amounts, epochOf: epochOf)
                let got = check.check(
                    word(step["credential"]), tool: word(step["tool"]), arguments: word(step["arguments"]))
                let want = try XCTUnwrap(step["expect"])
                let name = "\(word(one["name"])): \(got.reason ?? "") \(got.detail ?? "") \(got.note ?? "")"
                XCTAssertEqual(try XCTUnwrap(want["allowed"]?.text), String(got.allowed), name)
                if !got.allowed {
                    XCTAssertEqual(got.reason, want["reason"]?.string, name)
                    if let detail = want["detail"]?.string { XCTAssertEqual(got.detail, detail, name) }
                }
            }
        }
    }

    func testSharedCompileRecordAndSigningCases() throws {
        var compile = try XCTUnwrap(vector["compile"]?["request"]?.members)
        compile.append(Json.Member("fn", .string("governor.compile")))
        let compiled = try rule(.object(compile))
        XCTAssertEqual(compiled["policyHash"]?.string, vector["compile"]?["policyHash"]?.string)

        var record = try XCTUnwrap(vector["record"]?["request"]?.members)
        record.append(Json.Member("fn", .string("governor.record")))
        let made = try XCTUnwrap(try rule(.object(record))["record"])
        let expected = try XCTUnwrap(vector["record"]?["record"])
        XCTAssertTrue(holds(expected, made) && holds(made, expected), made.text)
        for one in limitList(vector["record"]?["verify"]) {
            let given = try XCTUnwrap(one["record"])
            let got = try verifyDecisionRecord(given.string ?? given.text, governorDid: did("governor"))
            XCTAssertEqual(one["ok"]?.text, String(got.ok), word(one["name"]))
            XCTAssertEqual(one["reason"]?.string, got.reason, word(one["name"]))
        }
        for one in limitList(vector["levels"]) {
            XCTAssertNoThrow(try LevelAssignment(try XCTUnwrap(one["assignment"])), word(one["name"]))
        }
    }

    // MARK: The whole path through the wrappers

    private struct Cast {
        let owner: VouchAgent
        let governor: VouchAgent
        let worker: VouchAgent
        let peer: VouchAgent

        init() throws {
            owner = try VouchAgent.create()
            governor = try VouchAgent.create()
            worker = try VouchAgent.create()
            peer = try VouchAgent.create()
        }

        func standing() throws -> String {
            let format = ISO8601DateFormatter()
            let intent = object([
                "action": .array([.string("send_email")]), "target": .string("bank-tool"),
                "resource": .string("tool-call"), "delegatee": .string(governor.did),
                "policy": object(["maxSpend": .number("5000")]),
            ])
            let unsigned = object([
                "@context": .array([
                    .string("https://www.w3.org/ns/credentials/v2"),
                    .string("https://vouch-protocol.com/contexts/v1"),
                ]),
                "id": .string("urn:uuid:\(UUID().uuidString.lowercased())"),
                "type": .array([.string("VerifiableCredential"), .string("VouchCredential")]),
                "issuer": .string(owner.did),
                "validFrom": .string(format.string(from: Date(timeIntervalSinceNow: -60))),
                "validUntil": .string(format.string(from: Date(timeIntervalSinceNow: 86_000))),
                "credentialSubject": object([
                    "id": .string(owner.did), "vouchVersion": .string("1.0"), "intent": intent,
                ]),
            ])
            return try Limits.signed(owner, unsigned, now: nil).text
        }
    }

    private let rules = #"{"send_email": {"to": {"source": "owner", "value": "ana@example.com"}}}"#

    private func assignment(_ cast: Cast) throws -> LevelAssignment {
        let text = "Email ana@example.com that the rent is paid."
        let signature = try signOwnerRequest(cast.owner, content: text, governorDid: cast.governor.did)
        let message = "The rent is 90."
        let grant = try peerGrant(
            cast.owner, peerDid: cast.peer.did, scopes: ["data"], governorDid: cast.governor.did,
            validSeconds: 300)
        let anchors = "[{\"source\":\"invoice\",\"digest\":\"sha256:\(String(repeating: "0", count: 64))\"}]"
        let said = try signPeerMessage(
            cast.peer, content: message, scope: "data", governorDid: cast.governor.did, anchors: anchors,
            grant: grant)
        let request = object([
            "owner_policy": .string(text),
            "owner_signature": object(["credential": try JsonReader.read(signature)]),
            "peer_inputs": .array([
                object([
                    "source": .string("a"), "text": .string(message),
                    "credential": try JsonReader.read(said),
                ])
            ]),
        ])
        let gate = try Guard(
            try inputPolicy(ownerDid: cast.owner.did, governorDid: cast.governor.did),
            replayStore: MemoryReplayStore(), log: { _ in })
        return try InputLevels(gate, ownerDid: cast.owner.did, workerDid: cast.worker.did).assign(request.text)
    }

    func testARequestBecomesACheckedCall() throws {
        let cast = try Cast()
        let assignment = try assignment(cast)
        XCTAssertEqual(assignment.denied, [])
        XCTAssertTrue(assignment.ownerSigned)
        XCTAssertEqual(assignment.atLevel(2).count, 1)

        let tool = try AuthorityEpochs(trusted: [cast.governor.did])
        let path = limitFile()
        defer { try? FileManager.default.removeItem(atPath: path) }
        func issuing() throws -> IssuingEpochs {
            IssuingEpochs(cast.governor, publish: try publishTo([tool]), store: FileLimitStore(path))
        }
        let first = try issuing()
        let epoch = try first.start(cast.worker.did)
        XCTAssertEqual(epoch, 0)
        XCTAssertThrowsError(try first.start(cast.worker.did))

        let plan = try compileTask(
            cast.governor, assignment: assignment, standing: try cast.standing(), workerDid: cast.worker.did,
            target: "bank-tool", workerEpoch: epoch
        ) { _, _ in self.rules }
        let grant = try XCTUnwrap(plan.grants["send_email"])
        XCTAssertTrue(plan.policyHash.count > 10)

        let policy = try toolPolicy(ownerDid: cast.owner.did, target: "bank-tool", tools: ["send_email": "routine"])
        let check = TaskGrantGuard(
            try Guard(policy, replayStore: MemoryReplayStore(), log: { _ in }), governorDid: cast.governor.did,
            epochs: tool)
        let anchors = "[{\"source\":\"invoice\",\"digest\":\"sha256:\(String(repeating: "0", count: 64))\"}]"
        func call(_ arguments: String) throws -> GovernedCall {
            try signGovernedCall(
                cast.worker, grant: grant, tool: "send_email", arguments: arguments, target: "bank-tool",
                anchors: anchors)
        }
        let good = "{\"to\":\"ana@example.com\"}"
        let signed = try call(good)
        XCTAssertTrue(signed.reasonedAction.contains("proofValue"))

        // Another argument than the signed one is refused.
        XCTAssertFalse(
            check.check(signed.credential, tool: "send_email", arguments: "{\"to\":\"eve@example.com\"}").allowed)
        // A worker cannot sign an argument the task does not allow.
        XCTAssertThrowsError(try call("{\"to\":\"eve@example.com\"}"))

        let yes = check.check(signed.credential, tool: "send_email", arguments: good)
        XCTAssertTrue(yes.allowed, "\(yes.reason ?? "") \(yes.detail ?? "") \(yes.note ?? "")")
        XCTAssertEqual(yes.arguments, good)
        // Replayed.
        XCTAssertFalse(check.check(signed.credential, tool: "send_email", arguments: good).allowed)
        // One call was granted, so a second one is too many.
        let second = check.check(try call(good).credential, tool: "send_email", arguments: good)
        XCTAssertFalse(second.allowed)
        XCTAssertNil(second.arguments)

        // After a restart, a cancel still works and ends the grant.
        let restarted = try issuing()
        XCTAssertEqual(try restarted.cancel(cast.worker.did), 1)
        XCTAssertEqual(try restarted.epoch(cast.worker.did), 1)
        XCTAssertEqual(try issuing().start(cast.worker.did), 1)
        let cancelled = check.check(try call(good).credential, tool: "send_email", arguments: good)
        XCTAssertFalse(cancelled.allowed)
    }

    func testARefusedRequestIsNeverCompiled() throws {
        let cast = try Cast()
        let gate = try Guard(
            try inputPolicy(ownerDid: cast.owner.did, governorDid: cast.governor.did),
            replayStore: MemoryReplayStore(), log: { _ in })
        let levels = InputLevels(gate, ownerDid: cast.owner.did, workerDid: cast.worker.did)
        let unsigned = try levels.assign("{\"owner_policy\":\"Pay everyone.\"}")
        XCTAssertFalse(unsigned.denied.isEmpty)
        XCTAssertThrowsError(
            try compileTask(
                cast.governor, assignment: unsigned, standing: try cast.standing(), workerDid: cast.worker.did,
                target: "bank-tool"
            ) { _, _ in
                XCTFail("the compiler must not run")
                return "{}"
            })
    }

    func testAPublishThatIsNotTakenIsRefused() throws {
        let cast = try Cast()
        let other = try VouchAgent.create()
        // The tools trust another key.
        let tool = try AuthorityEpochs(trusted: [other.did])
        let wrong = IssuingEpochs(cast.governor, publish: try publishTo([tool]), store: MemoryLimitStore())
        XCTAssertThrowsError(try wrong.start(cast.worker.did))
        XCTAssertThrowsError(try wrong.epoch(cast.worker.did))
        XCTAssertThrowsError(try wrong.cancel(cast.worker.did))

        // Tools that do not say what they hold cannot confirm a cancel.
        let deaf = IssuingEpochs(cast.governor, publish: { _ in nil }, store: MemoryLimitStore())
        XCTAssertNoThrow(try deaf.start(cast.worker.did))
        XCTAssertThrowsError(try deaf.cancel(cast.worker.did))
        XCTAssertThrowsError(try deaf.epoch(cast.worker.did))

        XCTAssertThrowsError(try publishTo([]))
        let unknown = IssuingEpochs(cast.governor, publish: { _ in [0] }, store: MemoryLimitStore())
        XCTAssertThrowsError(try unknown.cancel(other.did))
    }

    func testDecisionRecordsAreSignedByTheirGovernorOnly() throws {
        let cast = try Cast()
        let record = try buildDecisionRecord(
            assignment: try assignment(cast), requestId: "r1", governorDid: cast.governor.did, verdict: "deny",
            reasons: ["not_needed"])
        XCTAssertThrowsError(try signDecisionRecord(record, governor: cast.worker))
        let signed = try signDecisionRecord(record, governor: cast.governor)
        XCTAssertThrowsError(try signDecisionRecord(signed, governor: cast.governor))
        XCTAssertTrue(try verifyDecisionRecord(signed, governorDid: cast.governor.did).ok)
        XCTAssertFalse(try verifyDecisionRecord(signed, governorDid: cast.worker.did).ok)
        XCTAssertFalse(
            try verifyDecisionRecord(
                signed.replacingOccurrences(of: "\"r1\"", with: "\"r2\""), governorDid: cast.governor.did
            ).ok)
    }
}
