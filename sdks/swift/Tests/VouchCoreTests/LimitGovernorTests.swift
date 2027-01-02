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

    /// The vector's pins: each person's Ed25519 and ML-DSA keys, as trust.keys.
    private var pins: String { vector["pins"]?.text ?? "{}" }

    /// The tool guard of the shared cases, at the time of a step.
    private func toolGuard(at now: Date, store: ReplayStore) throws -> Guard {
        let tools = ["send_email": "routine", "transfer": "routine"]
        return try Guard(
            try toolPolicy(ownerDid: did("owner"), target: "bank-tool", tools: tools, keysJson: pins), replayStore: store,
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

    func testSharedCompileAndRecordCases() throws {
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
            // The shared records have the Ed25519 signature alone.
            let got = try verifyDecisionRecord(
                given.string ?? given.text, governorDid: did("governor"), requirePostQuantum: false)
            XCTAssertEqual(one["ok"]?.text, String(got.ok), word(one["name"]))
            XCTAssertEqual(one["reason"]?.string, got.reason, word(one["name"]))
        }
    }

    // MARK: A grant's calls are used only by calls that run

    private let transfer = "{\"to_account\": \"LANDLORD-7\", \"amount\": 1200}"

    /// The vector's transfer grant of two calls, checked by a tool whose guard
    /// keeps its marks in `store`, and a way to sign a fresh call.
    private func transferTool(
        _ store: ReplayStore
    ) throws -> (check: TaskGrantGuard, sign: () throws -> String, now: Date) {
        let request = try XCTUnwrap(vector["compile"]?["request"])
        let now = try time(request["now"])
        let governor = try person("governor")
        let worker = try person("worker")
        let compiled = try rule(request.with("fn", .string("governor.compile")))
        let grant = try Limits.attach(
            governor, try XCTUnwrap(compiled["grants"]?["transfer"]), postQuantum: true)
        let chain = try JsonReader.read(
            grantChainRules(
                requestJson: object([
                    "fn": .string("grantChain"), "parent": try JsonReader.read(word(request["standing"])),
                    "grant": grant,
                ]).text))
        let signedGrant = try XCTUnwrap(chain["ok"]).text
        let anchors = try XCTUnwrap(vector["signing"]?["call"]?["anchors"]).text
        let arguments = transfer
        let sign = {
            try signGovernedCall(
                worker, grant: signedGrant, tool: "transfer", arguments: arguments, target: "bank-tool",
                anchors: anchors, now: now
            ).credential
        }
        let check = TaskGrantGuard(try toolGuard(at: now, store: store), governorDid: governor.did)
        return (check, sign, now)
    }

    /// The replay key the guard marks for `credential`.
    private func replayKey(of credential: String) throws -> String {
        let read = try JsonReader.read(credential)
        let issuer = try XCTUnwrap(read["issuer"]?.string ?? read["issuer"]?["id"]?.string)
        let proof = try XCTUnwrap(
            limitList(read["proof"]).first { $0["cryptosuite"]?.string == "eddsa-jcs-2022" })
        return try Vouch.replayKey(issuer: issuer, proofValue: word(proof["proofValue"]))
    }

    func testACallRefusedAfterTheGrantRuleTakesNoCall() throws {
        let store = MemoryReplayStore()
        let tool = try transferTool(store)
        // This credential was used already, elsewhere on the same store: the
        // guard's mark refuses it, after the grant's rule said yes.
        let used = try tool.sign()
        XCTAssertTrue(
            try store.checkAndMark(
                key: try replayKey(of: used), expiresAt: tool.now.addingTimeInterval(3600), now: tool.now))
        let refused = tool.check.check(used, tool: "transfer", arguments: transfer)
        XCTAssertFalse(refused.allowed)
        XCTAssertEqual(refused.reason, GuardReason.alreadyUsed)
        // A credential that does not verify is refused too.
        var wrong = try JsonReader.read(try tool.sign())
        let subject = try XCTUnwrap(wrong["credentialSubject"])
        let intent = try XCTUnwrap(subject["intent"])
        wrong = wrong.with("credentialSubject", subject.with("intent", intent.with("target", .string("other-tool"))))
        XCTAssertFalse(tool.check.check(wrong.text, tool: "transfer", arguments: transfer).allowed)
        // The grant still has both of its calls.
        var left = 0
        while left < 100, tool.check.check(try tool.sign(), tool: "transfer", arguments: transfer).allowed {
            left += 1
        }
        XCTAssertEqual(left, 2)
    }

    func testManyCallsAtOnceNeverRunPastTheGrant() throws {
        let tool = try transferTool(MemoryReplayStore())
        let credentials = try (0..<24).map { _ in try tool.sign() }
        let arguments = transfer
        let lock = NSLock()
        var allowed = 0
        DispatchQueue.concurrentPerform(iterations: credentials.count) { index in
            if tool.check.check(credentials[index], tool: "transfer", arguments: arguments).allowed {
                lock.lock()
                allowed += 1
                lock.unlock()
            }
        }
        XCTAssertEqual(allowed, 2)
    }

    // MARK: The shared cases through the wrappers

    private func person(_ name: String) throws -> AgentIdentity {
        var seed = Data()
        var hex = Substring(word(vector["people"]?[name]?["seed"]))
        while !hex.isEmpty {
            seed.append(try XCTUnwrap(UInt8(hex.prefix(2), radix: 16)))
            hex = hex.dropFirst(2)
        }
        return try AgentIdentity.load(did: did(name), seed: seed, publicKey: try Vouch.ed25519(fromDidKey: did(name)))
            .withMldsaKeys(
                secret: word(vector["people"]?[name]?["mldsaSecretKey"]),
                public: word(vector["people"]?[name]?["mldsaPublicKey"]))
    }

    private func mldsaOf(_ one: AgentIdentity) throws -> [String: String] {
        [one.did: try Multikey.encodeMldsaPublic(try XCTUnwrap(one.mldsaPublicKey))]
    }

    private func time(_ value: Json?) throws -> Date {
        try XCTUnwrap(ISO8601DateFormatter().date(from: word(value)))
    }

    func testSharedLevelCasesThroughInputLevels() throws {
        let cases = limitList(vector["levels"])
        XCTAssertGreaterThanOrEqual(cases.count, 8)
        for one in cases {
            let request = try XCTUnwrap(one["request"])
            var credentials: [Json] = [request["owner_signature"]?["credential"]].compactMap { $0 }
            if let peers = request["peer_inputs"] {
                credentials += limitList(peers).compactMap { $0["credential"] }
            }
            let now =
                credentials.compactMap { $0["validFrom"]?.string.flatMap(ISO8601DateFormatter().date) }.max() ?? Date()
            let gate = try Guard(
                try inputPolicy(ownerDid: did("owner"), governorDid: did("governor"), keysJson: pins),
                replayStore: MemoryReplayStore(), clock: { now.addingTimeInterval(1) }, log: { _ in })
            let got = try InputLevels(gate, ownerDid: did("owner"), workerDid: did("worker")).assign(request.text)
            let made = try JsonReader.read(got.json)
            let want = try XCTUnwrap(one["assignment"])
            XCTAssertTrue(holds(want, made) && holds(made, want), "\(word(one["name"])): \(got.json)")
        }
    }

    func testSharedSigningCasesThroughTheWrappers() throws {
        let call = try XCTUnwrap(vector["signing"]?["call"])
        let signed = try signGovernedCall(
            try person("worker"), grant: word(call["grant"]), tool: word(call["tool"]),
            arguments: word(call["arguments"]), target: word(call["target"]),
            anchors: try XCTUnwrap(call["anchors"]).text, now: try time(call["now"]))
        for (text, subject) in [
            (signed.credential, "credentialSubject"), (signed.reasonedAction, "reasonedSubject"),
        ] {
            let made = try XCTUnwrap(try JsonReader.read(text)["credentialSubject"])
            let want = try XCTUnwrap(call[subject])
            XCTAssertTrue(holds(want, made) && holds(made, want), made.text)
        }
        let message = try XCTUnwrap(vector["signing"]?["peerMessage"])
        let said = try signPeerMessage(
            try person("peer"), content: word(message["content"]), scope: "data", governorDid: did("governor"),
            anchors: try XCTUnwrap(message["anchors"]).text, grant: word(message["grant"]),
            now: try time(message["now"]))
        let made = try XCTUnwrap(try JsonReader.read(said)["credentialSubject"])
        let want = try XCTUnwrap(message["credentialSubject"])
        XCTAssertTrue(holds(want, made) && holds(made, want), made.text)
    }

    /// The tools and the store of one shared epoch case.
    private final class Tools: LimitStore {
        var records: [String: String] = [:]
        var mode = "ok"
        var held: Int?
        var published: [Int] = []
        var tool: AuthorityEpochs!

        func read(_ key: String) throws -> String? { records[key] }

        func swap(_ key: String, old: String?, new: String, keepUntil: Date?) throws -> Bool {
            guard records[key] == old else { return false }
            records[key] = new
            return true
        }

        func publish(_ state: String) throws -> [Int]? {
            let subject = try JsonReader.read(state)["credentialSubject"]
            guard case .number(let digits)? = subject?["authorityEpoch"], let epoch = Int(digits) else {
                throw Down()
            }
            published.append(epoch)
            switch mode {
            case "fail": throw Down()
            case "deaf": return nil
            case "stuck": return [held ?? 0]
            default:
                held = try tool.publish(state)
                return [held!]
            }
        }
    }

    func testSharedEpochCasesThroughIssuingEpochs() throws {
        let cases = limitList(vector["epoch"])
        XCTAssertGreaterThanOrEqual(cases.count, 9)
        let governor = try person("governor")
        for one in cases {
            let tools = Tools()
            tools.tool = try AuthorityEpochs(trusted: [governor.did], mldsaPublicKeys: try mldsaOf(governor))
            var saved: [String: String] = [:]
            var issuing: IssuingEpochs!
            for step in limitList(one["steps"]) {
                let op = word(step["op"])
                switch op {
                case "new": issuing = IssuingEpochs(governor, publish: tools.publish, store: tools)
                case "mode": tools.mode = word(step["mode"])
                case "save": saved = tools.records
                case "restore": tools.records = saved
                case "wipe": tools.records = [:]
                default:
                    let before = tools.published.count
                    let worker = did("worker")
                    let epoch: Int?
                    switch op {
                    case "start": epoch = try? issuing.start(worker)
                    case "cancel": epoch = try? issuing.cancel(worker)
                    default: epoch = try? issuing.epoch(worker)
                    }
                    let name = "\(word(one["name"])), \(op)"
                    XCTAssertEqual(step["ok"]?.text, String(epoch != nil), name)
                    if let epoch = epoch { XCTAssertEqual(step["epoch"]?.text, String(epoch), name) }
                    XCTAssertEqual(
                        step["published"]?.text, "[\(tools.published[before...].map(String.init).joined(separator: ","))]",
                        name)
                }
            }
        }
    }

    // MARK: The whole path through the wrappers

    private struct Cast {
        let owner: AgentIdentity
        let governor: AgentIdentity
        let worker: AgentIdentity
        let peer: AgentIdentity

        init() throws {
            owner = try AgentIdentity.create()
            governor = try AgentIdentity.create()
            worker = try AgentIdentity.create()
            peer = try AgentIdentity.create()
        }

        /// The trust.keys pins of the cast: a did:key names only its Ed25519
        /// key, so the ML-DSA key is pinned beside it.
        func pins() throws -> String {
            var members: [Json.Member] = []
            for one in [owner, governor, worker, peer] {
                let mldsa = try Multikey.encodeMldsaPublic(try XCTUnwrap(one.mldsaPublicKey))
                members.append(
                    Json.Member(
                        one.did,
                        .object([
                            Json.Member("ed25519", .string(try Multikey.encodeEd25519Public(one.publicKey))),
                            Json.Member("mldsa", .string(mldsa)),
                        ])))
            }
            return Json.object(members).text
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
            // Both proofs: the tool's guard pins the owner's ML-DSA key.
            let keys = try XCTUnwrap(owner.mldsaKeys)
            let method = AgentIdentity.signerMethod(owner.did)
            let did = owner.did
            return try signDual(
                credentialJson: unsigned.text, ed25519Seed: owner.seedData,
                mldsaSecret: try XCTUnwrap(Data(base64Encoded: keys.secret)),
                mldsaPublic: try XCTUnwrap(Data(base64Encoded: keys.publicKey)),
                ed25519Vm: method, mldsaVm: "\(did)#key-2", created: Guard.protocolTime(Date()))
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
            try inputPolicy(ownerDid: cast.owner.did, governorDid: cast.governor.did, keysJson: try cast.pins()),
            replayStore: MemoryReplayStore(), log: { _ in })
        return try InputLevels(gate, ownerDid: cast.owner.did, workerDid: cast.worker.did).assign(request.text)
    }

    func testARequestBecomesACheckedCall() throws {
        let cast = try Cast()
        let assignment = try assignment(cast)
        XCTAssertEqual(assignment.denied, [])
        XCTAssertTrue(assignment.ownerSigned)
        XCTAssertEqual(assignment.atLevel(2).count, 1)

        let tool = try AuthorityEpochs(trusted: [cast.governor.did], mldsaPublicKeys: try mldsaOf(cast.governor))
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

        let policy = try toolPolicy(
            ownerDid: cast.owner.did, target: "bank-tool", tools: ["send_email": "routine"], keysJson: try cast.pins())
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
            try inputPolicy(ownerDid: cast.owner.did, governorDid: cast.governor.did, keysJson: try cast.pins()),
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
        let other = try AgentIdentity.create()
        // The tools trust another key.
        let tool = try AuthorityEpochs(trusted: [other.did], mldsaPublicKeys: try mldsaOf(other))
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
        let mldsa = try mldsaOf(cast.governor)[cast.governor.did]
        XCTAssertThrowsError(try signDecisionRecord(record, governor: cast.worker))
        let signed = try signDecisionRecord(record, governor: cast.governor)
        XCTAssertThrowsError(try signDecisionRecord(signed, governor: cast.governor))
        XCTAssertTrue(try verifyDecisionRecord(signed, governorDid: cast.governor.did, mldsaPublicKey: mldsa).ok)
        XCTAssertFalse(try verifyDecisionRecord(signed, governorDid: cast.worker.did, mldsaPublicKey: mldsa).ok)
        XCTAssertFalse(
            try verifyDecisionRecord(
                signed.replacingOccurrences(of: "\"r1\"", with: "\"r2\""), governorDid: cast.governor.did,
                mldsaPublicKey: mldsa
            ).ok)
    }
}
