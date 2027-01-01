// Signed records carry two signatures, Ed25519 and ML-DSA, and a check asks
// for both.

import Foundation
import XCTest

@testable import VouchCore

final class RecordProofsTests: XCTestCase {
    private func repository(_ path: String) throws -> Json {
        var folder = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        while folder.path != "/" {
            let found = folder.appendingPathComponent("test-vectors")
            if FileManager.default.fileExists(atPath: found.path) {
                return try JsonReader.read(String(contentsOf: found.appendingPathComponent(path), encoding: .utf8))
            }
            folder = folder.deletingLastPathComponent()
        }
        throw CocoaError(.fileNoSuchFile)
    }

    private func temporary() -> String {
        FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString + ".jsonl").path
    }

    private func key(_ who: AgentIdentity) throws -> String { try Multikey.encodeEd25519Public(who.publicKey) }

    private func mldsa(_ who: AgentIdentity) throws -> String {
        try Multikey.encodeMldsaPublic(try XCTUnwrap(who.mldsaPublicKey))
    }

    private func oneKey() throws -> AgentIdentity { try AgentIdentity.create(postQuantumSuite: "") }

    // MARK: The shared vector

    private func filled(_ value: Json, _ given: [String: Json?]) -> Json? {
        switch value {
        case .object(let members):
            // A member that is not given is left out.
            return .object(members.compactMap { m in filled(m.value, given).map { Json.Member(m.name, $0) } })
        case .array(let items):
            return .array(items.compactMap { filled($0, given) })
        case .string(let text):
            if let found = given[text] { return found }
            return value
        default:
            return value
        }
    }

    private func object(_ text: String) throws -> Json { try JsonReader.read(text) }

    private func object(_ members: Members) throws -> Json {
        try JsonReader.read(String(decoding: JSONSerialization.data(withJSONObject: members), as: UTF8.self))
    }

    /// The request through the public function a program calls; nil when this
    /// SDK has none.
    private func run(_ r: Json) throws -> Json? {
        let members = try XCTUnwrap(r.members)
        let fn = try XCTUnwrap(r["fn"]?.string)
        let params = Json.object(members.filter { $0.name != "fn" && $0.name != "answers" })
        let json = params.text
        let record = (r["record"] ?? r["credential"])?.string ?? ""
        let publicKey = r["publicKey"]?.string ?? ""
        let second = r["mldsaPublicKey"]?.string
        var required = true
        if case .bool(false)? = r["requirePostQuantum"] { required = false }
        let at = try r["at"]?.string.map { try XCTUnwrap(ISO8601DateFormatter().date(from: $0)) }
        func media() throws -> Members {
            try XCTUnwrap(JSONSerialization.jsonObject(with: Data(json.utf8)) as? Members)
        }
        switch fn {
        case "verifyExport": return try object(Accountability.verifyExport(json))
        case "verifyOversight": return try object(Accountability.verifyOversight(json))
        case "verifyCommitment": return try object(Accountability.verifyCommitment(json))
        case "verifyAttestation": return try object(Accountability.verifyAttestation(json))
        case "verifyTreeHead": return try object(Accountability.verifyTreeHead(json))
        case "verifyIntent": return try object(Reasoning.verifyIntent(json))
        case "trailRead":
            let path = temporary()
            defer { try? FileManager.default.removeItem(atPath: path) }
            try XCTUnwrap(r["text"]?.string).write(toFile: path, atomically: false, encoding: .utf8)
            return try object(
                AuditTrail.read(
                    path, signedHead: r["signedHead"]?.string, publicKey: publicKey, mldsaPublicKey: second,
                    requirePostQuantum: required))
        case "budget.check":
            let verifier = BudgetVerifier(
                record, publicKey: publicKey, agentDid: try XCTUnwrap(r["agentDid"]?.string),
                store: MemoryLimitStore(), mldsaPublicKey: second, requirePostQuantum: required)
            let now = try XCTUnwrap(ISO8601DateFormatter().date(from: r["now"]?.string ?? ""))
            let verdict = try verifier.checkPayment("5", currency: "USD", now: now)
            // A yes of the rule is "read the totals", which the verifier then does.
            return .object([
                Json.Member("next", .string(verdict.allowed ? "read" : "done")),
                Json.Member("reasons", .array(verdict.reasons.map(Json.string))),
            ])
        case "reputation.verify":
            let found: ReputationVerification
            switch r["type"]?.string {
            case "state":
                found = try verifyStateReceipt(
                    record, publicKey: publicKey, mldsaPublicKey: second, requirePostQuantum: required)
            case "penalty":
                found = try verifyPenaltyReceipt(
                    record, publicKey: publicKey, mldsaPublicKey: second, requirePostQuantum: required)
            case "dispute":
                found = try verifyDispute(
                    record, publicKey: publicKey, mldsaPublicKey: second, requirePostQuantum: required)
            case "resolution":
                found = try verifyDisputeResolution(
                    record, publicKey: publicKey, mldsaPublicKey: second, requirePostQuantum: required)
            case "snapshot":
                found = try verifyReputationCredential(
                    record, publicKey: publicKey, at: at, mldsaPublicKey: second, requirePostQuantum: required)
            default:
                found = try verifyReputationProof(
                    record, publicKey: publicKey, audience: r["audience"]?.string, at: at, mldsaPublicKey: second,
                    requirePostQuantum: required)
            }
            return .object([
                Json.Member("allowed", .bool(found.ok)),
                Json.Member("reasons", .array(found.reasons.map(Json.string))),
            ])
        case "governor.verifyRecord":
            let found = try verifyDecisionRecord(
                record, governorDid: r["governor"]?.string ?? "", publicKey: publicKey, mldsaPublicKey: second,
                requirePostQuantum: required)
            return .object([
                Json.Member("ok", .bool(found.ok)), Json.Member("reason", .text(found.reason)),
            ])
        case "verifyCapability":
            let keys = r["answers"]?["keys"]
            return try object(
                Reasoning.verifyCapability(json, keyOf: { did in keys?[did].map { $0.string ?? $0.text } }))
        case "provenanceVerify": return try object(VouchMedia.verifyInferenceProvenance(media()))
        case "attributionVerify": return try object(VouchMedia.verifyAttributionManifest(media()))
        case "toolCheck": return try object(VouchTools.checkTool(media()))
        case "verify":
            do {
                return try object(Vouch.authorityStateRules(r.text))
            } catch VouchError.Core(let message) {
                // The authority state rule refuses a malformed set of proofs this way.
                return .object([Json.Member("error", .string(message))])
            }
        case "integrationVerify": return nil
        default:
            XCTFail("no door for \(fn)")
            return nil
        }
    }

    func testEveryRecordNeedsBothProofs() throws {
        let vector = try repository("record-proofs/vector.json")
        let signer = try XCTUnwrap(vector["keys"]?["signer"])
        let stranger = try XCTUnwrap(vector["keys"]?["stranger"])
        let cases = limitList(vector["cases"])
        var wrong: [String] = []
        var checked = 0
        for entry in try XCTUnwrap(vector["records"]?.members) {
            let record = entry.value
            let check = try XCTUnwrap(record["check"])
            if check["door"]?.string == nil { continue }  // Python alone checks this one.
            for one in cases {
                let proofs = try XCTUnwrap(record["proofs"])
                var proof: Json?
                if case .array(let names)? = one["proof"] {
                    proof = .array(names.compactMap { proofs[$0.string ?? ""] })
                } else {
                    proof = proofs[one["proof"]?.string ?? ""]
                }
                let document = try XCTUnwrap(record["document"]).with("proof", try XCTUnwrap(proof))
                var second: Json?
                if one["keys"]?.string == "both" { second = signer["mldsa"] }
                if one["keys"]?.string == "wrongMldsa" { second = stranger["mldsa"] }
                let given: [String: Json?] = [
                    "$document": .string(document.text), "$key": signer["ed25519"],
                    "$keyBase64": signer["ed25519Base64"], "$mldsa": second, "$both": one["requirePostQuantum"],
                ]
                let request = try XCTUnwrap(filled(try XCTUnwrap(check["request"]), given))
                guard let got = try run(request) else { continue }
                let yes = (check["yes"]?.members ?? []).allSatisfy { got[$0.name]?.text == $0.value.text }
                var named = true
                if let reason = one["reason"]?.string, case .bool(true)? = check["reasons"] {
                    named = got.text.contains(reason)
                }
                var expected = false
                if case .bool(true)? = one["ok"] { expected = true }
                if yes != expected || !named {
                    wrong.append("\(entry.name): \(one["name"]?.string ?? ""): \(got.text)")
                }
                checked += 1
            }
        }
        XCTAssertTrue(wrong.isEmpty, wrong.joined(separator: "\n"))
        XCTAssertGreaterThan(checked, 500)
    }

    // MARK: The typed wrappers

    private func proofs(_ record: String) throws -> Int {
        if case .array(let set)? = try JsonReader.read(record)["proof"] { return set.count }
        return 1
    }

    /// The record with one proof removed.
    private func one(_ record: String) throws -> String {
        let read = try JsonReader.read(record)
        return read.with("proof", try XCTUnwrap(limitList(read["proof"]).first)).text
    }

    /// The record with the second proof's value changed.
    private func changed(_ record: String) throws -> String {
        let read = try JsonReader.read(record)
        var set = limitList(read["proof"])
        var value = Array(try XCTUnwrap(set[1]["proofValue"]?.string))
        let at = value.count / 2
        value[at] = value[at] == "A" ? "B" : "A"
        set[1] = set[1].with("proofValue", .string(String(value)))
        return read.with("proof", .array(set)).text
    }

    private func needsBoth(
        _ record: String, _ signer: AgentIdentity, _ check: (String, String?) throws -> Bool,
        file: StaticString = #filePath, line: UInt = #line
    ) throws {
        let right = try mldsa(signer)
        func ok(_ text: String, _ second: String?) -> Bool { (try? check(text, second)) ?? false }
        XCTAssertEqual(try proofs(record), 2, record, file: file, line: line)
        XCTAssertTrue(ok(record, right), record, file: file, line: line)
        XCTAssertFalse(ok(try one(record), right), "one proof removed", file: file, line: line)
        XCTAssertFalse(ok(try changed(record), right), "second proof changed", file: file, line: line)
        XCTAssertFalse(ok(record, nil), "no ML-DSA key", file: file, line: line)
        XCTAssertFalse(
            ok(record, try mldsa(try AgentIdentity.create())), "another ML-DSA key", file: file, line: line)
    }

    private func refusedWithTheFix(
        _ sign: () throws -> Any, file: StaticString = #filePath, line: UInt = #line
    ) {
        XCTAssertThrowsError(try sign(), file: file, line: line) { error in
            let words = "\(error)"
            XCTAssertTrue(words.contains("--add-post-quantum-key"), words, file: file, line: line)
            XCTAssertTrue(words.contains("postQuantum: false"), words, file: file, line: line)
        }
    }

    func testReputationRecordsCarryBoth() throws {
        let bank = try AgentIdentity.create()
        let bankKey = try key(bank)
        let agent = "did:web:agent.example"
        let state = try buildStateReceipt(bank, agent: agent, interactionId: "i-1", action: "pay", result: "success")
        try needsBoth(state, bank) { try verifyStateReceipt($0, publicKey: bankKey, mldsaPublicKey: $1).ok }
        XCTAssertEqual(
            try verifyStateReceipt(one(state), publicKey: bankKey, mldsaPublicKey: mldsa(bank)).reasons,
            ["reputation_post_quantum_required"])
        XCTAssertEqual(
            try verifyStateReceipt(state, publicKey: bankKey).reasons, ["reputation_mldsa_key_missing"])
        try needsBoth(
            buildPenaltyReceipt(bank, agent: agent, interactionId: "i-2", kind: "sla_breach"), bank
        ) { try verifyPenaltyReceipt($0, publicKey: bankKey, mldsaPublicKey: $1).ok }
        let dispute = try buildDispute(bank, receipt: state, reason: "not me")
        try needsBoth(dispute, bank) { try verifyDispute($0, publicKey: bankKey, mldsaPublicKey: $1).ok }
        try needsBoth(buildDisputeResolution(bank, dispute: dispute, upheld: true), bank) {
            try verifyDisputeResolution($0, publicKey: bankKey, mldsaPublicKey: $1).ok
        }
        let score = ReputationScore(version: "1", composite: 72, dimensions: [:])
        let snapshot = try buildReputationCredential(bank, agent: agent, score: score, validSeconds: 600)
        try needsBoth(snapshot, bank) {
            try verifyReputationCredential($0, publicKey: bankKey, subject: agent, mldsaPublicKey: $1).ok
        }
        try needsBoth(snapshot, bank) {
            try evaluateReputation(
                $0, ReputationPolicy(minComposite: 1), subject: agent, publicKey: bankKey, mldsaPublicKey: $1
            ).allowed
        }
        try needsBoth(
            buildReputationProof(
                bank, agent: agent, score: score, predicates: [ReputationPredicate("composite", ">=", 50)],
                validSeconds: 600), bank
        ) { try verifyReputationProof($0, publicKey: bankKey, subject: agent, mldsaPublicKey: $1).ok }

        let old = try oneKey()
        refusedWithTheFix {
            try buildStateReceipt(old, agent: agent, interactionId: "i-1", action: "pay", result: "success")
        }
        refusedWithTheFix { try buildDispute(old, receipt: state, reason: "not me") }
        refusedWithTheFix { try buildReputationCredential(old, agent: agent, score: score) }
        let alone = try buildStateReceipt(
            old, agent: agent, interactionId: "i-1", action: "pay", result: "success", postQuantum: false)
        XCTAssertEqual(try proofs(alone), 1)
        XCTAssertTrue(try verifyStateReceipt(alone, publicKey: key(old), requirePostQuantum: false).ok)
        XCTAssertFalse(try verifyStateReceipt(alone, publicKey: key(old), mldsaPublicKey: mldsa(bank)).ok)
    }

    func testTheLedgerChecksBoth() throws {
        let bank = try AgentIdentity.create()
        let bankKey = try key(bank)
        let bankMldsa = try mldsa(bank)
        let agent = "did:web:agent.example"
        let receipt = try buildStateReceipt(bank, agent: agent, interactionId: "i-1", action: "pay", result: "success")
        let ledger = ReputationLedger(resolver: { _ in bankKey }, mldsaResolver: { _ in bankMldsa })
        XCTAssertThrowsError(try ledger.append(one(receipt)))
        XCTAssertThrowsError(try ledger.append(changed(receipt)))
        XCTAssertThrowsError(try ReputationLedger(resolver: { _ in bankKey }).append(receipt))
        XCTAssertTrue(try ledger.append(receipt))
        XCTAssertEqual(try ledger.count(agent), 1)
        try needsBoth(ledger.snapshot(bank, agent: agent, validSeconds: 600), bank) {
            try verifyReputationCredential($0, publicKey: bankKey, subject: agent, mldsaPublicKey: $1).ok
        }
        let resolution = try buildDisputeResolution(
            bank, dispute: buildDispute(bank, receipt: receipt, reason: "no"), upheld: true)
        XCTAssertThrowsError(try ledger.applyResolution(one(resolution), arbiterPublicKey: bankKey))
        XCTAssertTrue(try ledger.applyResolution(resolution, arbiterPublicKey: bankKey))
    }

    func testBudgetsCarryBoth() throws {
        let boss = try AgentIdentity.create()
        let bossKey = try key(boss)
        let agent = "did:web:agent.example"
        let budget = try buildBudgetCredential(boss, subjectDid: agent, currency: "USD", perTransaction: "100")
        try needsBoth(budget, boss) {
            try BudgetVerifier(
                $0, publicKey: bossKey, agentDid: agent, store: MemoryLimitStore(), mldsaPublicKey: $1
            ).checkAndRecord("5", currency: "USD").allowed
        }
        try needsBoth(budget, boss) {
            try verifyMandateWithinBudget(
                $0, mandate: #"{"amount":"5","currency":"USD"}"#, budgetPublicKey: bossKey, agentDid: agent,
                mldsaPublicKey: $1
            ).allowed
        }
        let old = try oneKey()
        refusedWithTheFix { try buildBudgetCredential(old, subjectDid: agent, currency: "USD") }
        let alone = try buildBudgetCredential(old, subjectDid: agent, currency: "USD", postQuantum: false)
        XCTAssertEqual(try proofs(alone), 1)
    }

    private let anchors = #"[{"type":"artifact","ref":"urn:request:1","claim":"asked","#
        + #""evidenceHash":"uCWUMFI8OuBNbW_sy1_lVe1s72UYrdaXJp0sdl2Hm5l8"}]"#

    func testGovernorRecordsCarryBoth() throws {
        let governor = try AgentIdentity.create()
        let old = try oneKey()
        XCTAssertEqual(try proofs(signOwnerRequest(governor, content: "hello", governorDid: "did:web:g.example")), 2)
        XCTAssertEqual(
            try proofs(
                peerGrant(governor, peerDid: "did:web:p.example", scopes: ["data"], governorDid: "did:web:g.example", validSeconds: 60)),
            2)
        XCTAssertEqual(
            try proofs(
                signPeerMessage(
                    governor, content: "hello", scope: "data", governorDid: "did:web:g.example", anchors: anchors)),
            2)
        refusedWithTheFix { try signOwnerRequest(old, content: "hello", governorDid: "did:web:g.example") }
        refusedWithTheFix {
            try peerGrant(old, peerDid: "did:web:p.example", scopes: ["data"], governorDid: "did:web:g.example", validSeconds: 60)
        }
        refusedWithTheFix {
            try signPeerMessage(
                old, content: "hello", scope: "data", governorDid: "did:web:g.example", anchors: anchors)
        }
        XCTAssertEqual(
            try proofs(
                signOwnerRequest(old, content: "hello", governorDid: "did:web:g.example", postQuantum: false)), 1)
        refusedWithTheFix { try signDecisionRecord("{\"governor\":\"\(old.did)\"}", governor: old) }

        // The shared record's shape, signed by this governor.
        let shape = try XCTUnwrap(try repository("record-proofs/vector.json")["records"]?["governorDecision"]?["document"])
        let record = try signDecisionRecord(shape.with("governor", .string(governor.did)).text, governor: governor)
        try needsBoth(record, governor) {
            try verifyDecisionRecord($0, governorDid: governor.did, mldsaPublicKey: $1).ok
        }

        let held = try AgentIdentity.fromBackend(did: old.did, publicKey: key(old)) { try old.signBytes($0) }
        XCTAssertThrowsError(try signOwnerRequest(held, content: "hello", governorDid: "did:web:g.example")) {
            XCTAssertTrue("\($0)".contains("held elsewhere"), "\($0)")
        }
    }

    func testAuthorityStatesCarryBoth() throws {
        let governor = try AgentIdentity.create()
        let old = try oneKey()
        let worker = "did:web:w.example"
        let tool = try AuthorityEpochs(trusted: [governor.did], mldsaPublicKeys: [governor.did: mldsa(governor)])
        var sent: [String] = []
        let epochs = IssuingEpochs(
            governor,
            publish: { state in
                sent.append(state)
                return [try tool.publish(state)]
            }, store: MemoryLimitStore())
        XCTAssertEqual(try epochs.start(worker), 0)
        XCTAssertEqual(try epochs.cancel(worker), 1)
        let state = try XCTUnwrap(sent.last)
        XCTAssertEqual(try proofs(state), 2)
        XCTAssertThrowsError(try tool.publish(one(state)))
        XCTAssertThrowsError(try tool.publish(changed(state)))
        XCTAssertThrowsError(try AuthorityEpochs(trusted: [governor.did]).publish(state))
        XCTAssertThrowsError(
            try AuthorityEpochs(trusted: [governor.did], mldsaPublicKeys: ["did:web:other.example": mldsa(governor)]))

        refusedWithTheFix { try IssuingEpochs(old, publish: { _ in [0] }, store: MemoryLimitStore()).start(worker) }
        var alone: [String] = []
        let reads = try AuthorityEpochs(trusted: [old.did], requirePostQuantum: false)
        _ = try IssuingEpochs(
            old,
            publish: { state in
                alone.append(state)
                return [try reads.publish(state)]
            }, store: MemoryLimitStore(), postQuantum: false
        ).start(worker)
        XCTAssertEqual(try proofs(XCTUnwrap(alone.first)), 1)
    }

    func testAuditHeadsCarryBoth() throws {
        let signer = try AgentIdentity.create()
        let signerKey = try key(signer)
        let path = temporary()
        defer { try? FileManager.default.removeItem(atPath: path) }
        let trail = try AuditTrail(path: path)
        _ = try trail.append("read", actor: "did:web:a.example", resource: "doc", decision: "allow")
        let keys = try XCTUnwrap(signer.mldsaKeys)
        let request = Json.object([
            Json.Member("did", .string(signer.did)), Json.Member("verificationMethod", .string("\(signer.did)#key-1")),
            Json.Member("created", .string("2026-12-01T09:00:00Z")),
            Json.Member("seed", .string(try signer.seedData.base64EncodedString())),
            Json.Member("mldsaSecretKey", .string(keys.secret)),
            Json.Member("mldsaPublicKey", .string(keys.publicKey)),
        ])
        let head = try XCTUnwrap(try JsonReader.read(trail.signedHead(request.text))["document"]?.string)
        try needsBoth(head, signer) {
            try JsonReader.read(
                AuditTrail.read(path, signedHead: $0, publicKey: signerKey, mldsaPublicKey: $1))["ok"]?.text == "true"
        }
        XCTAssertEqual(
            try AuditTrail(path: path, signedHead: head, publicKey: signerKey, mldsaPublicKey: mldsa(signer))
                .provenCount, 1)
        XCTAssertThrowsError(try AuditTrail(path: path, signedHead: head, publicKey: signerKey))
    }

    // MARK: Records of 5.0.0

    func testTheOptOutReadsRecordsOf500() throws {
        let vector = try repository("records-5.0.0/vector.json")
        let records = try XCTUnwrap(vector["records"])
        let key = try XCTUnwrap(vector["keys"]?["issuer"]?["ed25519"]?.string)
        func record(_ name: String) throws -> String {
            let found = try XCTUnwrap(records[name])
            return found.string ?? found.text
        }
        let state = try record("stateReceipt")
        XCTAssertTrue(try verifyStateReceipt(state, publicKey: key, requirePostQuantum: false).ok)
        XCTAssertFalse(try verifyStateReceipt(state, publicKey: key).ok)
        let penalty = try record("penaltyReceipt")
        XCTAssertTrue(try verifyPenaltyReceipt(penalty, publicKey: key, requirePostQuantum: false).ok)
        XCTAssertFalse(try verifyPenaltyReceipt(penalty, publicKey: key).ok)
        let agentKey = try XCTUnwrap(vector["keys"]?["agent"]?["ed25519"]?.string)
        let dispute = try XCTUnwrap(records["dispute"]?["dispute"]).text
        XCTAssertTrue(try verifyDispute(dispute, publicKey: agentKey, requirePostQuantum: false).ok)
        XCTAssertFalse(try verifyDispute(dispute, publicKey: agentKey).ok)
        let decision = try record("governorDecision")
        let governor = try XCTUnwrap(try JsonReader.read(decision)["governor"]?.string)
        let alone = try verifyDecisionRecord(
            decision, governorDid: governor, publicKey: key, requirePostQuantum: false)
        XCTAssertTrue(alone.ok, alone.reason ?? "")
        XCTAssertFalse(try verifyDecisionRecord(decision, governorDid: governor, publicKey: key).ok)
    }
}
