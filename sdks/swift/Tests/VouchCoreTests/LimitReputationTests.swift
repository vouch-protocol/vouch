import Foundation
import XCTest

@testable import VouchCore

/// Every member `want` names is in `got`; numbers agree within 1e-12.
func holds(_ want: Json, _ got: Json) -> Bool {
    switch (want, got) {
    case (.number(let a), .number(let b)):
        return abs((Double(a) ?? .nan) - (Double(b) ?? .nan)) <= 1e-12
    case (.object(let members), .object):
        return members.allSatisfy { member in got[member.name].map { holds(member.value, $0) } ?? false }
    case (.array(let a), .array(let b)):
        return a.count == b.count && zip(a, b).allSatisfy { holds($0, $1) }
    default:
        return want.text == got.text
    }
}

/// Signs as `did` with the key of `agent`.
private struct NamedSigner: RecordSigner {
    let did: String
    let agent: AgentIdentity
    var publicKey: Data { agent.publicKey }
    func signBytes(_ input: Data) throws -> Data { try agent.signBytes(input) }
}

final class LimitReputationTests: XCTestCase {
    /// Two issuers whose names differ only in how a letter is written are two
    /// issuers, each with its own key.
    func testLedgerKeepsIssuersLetterForLetter() throws {
        let agent = try AgentIdentity.create()
        let composed = NamedSigner(did: "did:web:caf\u{e9}.example", agent: try AgentIdentity.create())
        let decomposed = NamedSigner(did: "did:web:cafe\u{301}.example", agent: try AgentIdentity.create())
        var keys: [[UInt8]: String] = [:]
        for signer in [composed, decomposed] {
            keys[Array(signer.did.utf8)] = try Multikey.encodeEd25519Public(signer.publicKey)
        }
        // Another signer than an AgentIdentity signs with Ed25519 alone.
        let ledger = ReputationLedger(resolver: { keys[Array($0.utf8)] }, requirePostQuantum: false)
        for signer in [composed, decomposed] {
            let receipt = try buildStateReceipt(
                signer, agent: agent.did, interactionId: "i-1", action: "pay", result: "success", postQuantum: false)
            XCTAssertTrue(try ledger.append(receipt))
        }
        XCTAssertEqual(try ledger.score(agent.did).count, 2)
        XCTAssertNotNil(try ledger.root(agent.did))
    }

    func testSharedReputationVectors() throws {
        let cases = limitList(try limitVector("reputation")["cases"])
        XCTAssertGreaterThan(cases.count, 50)
        var stores: [String: MemoryLimitStore] = [:]
        for one in cases {
            // The shared records have the Ed25519 signature alone.
            var request = try XCTUnwrap(one["request"])
            let checks = ["reputation.verify", "reputation.admit", "reputation.score", "reputation.evaluate"]
            if checks.contains(request["fn"]?.string ?? ""), request["requirePostQuantum"] == nil {
                request = .object(try XCTUnwrap(request.members) + [Json.Member("requirePostQuantum", .bool(false))])
            }
            let got: Json
            if let name = one["store"]?.string {
                let store = stores[name] ?? MemoryLimitStore()
                stores[name] = store
                let members = try XCTUnwrap(request.members)
                got = try Limits.run(
                    store, try XCTUnwrap(request["fn"]?.string),
                    members.filter { $0.name != "fn" }.map { ($0.name, $0.value) })
            } else {
                do {
                    got = try JsonReader.read(limitsRules(requestJson: request.text))
                } catch VouchError.Core(let message) {
                    got = .object([Json.Member("error", .string(message))])
                }
            }
            let want = try XCTUnwrap(one["expect"])
            // The core's words for a refused request differ by the error's wrapping.
            if want["error"] != nil {
                XCTAssertNotNil(got["error"], "\(one["name"]?.string ?? "")")
                continue
            }
            XCTAssertTrue(holds(want, got), "\(one["name"]?.string ?? ""): want \(want.text) got \(got.text)")
        }
    }

    func testEngine() throws {
        let path = limitFile()
        defer { try? FileManager.default.removeItem(atPath: path) }
        func engine() -> ReputationEngine { ReputationEngine(FileLimitStore(path)) }
        let did = "did:web:a.example"
        XCTAssertEqual(try engine().getScore(did).score, 50)
        XCTAssertEqual(try engine().recordSuccess(did), 51)
        XCTAssertEqual(try engine().recordFailure(did), 49)
        XCTAssertEqual(try engine().slash(did, amount: 30), 19)
        XCTAssertEqual(try engine().boost(did, amount: 1), 20)
        let standing = try engine().getScore(did)
        XCTAssertEqual(standing.totalActions, 2)
        XCTAssertEqual(standing.tier, "untrusted")
        XCTAssertNotNil(standing.lastActionAt)
        try engine().reset(did)
        XCTAssertEqual(try engine().getScore(did).score, 50)
        XCTAssertThrowsError(try engine().slash(did, amount: .nan))

        try "junk".write(toFile: path, atomically: false, encoding: .utf8)
        XCTAssertThrowsError(try engine().getScore(did)) { error in
            XCTAssertEqual((error as? LimitRefused)?.reasons, ["limit_store_unavailable"])
        }
    }

    func testReceiptsLedgerDisputesAndProofs() throws {
        let party = try AgentIdentity.create()
        let agent = try AgentIdentity.create()
        let arbiter = try AgentIdentity.create()
        let partyKey = try Multikey.encodeEd25519Public(party.publicKey)
        let arbiterKey = try Multikey.encodeEd25519Public(arbiter.publicKey)
        let agentKey = try Multikey.encodeEd25519Public(agent.publicKey)
        func mldsa(_ one: AgentIdentity) throws -> String {
            try Multikey.encodeMldsaPublic(try XCTUnwrap(one.mldsaPublicKey))
        }
        let partyMldsa = try mldsa(party)
        let arbiterMldsa = try mldsa(arbiter)
        let agentMldsa = try mldsa(agent)

        let good = try buildStateReceipt(
            party, agent: agent.did, interactionId: "i-1", action: "pay", result: "success", slaMet: true)
        let penalty = try buildPenaltyReceipt(party, agent: agent.did, interactionId: "i-2", kind: "fraud")
        XCTAssertTrue(try verifyStateReceipt(good, publicKey: partyKey, subject: agent.did, mldsaPublicKey: partyMldsa).ok)
        XCTAssertFalse(try verifyStateReceipt(good, publicKey: arbiterKey, mldsaPublicKey: arbiterMldsa).ok)
        XCTAssertTrue(try verifyPenaltyReceipt(penalty, publicKey: partyKey, mldsaPublicKey: partyMldsa).ok)
        XCTAssertFalse(try verifyStateReceipt(penalty, publicKey: partyKey, mldsaPublicKey: partyMldsa).ok)

        let ledger = ReputationLedger(
            resolver: { $0 == party.did ? partyKey : nil }, mldsaResolver: { $0 == party.did ? partyMldsa : nil })
        XCTAssertNil(try ledger.root(agent.did))
        XCTAssertTrue(try ledger.append(good))
        XCTAssertFalse(try ledger.append(good))
        XCTAssertTrue(try ledger.append(penalty))
        XCTAssertThrowsError(try ledger.append(good.replacingOccurrences(of: "\"pay\"", with: "\"paid\"")))
        let stranger = try buildStateReceipt(
            arbiter, agent: agent.did, interactionId: "i-3", action: "pay", result: "success")
        XCTAssertThrowsError(try ledger.append(stranger))
        XCTAssertEqual(try ledger.count(agent.did), 2)
        let before = try ledger.score(agent.did)
        let root = try XCTUnwrap(ledger.root(agent.did))

        let dispute = try buildDispute(agent, receipt: penalty, reason: "not mine")
        XCTAssertTrue(try verifyDispute(dispute, publicKey: agentKey, mldsaPublicKey: agentMldsa).ok)
        XCTAssertTrue(dispute.contains(try receiptDigest(penalty)))
        let resolution = try buildDisputeResolution(arbiter, dispute: dispute, upheld: true)
        XCTAssertTrue(try verifyDisputeResolution(resolution, publicKey: arbiterKey, mldsaPublicKey: arbiterMldsa).ok)
        XCTAssertThrowsError(try ledger.applyResolution(resolution, arbiterPublicKey: partyKey, arbiterMldsaPublicKey: arbiterMldsa))
        XCTAssertTrue(try ledger.applyResolution(resolution, arbiterPublicKey: arbiterKey, arbiterMldsaPublicKey: arbiterMldsa))
        XCTAssertEqual(try ledger.receipts(agent.did), [good])
        XCTAssertGreaterThan(try ledger.score(agent.did).composite, before.composite)
        XCTAssertNotEqual(try ledger.root(agent.did), root)

        let snapshot = try ledger.snapshot(party, agent: agent.did, validSeconds: 600)
        XCTAssertTrue(try verifyReputationCredential(snapshot, publicKey: partyKey, subject: agent.did, mldsaPublicKey: partyMldsa).ok)
        XCTAssertFalse(
            try verifyReputationCredential(snapshot, publicKey: partyKey, at: Date(timeIntervalSinceNow: 3600), mldsaPublicKey: partyMldsa).ok)
        let score = try ledger.score(agent.did)
        let policy = ReputationPolicy(minComposite: 1)
        XCTAssertTrue(
            try evaluateReputation(snapshot, policy, subject: agent.did, publicKey: partyKey, mldsaPublicKey: partyMldsa).allowed)
        XCTAssertFalse(try evaluateReputation(snapshot, policy, subject: party.did, publicKey: partyKey, mldsaPublicKey: partyMldsa).allowed)
        XCTAssertFalse(try evaluateReputation(snapshot, policy, subject: agent.did, publicKey: nil, mldsaPublicKey: partyMldsa).allowed)
        XCTAssertFalse(
            try evaluateReputation(score, ReputationPolicy(minComposite: 101), subject: agent.did).allowed)
        XCTAssertNoThrow(try evaluateReputation(score, policyForStakes("low"), subject: agent.did))
        XCTAssertThrowsError(try evaluateReputation(score, policyForStakes("huge"), subject: agent.did))

        let wanted = [ReputationPredicate("composite", ">=", 1)]
        let proof = try buildReputationProof(
            party, agent: agent.did, score: score, predicates: wanted, audience: "shop")
        XCTAssertTrue(try verifyReputationProof(proof, publicKey: partyKey, require: wanted, audience: "shop", mldsaPublicKey: partyMldsa).ok)
        XCTAssertFalse(try verifyReputationProof(proof, publicKey: partyKey, audience: "bank", mldsaPublicKey: partyMldsa).ok)
        XCTAssertFalse(
            try verifyReputationProof(
                proof, publicKey: partyKey, require: [ReputationPredicate("composite", ">=", 99)]
            ).ok)
        XCTAssertTrue(try reputationPointer(registry: "https://r.example").contains("AccountabilityRecord"))
    }

    func testADisputedReceiptSignedAgainIsLeftOutWhereTheOriginalNeverArrived() throws {
        let bank = try AgentIdentity.create()
        let shop = try AgentIdentity.create()
        let arbiter = try AgentIdentity.create()
        let agent = "did:web:agent.example"
        let keys = [
            bank.did: try Multikey.encodeEd25519Public(bank.publicKey),
            shop.did: try Multikey.encodeEd25519Public(shop.publicKey),
        ]
        var mldsaKeys: [String: String] = [:]
        for one in [bank, shop, arbiter] {
            mldsaKeys[one.did] = try Multikey.encodeMldsaPublic(try XCTUnwrap(one.mldsaPublicKey))
        }
        let receipt = { (by: AgentIdentity, interaction: String) in
            try buildStateReceipt(by, agent: agent, interactionId: interaction, action: "pay", result: "failure")
        }
        let original = try receipt(bank, "i-1")
        let resolution = try buildDisputeResolution(
            arbiter, dispute: try buildDispute(arbiter, receipt: original, reason: "not so"), upheld: true)
        let again = try receipt(bank, "i-1")
        XCTAssertNotEqual(again, original)
        let other = try receipt(bank, "i-2")
        let elsewhere = try receipt(shop, "i-1")
        let ledger = ReputationLedger(resolver: { keys[$0] }, mldsaResolver: { mldsaKeys[$0] })
        for one in [again, other, elsewhere] { XCTAssertTrue(try ledger.append(one)) }
        XCTAssertEqual(try ledger.count(agent), 3)
        let arbiterKey = try Multikey.encodeEd25519Public(arbiter.publicKey)
        XCTAssertFalse(try ledger.applyResolution(resolution, arbiterPublicKey: arbiterKey))
        // Another receipt from the same issuer, and the other issuer's about the
        // same interaction, still count.
        XCTAssertEqual(try ledger.receipts(agent), [other, elsewhere])
        XCTAssertEqual(try ledger.count(agent), 2)
    }
}
