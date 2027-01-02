import Foundation
import XCTest

@testable import VouchCore

/// Live messages carry two signatures, Ed25519 and ML-DSA, and a check asks
/// for both: heartbeats, live passes, a guard's reports, the counter's key and
/// the proof that one key was used twice.
final class LiveBothSignaturesTests: XCTestCase {
    private var made: [AgentIdentity] = []

    override func tearDown() {
        for agent in made { agent.stopHeartbeats() }
        made = []
    }

    private func agent(_ suite: String = "mldsa44-jcs-2024") throws -> AgentIdentity {
        let agent = try AgentIdentity.create(postQuantumSuite: suite)
        made.append(agent)
        return agent
    }

    private func mldsa(_ identity: AgentIdentity) throws -> String {
        try Multikey.encodeMldsaPublic(try XCTUnwrap(identity.mldsaPublicKey))
    }

    private func proofs(_ message: String) throws -> [Json] {
        guard case .array(let set)? = try JsonReader.read(message)["proof"] else { return [] }
        return set
    }

    /// The message with its second signature taken off, and with it changed.
    private func spoiled(_ message: String) throws -> (alone: String, changed: String) {
        let read = try JsonReader.read(message)
        let both = try proofs(message)
        var value = Array(try XCTUnwrap(both[1]["proofValue"]?.string))
        value[value.count / 2] = value[value.count / 2] == "A" ? "B" : "A"
        let second = both[1].with("proofValue", .string(String(value)))
        return (read.with("proof", both[0]).text, read.with("proof", .array([both[0], second])).text)
    }

    private func reasons(_ vitals: Vitals, _ heartbeat: String) -> String {
        var said = ""
        XCTAssertThrowsError(try vitals.check(heartbeat)) { said = (($0 as? HeartbeatRefused)?.reasons ?? []).joined() }
        return said
    }

    func testHeartbeatsAndLivePassesHaveTwoSignatures() throws {
        let a = try agent()
        let service = try agent()
        let vitals = try Vitals(service)
        try vitals.trustAgent(try a.agentLine())
        let heartbeat = try a.heartbeat(to: vitals.did)
        XCTAssertEqual(try proofs(heartbeat).count, 2)
        let pass = try vitals.check(heartbeat)
        XCTAssertEqual(try proofs(pass).count, 2)

        XCTAssertEqual(try LivePass.verify(pass, vitalsKey: service.did).reason, "mldsa_key_missing")
        XCTAssertTrue(try LivePass.verify(pass, vitalsKey: service.did, mldsaPublicKey: mldsa(service)).ok)
        let spoiled = try spoiled(pass)
        XCTAssertEqual(
            try LivePass.verify(spoiled.alone, vitalsKey: service.did, mldsaPublicKey: mldsa(service)).reason,
            "post_quantum_required")
        XCTAssertFalse(try LivePass.verify(spoiled.changed, vitalsKey: service.did, mldsaPublicKey: mldsa(service)).ok)
        XCTAssertFalse(try LivePass.verify(pass, vitalsKey: service.did, mldsaPublicKey: mldsa(a)).ok)
        XCTAssertTrue(
            try LivePass.verifyQuorum(
                pass, vitalsServices: [service.did], threshold: 1, mldsaPublicKeys: [service.did: mldsa(service)]
            ).ok)
        XCTAssertTrue(try LivePass.verify(spoiled.alone, vitalsKey: service.did, requirePostQuantum: false).ok)
    }

    func testTheServiceAsksForBothAndTakesTheKeyOnlyFromItsOwner() throws {
        let a = try agent()
        let none = try Vitals(agent())
        XCTAssertTrue(reasons(none, try a.heartbeat(to: none.did)).contains("mldsa_key_missing"))

        let b = try agent()
        let wrong = try Vitals(agent())
        try wrong.trustAgent(did: b.did, mldsaPublicKey: mldsa(a))
        XCTAssertTrue(reasons(wrong, try b.heartbeat(to: wrong.did)).contains("signature"))

        let c = try agent()
        let vitals = try Vitals(agent())
        try vitals.trustAgent(c)
        let sent = try c.heartbeat(to: vitals.did)
        let spoiled = try spoiled(sent)
        XCTAssertTrue(reasons(vitals, spoiled.alone).contains("post_quantum_required"))
        XCTAssertTrue(reasons(vitals, spoiled.changed).contains("signature"))
        _ = try vitals.check(sent)
    }

    func testASignerWithOneKeyIsRefusedAndToldTheFix() throws {
        let a = try agent("")
        XCTAssertThrowsError(try a.heartbeat(to: "did:web:v.example")) { error in
            let said = "\(error)"
            XCTAssertTrue(said.contains("--add-post-quantum-key") && said.contains("postQuantum: false"), said)
        }
        XCTAssertThrowsError(try Vitals(a)) { error in
            let said = "\(error)"
            XCTAssertTrue(said.contains("--add-post-quantum-key") && said.contains("postQuantum: false"), said)
        }
    }

    func testTheOptOutWorksOnBothSides() throws {
        let a = try agent("")
        let service = try agent("")
        let vitals = try Vitals(service, postQuantum: false, requirePostQuantum: false)
        let heartbeat = try a.heartbeat(to: vitals.did, postQuantum: false)
        XCTAssertNotNil(try JsonReader.read(heartbeat)["proof"]?.members)
        let pass = try vitals.check(heartbeat)
        XCTAssertNotNil(try JsonReader.read(pass)["proof"]?.members)
        // One session signs one way.
        XCTAssertThrowsError(try a.heartbeat(to: vitals.did, postQuantum: true)) { error in
            XCTAssertTrue("\(error)".contains("stopHeartbeats"), "\(error)")
        }
        XCTAssertEqual(try LivePass.verify(pass, vitalsKey: service.did).reason, "post_quantum_required")
    }

    func testAGuardThatCannotSignBothOnItsReportsDoesNotStart() throws {
        let watcher = try agent("")
        let store = try VitalsJobStore(url: "http://127.0.0.1:1", vitals: try agent().did, storeId: "st_1")
        let policy = """
            {"version":1,"target":"acme-dev","trust":{"roots":["\(watcher.did)"]},"credential":{"requirePostQuantum":false},"checks":{"revocation":false},"rules":[]}
            """
        XCTAssertThrowsError(
            try Guard(
                Policy.parse(policy), replayStore: MemoryReplayStore(), log: { _ in }, audit: .off, jobStore: store,
                identity: watcher)
        ) { error in
            let said = "\(error)"
            XCTAssertTrue(said.contains("--add-post-quantum-key") && said.contains("signing.hybrid"), said)
        }
    }

    /// A card may name the second key of its vitals service. It counts only when
    /// the guard's policy pins the ML-DSA key of the card's owner.
    func testTheVitalsKeyComesFromACardOnlyWhenItsOwnerIsPinned() throws {
        let owner = try agent()
        let worker = try agent()
        let service = try agent()
        let body = """
            {"title":"t","endsIn":3600,"vitals":"\(service.did)=\(try mldsa(service))","lines":[{"action":"run_tests"}]}
            """
        let card = try JobGuardTests.issue(owner, try worker.agentLine(), body, storeId: try Job.newIds().storeId)
        for pinned in [true, false] {
            let keys = pinned ? ",\"keys\":" + (try PinnedKeys.text(owner)) : ""
            let policy = """
                {"version":1,"target":"acme-dev","trust":{"roots":["\(owner.did)"]\(keys)},"checks":{"revocation":false},"rules":[{"did":"*","allow":[{"action":"*","resource":"**"}]}]}
                """
            let store = try VitalsJobStore(url: "http://127.0.0.1:1", vitals: service.did, storeId: service.did)
            let gate = try Guard(
                Policy.parse(policy), replayStore: MemoryReplayStore(), log: { _ in }, audit: .off, jobStore: store)
            let found = try XCTUnwrap(gate.counter(for: card) as? VitalsJobStore)
            XCTAssertEqual(found.mldsaKey, pinned ? try mldsa(service) : nil, "owner pinned: \(pinned)")
        }
    }

    func testTheCounterStoreRefusesAKeyThatIsNoMldsaKey() throws {
        let service = try agent()
        for bad in ["u", "nonsense", String(service.did.dropFirst("did:key:".count))] {
            XCTAssertThrowsError(
                try VitalsJobStore(url: "http://127.0.0.1:1", vitals: service.did, storeId: "st_1", mldsaPublicKey: bad),
                bad)
        }
        XCTAssertNoThrow(
            try VitalsJobStore(
                url: "http://127.0.0.1:1", vitals: service.did, storeId: "st_1", mldsaPublicKey: mldsa(service)))
    }

    func testAProofOfAKeyUsedTwiceNeedsBothKeysToBeChecked() throws {
        let file = URL(fileURLWithPath: #filePath)
            .appendingPathComponent("../../../../../test-vectors/heartbeat-equivocation/vector.json")
            .standardized
        let vector = try JsonReader.read(String(decoding: Data(contentsOf: file), as: UTF8.self), deepest: 600)
        guard case .array(let cases)? = vector["cases"] else { return XCTFail("no cases") }
        let proof = try XCTUnwrap(cases.first?["proof"]).text
        let did = try XCTUnwrap(vector["agent_did"]?.string)
        let both = try JsonReader.read(try Vouch.verifyEquivocationProof(proof, publicKey: did))
        XCTAssertEqual(both["reason"]?.string, "post_quantum_required")
        let alone = try JsonReader.read(
            try Vouch.verifyEquivocationProof(proof, publicKey: did, requirePostQuantum: false))
        XCTAssertNotEqual(alone["reason"]?.string, "post_quantum_required")
    }
}
