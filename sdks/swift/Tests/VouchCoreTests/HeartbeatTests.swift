import Foundation
import XCTest

@testable import VouchCore

// Heartbeats in Swift: the shared vectors (test-vectors/heartbeat-vitals and
// test-vectors/heartbeat-agent) played step by step through the core, with the
// same answers as the Python reference, what a timer does with each answer,
// then what an attacker would send through the SDK.

private func object(_ pairs: [(String, Json)]) -> Json {
    .object(pairs.map { Json.Member($0.0, $0.1) })
}

private func parsed(_ text: String) throws -> Json {
    try JsonReader.read(text, deepest: 600)
}

private func rules(_ request: Json) throws -> Json {
    do {
        return try parsed(heartbeatRules(requestJson: request.text))
    } catch VouchError.Core(var message) {
        if message.hasPrefix("json error: ") { message.removeFirst("json error: ".count) }
        throw VouchError.Core(message: message)
    }
}

/// Named so it does not meet NSObject's `load`, which every XCTestCase has on macOS.
private func vectorFile(_ name: String) throws -> Json {
    let url = try XCTUnwrap(Bundle.module.url(forResource: name, withExtension: "json"))
    return try parsed(String(decoding: Data(contentsOf: url), as: UTF8.self))
}

/// The same JSON value: members in any order, a whole number never equal to a fraction.
private func same(_ a: Json, _ b: Json) -> Bool {
    switch (a, b) {
    case (.null, .null): return true
    case (.bool(let x), .bool(let y)): return x == y
    case (.string(let x), .string(let y)): return x.utf8.elementsEqual(y.utf8)
    case (.number(let x), .number(let y)):
        if x == y { return true }
        let fraction: (String) -> Bool = { $0.contains(".") || $0.contains("e") || $0.contains("E") }
        return fraction(x) && fraction(y) && Double(x) == Double(y)
    case (.array(let x), .array(let y)): return x.count == y.count && zip(x, y).allSatisfy { same($0, $1) }
    case (.object(let x), .object(let y)):
        return x.count == y.count && x.allSatisfy { m in b[m.name].map { same(m.value, $0) } ?? false }
    default: return false
    }
}

private extension Json {
    var list: [Json] {
        if case .array(let items) = self { return items }
        return []
    }

    var yes: Bool {
        if case .bool(true) = self { return true }
        return false
    }

    func without(_ name: String) -> Json {
        .object((members ?? []).filter { $0.name != name })
    }
}

private func sha(_ value: Json) -> Json {
    guard let text = value.string else { return value }
    // The core's SHA-256 comes as multibase base64url; the vectors write hex.
    var digest = String(roboticsHashFrame(frame: Data(text.utf8)).dropFirst())
        .replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    while digest.count % 4 != 0 { digest += "=" }
    return .string((Data(base64Encoded: digest) ?? Data()).map { String(format: "%02x", $0) }.joined())
}

private func reasonKinds(_ reasons: Json) -> Json {
    .array(reasons.list.map { reason in
        let text = reason.string ?? ""
        for prefix in ["schema_invalid:", "canary_chain_error:", "behavioral_digest_invalid:"]
        where text.hasPrefix(prefix) { return .string(prefix) }
        return reason
    })
}

private func sessionView(_ state: Json?) -> Json {
    guard let members = state?.members else { return .null }
    return object(members.map { member in
        if member.name == "last_heartbeat" { return ("last_heartbeat_sha256", sha(member.value)) }
        if member.name == "evidence" { return ("evidence_sha256", .array(member.value.list.map(sha))) }
        return (member.name, member.value)
    })
}

private func lineageView(_ view: Json) -> Json {
    var head = Json.null
    if let h = view["head"], h.members != nil {
        head = object([
            ("session", h["session"] ?? .null), ("key", h["key"] ?? .null),
            ("opening_sha256", sha(h["opening"] ?? .null)),
        ])
    }
    var out = object([("head", head), ("frozenKeys", view["frozenKeys"] ?? .null)])
    if let authority = view["authority"], !authority.list.isEmpty { out = out.with("authority", authority) }
    return out
}

final class HeartbeatVectorTests: XCTestCase {
    private func playVitals(_ c: Json) throws {
        let name = c["name"]?.string ?? ""
        let steps = c["steps"]?.list ?? []
        let quorum = !(c["settings"]?["quorumMembers"]?.list.isEmpty ?? true)
        let settings = try XCTUnwrap(c["settings"])
            .with("agentKeys", c["agentKeys"] ?? .null).with("revoked", c["revoked"] ?? .null)
        var start = object([
            ("fn", .string("vitalsStart")), ("settings", settings), ("now", steps[0]["now"] ?? .null),
            ("asText", .bool(true)),
        ])
        if let journal = c["journal"] { start = start.with("journal", journal) }
        var vitals = try XCTUnwrap(rules(start)["vitals"])
        func step(_ now: Json, _ event: Json) throws -> Json {
            let out = try rules(object([
                ("fn", .string("vitalsStep")), ("vitals", vitals), ("now", now), ("event", event),
            ]))
            vitals = try XCTUnwrap(out["vitals"])
            return try XCTUnwrap(out["answer"])
        }
        func trimmed(_ pass: Json) -> Json {
            pass.members == nil || quorum ? pass : pass.without("id")
        }
        for (number, s) in steps.enumerated() {
            let now = try XCTUnwrap(s["now"])
            let event = try XCTUnwrap(s["event"])
            var got: [(String, Json)] = []
            var want: [(String, Json)] = []
            for key in ["expect", "session", "lineage"] {
                if let value = s[key] { want.append((key, value)) }
            }
            if let at = want.firstIndex(where: { $0.0 == "session" }), want[at].1.members != nil {
                // What the reference's own service keeps for job passes.
                for name in ["session_key", "session_mldsa_key", "job_restart_commitment", "job_clean"] {
                    want[at].1 = want[at].1.without(name)
                }
            }
            var expected = object(want)
            func looked(_ did: Json, _ session: Json?) throws {
                if let session = session {
                    let state = try step(now, object([
                        ("type", .string("session")), ("did", did), ("sessionId", session),
                    ]))
                    got.append(("session", sessionView(state["session"])))
                }
                let view = try step(now, object([("type", .string("lineage")), ("did", did)]))
                got.append(("lineage", lineageView(view)))
            }
            switch event["type"]?.string {
            case "heartbeat":
                let answer = try step(now, event)
                got.append(("expect", object([
                    ("ok", answer["ok"] ?? .null), ("reasons", reasonKinds(answer["reasons"] ?? .null)),
                    ("warnings", answer["warnings"] ?? .null), ("evidence", answer["evidenceText"] ?? .null),
                    ("equivocation", answer["equivocation"] ?? .null),
                    ("lineageHead", answer["lineageHead"] ?? .null),
                    ("livePass", trimmed(answer["livePass"] ?? .null)),
                ])))
                let expect = try XCTUnwrap(s["expect"])
                expected = expected.with("expect", expect
                    .with("reasons", reasonKinds(expect["reasons"] ?? .null))
                    .with("livePass", trimmed(expect["livePass"] ?? .null)))
                let body = try? parsed(event["request"]?.string ?? "")
                if let did = body?["subject_did"], did.string != nil,
                   let session = body?["session_id"], session.string != nil {
                    try looked(did, session)
                }
            case "authorityState":
                got.append(("expect", try step(now, event)))
            default:
                got.append(("expect", try step(now, event)))
                try looked(try XCTUnwrap(event["did"]), event["sessionId"]?.string.map(Json.string))
            }
            let actual = object(got)
            guard same(actual, expected) else {
                XCTFail("\(name), step \(number)\n got: \(actual.text)\nwant: \(expected.text)")
                return
            }
        }
    }

    func testEveryScriptedVitalsCaseAnswersAsTheReference() throws {
        let cases = try XCTUnwrap(vectorFile("heartbeat-vitals")["cases"]).list
        XCTAssertFalse(cases.isEmpty)
        for c in cases { try playVitals(c) }
    }

    func testEveryCaseWithBothSignaturesAnswersAsTheReference() throws {
        let cases = try XCTUnwrap(vectorFile("heartbeat-vitals-both-signatures")["cases"]).list
        XCTAssertFalse(cases.isEmpty)
        for c in cases { try playVitals(c) }
    }

    func testEveryRandomVitalsWalkAnswersAsTheReference() throws {
        let cases = try XCTUnwrap(vectorFile("heartbeat-vitals-random")["cases"]).list
        XCTAssertFalse(cases.isEmpty)
        for c in cases { try playVitals(c) }
    }

    private func playAgent(_ v: Json, _ c: Json) throws {
        let name = c["name"]?.string ?? ""
        let spec = try XCTUnwrap(c["agent"])
        let held = try XCTUnwrap(v["keys"]?[spec["key"]?.string ?? ""])
        let seed = try XCTUnwrap(data(hex: held["seed"]?.string ?? ""))
        var start = object([
            ("fn", .string("agentStart")), ("did", spec["did"] ?? .null), ("publicKey", held["publicKey"] ?? .null),
            ("sessionId", spec["sessionId"] ?? .null), ("audience", spec["audience"] ?? .null),
            ("earlierReveals", spec["earlierReveals"] ?? .null), ("predecessor", spec["predecessor"] ?? .null),
            ("authorityState", spec["authorityState"] ?? .null), ("asText", .bool(true)), ("postQuantum", .bool(false)),
        ])
        let store = c["lineageStore"]?.string
        if let store = store {
            let file = store == "file" ? c["lineageFileAtStart"] ?? .null : .null
            start = start.with("lineage", object([("file", file), ("create", .bool(store == "create"))]))
        }
        var agent = try XCTUnwrap(rules(start)["agent"])
        var kept: String?
        var used = 0
        let secrets = c["secrets"]?.list.compactMap(\.string) ?? []
        func step(_ event: Json) throws -> Json {
            try rules(object([("fn", .string("agentStep")), ("agent", agent), ("event", event)]))
        }
        func signed(_ event: Json, good: Bool = true) throws -> Json {
            let out = try step(event)
            guard let sign = out["sign"], !sign.isNull else {
                agent = try XCTUnwrap(out["agent"])
                return .null
            }
            let input = try XCTUnwrap(Data(base64Encoded: sign["signingInput"]?.string ?? ""))
            let signature = good ? try Vouch.sign(seed: seed, message: input) : Data(count: 64)
            let done = try rules(object([
                ("fn", .string("agentStep")), ("agent", out["agent"] ?? .null),
                ("event", object([
                    ("type", .string("signed")), ("signature", .string(signature.base64EncodedString())),
                ])),
            ]))
            agent = try XCTUnwrap(done["agent"])
            return try XCTUnwrap(done["request"])
        }
        func build(_ now: Json, good: Bool) throws -> Json {
            let fresh = secrets[used]
            used += 1
            let commitment = try canaryCommitment(secret: Data(fresh.utf8))
            let out = try signed(object([
                ("type", .string("build")), ("now", now), ("commitment", .string(commitment)),
                ("reveal", .text(kept)),
            ]), good: good)
            if good { kept = fresh }
            return out
        }
        /// An event that keeps the session it answers with.
        func keep(_ pairs: [(String, Json)]) throws -> Json {
            let out = try step(object(pairs))
            agent = try XCTUnwrap(out["agent"])
            return out
        }
        for (number, s) in (c["steps"]?.list ?? []).enumerated() {
            let what = s["do"]?.string ?? ""
            let now = s["now"] ?? .null
            let session = s["sessionId"] ?? .null
            if what == "record" {
                var event: [(String, Json)] = [("type", .string("record"))]
                for key in ["actions", "calls", "now"] {
                    if let value = s[key] { event.append((key, value)) }
                }
                _ = try keep(event)
                continue
            }
            let result: Json
            do {
                switch what {
                case "build":
                    result = object([("request", try build(now, good: true))])
                case "buildFails":
                    var failed = false
                    do { _ = try build(now, good: false) } catch { failed = true }
                    result = object([("error", .bool(failed))])
                case "resend", "openingResend":
                    result = object([("request", try signed(object([("type", .string(what)), ("now", now)])))])
                case "newSession":
                    var event: [(String, Json)] = [("type", .string(what)), ("sessionId", session)]
                    if let follow = s["follow"] { event.append(("follow", follow)) }
                    let out = try keep(event)
                    kept = nil
                    result = object([("sessionId", out["sessionId"] ?? .null)])
                case "follow", "confirm":
                    _ = try keep([("type", .string(what)), ("sessionId", session)])
                    result = object([("error", .bool(false))])
                case "dropAudience", "adoptAudience":
                    let out = try keep([("type", .string(what)), ("audience", s["audience"] ?? .null)])
                    result = object([("changed", out["changed"] ?? .null)])
                case "authorityState":
                    _ = try keep([("type", .string(what)), ("state", s["state"] ?? .null)])
                    result = object([("error", .bool(false))])
                default:
                    return XCTFail("\(name): unknown step \(what)")
                }
            } catch VouchError.Core(let message) {
                result = object([("error", .bool(true)), ("message", .string(message))])
            }
            let view = try parsed(agent.string ?? "")
            var got: [(String, Json)] = [("expect", result), ("intervalIndex", view["intervalIndex"] ?? .null)]
            if store != nil { got.append(("lineageFile", view["lineage"]?["text"] ?? .null)) }
            var want: [(String, Json)] = []
            for key in ["expect", "lineageFile", "intervalIndex"] {
                if let value = s[key] { want.append((key, value)) }
            }
            guard same(object(got), object(want)) else {
                return XCTFail(
                    "\(name), step \(number) (\(what))\n got: \(object(got).text)\nwant: \(object(want).text)")
            }
        }
        XCTAssertEqual(used, secrets.count, name)
    }

    func testEveryAgentCaseSignsAsTheReference() throws {
        let v = try vectorFile("heartbeat-agent")
        let cases = try XCTUnwrap(v["cases"]).list
        XCTAssertFalse(cases.isEmpty)
        for c in cases { try playAgent(v, c) }
    }

    private func data(hex: String) -> Data? {
        let letters = Array(hex)
        var out = Data()
        for at in stride(from: 0, to: letters.count - 1, by: 2) {
            guard let byte = UInt8(String(letters[at...(at + 1)]), radix: 16) else { return nil }
            out.append(byte)
        }
        return out.isEmpty ? nil : out
    }
}

/// What the heartbeat timer does with a service's answer, the cases of
/// core/vouch-core/tests/heartbeat_answer.rs through ``HeartbeatSession``.
final class HeartbeatAnswerTests: XCTestCase {
    private let vitals = "did:web:vitals.example.com"

    private func sid(_ n: Int) -> String {
        "urn:uuid:00000000-0000-4000-8000-" + String(repeating: "0", count: 11) + String(n, radix: 16)
    }

    /// An agent that has built and signed its first heartbeat.
    private func beaten(follow: String? = nil) throws -> (AgentIdentity, HeartbeatSession, Json) {
        let agent = try AgentIdentity.create()
        let session = try HeartbeatSession(agent, to: vitals, follow: follow, postQuantum: false)
        return (agent, session, try parsed(session.build()))
    }

    private func answer(_ reasons: [String], _ more: [(String, Json)] = []) -> Json {
        object([("ok", .bool(false)), ("reasons", .array(reasons.map(Json.string)))] + more)
    }

    /// The first heartbeat of a session another holder of `agent`'s key opened.
    private func opening(_ agent: AgentIdentity, follow: String?) throws -> Json {
        try parsed(HeartbeatSession(agent, to: vitals, follow: follow, postQuantum: false).build())
    }

    private func head(_ opening: Json) -> (String, Json) {
        ("lineageHead", object([("session", opening["session_id"] ?? .null), ("opening", opening)]))
    }

    func testAnAcceptedHeartbeatIsAPass() throws {
        let (_, session, _) = try beaten()
        let id = session.sessionId
        let read = try session.readAnswer(object([("ok", .bool(true)), ("livePass", object([]))]))
        XCTAssertEqual(read.outcome, "pass")
        XCTAssertFalse(read.resend)
        XCTAssertEqual(session.sessionId, id)
    }

    func testAnOkAnswerWithNoLivePassIsNotAPass() throws {
        let (_, session, _) = try beaten()
        XCTAssertEqual(try session.readAnswer(object([("ok", .bool(true))])).outcome, "refused")
        let renamed = object([("ok", .bool(true)), ("live_pass", object([]))])
        XCTAssertEqual(try session.readAnswer(renamed).outcome, "refused")
    }

    func testABrokenChainOrAFrozenAgentStartsNothing() throws {
        let (_, session, _) = try beaten()
        let id = session.sessionId
        for (reason, outcome) in [("canary_chain_broken", "chainBroken"), ("agent_frozen", "frozen")] {
            let read = try session.readAnswer(answer([reason]))
            XCTAssertEqual(read.outcome, outcome)
            XCTAssertTrue(read.resend)
            XCTAssertEqual(session.sessionId, id)
            XCTAssertTrue(read.problem?.contains(reason) == true, read.problem ?? "")
        }
    }

    func testALapseOrASupersededSessionIsFollowedByANewOne() throws {
        for reason in ["session_lapsed", "missed_heartbeats:3>2", "missed_heartbeats_unverifiable", "session_superseded"] {
            let (_, session, _) = try beaten()
            let id = session.sessionId
            let read = try session.readAnswer(answer([reason]))
            XCTAssertEqual(read.outcome, "newSession", reason)
            XCTAssertFalse(read.resend)
            XCTAssertNotEqual(session.sessionId, id)
            if reason == "session_superseded" { XCTAssertTrue(read.problem?.contains(reason) == true) }
            let next = try parsed(session.build())
            XCTAssertEqual(next["predecessor"]?["session"]?.string, id)
        }
    }

    func testAnotherRefusalSendsTheSameHeartbeatAgain() throws {
        let (_, session, _) = try beaten()
        let read = try session.readAnswer(answer(["request_too_old"], [("words", .string("Too old."))]))
        XCTAssertEqual(read.outcome, "refused")
        XCTAssertTrue(read.resend)
        XCTAssertEqual(read.problem, "Too old.")
    }

    func testASessionWithNoPredecessorFollowsTheChainHead() throws {
        let (_, session, _) = try beaten()
        let read = try session.readAnswer(
            answer(["lineage_required"], [("lineageHead", object([("session", .string(sid(5)))]))]))
        XCTAssertEqual(read.outcome, "newSession")
        let next = try parsed(session.build())
        XCTAssertEqual(next["predecessor"]?["session"]?.string, sid(5))
    }

    func testASessionThatNamedItsPredecessorSendsItsOpenings() throws {
        let (_, session, _) = try beaten(follow: sid(1))
        let id = session.sessionId
        let read = try session.readAnswer(
            answer(["lineage_required"], [("lineageHead", object([("session", .string(sid(5)))]))]))
        XCTAssertEqual(read.outcome, "refused")
        XCTAssertTrue(read.resend)
        XCTAssertEqual(session.sessionId, id)
    }

    func testALineageRefusalWithNoHeadSendsTheOpenings() throws {
        for reason in ["lineage_required", "predecessor_mismatch", "predecessor_lapsed"] {
            let (_, session, _) = try beaten()
            let id = session.sessionId
            let read = try session.readAnswer(answer([reason]))
            XCTAssertEqual(read.outcome, "refused", reason)
            XCTAssertTrue(read.resend)
            XCTAssertEqual(session.sessionId, id)
        }
    }

    func testAChainHeadThisAgentNeverSignedIsAKeyCopy() throws {
        let (agent, session, _) = try beaten(follow: sid(0))
        // Both name the same predecessor, so the head is not one to follow.
        let theirs = try opening(agent, follow: sid(0))
        let id = session.sessionId
        let read = try session.readAnswer(answer(["predecessor_mismatch"], [head(theirs)]))
        XCTAssertEqual(read.outcome, "keyCopy")
        XCTAssertEqual(session.sessionId, id)
        // Its own opening as the head is no key copy.
        let (_, mine, own) = try beaten(follow: sid(0))
        XCTAssertNotEqual(try mine.readAnswer(answer(["predecessor_mismatch"], [head(own)])).outcome, "keyCopy")
    }

    func testAHeadSignedByAnUnknownKeyIsNoKeyCopy() throws {
        let (_, session, _) = try beaten(follow: sid(0))
        let theirs = try opening(AgentIdentity.create(), follow: sid(0))
        XCTAssertNotEqual(try session.readAnswer(answer(["predecessor_mismatch"], [head(theirs)])).outcome, "keyCopy")
    }

    func testAHeadSignedUnderAnotherKeyNameIsAKeyCopy() throws {
        let (agent, session, _) = try beaten(follow: sid(0))
        let theirs = try opening(agent, follow: sid(0))
        let renamed = try Vouch.attachProof(
            theirs.without("proof").text, seed: agent.seedData, verificationMethod: agent.did + "#second",
            created: "2026-03-01T12:00:00Z")
        let read = try session.readAnswer(
            answer(["predecessor_mismatch"], [head(try parsed(renamed))]))
        XCTAssertEqual(read.outcome, "keyCopy")
    }

    func testOnlyAProvenFreezeSaysToRotateTheKey() throws {
        let (agent, session, one) = try beaten(follow: sid(0))
        let a = try opening(agent, follow: sid(0))
        let b = try opening(agent, follow: sid(0))
        func proof(_ x: Json, _ y: Json) -> Json {
            object([
                ("type", .string("VouchHeartbeatEquivocation")), ("agent", .string(agent.did)),
                ("heartbeats", .array([x, y])),
            ])
        }
        func frozen(_ session: HeartbeatSession, _ proof: Json) throws -> String {
            try session.readAnswer(answer(["agent_frozen"], [("equivocation", proof)])).problem ?? ""
        }
        var said = try frozen(session, proof(a, b))
        XCTAssertTrue(said.hasSuffix("(proven): rotate the key"), said)

        try session.startNewSession(follow: sid(0))
        let two = try parsed(session.build())
        said = try frozen(session, proof(one, two))
        XCTAssertTrue(said.contains("both openings in the proof are this agent's own"), said)

        said = try frozen(HeartbeatSession(agent, to: vitals, postQuantum: false), proof(a, b))
        XCTAssertTrue(said.contains("keeps no record of the openings"), said)
        XCTAssertFalse(said.contains("rotate"), said)

        for bad in [Json.null, proof(a, a), object([("agent", .string(agent.did))])] {
            said = try frozen(session, bad)
            XCTAssertTrue(said.hasSuffix("shows no proof that holds under this agent's key"), said)
        }
    }

    func testABrokenChainClaimSaysWhetherItWasProven() throws {
        let (agent, session, own) = try beaten()
        // The same session under the same key, with another canary secret.
        var state = try XCTUnwrap(
            rules(object([
                ("fn", .string("agentStart")), ("did", .string(agent.did)),
                ("publicKey", .string(String(agent.did.dropFirst("did:key:".count)))),
                ("sessionId", .string(session.sessionId)), ("audience", .string(vitals)), ("asText", .bool(true)),
                ("postQuantum", .bool(false)),
            ]))["agent"])
        let built = try rules(object([
            ("fn", .string("agentStep")), ("agent", state),
            ("event", object([
                ("type", .string("build")), ("now", .string("2026-03-01T12:00:00Z")),
                ("commitment", .string(try CanaryChain().next().commitment)),
            ])),
        ]))
        let input = try XCTUnwrap(Data(base64Encoded: built["sign"]?["signingInput"]?.string ?? ""))
        state = try XCTUnwrap(built["agent"])
        let theirs = try XCTUnwrap(
            rules(object([
                ("fn", .string("agentStep")), ("agent", state),
                ("event", object([
                    ("type", .string("signed")),
                    ("signature", .string(try agent.signBytes(input).base64EncodedString())),
                ])),
            ]))["request"])

        func broken(_ evidence: Json) throws -> String {
            let read = try session.readAnswer(answer(["canary_chain_broken"], [("evidence", evidence)]))
            XCTAssertEqual(read.outcome, "chainBroken")
            return read.problem ?? ""
        }
        var said = try broken(.array([theirs]))
        XCTAssertTrue(said.contains("never signed: a second copy"), said)
        for unchecked in [
            Json.array([own]), .array([own.with("interval_index", .number("5"))]), .array([]), .null,
            .array([.string("x")]),
        ] {
            said = try broken(unchecked)
            XCTAssertTrue(said.contains("could not be checked"), said)
        }
    }

    func testWhatAServiceSaysIsCutAndEscaped() throws {
        let (_, session, _) = try beaten()
        let long = String(repeating: "x", count: 500)
        var read = try session.readAnswer(answer(["a\nb\u{202e}"], [("words", .string(long))]))
        XCTAssertEqual(read.problem, String(repeating: "x", count: 200))
        read = try session.readAnswer(answer(["canary_chain_broken", "a\nb\u{202e}"]))
        XCTAssertTrue(read.problem?.hasSuffix("canary_chain_broken, a\\nb\\u202e") == true, read.problem ?? "")
    }
}

/// What the heartbeat timer was sent.
private final class Seen: @unchecked Sendable {
    private let lock = NSLock()
    private var sent: [(String, String)] = []
    private var said: [String] = []

    func beat(_ heartbeat: String) {
        let read = try? parsed(heartbeat)
        lock.lock()
        defer { lock.unlock() }
        sent.append((read?["session_id"]?.string ?? "", read?["interval_index"]?.text ?? ""))
    }

    func problem(_ problem: String) {
        lock.lock()
        defer { lock.unlock() }
        said.append(problem)
    }

    var beats: [(String, String)] {
        lock.lock()
        defer { lock.unlock() }
        return sent
    }

    var problems: [String] {
        lock.lock()
        defer { lock.unlock() }
        return said
    }
}

/// What an attacker would send through the SDK, and what the timer does.
final class HeartbeatTests: XCTestCase {
    private var made: [AgentIdentity] = []

    override func tearDown() {
        for agent in made { agent.stopHeartbeats() }
        made = []
    }

    private func agent() throws -> AgentIdentity {
        let agent = try AgentIdentity.create()
        made.append(agent)
        return agent
    }

    private func service(_ known: AgentIdentity...) throws -> Vitals {
        let vitals = try Vitals(agent())
        for one in known { try vitals.trustAgent(one) }
        return vitals
    }

    private func refused(_ vitals: Vitals, _ heartbeat: String) throws -> HeartbeatRefused {
        do {
            _ = try vitals.check(heartbeat)
        } catch let refusal as HeartbeatRefused {
            return refusal
        }
        XCTFail("expected a refusal")
        throw VouchError.Core(message: "expected a refusal")
    }

    private func assertThrows(_ words: String, _ work: () throws -> Void) {
        XCTAssertThrowsError(try work()) { error in
            guard case VouchError.Core(let message) = error else { return XCTFail("\(error)") }
            XCTAssertTrue(message.contains(words), message)
        }
    }

    func testGivesALivePassForAHeartbeatAndTheNextOne() throws {
        let a = try agent()
        let vitals = try service(a)
        let pass = try parsed(vitals.check(a.heartbeat(to: vitals.did)))
        XCTAssertTrue(pass["type"]?.strings?.contains("LivePass") == true)
        XCTAssertEqual(pass["credentialSubject"]?["id"]?.string, a.did)
        XCTAssertNotNil(pass["proof"])
        _ = try vitals.check(a.heartbeat(to: vitals.did))
        XCTAssertEqual(try vitals.knownSessions().count, 1)
        XCTAssertNotNil(try vitals.lineage(a.did))
    }

    func testRefusesAChangedHeartbeat() throws {
        let a = try agent()
        let vitals = try service(a)
        let heartbeat = try parsed(a.heartbeat(to: vitals.did))
        let digest = try XCTUnwrap(heartbeat["behavioralDigest"]).with("apiCalls", .number("99"))
        XCTAssertEqual(
            try refused(vitals, heartbeat.with("behavioralDigest", digest).text).reasons, ["signature_invalid"])
        XCTAssertEqual(try refused(vitals, heartbeat.without("proof").text).reasons, ["signature_missing"])
    }

    func testRefusesAReplayedHeartbeat() throws {
        let a = try agent()
        let vitals = try service(a)
        let heartbeat = try a.heartbeat(to: vitals.did)
        _ = try vitals.check(heartbeat)
        let refusal = try refused(vitals, heartbeat)
        XCTAssertTrue(refusal.reasons[0].hasPrefix("stale_interval_index"), refusal.reasons[0])
        XCTAssertTrue(refusal.message.contains("already has a later heartbeat"), refusal.message)
    }

    func testRefusesAHeartbeatUnderAnotherAgentsName() throws {
        let (a, b) = (try agent(), try agent())
        let vitals = try service(a)
        let heartbeat = try parsed(a.heartbeat(to: vitals.did))
        let refusal = try refused(vitals, heartbeat.with("subject_did", .string(b.did)).text)
        XCTAssertTrue(refusal.reasons[0].hasPrefix("signature_"), refusal.reasons[0])
    }

    func testRefusesAHeartbeatForAnotherServiceAndKeepsToTheFirst() throws {
        let a = try agent()
        let (one, two) = (try service(a), try service(a))
        XCTAssertEqual(try refused(two, a.heartbeat(to: one.did)).reasons, ["audience_mismatch"])
        assertThrows("already sends its heartbeats to") { _ = try a.heartbeat(to: two.did) }
    }

    func testAnAgentIsNeverItsOwnVitalsService() throws {
        let a = try agent()
        assertThrows("cannot be its own vitals service") { _ = try a.heartbeat(to: a.did) }
        // A heartbeat made by hand under the service's own DID and key.
        let vitals = try Vitals(a, requirePostQuantum: false)
        let start = try rules(object([
            ("fn", .string("agentStart")), ("asText", .bool(true)), ("did", .string(a.did)),
            ("postQuantum", .bool(false)),
            ("publicKey", .string(String(a.did.dropFirst("did:key:".count)))),
            ("sessionId", .string("urn:uuid:00000000-0000-4000-8000-000000000001")),
            ("audience", .string(vitals.did)),
        ]))
        let step = try CanaryChain().next()
        let built = try rules(object([
            ("fn", .string("agentStep")), ("agent", start["agent"] ?? .null),
            ("event", object([
                ("type", .string("build")), ("now", .string(AgentIdentity.iso(Date()))),
                ("commitment", .string(step.commitment)),
            ])),
        ]))
        let input = try XCTUnwrap(Data(base64Encoded: built["sign"]?["signingInput"]?.string ?? ""))
        let done = try rules(object([
            ("fn", .string("agentStep")), ("agent", built["agent"] ?? .null),
            ("event", object([
                ("type", .string("signed")), ("signature", .string(try a.signBytes(input).base64EncodedString())),
            ])),
        ]))
        XCTAssertEqual(try refused(vitals, XCTUnwrap(done["request"]).text).reasons, ["subject_is_vitals"])
    }

    func testRefusesHeartbeatsOutOfOrder() throws {
        let a = try agent()
        let vitals = try service(a)
        let session = try HeartbeatSession(a, to: vitals.did)
        try session.recordAction("submit_claim:HC-001")
        let (first, second, third) = (try session.build(), try session.build(), try session.build())
        _ = try vitals.check(first)
        _ = try vitals.check(third)
        XCTAssertTrue(try refused(vitals, second).reasons[0].hasPrefix("stale_interval_index"))
    }

    func testLapsesASessionThatMissedTooManyHeartbeats() throws {
        let a = try agent()
        let vitals = try Vitals(agent(), settings: #"{"maxMissed": 0}"#)
        try vitals.trustAgent(a)
        let session = try HeartbeatSession(a, to: vitals.did)
        let first = try session.build()
        _ = try session.build()
        let third = try session.build()
        _ = try vitals.check(first)
        XCTAssertEqual(try refused(vitals, third).reasons, ["missed_heartbeats:1>0"])
        XCTAssertEqual(try refused(vitals, session.build()).reasons, ["session_lapsed"])
        XCTAssertNotNil(try vitals.sessionState(a.did, session.sessionId))
        XCTAssertTrue(try vitals.resetSession(a.did, session.sessionId))
    }

    func testASignerThatFailsMovesNothing() throws {
        let key = try Vouch.generateEd25519()
        var down = false
        let a = try AgentIdentity.fromBackend(
            did: key.didKey, publicKey: String(key.didKey.dropFirst("did:key:".count))
        ) { input in
            if down { throw VouchError.Core(message: "the key service is down") }
            return try Vouch.sign(seed: key.seed, message: input)
        }
        made.append(a)
        // A key held elsewhere signs with the Ed25519 key alone.
        let vitals = try Vitals(agent(), postQuantum: false, requirePostQuantum: false)
        let session = try HeartbeatSession(a, to: vitals.did, postQuantum: false)
        try session.recordAction("submit_claim:HC-001")
        try session.recordApiCall("https://api.example.com", tokens: 5, resource: "a")
        let first = try session.build()
        XCTAssertTrue(first.contains("\"lastCallAt\":\""))
        XCTAssertFalse(first.contains("intentDriftScore"))
        _ = try vitals.check(first)
        down = true
        assertThrows("the signing backend did not sign") { _ = try session.build() }
        XCTAssertEqual(session.intervalIndex, 1)
        down = false
        _ = try vitals.check(session.build())

        // A service whose signer fails gives no live pass.
        let service = try Vitals(a, postQuantum: false, requirePostQuantum: false)
        let heartbeat = try agent().heartbeat(to: service.did, postQuantum: false)
        down = true
        assertThrows("the signing backend did not sign") { _ = try service.check(heartbeat) }
    }

    func testRefusesACanaryStepThatDoesNotFollowTheChain() throws {
        let a = try agent()
        let session = try HeartbeatSession(a, to: "did:web:vitals.example.com")
        _ = try session.build()
        session.chain = CanaryChain()
        assertThrows("must show the canary secret") { _ = try session.build() }
        XCTAssertEqual(session.intervalIndex, 1)
    }

    func testRefusesSettingsItCannotUse() throws {
        let a = try agent()
        assertThrows("leave it out") { _ = try Vitals(a, settings: #"{"refuseOwn": false}"#) }
        assertThrows("above 0") { _ = try Vitals(a, every: 0) }
        assertThrows("above 0") { try a.startHeartbeats(Vitals(a), every: -1) }
    }

    func testKeepsALivePassOnATimerAndTellsAboutProblems() throws {
        let a = try agent()
        let vitals = try service(a)
        try a.startHeartbeats(vitals, every: 60)
        XCTAssertNotNil(a.livePass)
        assertThrows("run on a timer") { _ = try a.heartbeat(to: vitals.did) }
        assertThrows("already run on a timer") { try a.startHeartbeats(vitals) }
        a.stopHeartbeats()
        XCTAssertNil(a.livePass)

        let b = try agent()
        let seen = Seen()
        try b.startHeartbeats(to: "did:web:vitals.example.com", onProblem: seen.problem) { _ in
            throw VouchError.Core(message: "no network here")
        }
        XCTAssertEqual(seen.problems, ["the heartbeat was not delivered: no network here"])
    }

    /// A timer against a service that always gives `answer`: the session id and
    /// interval of each heartbeat it was sent.
    private func beatsAgainst(_ answer: String) throws -> [(String, String)] {
        let a = try agent()
        let seen = Seen()
        let third = expectation(description: "three heartbeats")
        third.assertForOverFulfill = false
        try a.startHeartbeats(
            to: "did:web:vitals.example.com", every: 0.02,
            onProblem: { problem in
                seen.problem(problem)
                if seen.problems.count >= 3 { third.fulfill() }
            },
            // About the timer and the answer, so with one signature.
            send: { heartbeat in
                seen.beat(heartbeat)
                return answer
            }, postQuantum: false)
        wait(for: [third], timeout: 20)
        a.stopHeartbeats()
        let beats = seen.beats
        XCTAssertGreaterThanOrEqual(beats.count, 3)
        return beats
    }

    private func assertSameBeat(_ beats: [(String, String)]) {
        for beat in beats {
            XCTAssertEqual(beat.0, beats[0].0)
            XCTAssertEqual(beat.1, beats[0].1)
        }
    }

    func testStartsNoNewSessionWhenTheCanaryChainIsBroken() throws {
        assertSameBeat(try beatsAgainst(#"{"ok": false, "reasons": ["canary_chain_broken"]}"#))
    }

    func testFollowsALapsedSessionWithANewOne() throws {
        let beats = try beatsAgainst(#"{"ok": false, "reasons": ["session_lapsed"]}"#)
        XCTAssertNotEqual(beats[1].0, beats[0].0)
        for beat in beats { XCTAssertEqual(beat.1, "0") }
    }

    func testSendsAHeartbeatAgainWhenAnOkAnswerHasNoLivePass() throws {
        assertSameBeat(try beatsAgainst(#"{"ok": true, "words": {"toString": 1}}"#))
        assertSameBeat(try beatsAgainst(#"{"ok": false, "words": [1], "reasons": {"a": 1}}"#))
    }

    func testKeepsTheFirstLivePassWithAVeryLongInterval() throws {
        let a = try agent()
        try a.startHeartbeats(
            to: "did:web:vitals.example.com", every: 1e18,
            send: { _ in #"{"ok": true, "livePass": {"id": "p", "validUntil": "2999-01-01T00:00:00Z"}}"# },
            postQuantum: false)
        XCTAssertEqual(a.livePass?.contains("\"p\""), true)
        a.stopHeartbeats()
    }

    func testSendsARefusedHeartbeatAgain() throws {
        assertSameBeat(try beatsAgainst(#"{"ok": false, "reasons": ["request_too_old"]}"#))
    }

    func testSendsTheSameHeartbeatAgainWhenTheAnswerCannotBeRead() throws {
        assertSameBeat(try beatsAgainst("not an answer"))
    }

    func testStoppingFromTheProblemHandlerEndsTheTimer() throws {
        let a = try agent()
        let seen = Seen()
        try a.startHeartbeats(
            to: "did:web:vitals.example.com", every: 0.02,
            onProblem: {
                seen.problem($0)
                a.stopHeartbeats()
            }
        ) { _ in #"{"ok": false, "reasons": ["request_too_old"]}"# }
        Thread.sleep(forTimeInterval: 0.2)
        XCTAssertEqual(seen.problems.count, 1)
    }
}
