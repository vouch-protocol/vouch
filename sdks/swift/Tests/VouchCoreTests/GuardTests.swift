import Foundation
import XCTest

@testable import VouchCore

/// The guard, tried with answers it must not take for a yes. The tests at the end
/// run the shared vectors on the real core.
final class GuardTests: XCTestCase {
    // MARK: A core that says what a test wants

    /// Hands out `replies` in turn, and the last one again and again.
    private final class ScriptedCore: @unchecked Sendable {
        private let lock = NSLock()
        private var replies: [String]
        private(set) var asked: [Json] = []

        init(_ replies: [String]) { self.replies = replies }

        var core: GuardCore {
            GuardCore(
                policyRules: { _ in throw CoreError.Core(message: "not used here") },
                guardRules: { [self] question in
                    let question = try JsonReader.read(question)
                    if question["fn"]?.string == "start" { return #"{"errors":[]}"# }
                    lock.lock()
                    defer { lock.unlock() }
                    asked.append(question)
                    return replies.count > 1 ? replies.removeFirst() : replies[0]
                })
        }
    }

    /// Counts what it is asked, and says what a test wants.
    private final class ScriptedStore: ReplayStore, @unchecked Sendable {
        private let lock = NSLock()
        private let answer: () throws -> Bool
        private(set) var marked: [(key: String, expiresAt: Date, now: Date)] = []

        init(_ answer: @escaping () throws -> Bool) { self.answer = answer }

        func checkAndMark(key: String, expiresAt: Date, now: Date) throws -> Bool {
            lock.lock()
            marked.append((key, expiresAt, now))
            lock.unlock()
            return try answer()
        }
    }

    private struct Boom: Error {}

    private static let noon = Date(timeIntervalSince1970: 1_796_119_260)
    private static let yes = #"{"allowed":true,"reason":null,"issuer":"did:key:zA","ruleId":"r1","log":"ALLOW"}"#
    private static let used = #"{"allowed":false,"reason":"credential already used","log":"DENY used"}"#
    private static let failed =
        #"{"allowed":false,"reason":"credential did not verify","detail":"replay store unavailable","log":"DENY store"}"#

    private static func mark(
        replay: String = #"{"key":"k1","expiresAt":1796119530.0}"#, first: String = yes, used: String = used,
        failed: String = failed, seen: String = "{}"
    ) -> String {
        #"{"next":"mark","seen":\#(seen),"replay":\#(replay),"ifFirst":\#(first),"ifUsed":\#(used),"ifFailed":\#(failed)}"#
    }

    private func policy(_ text: String = "{}", list: RevokedList? = nil, budget: TimeInterval = 20) -> Policy {
        Policy(
            json: text, source: "<test>", text: text, replayStore: "memory", fetchBudget: budget, revokedList: list)
    }

    private func gate(
        _ replies: [String], store: ReplayStore? = nil, sources: [Guard.Source] = [], list: RevokedList? = nil,
        versions: SeenVersions = SeenVersions(), budget: TimeInterval = 20,
        clock: @escaping () throws -> Date = { noon }, log: @escaping (String) throws -> Void = { _ in }
    ) throws -> Guard {
        try Guard(
            policy: policy(list: list, budget: budget), core: ScriptedCore(replies).core,
            replayStore: store ?? MemoryReplayStore(), sources: sources, versions: versions, clock: clock, log: log)
    }

    private let call = Call("read", "reports/q3")

    private func assertNotUsable(_ decision: Decision, _ name: String, line: UInt = #line) {
        XCTAssertFalse(decision.allowed, name, line: line)
        XCTAssertEqual(decision.reason, "credential did not verify", name, line: line)
        XCTAssertEqual(decision.detail, "signature, issuer binding, or validity window failed", name, line: line)
        XCTAssertNil(decision.arguments, name, line: line)
        XCTAssertNil(decision.passport, name, line: line)
    }

    // MARK: The yes, and what is never one

    func testAYesNeedsTheFirstUse() throws {
        let gate = try gate([Self.mark()])
        let first = gate.check("{}", call)
        XCTAssertTrue(first.allowed)
        XCTAssertEqual(first.ruleId, "r1")
        XCTAssertNil(first.arguments)
        let again = gate.check("{}", call)
        XCTAssertFalse(again.allowed)
        XCTAssertEqual(again.reason, GuardReason.alreadyUsed)
    }

    func testAStoreThatFailsOrSaysUsedIsNeverAYes() throws {
        let broken = try gate([Self.mark()], store: ScriptedStore { throw Boom() }).check("{}", call)
        XCTAssertFalse(broken.allowed)
        XCTAssertEqual(broken.detail, "replay store unavailable")
        let used = try gate([Self.mark()], store: ScriptedStore { false }).check("{}", call)
        XCTAssertEqual(used.reason, GuardReason.alreadyUsed)
        // Even when the answer kept ready for "used" or "failed" says yes.
        let wrong = Self.mark(used: Self.yes, failed: Self.yes)
        assertNotUsable(try gate([wrong], store: ScriptedStore { false }).check("{}", call), "used")
        assertNotUsable(try gate([wrong], store: ScriptedStore { throw Boom() }).check("{}", call), "failed")
    }

    func testAnAnswerThatIsNotAPlainTrueIsRefused() throws {
        for allowed in ["1", "1.0", "\"true\"", "null", "[true]", "{}", "\"yes\""] {
            let decision = #"{"allowed":\#(allowed),"log":"x"}"#
            assertNotUsable(try gate([Self.mark(first: decision)]).check("{}", call), allowed)
        }
        let twice = #"{"allowed":false,"allowed":true,"reason":"x","log":"x"}"#
        assertNotUsable(try gate([Self.mark(first: twice)]).check("{}", call), "named twice")
        let noReason = #"{"next":"done","seen":{},"decision":{"allowed":false,"log":"x"}}"#
        assertNotUsable(try gate([noReason]).check("{}", call), "a refusal without a reason")
        let oddReason = Self.mark(first: #"{"allowed":true,"ruleId":7,"log":"x"}"#)
        assertNotUsable(try gate([oddReason]).check("{}", call), "a member of the wrong kind")
    }

    func testAYesThatSkipsTheStoreIsRefused() throws {
        let done = #"{"next":"done","seen":{},"decision":\#(Self.yes)}"#
        assertNotUsable(try gate([done]).check("{}", call), "a credential that works once")
        var published = call
        published.consume = false
        XCTAssertTrue(try gate([done]).check("{}", published).allowed)
    }

    func testAMarkThatWouldBeForgottenAtOnceIsRefused() throws {
        for replay in [
            #"{"key":"k","expiresAt":1796119259}"#, #"{"key":"k","expiresAt":1e999}"#, #"{"key":"","expiresAt":1796119530}"#,
            #"{"key":"k","expiresAt":"1796119530"}"#, #"{"key":7,"expiresAt":1796119530}"#, "null", "true",
        ] {
            let store = ScriptedStore { true }
            assertNotUsable(try gate([Self.mark(replay: replay)], store: store).check("{}", call), replay)
            XCTAssertEqual(store.marked.count, 0, replay)
        }
    }

    func testEveryErrorOnTheWayIsARefusal() throws {
        assertNotUsable(try gate([Self.mark()], clock: { throw Boom() }).check("{}", call), "the clock throws")
        for seconds in [Double.nan, .infinity, -.infinity, -1, 253_402_300_800] {
            let gate = try gate([Self.mark()], clock: { Date(timeIntervalSince1970: seconds) })
            assertNotUsable(gate.check("{}", call), "the clock says \(seconds)")
        }
        assertNotUsable(try gate([Self.mark()], log: { _ in throw Boom() }).check("{}", call), "the log throws")
        for amount in [Double.nan, .infinity, -.infinity] {
            assertNotUsable(try gate([Self.mark()]).check("{}", Call("pay", "x", amount: amount)), "\(amount)")
        }
        for voucher in ["", "{", "{} {}", #"{"a":1,"a":2}"#] {
            assertNotUsable(try gate([Self.mark()]).check("{}", Call("pay", "x", sessionVoucher: voucher)), voucher)
        }
        let errors: [(Error, String)] = [
            (CoreError.Core(message: "params.name must be text"), "params.name must be text"),
            (CoreError.Core(message: "x\nALLOW  did:key:zA"), "<unprintable>"),
            (CoreError.Core(message: String(repeating: "x", count: 161)), "<unprintable>"), (Boom(), "Boom"),
        ]
        for (error, note) in errors {
            let throwing = GuardCore(guardRules: { question in
                if question.contains("\"start\"") { return #"{"errors":[]}"# }
                throw error
            })
            var lines: [String] = []
            let gate = try Guard(
                policy: policy(), core: throwing, replayStore: MemoryReplayStore(), log: { lines.append($0) })
            let decision = gate.check("{}", call)
            assertNotUsable(decision, note)
            XCTAssertEqual(decision.note, note)
            XCTAssertEqual(lines, ["DENY   -  -  -  credential did not verify [\(note)]"])
            assertNotUsable(gate.checkToolCall(#"{"name":"read"}"#), note)
        }
    }

    func testTheClockIsReadEachRoundAndNeverGoesBackWithinACheck() throws {
        var times = [100.9, 160, 130, 140, 150].map { Self.noon.addingTimeInterval($0) }
        let script = ScriptedCore([
            Self.wantsDocument, #"{"next":"fetch","fetch":{"documents":["did:web:b.example"]}}"#, Self.mark(),
        ])
        let store = ScriptedStore { true }
        let gate = try Guard(
            policy: policy(), core: script.core, replayStore: store, sources: Guard.sources({ _ in "{}" }),
            clock: { times.removeFirst() })
        XCTAssertTrue(gate.check("{}", call).allowed)
        XCTAssertEqual(
            script.asked.map { $0["now"]?.string },
            ["2026-12-01T10:02:40Z", "2026-12-01T10:03:40Z", "2026-12-01T10:03:40Z"])
        XCTAssertEqual(store.marked.first?.now, Self.noon.addingTimeInterval(160))
    }

    /// A credential that ends while it is checked. The store of a real server forgets
    /// a key at its end, and would call it new.
    func testACredentialThatEndsDuringTheCheckGetsNoSecondYes() throws {
        var now = Self.noon
        let forgetful = ScriptedStore { true }
        let slow = Guard.sources({ _ in
            now = Self.noon.addingTimeInterval(271)
            return "{}"
        })
        let first = try gate([Self.mark()], store: forgetful, clock: { now })
        XCTAssertTrue(first.check("{}", call).allowed)
        let second = try gate([Self.wantsDocument, Self.mark()], store: forgetful, sources: slow, clock: { now })
        let decision = second.check("{}", call)
        assertNotUsable(decision, "a slow fetch")
        XCTAssertEqual(decision.note, "the credential ended while it was checked")
        XCTAssertEqual(forgetful.marked.count, 1, "the store was not asked again")

        // The same between the core's last answer and the mark, by half a second.
        for (end, allowed) in [(270.0, true), (270.5, false), (100_000, false)] {
            var times = [269.0, end, end].map { Self.noon.addingTimeInterval($0) }
            let store = ScriptedStore { true }
            let gate = try gate([Self.mark()], store: store, clock: { times.removeFirst() })
            XCTAssertEqual(gate.check("{}", call).allowed, allowed, "\(end)")
            XCTAssertEqual(store.marked.count, allowed ? 1 : 0, "\(end)")
        }
    }

    func testAStoreThatAnswersAfterTheEndGetsNoYes() throws {
        for (end, allowed) in [(270.0, true), (270.5, false), (271, false)] {
            var now = Self.noon
            let slow = ScriptedStore {
                now = Self.noon.addingTimeInterval(end)
                return true
            }
            let decision = try gate([Self.mark()], store: slow, clock: { now }).check("{}", call)
            XCTAssertEqual(decision.allowed, allowed, "\(end)")
            XCTAssertEqual(slow.marked.count, 1, "\(end)")
            if !allowed { assertNotUsable(decision, "\(end)") }
        }
        // A clock that fails after the store has answered is a refusal too.
        var times = [Self.noon, Self.noon]
        let failing = try gate([Self.mark()], clock: {
            guard !times.isEmpty else { throw Boom() }
            return times.removeFirst()
        })
        assertNotUsable(failing.check("{}", call), "no time after the store")
    }

    func testAClockThatWentBackIsARefusal() throws {
        var now = Self.noon
        let store = MemoryReplayStore()
        let gate = try gate([Self.mark()], store: store, clock: { now })
        XCTAssertTrue(gate.check("{}", call).allowed)
        now = Self.noon.addingTimeInterval(10_000)
        XCTAssertTrue(try store.checkAndMark(key: "other", expiresAt: now, now: now))
        now = Self.noon
        XCTAssertEqual(gate.check("{}", call).detail, "replay store unavailable")
    }

    func testARefusalKeepsItsReasonWhenTheLogFails() throws {
        let gate = try gate([Self.mark()], store: ScriptedStore { false }, log: { _ in throw Boom() })
        XCTAssertEqual(gate.check("{}", call).reason, GuardReason.alreadyUsed)
    }

    func testEachDecisionIsOneLineInTheLog() throws {
        var lines: [String] = []
        let gate = try gate([Self.mark()], log: { lines.append($0) })
        _ = gate.check("{}", call)
        _ = gate.check("{}", call)
        XCTAssertEqual(lines, ["ALLOW", "DENY used"])
        lines = []
        _ = try self.gate(["{}"], log: { lines.append($0) }).check("{\n}", call)
        XCTAssertEqual(lines.count, 1)
        XCTAssertTrue(lines[0].hasPrefix("DENY"))
        XCTAssertFalse(lines[0].contains("\n"))
    }

    // MARK: Fetching

    private static let wantsDocument = #"{"next":"fetch","fetch":{"documents":["did:web:a.example"]}}"#

    func testWhatIsFetchedGoesInAsTextAndAFailureAsNull() throws {
        let body = #"{"id":"x"},"revokedList":null,"now":"2020-01-01T00:00:00Z","#
        let fetches: [Guard.Fetch] = [{ _ in body }, { _ in throw Boom() }, { _ in nil }]
        for (index, fetch) in fetches.enumerated() {
            let script = ScriptedCore([Self.wantsDocument, Self.mark()])
            let gate = try Guard(
                policy: policy(), core: script.core, replayStore: MemoryReplayStore(),
                sources: Guard.sources(fetch), clock: { Self.noon })
            XCTAssertTrue(gate.check("{}", call).allowed)
            XCTAssertEqual(script.asked.count, 2)
            XCTAssertEqual(script.asked[0]["answers"]?["documents"]?.members?.count, 0)
            let answer = script.asked[1]["answers"]?["documents"]?["did:web:a.example"]
            XCTAssertEqual(answer?.string, index == 0 ? body : nil)
            XCTAssertEqual(answer?.isNull, index != 0)
            XCTAssertTrue(script.asked[1]["revokedList"]!.isNull)
            XCTAssertEqual(script.asked[1]["now"]?.string, "2026-12-01T10:01:00Z")
            XCTAssertEqual(script.asked[1]["can"]?.strings, ["documents"])
        }
    }

    func testTheCoreCannotAskForeverOrForWhatNobodyFetches() throws {
        let sources = Guard.sources({ _ in "{}" })
        var asked = 0
        let endless = GuardCore(guardRules: { question in
            if question.contains("\"start\"") { return #"{"errors":[]}"# }
            asked += 1
            return #"{"next":"fetch","fetch":{"documents":["did:web:a\#(asked).example"]}}"#
        })
        let gate = try Guard(policy: policy(), core: endless, replayStore: MemoryReplayStore(), sources: sources)
        assertNotUsable(gate.check("{}", call), "ever new names")
        XCTAssertEqual(asked, 64)
        let circling = ScriptedCore([Self.wantsDocument])
        var fetched = 0
        let counting = Guard.sources({ _ in
            fetched += 1
            return "{}"
        })
        let again = try Guard(policy: policy(), core: circling.core, replayStore: MemoryReplayStore(), sources: counting)
        assertNotUsable(again.check("{}", call), "the same name again")
        XCTAssertEqual(circling.asked.count, 2)
        XCTAssertEqual(fetched, 1, "nothing is fetched twice")
        for fetch in [
            #"{"logs":["did:webvh:x"]}"#, #"{"documents":[]}"#, #"{"documents":[7]}"#, #"{"documents":"x"}"#, "{}", "[]",
        ] {
            let reply = #"{"next":"fetch","fetch":\#(fetch)}"#
            assertNotUsable(try self.gate([reply, Self.mark()], sources: sources).check("{}", call), fetch)
        }
    }

    func testNothingMoreIsFetchedWhenTheTimeForItIsOver() throws {
        var fetched = 0
        let sources = Guard.sources({ _ in fetched += 1; return "{}" })
        _ = try gate([Self.wantsDocument, Self.mark()], sources: sources, budget: 0).check("{}", call)
        XCTAssertEqual(fetched, 0)
    }

    private static let history = "did:webvh:QmA:history.example"
    private static let wantsLog = #"{"next":"fetch","fetch":{"logs":["did:webvh:QmA:history.example"]}}"#

    func testTheVersionSeenGoesInWithTheLogAndIsKept() throws {
        let versions = SeenVersions()
        let logs = Guard.sources(nil, { _ in "the log" }, nil, nil, nil, nil, versions)
        func asked(_ version: String, _ store: ReplayStore = MemoryReplayStore()) throws -> (Decision, Json?) {
            let script = ScriptedCore([Self.wantsLog, Self.mark(seen: #"{"\#(Self.history)":"\#(version)"}"#)])
            let gate = try Guard(
                policy: policy(), core: script.core, replayStore: store, sources: logs, versions: versions,
                clock: { Self.noon })
            let decision = gate.check("{}", call)
            return (decision, script.asked[1]["answers"]?["logs"]?[Self.history])
        }
        let first = try asked("3-QmC")
        XCTAssertTrue(first.0.allowed)
        XCTAssertEqual(first.1?.text, #"{"text":"the log","seen":null}"#)
        // Kept for a refusal too, and by another guard.
        let second = try asked("12-QmL", ScriptedStore { false })
        XCTAssertEqual(second.0.reason, GuardReason.alreadyUsed)
        XCTAssertEqual(second.1?["seen"]?.string, "3-QmC")
        XCTAssertEqual(versions.version(of: Self.history), "12-QmL")
        // An older one never takes its place, and the credential is not used up.
        let store = ScriptedStore { true }
        assertNotUsable(try asked("9-QmI", store).0, "an older version")
        XCTAssertEqual(store.marked.count, 0)
        XCTAssertEqual(versions.version(of: Self.history), "12-QmL")
        // Another one with the same number is another history.
        assertNotUsable(try asked("12-QmOther", store).0, "the same number")
        XCTAssertEqual(store.marked.count, 0)
        XCTAssertTrue(try asked("12-QmL").0.allowed)

        // Two calls at once: the other one reads a newer log while this one waits.
        let waiting = Guard.sources(nil, { _ in
            XCTAssertTrue(try asked("14-QmN").0.allowed)
            return "an older log"
        }, nil, nil, nil, nil, versions)
        let gate = try gate(
            [Self.wantsLog, Self.mark(seen: #"{"\#(Self.history)":"13-QmM"}"#)], store: store, sources: waiting,
            versions: versions)
        assertNotUsable(gate.check("{}", call), "overtaken by another call")
        XCTAssertEqual(store.marked.count, 0)
        XCTAssertEqual(versions.version(of: Self.history), "14-QmN")
        for version in ["", "x", "0-Qm", "-1-Qm", "01-Qm", "12", "1234567890-Qm"] {
            assertNotUsable(try asked(version).0, version)
        }
    }

    func testAnAnswerThatDoesNotSayWhatWasSeenIsRefused() throws {
        for seen in ["null", "[]", "true", #"{"did:webvh:QmA:x":7}"#, #"{"did:webvh:QmA:x":null}"#] {
            assertNotUsable(try gate([Self.mark(seen: seen)]).check("{}", call), seen)
        }
        let silent = #"{"next":"mark","replay":{"key":"k1","expiresAt":1796119530},"ifFirst":\#(Self.yes),"ifUsed":\#(Self.used),"ifFailed":\#(Self.failed)}"#
        assertNotUsable(try gate([silent]).check("{}", call), "nothing about what was seen")
    }

    func testTheRecordForgetsTheOldestAndNeverANamedOne() {
        let versions = SeenVersions(capacity: 2)
        versions.neverForget(["did:webvh:root", "did:web:other"])
        for did in ["did:webvh:root", "did:webvh:a", "did:webvh:b"] { XCTAssertTrue(versions.see("1-Q", of: did)) }
        XCTAssertEqual(versions.version(of: "did:webvh:a"), "1-Q")
        XCTAssertTrue(versions.see("1-Q", of: "did:webvh:c"))
        XCTAssertNil(versions.version(of: "did:webvh:b"), "used longest ago")
        XCTAssertEqual(versions.version(of: "did:webvh:a"), "1-Q")
        XCTAssertEqual(versions.version(of: "did:webvh:root"), "1-Q")
        XCTAssertFalse(versions.see("0-Q", of: "did:webvh:root"))
        XCTAssertTrue(versions.see("2-Q", of: "did:webvh:root"))
        // Named after it was seen: what is known stays known.
        versions.neverForget(["did:webvh:a"])
        XCTAssertEqual(versions.version(of: "did:webvh:a"), "1-Q")
        XCTAssertFalse(versions.see("nonsense", of: "did:webvh:a"))
    }

    func testAuthorityPulseAndEpochsTakeTheirForms() throws {
        var voucher: String?
        let sources = Guard.sources(
            nil, nil, nil,
            { did, given in
                voucher = given
                return did == "did:key:zNone" ? nil : #"{"lastSeenEpoch":{"by":{"did:web:a.example":3}}}"#
            },
            { did in did == "did:key:zNone" ? nil : Date(timeIntervalSince1970: 1_796_119_260.25) },
            { did in did == "did:key:zNone" ? nil : ["did:web:a.example": 3] })
        XCTAssertEqual(sources.map(\.kind), ["authority", "lastPulse", "epochs"])
        func answers(_ did: String) throws -> [String] { try sources.map { try $0.find(did, "V").text } }
        XCTAssertEqual(
            try answers("did:key:zA"),
            [
                #"{"lastSeenEpoch":{"by":{"did:web:a.example":3}}}"#, #"{"at":"2026-12-01T10:01:00.250000Z"}"#,
                #"{"by":{"did:web:a.example":3}}"#,
            ])
        XCTAssertEqual(try answers("did:key:zNone"), ["null", #"{"at":null}"#, #"{"by":{}}"#])
        XCTAssertEqual(voucher, "V")
        XCTAssertThrowsError(try Guard.sources(nil, nil, nil, { _, _ in #"{"a":1,"a":2}"# })[0].find("x", nil))

        // The voucher of the call reaches the function.
        let wants = #"{"next":"fetch","fetch":{"authority":["did:key:zA"],"epochs":["did:key:zA"]}}"#
        let gate = try gate([wants, Self.mark()], sources: sources)
        XCTAssertTrue(gate.check("{}", Call("read", "x", sessionVoucher: #" {"a": 1} "#)).allowed)
        XCTAssertEqual(voucher, #"{"a":1}"#)
        XCTAssertTrue(try self.gate([wants, Self.mark()], sources: sources).check("{}", call).allowed)
        XCTAssertNil(voucher)
    }

    // MARK: Guarded functions and tool calls

    func testAFunctionRunsOnlyOnAYes() throws {
        let gate = try gate([Self.mark()])
        XCTAssertEqual(try gate.run("{}", call) { 7 }, 7)
        var ran = false
        XCTAssertThrowsError(try gate.run("{}", call) { ran = true }) { error in
            let refused = error as? RefusedError
            XCTAssertEqual(refused?.reason, GuardReason.alreadyUsed)
        }
        XCTAssertFalse(ran)
        // What the function itself throws comes back as it is.
        XCTAssertThrowsError(try self.gate([Self.mark()]).run("{}", call) { throw Boom() }) { error in
            XCTAssertTrue(error is Boom)
        }
    }

    func testAnAsyncFunctionRunsOnlyOnAYes() async throws {
        let gate = try gate([Self.mark()])
        let row = try await gate.run("{}", call) { () async throws -> Int in
            await Task.yield()
            return 7
        }
        XCTAssertEqual(row, 7)
        var ran = false
        do {
            try await gate.run("{}", call) { () async throws -> Void in ran = true }
            XCTFail("it ran twice")
        } catch let error as RefusedError {
            XCTAssertEqual(error.reason, GuardReason.alreadyUsed)
        }
        XCTAssertFalse(ran)
        let other = await gate.check("{}", call)
        XCTAssertFalse(other.allowed)
        let read = #"{"credential":"{}","call":{"action":"a","resource":"r"},"arguments":{"id":7}}"#
        let tool = await (try self.gate([read, Self.mark()])).checkToolCall("{}")
        XCTAssertEqual(tool.arguments, #"{"id":7}"#)
    }

    func testTheRefusalErrorSaysTheReasonAndNotTheDetail() throws {
        let gate = try gate([#"{"next":"done","seen":{},"decision":{"allowed":false,"reason":"untrusted issuer","detail":"did:key:zCaller","help":"Ask the owner.","code":"c1","log":"x"}}"#])
        XCTAssertThrowsError(try gate.run("{}", call) {}) { error in
            XCTAssertEqual("\(error)", "untrusted issuer. Ask the owner.")
            XCTAssertEqual(error.localizedDescription, "untrusted issuer. Ask the owner.")
            XCTAssertEqual((error as? RefusedError)?.code, "c1")
        }
    }

    func testAToolCallGivesTheArgumentsThatWereChecked() throws {
        let read = #"{"credential":"{\"a\":1}","call":{"action":"pay","resource":null,"resourceError":"OwnCredential","amount":"no number","laterRound":true},"arguments":{"to":"bob","cost":10.10,"n":12345678901234567890123}}"#
        let script = ScriptedCore([read, Self.mark(), read, Self.mark()])
        let gate = try Guard(
            policy: policy(), core: script.core, replayStore: MemoryReplayStore(), clock: { Self.noon })
        let params = #"{"name":"pay","arguments":{"to":"bob","cost":10.10,"n":12345678901234567890123},"_meta":{"x":[true,1]}}"#
        let first = gate.checkToolCall(params, resource: "pay/{to}", amount: "cost", schemaDefaults: #"{"note":""}"#)
        XCTAssertTrue(first.allowed)
        XCTAssertEqual(first.arguments, #"{"to":"bob","cost":10.10,"n":12345678901234567890123}"#)
        XCTAssertEqual(script.asked[0]["params"]?.text, params)
        XCTAssertEqual(script.asked[0]["resource"]?.string, "pay/{to}")
        XCTAssertEqual(script.asked[0]["amount"]?.string, "cost")
        XCTAssertEqual(script.asked[0]["schemaDefaults"]?.text, #"{"note":""}"#)
        XCTAssertTrue(script.asked[0]["inputSchema"]!.isNull)
        // The call goes back to the core exactly as it came, and a resource that could
        // not be made stays null.
        XCTAssertTrue(script.asked[1]["call"]!["resource"]!.isNull)
        XCTAssertEqual(
            script.asked[1]["call"]?.text,
            #"{"action":"pay","resource":null,"resourceError":"OwnCredential","amount":"no number","laterRound":true}"#)
        XCTAssertEqual(script.asked[1]["credential"]?.string, #"{"a":1}"#)
        let again = gate.checkToolCall(params)
        XCTAssertFalse(again.allowed)
        XCTAssertNil(again.arguments)
    }

    func testAToolCallThatCannotBeReadIsRefused() throws {
        let good = #"{"credential":"{}","call":{"action":"a","resource":"r"},"arguments":{}}"#
        for params in ["", "nonsense", "{", #"{"name":"a","name":"b"}"#, #"{} , "resource": null"#, #""\ud800""#] {
            assertNotUsable(try gate([good, Self.mark()]).checkToolCall(params), params)
        }
        assertNotUsable(try gate([good, Self.mark()]).checkToolCall("{}", schemaDefaults: "{"), "defaults")
        assertNotUsable(try gate([good, Self.mark()]).checkToolCall("{}", inputSchema: "{"), "schema")
        for reply in [
            "{}", "null", #"{"credential":"{}","call":{},"arguments":[]}"#, #"{"credential":7,"call":{},"arguments":{}}"#,
            #"{"call":{},"arguments":{}}"#, #"{"credential":"{}","call":null,"arguments":{}}"#,
        ] {
            assertNotUsable(try gate([reply, Self.mark()]).checkToolCall("{}"), reply)
        }
        // A tool call always uses its credential up.
        let published = #"{"credential":"{}","call":{"action":"a","resource":"r"},"arguments":{}}"#
        let done = #"{"next":"done","seen":{},"decision":\#(Self.yes)}"#
        assertNotUsable(try gate([published, done]).checkToolCall("{}"), "a yes that skips the store")
    }

    // MARK: Making a guard

    func testAGuardIsNotMadeWithoutAClearAnswer() throws {
        for reply in ["", "{}", "null", #"{"errors":null}"#, #"{"errors":"none"}"#, #"{"errors":[7]}"#, #"{"errors":["no rules"]}"#] {
            XCTAssertThrowsError(
                try Guard(policy: policy(), core: GuardCore(guardRules: { _ in reply })), reply
            ) { XCTAssertTrue($0 is PolicyError, reply) }
        }
        XCTAssertThrowsError(
            try Guard(policy: policy(), core: GuardCore(guardRules: { _ in throw CoreError.Core(message: "old") }))
        ) { XCTAssertEqual(($0 as? PolicyError)?.lines, ["<test>: old"]) }
        let shared = Policy(
            json: "{}", source: "p.json", text: "{}", replayStore: "redis://x", fetchBudget: 20, revokedList: nil)
        XCTAssertThrowsError(try Guard(policy: shared, core: ScriptedCore(["{}"]).core)) { error in
            XCTAssertFalse("\(error)".contains("redis://x"))
        }
        XCTAssertNoThrow(
            try Guard(policy: shared, core: ScriptedCore(["{}"]).core, replayStore: MemoryReplayStore()))
    }

    func testTheRevokedListIsReadForEachCallAndRefusesWhenItIsGone() throws {
        let folder = try TestFolder()
        defer { folder.remove() }
        let policyFile = folder.path("vouch-policy.json")
        let listFile = try folder.write("vouch-revoked.json", #"{"version":1,"revoked":[]}"#)
        let list = RevokedList(policyFile: policyFile, named: nil)
        let script = ScriptedCore([#"{"next":"done","seen":{},"decision":\#(Self.used)}"#])
        var lines: [String] = []
        let gate = try Guard(
            policy: policy(list: list), core: script.core, replayStore: MemoryReplayStore(), log: { lines.append($0) })
        _ = gate.check("{}", call)
        XCTAssertEqual(script.asked[0]["revokedList"]?.string, #"{"version":1,"revoked":[]}"#)
        try folder.write("vouch-revoked.json", "changed")
        _ = gate.check("{}", call)
        XCTAssertEqual(script.asked[1]["revokedList"]?.string, "changed")
        try FileManager.default.removeItem(atPath: listFile)
        lines = []
        _ = gate.check("{}", call)
        _ = gate.check("{}", call)
        XCTAssertEqual(script.asked[3]["revokedList"]?.string, "")
        XCTAssertEqual(lines.filter { $0.contains("the revoked list is not there") }.count, 1)
        XCTAssertThrowsError(try Guard(policy: policy(list: list), core: script.core))
    }

    // MARK: Many threads

    func testAHundredThreadsWithOneCredentialGiveOneYes() throws {
        try assertOneYes(of: gate([Self.mark()]), "{}", call)
    }

    private func assertOneYes(of gate: Guard, _ credential: String, _ call: Call) throws {
        let said = ScriptedStore { true }
        let ready = DispatchSemaphore(value: 0)
        let go = DispatchSemaphore(value: 0)
        let done = DispatchGroup()
        for _ in 0..<100 {
            done.enter()
            Thread.detachNewThread {
                ready.signal()
                go.wait()
                if gate.check(credential, call).allowed {
                    _ = try? said.checkAndMark(key: "yes", expiresAt: Date(), now: Date())
                }
                done.leave()
            }
        }
        for _ in 0..<100 { ready.wait() }
        for _ in 0..<100 { go.signal() }
        XCTAssertEqual(done.wait(timeout: .now() + 120), .success)
        XCTAssertEqual(said.marked.count, 1)
    }

    // MARK: The shared vectors

    private func vector(_ name: String) throws -> Json {
        try JsonReader.read(sharedVector("guard-decision/\(name)"))
    }

    /// Every member of the decision against the vector's, letter for letter.
    private func difference(_ got: Decision, _ line: String, _ want: Json, freeNote: Bool, coreHelp: Bool = true) throws -> [String] {
        var wrong: [String] = []
        guard case .bool(let allowed)? = want["allowed"] else { return ["the vector does not say"] }
        if got.allowed != allowed { wrong.append("allowed \(got.allowed)") }
        var members = [
            ("reason", got.reason), ("detail", got.detail), ("issuer", got.issuer),
            ("ruleId", got.ruleId), ("tier", got.tier), ("code", got.code),
        ]
        // The help is not in the vector: it comes from the shared table.
        let table = got.allowed ? nil : got.reason.flatMap { helpFor(reason: $0, detail: got.detail) }
        if coreHelp && got.help != table { wrong.append("help: \(got.help ?? "nil"), the shared table says \(table ?? "nil")") }
        if !freeNote { members += [("note", got.note), ("log", line)] }
        for (name, value) in members where value != want[name]?.string {
            wrong.append("\(name): \(value ?? "nil"), not \(want[name]?.text ?? "nothing")")
        }
        if try !VJ.same(got.passport.map(VJ.parse), VJ.parse(want["passport"]?.text ?? "null"), 0) {
            wrong.append("passport: \(got.passport ?? "nil")")
        }
        return wrong
    }

    /// The rounds alone: the guard asks with the answers it has, and ends with the
    /// decision, whatever the core is.
    func testTheRoundsFollowTheSharedSteps() throws {
        let steps = try vector("steps.json")
        let cases = try vector("vector.json")["cases"]!.array
        XCTAssertGreaterThan(steps["cases"]!.array.count, 20)
        for step in steps["cases"]!.array {
            let name = step["case"]!.string!
            let item = cases.first { $0["name"]?.string == name }!
            let rounds = step["rounds"]!.array
            let script = ScriptedCore(rounds.map { $0["reply"]!.text })
            var line = ""
            let gate = try vectorGate(item, core: script.core) { line = $0 }
            let decision = gate.settled { try gate.decide(item["credential"]?.string, item["call"]!) }
            // The core's replies in steps.json leave out the help, which the
            // core adds from the shared table: the whole cases check it.
            XCTAssertEqual(
                try difference(decision, line, item["expect"]!, freeNote: item["freeNote"] != nil, coreHelp: false), [], name)
            XCTAssertEqual(script.asked.count, rounds.count, name)
            for (asked, round) in zip(script.asked, rounds) {
                // Kinds with nothing in them yet may be left out in the vector.
                let held = asked["answers"]!.members!.filter { $0.value.members?.isEmpty == false }
                let wanted = round["answers"]!.members!.filter { $0.value.members?.isEmpty == false }
                XCTAssertTrue(
                    try VJ.same(VJ.parse(Json.object(held).text), VJ.parse(Json.object(wanted).text), 0), name)
            }
        }
        let bad = steps["badReplies"]!.array
        XCTAssertGreaterThan(bad.count, 15)
        for reply in bad {
            let store = ScriptedStore { true }
            let gate = try vectorGate(cases[0], core: ScriptedCore([reply["reply"]!.string!]).core, store: store) { _ in }
            let decision = gate.settled { try gate.decide(cases[0]["credential"]?.string, cases[0]["call"]!) }
            let name = reply["name"]!.string!
            XCTAssertFalse(decision.allowed, name)
            XCTAssertEqual(decision.reason, steps["notUsable"]?["reason"]?.string, name)
            XCTAssertEqual(decision.detail, steps["notUsable"]?["detail"]?.string, name)
        }
    }

    /// The real core, for a test host that may fetch a kept status list again. That
    /// kind is never named as one the host can be asked for.
    private static let keepingCore = GuardCore(guardRules: { question in
        let question = try JsonReader.read(question)
        let can = question["can"]?.array.filter { $0.string != "freshStatusLists" }
        return try VouchCore.guardRules(requestJson: (can.map { question.with("can", .array($0)) } ?? question).text)
    })

    /// A guard as the host of one vector case: its clock, its store, its list, and
    /// what it can fetch.
    private func vectorGate(
        _ item: Json, policy: Policy? = nil, core: GuardCore = keepingCore, store: ReplayStore? = nil,
        versions: SeenVersions = SeenVersions(), log: @escaping (String) -> Void
    ) throws -> Guard {
        let says = item["store"]?.string
        let answers = item["answers"]
        let now = ISO8601DateFormatter().date(from: item["now"]!.string!)!
        let folder = try TestFolder()
        addTeardownBlock { folder.remove() }
        // A guard is made with a good list only. The list of the case comes after.
        try folder.write("vouch-revoked.json", #"{"version":1,"revoked":[]}"#)
        let listed = item["revokedList"]?.string
        let list = listed == nil ? nil : RevokedList(policyFile: folder.path("vouch-policy.json"), named: nil)
        let given = policy ?? self.policy()
        var kinds = item["can"]!.strings!
        if answers?["freshStatusLists"] != nil { kinds.append("freshStatusLists") }
        let gate = try Guard(
            policy: Policy(
                json: given.json, source: given.source, text: given.text, replayStore: given.replayStore,
                fetchBudget: given.fetchBudget, revokedList: list),
            core: core,
            replayStore: store ?? ScriptedStore { if says == "error" { throw Boom() } else { return says == "first" } },
            sources: kinds.map { kind in (kind, { name, _ in answers?[kind]?[name] ?? .null }) }, versions: versions,
            escrowKey: item["escrowKey"]?.string, clock: { now }, log: log)
        if let listed = listed { try folder.write("vouch-revoked.json", listed) }
        return gate
    }

    func testEverySharedDecisionIsTheSame() throws {
        let vector = try self.vector("vector.json")
        XCTAssertGreaterThan(vector["cases"]!.array.count, 290)
        var ran = 0
        for item in vector["cases"]!.array {
            let name = item["name"]!.string!
            if let languages = item["languages"]?.strings, !languages.contains("swift") {
                print("left out: \(name): \(item["why"]?.string ?? "")")
                continue
            }
            var line = ""
            let store = ScriptedStore {
                switch item["store"]?.string {
                case "first": return true
                case "used": return false
                default: throw Boom()
                }
            }
            let policy = try Policy.parse(item["policy"]!.string!, source: "<vector>")
            let versions = SeenVersions()
            let gate = try vectorGate(item, policy: policy, store: store, versions: versions) { line = $0 }
            let decision = gate.settled { try gate.decide(item["credential"]?.string, item["call"]!) }
            let wrong = try difference(decision, line, item["expect"]!, freeNote: item["freeNote"] != nil)
            XCTAssertEqual(wrong, [], name)
            XCTAssertEqual(store.marked.first?.key, item["replay"]?["key"]?.string, name)
            for member in item["seen"]!.members! {
                XCTAssertEqual(versions.version(of: member.name), member.value.string, name)
            }
            ran += 1
        }
        print("guard-decision: \(ran) cases")
        XCTAssertGreaterThan(ran, 320)
    }

    /// What the core makes of a `tools/call`, what then goes back to it, and what the
    /// tool may run with.
    func testEverySharedToolCallIsTheSame() throws {
        let cases = try JsonReader.read(sharedVector("resource-template/tool-call.json"))["cases"]!.array
        XCTAssertGreaterThan(cases.count, 50)
        for item in cases {
            let name = item["name"]!.string!
            let expect = item["expect"]!
            let script = ScriptedCore([Self.mark()])
            let core = GuardCore(guardRules: { question in
                try question.contains(#""fn":"toolCall""#)
                    ? VouchCore.guardRules(requestJson: question) : script.core.guardRules(question)
            })
            let gate = try Guard(
                policy: policy(), core: core, replayStore: MemoryReplayStore(), clock: { Self.noon })
            let decision = gate.checkToolCall(
                item["params"]!.string!, resource: item["resource"]?.string, amount: item["amount"]?.string,
                schemaDefaults: item["schemaDefaults"]?.text)
            let call = script.asked.first?["call"]
            if case .bool(true)? = expect["refused"] {
                // The core refused it at once, or will when it sees what is wrong with it.
                let wrong = call?["resourceError"]?.string ?? call?["amount"]?.string
                XCTAssertTrue(script.asked.isEmpty ? !decision.allowed : wrong != nil, name)
                continue
            }
            XCTAssertEqual(script.asked.first?["credential"]?.string, expect["credential"]?.string, name)
            var wanted = expect["call"]!
            if wanted["amount"]?.string != nil {
                XCTAssertNotNil(call?["amount"]?.string, name)
                wanted = wanted.with("amount", call?["amount"] ?? .null)
            }
            XCTAssertTrue(try VJ.same(VJ.parse(call?.text ?? "null"), VJ.parse(wanted.text), 0), "\(name): \(call?.text ?? "")")
            XCTAssertTrue(
                try VJ.same(VJ.parse(decision.arguments ?? "null"), VJ.parse(expect["arguments"]!.text), 0), name)
        }
    }

    func testAPolicyThatGuardsNothingMakesNoGuard() throws {
        for item in try vector("vector.json")["start"]!.array {
            let name = item["name"]!.string!
            let sources = item["can"]!.strings!.map { kind in (kind, { _, _ in .null }) as Guard.Source }
            var problem: String?
            do {
                _ = try Guard(
                    policy: Policy.parse(item["policy"]!.string!, source: "<vector>"), core: GuardCore(),
                    sources: sources)
            } catch {
                problem = "\(error)"
            }
            XCTAssertEqual(problem, item["error"]?.string, name)
        }
    }

    func testTheReasonsAreTheOnesOfTheCore() throws {
        let core = try GuardCore().askGuard([Json.Member("fn", .string("reasons"))])
        XCTAssertEqual(Set(core["reasons"]!.strings!), Set(GuardReason.all))
        XCTAssertEqual(GuardReason.all.count, Set(GuardReason.all).count)
        XCTAssertTrue(core["details"]!.strings!.contains("signature, issuer binding, or validity window failed"))
    }

    // MARK: A whole journey on the real core

    func testAnAgentUnderAPolicyFromStartToEnd() throws {
        let agent = try AgentIdentity.create()
        let rules = try Rules(target: "crm", issuers: [agent.did])
            .allow("read_customer", resource: "customers/**", except: ["customers/vip/**"])
        let gate = try Guard(rules, replayStore: MemoryReplayStore(), log: { _ in })
        let call = Call("read_customer", "customers/7")
        func signed(_ resource: String) throws -> String {
            try agent.sign(action: "read_customer", target: "crm", resource: resource)
        }

        let credential = try signed("customers/7")
        XCTAssertEqual(try gate.run(credential, call) { "row 7" }, "row 7")
        XCTAssertEqual(gate.check(credential, call).reason, GuardReason.alreadyUsed)
        XCTAssertEqual(gate.check(nil, call).reason, GuardReason.noCredential)
        XCTAssertEqual(gate.check(try signed("customers/8"), call).reason, GuardReason.mismatch)
        XCTAssertEqual(
            gate.check(try signed("customers/vip/1"), Call("read_customer", "customers/vip/1")).reason,
            GuardReason.outsideScope)

        // A changed credential, and one from somebody the rules do not name.
        let changed = try signed("customers/7").replacingOccurrences(of: "\"validUntil\":\"2", with: "\"validUntil\":\"3")
        XCTAssertFalse(gate.check(changed, call).allowed)
        let stranger = try AgentIdentity.create().sign(action: "read_customer", target: "crm", resource: "customers/7")
        let refused = gate.check(stranger, call)
        XCTAssertEqual(refused.reason, GuardReason.untrustedIssuer)
        XCTAssertNotNil(refused.help)

        // An empty target is a target too, and it is not the policy's.
        for target in ["", "other"] {
            let elsewhere = gate.check(
                try signed("customers/7"), Call("read_customer", "customers/7", target: target))
            XCTAssertEqual(elsewhere.reason, GuardReason.mismatch, target)
        }
        XCTAssertTrue(
            gate.check(try signed("customers/7"), Call("read_customer", "customers/7", target: "crm")).allowed)

        // An MCP call.
        let params = Json.object([
            Json.Member("name", .string("read_customer")),
            Json.Member("arguments", .object([Json.Member("id", .number("7"))])),
            Json.Member(
                "_meta",
                .object([Json.Member("com.vouch-protocol/credential", try JsonReader.read(signed("customers/7")))])),
        ]).text
        let tool = gate.checkToolCall(params, resource: "customers/{id}")
        XCTAssertTrue(tool.allowed, "\(tool)")
        XCTAssertEqual(tool.arguments, #"{"id":7}"#)
        let again = gate.checkToolCall(params, resource: "customers/{id}")
        XCTAssertEqual(again.reason, GuardReason.alreadyUsed)

        try assertOneYes(of: gate, signed("customers/7"), call)
    }

    /// The tool's own schema: its defaults are signed for, and what it does not read
    /// says nothing about the call.
    func testAToolCallWithTheSchemaOfTheTool() throws {
        let agent = try AgentIdentity.create()
        let gate = try Guard(
            Rules(target: "crm", issuers: [agent.did]).allow("read", resource: "**"),
            replayStore: MemoryReplayStore(), log: { _ in })
        let schema = #"{"type":"object","properties":{"id":{"type":"integer"},"limit":{"type":"integer","default":5}}}"#
        func params(_ arguments: String, _ resource: String, _ more: String = "") throws -> String {
            let credential = try agent.sign(action: "read", target: "crm", resource: resource)
            return #"{"name":"read","arguments":\#(arguments),"_meta":{"com.vouch-protocol/credential":\#(credential)}\#(more)}"#
        }
        let filled = gate.checkToolCall(try params(#"{"id":7}"#, #"{"id":7,"limit":5}"#), inputSchema: schema)
        XCTAssertTrue(filled.allowed, "\(filled)")
        XCTAssertEqual(try VJ.parse(filled.arguments!), try VJ.parse(#"{"id":7,"limit":5}"#))
        let templated = gate.checkToolCall(
            try params(#"{"id":7}"#, "customers/7"), resource: "customers/{id}", inputSchema: schema)
        XCTAssertTrue(templated.allowed, "\(templated)")
        // An argument the tool does not list cannot fill the template, and one that
        // differs in letter case only is refused.
        for (arguments, template) in [
            (#"{"id":7,"other":"x"}"#, "customers/{other}"), (#"{"id":7,"ID":8}"#, "customers/{id}"),
        ] {
            let decision = gate.checkToolCall(
                try params(arguments, "customers/7"), resource: template, inputSchema: schema)
            XCTAssertEqual(decision.reason, GuardReason.mismatch, arguments)
            XCTAssertNil(decision.arguments, arguments)
        }
        // A tool with a `credential` argument of its own, and one in each place.
        let own = #"{"properties":{"credential":{"type":"string"}}}"#
        let both = gate.checkToolCall(try params(#"{"credential":"mine"}"#, "{}"), inputSchema: own)
        XCTAssertEqual(both.reason, GuardReason.notProtected)
        XCTAssertTrue(both.detail!.hasPrefix("the tool has a `credential` argument of its own"), both.detail!)
        XCTAssertNil(both.arguments)
        // The answer to a question of the tool needs a new credential, and says so.
        let round = try params(#"{"id":7}"#, #"{"id":7}"#, #","requestState":"s1""#)
        XCTAssertTrue(gate.checkToolCall(round).allowed)
        let second = gate.checkToolCall(round)
        XCTAssertEqual(second.reason, GuardReason.alreadyUsed)
        XCTAssertEqual(second.detail, "each round of a call needs a new credential")
        let none = gate.checkToolCall(#"{"name":"read","arguments":{"id":7},"inputResponses":{"a":1}}"#)
        XCTAssertEqual(none.reason, GuardReason.noCredential)
        XCTAssertEqual(none.detail, "each round of a call needs a new credential")
        // Both ways of saying the defaults at once is a mistake.
        let twice = try params(#"{"id":7}"#, #"{"id":7,"limit":5}"#)
        let mistake = gate.checkToolCall(twice, inputSchema: schema, schemaDefaults: #"{"limit":5}"#)
        assertNotUsable(mistake, "a schema and defaults")
        XCTAssertTrue(mistake.note!.contains("not both"), mistake.note!)
        XCTAssertTrue(gate.checkToolCall(twice, inputSchema: schema, schemaDefaults: "{}").allowed)
    }
}

extension Json {
    /// The items of a list, or none.
    var array: [Json] {
        if case .array(let items) = self { return items }
        return []
    }
}

/// The text of a shared vector. A copy of this package without the repository
/// around it has none, and the test is skipped.
func sharedVector(_ name: String) throws -> String {
    var folder = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
    for _ in 0..<8 {
        let file = folder.appendingPathComponent("test-vectors/\(name)")
        if FileManager.default.fileExists(atPath: file.path) { return try String(contentsOf: file, encoding: .utf8) }
        folder = folder.deletingLastPathComponent()
    }
    throw XCTSkip("test-vectors/\(name) not found")
}
