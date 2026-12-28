import Foundation
import XCTest

@testable import VouchCore

/// Answers each round of ``Limits/run(_:_:_:core:)`` from a script, in place of
/// the Rust core, and keeps every request it was given.
private final class ScriptedCore {
    private var answers: [String]
    private(set) var asked: [Json] = []

    init(_ answers: [String]) { self.answers = answers }

    func answer(_ request: String) throws -> String {
        asked.append(try JsonReader.read(request))
        guard !answers.isEmpty else { throw VouchError.Core(message: "the script has ended") }
        return answers.removeFirst()
    }
}

/// Counts what it is asked, and says what it was told to.
private final class CountingStore: LimitStore {
    let swapped: [Bool]
    private(set) var swaps = 0
    private(set) var reads = 0

    init(swapped: [Bool]) { self.swapped = swapped }

    func read(_ key: String) throws -> String? {
        reads += 1
        return nil
    }

    func swap(_ key: String, old: String?, new: String, keepUntil: Date?) throws -> Bool {
        defer { swaps += 1 }
        return swaps < swapped.count ? swapped[swaps] : false
    }
}

private struct BrokenStore: LimitStore {
    struct Broken: Error {}
    func read(_ key: String) throws -> String? { throw Broken() }
    func swap(_ key: String, old: String?, new: String, keepUntil: Date?) throws -> Bool { throw Broken() }
}

private let readStep = #"{"next":"read","key":"k","ifFailed":{"allowed":false,"reasons":["failed"]}}"#

private func swapStep(old: String = "null", keepUntil: String = "null") -> String {
    #"{"next":"swap","key":"k","old":"# + old + #","new":"n","keepUntil":"# + keepUntil
        + #","ifSwapped":{"allowed":true,"reasons":[]},"ifFailed":{"allowed":false,"reasons":["failed"]},"#
        + #""ifBusy":{"allowed":false,"reasons":["busy"]}}"#
}

final class LimitLoopTests: XCTestCase {
    private func run(_ store: LimitStore, _ script: ScriptedCore) throws -> Json {
        try Limits.run(store, "budget.spend", [("amount", .string("1"))], core: script.answer)
    }

    private func reasons(_ answer: Json) -> [String] { answer["reasons"]?.strings ?? [] }

    func testOnlyAPlainTrueWithNoReasonAllows() throws {
        for text in [
            #"{"allowed":1,"reasons":[]}"#, #"{"allowed":"true","reasons":[]}"#, #"{"allowed":null,"reasons":[]}"#,
            #"{"reasons":[]}"#, #"{"allowed":true}"#, #"{"allowed":true,"reasons":"none"}"#,
            #"{"allowed":true,"reasons":[1]}"#,
        ] {
            XCTAssertNotEqual(try? Limits.allowed(try JsonReader.read(text)), true, text)
        }
        XCTAssertFalse(try Limits.allowed(try JsonReader.read(#"{"allowed":true,"reasons":["over_daily"]}"#)))
        XCTAssertTrue(try Limits.allowed(try JsonReader.read(#"{"allowed":true,"reasons":[]}"#)))
        XCTAssertThrowsError(try Limits.mustAllow(try JsonReader.read(#"{"allowed":1,"reasons":[]}"#)))
    }

    func testAnUnknownOrMalformedStepIsAnError() throws {
        for answers in [
            [#"{"next":"jump"}"#], [#"{"next":"done"}"#], [#"{"answer":{"allowed":true,"reasons":[]}}"#],
            [#"{"next":true}"#], ["not json"], [readStep, readStep],
        ] {
            XCTAssertThrowsError(try run(MemoryLimitStore(), ScriptedCore(answers)), "\(answers)")
        }
    }

    func testAStoreThatCannotSayGetsTheRefusalMadeReady() throws {
        XCTAssertEqual(reasons(try run(BrokenStore(), ScriptedCore([readStep]))), ["failed"])
        XCTAssertEqual(reasons(try run(BrokenStore(), ScriptedCore([swapStep()]))), ["failed"])
        for step in [
            swapStep(old: "1"), swapStep(keepUntil: #""soon""#), swapStep(keepUntil: "5"),
            swapStep().replacingOccurrences(of: #""new":"n""#, with: #""new":null"#),
        ] {
            let store = CountingStore(swapped: [true])
            XCTAssertEqual(reasons(try run(store, ScriptedCore([step]))), ["failed"], step)
            XCTAssertEqual(store.swaps, 0, step)
        }
    }

    func testAStoreThatIsAlwaysBeatenGivesUpAfterTwentySwaps() throws {
        let store = CountingStore(swapped: [])
        let script = ScriptedCore(Array(repeating: swapStep(), count: 25))
        XCTAssertEqual(reasons(try run(store, script)), ["busy"])
        XCTAssertEqual(store.swaps, 20)

        let lucky = CountingStore(swapped: Array(repeating: false, count: 19) + [true])
        let answer = try run(lucky, ScriptedCore(Array(repeating: swapStep(), count: 20)))
        XCTAssertTrue(try Limits.allowed(answer))
        XCTAssertEqual(lucky.swaps, 20)
    }

    func testABeatenSwapReadsAgain() throws {
        let store = CountingStore(swapped: [false, true])
        let script = ScriptedCore([readStep, swapStep(), readStep, swapStep()])
        XCTAssertTrue(try Limits.allowed(try run(store, script)))
        XCTAssertEqual(store.reads, 2)
        XCTAssertEqual(script.asked.map { $0["stored"] == nil }, [true, false, true, false])
        XCTAssertEqual(script.asked[1]["stored"]?.text, #"{"k":null}"#)
    }

    func testTheMemoryStoreKeepsKeysLetterForLetter() throws {
        let store = MemoryLimitStore()
        let composed = "caf\u{e9}"
        let decomposed = "cafe\u{301}"
        XCTAssertEqual(composed, decomposed)
        XCTAssertTrue(try store.swap(composed, old: nil, new: "1", keepUntil: nil))
        XCTAssertNil(try store.read(decomposed))
        XCTAssertTrue(try store.swap(decomposed, old: nil, new: "2", keepUntil: nil))
        XCTAssertEqual(try store.read(composed), "1")
        XCTAssertEqual(try store.read(decomposed), "2")
    }
}
