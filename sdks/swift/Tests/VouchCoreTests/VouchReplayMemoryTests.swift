import XCTest
@testable import VouchCore

/// The clock jumps ahead, entries are dropped, and it is set back. The replay
/// memory cannot say what was used before, so it refuses, the same as in every
/// language.
final class VouchReplayMemoryTests: XCTestCase {
    private let t: Double = 1_796_389_509

    func testAfterTheClockIsSetBackItRefuses() {
        var memory = ReplayMemory()
        XCTAssertTrue(memory.remember("used", expires: t + 300, now: t))
        XCTAssertTrue(memory.remember("ahead", expires: t + 3900, now: t + 3600))
        for moment in [t, t + 10, t + 300] {
            XCTAssertFalse(memory.remember("used", expires: t + 300, now: moment))
            XCTAssertFalse(memory.remember("new", expires: t + 600, now: moment))
        }
        // Once every entry it dropped has ended, it can say again.
        XCTAssertTrue(memory.remember("new", expires: t + 600, now: t + 301))
        XCTAssertFalse(memory.remember("new", expires: t + 600, now: t + 302))
    }

    func testAClockThatIsSetBackALittleChangesNothing() {
        var memory = ReplayMemory()
        XCTAssertTrue(memory.remember("used", expires: t + 30, now: t))
        XCTAssertTrue(memory.remember("other", expires: t + 400, now: t + 60))
        XCTAssertFalse(memory.remember("used", expires: t + 30, now: t + 29))
        XCTAssertTrue(memory.remember("third", expires: t + 400, now: t + 29))
    }

    func testAReplayIsRefusedUntilItsEnd() {
        var memory = ReplayMemory()
        XCTAssertTrue(memory.remember("k", expires: t + 30, now: t))
        XCTAssertFalse(memory.remember("k", expires: t + 30, now: t + 30))
        XCTAssertTrue(memory.remember("k", expires: t + 90, now: t + 31))
        XCTAssertFalse(memory.remember("k", expires: t + 90, now: t + 10))
    }
}
