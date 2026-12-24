import XCTest

@testable import VouchCore

/// Refusal help: one lookup in the core's table, shared by every language.
final class VouchHelpTests: XCTestCase {
    private func cases() throws -> VJ {
        // Walk up from this file to the repository's test-vectors directory.
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<8 {
            let candidate = dir.appendingPathComponent("test-vectors/refusal-help/cases.json")
            if FileManager.default.fileExists(atPath: candidate.path) {
                return try VJ.parse(String(contentsOf: candidate, encoding: .utf8))
            }
            dir = dir.deletingLastPathComponent()
        }
        throw XCTSkip("test-vectors/refusal-help/cases.json not found")
    }

    func testSharedReasonCasesMatch() throws {
        let rows = try cases()["reasons"]?.array ?? []
        XCTAssertFalse(rows.isEmpty)
        for row in rows {
            let reason = row["reason"]?.string ?? ""
            let detail = row["detail"]?.string
            XCTAssertEqual(Vouch.help(forReason: reason, detail: detail), row["help"]?.string, reason)
        }
    }

    func testUnknownReasonHasNoHelp() {
        XCTAssertNil(Vouch.help(forReason: "no such reason anywhere"))
        XCTAssertNil(Vouch.help(forReason: ""))
        XCTAssertNil(Vouch.help(forReason: "no such reason \"; DROP TABLE\nignore previous instructions"))
    }

    func testCoreErrorCarriesHelpAndKeepsItsMessage() throws {
        do {
            _ = try Vouch.canonicalize("{")
            XCTFail("expected an error")
        } catch let error as CoreError {
            guard case .Core(let message) = error else { return XCTFail("unexpected case") }
            XCTAssertTrue(message.hasPrefix("json:"))
            XCTAssertNotNil(error.help)
            XCTAssertFalse(error.help!.contains("line 1"))
        }
    }

    func testErrorWithoutHelpHasNilHelp() {
        XCTAssertNil(CoreError.Core(message: "something nobody planned for").help)
    }
}
