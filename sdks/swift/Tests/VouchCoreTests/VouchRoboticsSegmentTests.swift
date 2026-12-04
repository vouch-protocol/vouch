import Foundation
import XCTest
@testable import VouchCore

/// Runs the segmented-verification vector (test-vectors/robotics/segment_vector.json)
/// through the Swift wrapper's robotics call: each case's segments fed in order with
/// the state the previous segment returned, the verdict and state after each, and the
/// finish against a signed head. Also checks the host's input limits.
final class VouchRoboticsSegmentTests: XCTestCase {
    private func vector() throws -> VJ {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<8 {
            let candidate = dir.appendingPathComponent("test-vectors/robotics/segment_vector.json")
            if FileManager.default.fileExists(atPath: candidate.path) {
                return try VJ.parse(String(contentsOf: candidate, encoding: .utf8))
            }
            dir = dir.deletingLastPathComponent()
        }
        throw NSError(domain: "VouchRoboticsSegmentTests", code: 1, userInfo: [NSLocalizedDescriptionKey: "missing segment_vector.json"])
    }

    func testSegmentVectorHolds() throws {
        let cases = try vector()["cases"]!.array
        XCTAssertGreaterThanOrEqual(cases.count, 15)
        for c in cases {
            let name = c["name"]!.string!
            let log = c["kind"]!.string == "log"
            var state: [String: VJ]? = nil
            let segments = c["segments"]!.array
            let expected = c["expected"]!.array
            let drop = c["dropKeyBefore"]?.number.map { Int($0) }
            for (k, seg) in segments.enumerated() {
                if let tamper = c["tamper"], Int(tamper["before"]!.number!) == k, state != nil {
                    for (f, x) in tamper["set"]!.object { state![f] = x }
                }
                var req: [String: VJ] = [log ? "entries" : "embodiments": seg]
                if let s = state { req["state"] = .obj(s) }
                if let key = c["stateKey"], drop == nil || k < drop! { req["stateKey"] = key }
                let out = try VJ.parse(try VouchRobotics.call(
                    name: log ? "verify_log_segment" : "check_no_fork_segment", requestJson: VJ.obj(req).text))
                let exp = expected[k]
                for f in log ? ["ok", "reason"] : ["ok", "reason", "conflict"] {
                    XCTAssertEqual(out[f] ?? .null, exp[f] ?? .null, "\(name) segment \(k) \(f)")
                }
                if exp.object["state"] != nil {
                    XCTAssertEqual(out["state"] ?? .null, .null, "\(name) segment \(k)")
                    state = nil
                    continue
                }
                state = out["state"]!.object
                for f in log ? ["nextSeq", "lastHash", "check"] : ["count", "digest", "check"] {
                    XCTAssertEqual(state![f], exp[f], "\(name) segment \(k) state \(f)")
                }
            }
            if let fin = c["finish"] {
                var req: [String: VJ] = ["state": state.map { .obj($0) } ?? .null, "head": fin["head"]!, "count": fin["count"]!]
                if let key = c["stateKey"] { req["stateKey"] = key }
                let got = try VJ.parse(try VouchRobotics.call(name: "finish_log_segments", requestJson: VJ.obj(req).text))
                XCTAssertEqual(got, fin["expected"]!, "\(name) finish")
            }
        }
    }

    func testLimitsAreCappedAndRaise() throws {
        let many = "{\"entries\":[0" + String(repeating: ",0", count: 1_000_000) + "]}"
        XCTAssertThrowsError(try VouchRobotics.call(name: "verify_safety_log", requestJson: many))
        let out = try VJ.parse(try VouchRobotics.callLimited(name: "verify_safety_log", requestJson: many, maxInputBytes: 0, maxItems: 2_000_000))
        XCTAssertEqual(out["reason"], .str("entry 0 is not an object"))
        XCTAssertThrowsError(try VouchRobotics.callLimited(name: "verify_safety_log", requestJson: "{\"entries\":[]}", maxInputBytes: (1 << 30) + 1, maxItems: 0)) { error in
            XCTAssertTrue("\(error)".contains("hard ceiling"), "\(error)")
        }
    }
}
