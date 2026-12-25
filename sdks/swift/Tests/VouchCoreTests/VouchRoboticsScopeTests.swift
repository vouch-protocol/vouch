import Foundation
import XCTest
@testable import VouchCore

/// Runs the robotics scope vector (test-vectors/robotics/scope_vector.json) through
/// the Swift wrapper's robotics call: a limit the checks cannot read in full never
/// allows a motion, every case answers what the Python reference answered, and a
/// refused case is refused here too. The typed actions go through the plain check
/// with any value the case leaves out left out.
final class VouchRoboticsScopeTests: XCTestCase {
    private func vector() throws -> VJ {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<8 {
            let candidate = dir.appendingPathComponent("test-vectors/robotics/scope_vector.json")
            if FileManager.default.fileExists(atPath: candidate.path) {
                return try VJ.parse(String(contentsOf: candidate, encoding: .utf8))
            }
            dir = dir.deletingLastPathComponent()
        }
        throw NSError(domain: "VouchRoboticsScopeTests", code: 1, userInfo: [NSLocalizedDescriptionKey: "missing scope_vector.json"])
    }

    func testScopeVectorHolds() throws {
        let cases = try vector()["cases"]!.array
        XCTAssertGreaterThanOrEqual(cases.count, 60)
        for c in cases {
            let name = c["name"]!.string!
            let fn = c["fn"]!.string!
            let request = c["request"]!.text
            if c["error"] == .bool(true) {
                XCTAssertThrowsError(try VouchRobotics.call(name: fn, requestJson: request), name)
                continue
            }
            let got = try VJ.parse(try VouchRobotics.call(name: fn, requestJson: request))
            XCTAssertTrue(VJ.same(got, c["expect"], 1e-12), "\(name): \(got.text)")
        }
    }

    func testTypedActionsMatchPython() throws {
        let typed = try vector()["typedActions"]!.array
        XCTAssertFalse(typed.isEmpty)
        for c in typed {
            let req = VJ.obj(["scope": c["scope"]!, "action": c["action"]!]).text
            let got = try VJ.parse(try VouchRobotics.call(name: "check_physical_action_scope", requestJson: req))
            XCTAssertTrue(VJ.same(got, c["expect"], 1e-12), "\(c["name"]!.string!): \(got.text)")
        }
    }

    func testTheNamedWrappersAnswerLikeTheCall() throws {
        for c in try vector()["cases"]!.array where c["error"] != .bool(true) {
            let name = c["name"]!.string!
            switch c["fn"]!.string! {
            case "verify_physical_scope_credential":
                let got = try VJ.parse(try VouchRobotics.verifyPhysicalScopeCredential(requestJson: c["request"]!.text))
                XCTAssertTrue(VJ.same(got, c["expect"], 1e-12), name)
            case "verify_geoscoped_sub_grant":
                var params = c["request"]!["params"]!.object
                if let now = c["request"]!["now"] { params["now"] = now }
                let got = try VJ.parse(try VouchRobotics.verifyGeoscopedSubGrant(paramsJson: VJ.obj(params).text))
                XCTAssertTrue(VJ.same(got, c["expect"], 1e-12), name)
            default:
                continue
            }
        }
    }
}
