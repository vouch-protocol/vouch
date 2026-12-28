import Foundation
import XCTest
@testable import VouchCore

/// delegate with a * in the resource, against test-vectors/grant-star.
final class GrantStarTests: XCTestCase {
    private func cases() throws -> [[String: Any]] {
        var folder = URL(fileURLWithPath: #filePath)
        repeat { folder.deleteLastPathComponent() } while folder.path != "/"
            && !FileManager.default.fileExists(atPath: folder.appendingPathComponent("test-vectors").path)
        let file = folder.appendingPathComponent("test-vectors/grant-star/vector.json")
        let read = try JSONSerialization.jsonObject(with: Data(contentsOf: file))
        return try XCTUnwrap((read as? [String: Any])?["cases"] as? [[String: Any]])
    }

    func testDelegateMatchesTheSharedVector() throws {
        let agent = try AgentIdentity.create()
        let to = try AgentIdentity.create().did
        var refused = 0
        var granted = 0
        for one in try cases() {
            let resource = try XCTUnwrap(one["resource"] as? String)
            let expect = try XCTUnwrap(one["expect"] as? [String: Any])
            if let error = expect["error"] as? String {
                XCTAssertThrowsError(
                    try agent.delegate(to: to, action: "read", target: "files", resource: resource), resource
                ) { thrown in
                    guard case VouchError.Core(let message) = thrown else {
                        return XCTFail("\(resource): \(thrown)")
                    }
                    // The binding puts the core's error kind, "json error: ", in front.
                    XCTAssertTrue(message.hasSuffix(error), "\(resource): \(message)")
                }
                refused += 1
            } else {
                XCTAssertEqual(expect["granted"] as? Bool, true, resource)
                let made = try agent.delegate(to: to, action: "read", target: "files", resource: resource)
                let grant = try JSONSerialization.jsonObject(with: Data(made.utf8)) as? [String: Any]
                let subject = grant?["credentialSubject"] as? [String: Any]
                let intent = subject?["intent"] as? [String: Any]
                XCTAssertEqual(intent?["resource"] as? String, resource)
                granted += 1
            }
        }
        XCTAssertTrue(refused > 0 && granted > 0)
    }
}
