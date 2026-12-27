import XCTest
@testable import VouchCore

/// The dates in a credential are the same on every computer, whatever its
/// region: Thailand and Saudi Arabia count the years another way. This test
/// runs in this computer's own region. It shows that a date formatter which
/// takes a region writes another year there, and that ``AgentIdentity/iso(_:)``,
/// which uses a formatter with no region, writes the fixed text.
final class VouchLocaleTests: XCTestCase {
    func testDatesAreTheSameInEveryRegion() throws {
        let moment = Date(timeIntervalSince1970: 1_796_389_509)
        for region in ["th_TH", "ar_SA"] {
            let regional = DateFormatter()
            regional.locale = Locale(identifier: region)
            regional.timeZone = TimeZone(identifier: "UTC")
            regional.dateFormat = "yyyy-MM-dd'T'HH:mm:ss'Z'"
            XCTAssertFalse(regional.string(from: moment).hasPrefix("2026-"), "\(region) counts years another way")
        }
        XCTAssertEqual(AgentIdentity.iso(moment), "2026-12-04T13:05:09Z")
        XCTAssertEqual(AgentIdentity.iso(Date(timeIntervalSince1970: 0)), "1970-01-01T00:00:00Z")
        XCTAssertEqual(AgentIdentity.iso(Date(timeIntervalSince1970: 1_796_389_509.999)), "2026-12-04T13:05:09Z")

        let agent = try AgentIdentity.create(domain: "agent.example")
        let signed = try agent.sign(action: "read", target: "files", resource: "https://files/x")
        let view = VouchCredentials.Credential(signed)
        let read = ISO8601DateFormatter().date(from: try XCTUnwrap(view.validFrom))
        XCTAssertLessThan(abs(try XCTUnwrap(read).timeIntervalSinceNow), 60)
        XCTAssertTrue(try agent.verify(signed))
        XCTAssertFalse(try agent.verify(agent.sign(action: "read", target: "files", resource: "x", validSeconds: -120)))
    }
}
