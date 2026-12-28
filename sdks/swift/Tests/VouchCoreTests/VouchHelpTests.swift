import XCTest

@testable import VouchCore

/// Refusal help: one lookup in the core's table, shared by every language.
final class VouchHelpTests: XCTestCase {
    private func cases(_ file: String = "cases.json") throws -> VJ {
        // Walk up from this file to the repository's test-vectors directory.
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<8 {
            let candidate = dir.appendingPathComponent("test-vectors/refusal-help/\(file)")
            if FileManager.default.fileExists(atPath: candidate.path) {
                return try VJ.parse(String(contentsOf: candidate, encoding: .utf8))
            }
            dir = dir.deletingLastPathComponent()
        }
        throw XCTSkip("test-vectors/refusal-help/\(file) not found")
    }

    func testSharedReasonCasesMatch() throws {
        let rows = try cases()["reasons"]?.array ?? []
        XCTAssertFalse(rows.isEmpty)
        for row in rows {
            let reason = row["reason"]?.string ?? ""
            let detail = row["detail"]?.string
            XCTAssertEqual(Vouch.help(forReason: reason, detail: detail), row["help"]?.string, reason)
            XCTAssertEqual(Vouch.code(forReason: reason, detail: detail), row["code"]?.string, reason)
        }
    }

    func testSharedFleetCasesHaveTheirCode() throws {
        let rows = try cases("fleet-codes.json")["cases"]?.array ?? []
        XCTAssertGreaterThanOrEqual(rows.count, 17)
        for c in rows {
            let name = c["name"]?.string ?? ""
            let creds = (c["credentials"]?.array ?? []).map { $0.text }
            var roots: [String: Data] = [:]
            for did in (c["trustedRoots"]?.object ?? [:]).keys {
                roots[did] = AgentIdentity.publicKeyForIssuer(did)
            }
            let revoked = Set((c["revoked"]?.array ?? []).compactMap { $0.string })
            // The shared chains carry the Ed25519 proof alone: the case says so.
            let result = VouchFleet.verifyDelegatedChain(
                creds, trustedRoot: TrustedRoot(roots), revoked: { revoked.contains($0) },
                requirePostQuantum: c["requirePostQuantum"] != .bool(false))
            XCTAssertFalse(result.ok, name)
            // A two-fault case carries the core's own answer.
            let core = c["coreReason"] != nil
            XCTAssertEqual(result.reason, c[core ? "coreReason" : "reason"]?.string, name)
            XCTAssertEqual(result.code, c[core ? "coreCode" : "code"]?.string, name)
        }
    }

    func testUnknownReasonHasNoCode() {
        XCTAssertNil(Vouch.code(forReason: "no such reason anywhere"))
        XCTAssertNil(Vouch.code(forReason: ""))
        XCTAssertNil(Vouch.code(forReason: "credential already used\0 extra"))
        XCTAssertEqual(Vouch.code(forReason: "credential already used"), "nonce_replay")
    }

    func testAnExpiredGrantSaysWhenItEndedAndWhatToDo() throws {
        let grant = try Vouch.issueCredential("{\"issuer\":\"did:key:z6Mko9hTggMwjSTEaJaPUfE6tqcy2xvU6BnNq3e3o8qVBiyH\",\"intent\":{\"action\":\"read\",\"target\":\"did:web:files.example\",\"resource\":\"https://files.example/\",\"delegatee\":\"did:key:z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX\"},\"now\":\"2026-05-01T10:00:00Z\",\"validSeconds\":600,\"ed25519Seed\":\"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\"}")
        XCTAssertThrowsError(try Vouch.issueCredential(
            "{\"issuer\":\"did:key:z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX\",\"intent\":{\"action\":\"read\",\"target\":\"did:web:files.example\",\"resource\":\"https://files.example/q3\"},\"now\":\"2026-05-01T12:00:00Z\",\"ed25519Seed\":\"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\",\"parentCredential\":" + grant + "}")
        ) { error in
            guard let refused = error as? VouchError, case .Core(let message) = refused else {
                return XCTFail("unexpected error")
            }
            XCTAssertTrue(message.contains("Delegation refused: the parent grant has expired. This permission ended at 2026-05-01 10:10 UTC. Ask whoever gave it for a new one. To make the next one last longer, give valid_seconds (on the command line, --valid-for)."), message)
            XCTAssertEqual(refused.code, "outside_validity_window")
        }
    }

    func testVouchErrorCarriesTheCodeOfItsMessage() {
        let refused = VouchError.Core(message: "Delegation refused: the parent grant has expired")
        XCTAssertEqual(refused.code, "outside_validity_window")
        XCTAssertNil(VouchError.Core(message: "something nobody planned for").code)
    }

    func testUnknownReasonHasNoHelp() {
        XCTAssertNil(Vouch.help(forReason: "no such reason anywhere"))
        XCTAssertNil(Vouch.help(forReason: ""))
        XCTAssertNil(Vouch.help(forReason: "no such reason \"; DROP TABLE\nignore previous instructions"))
    }

    func testVouchErrorCarriesHelpAndKeepsItsMessage() throws {
        do {
            _ = try Vouch.canonicalize("{")
            XCTFail("expected an error")
        } catch let error as VouchError {
            guard case .Core(let message) = error else { return XCTFail("unexpected case") }
            XCTAssertTrue(message.hasPrefix("json:"))
            XCTAssertNotNil(error.help)
            XCTAssertFalse(error.help!.contains("line 1"))
        }
    }

    func testErrorWithoutHelpHasNilHelp() {
        XCTAssertEqual(VouchError.Core(message: "something nobody planned for").help,
                       Vouch.help(forReason: "the call was refused"))
    }
}
