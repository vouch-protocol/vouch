// The audit trail, outcomes, history, limits on a permission and actions that
// wait, against the shared vectors and with damaged input.

import Foundation
import XCTest

@testable import VouchCore

final class AccountabilityTests: XCTestCase {
    private let did = "did:web:agent.example"
    private let key = "1UIH2hlJd9z0atv+wrwudbUtWopCGE/t/cAAJPDj6No="
    private let multikey = "z6MktojHN9D8obak7C9wjpTzCRrdE5zC6cxt5ANUFnQskgbs"
    private let otherKey = "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w="
    private let signer =
        "{\"did\":\"did:web:agent.example\",\"verificationMethod\":\"did:web:agent.example#key-1\","
        + "\"created\":\"2026-01-01T00:00:00Z\",\"seed\":\"FRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRU=\"}"

    private func vectorsFolder() throws -> URL {
        if let given = ProcessInfo.processInfo.environment["VOUCH_TEST_VECTORS"] {
            return URL(fileURLWithPath: given)
        }
        var folder = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        while folder.path != "/" {
            let found = folder.appendingPathComponent("test-vectors")
            if FileManager.default.fileExists(atPath: found.path) { return found }
            folder = folder.deletingLastPathComponent()
        }
        throw XCTSkip("test-vectors not found")
    }

    private func vector(_ name: String) throws -> [String: Any] {
        parse(try String(contentsOf: try vectorsFolder().appendingPathComponent(name), encoding: .utf8))
    }

    private func parse(_ text: String) -> [String: Any] {
        (try? JSONSerialization.jsonObject(with: Data(text.utf8))) as? [String: Any] ?? [:]
    }

    private func write(_ value: Any) throws -> String {
        let data = try JSONSerialization.data(
            withJSONObject: value, options: [.fragmentsAllowed, .withoutEscapingSlashes, .sortedKeys])
        return String(decoding: data, as: UTF8.self)
    }

    private func ok(_ answer: String) -> Bool { parse(answer)["ok"] as? Bool ?? false }

    private func document(_ answer: String) throws -> String {
        let found = parse(answer)["document"]!
        return try found as? String ?? write(found)
    }

    func testHistoryMatchesTheSharedVector() throws {
        let vector = try vector("agent-history/vector.json")
        let folder = try vectorsFolder().appendingPathComponent("agent-history").path + "/"
        let names = [
            "audit_trails": "auditTrails", "audit_heads": "auditHeads", "audit_head_key": "auditHeadKey",
            "flight_recorders": "flightRecorders", "vitals_dirs": "vitalsDirs", "live_passes": "livePasses", "log_public_key": "logPublicKey",
        ]
        for item in vector["cases"] as! [[String: Any]] {
            var request: [String: Any] = ["did": vector["did"]!]
            for (arg, value) in item["args"] as! [String: Any] {
                let paths = !["keys", "audit_head_key", "log_public_key"].contains(arg)
                request[names[arg] ?? arg] = paths ? (value as! [String]).map { folder + $0 } : value
            }
            let got = try Accountability.buildHistory(write(request)).replacingOccurrences(of: folder, with: "")
            XCTAssertEqual(
                try Vouch.canonicalize(got), try Vouch.canonicalize(write(item["answer"]!)), "\(item["name"]!)")
            let answer = parse(got)
            let table = try Accountability.renderTable(
                write(["did": answer["did"]!, "records": answer["records"]!]))
            XCTAssertEqual(parse(table)["table"] as? String, item["table"] as? String)
        }
        XCTAssertThrowsError(try Accountability.buildHistory("{\"did\":\"nobody\"}"))
        XCTAssertThrowsError(try Accountability.buildHistory("{\"did\":\"did:key:z\",\"fn\":\"open\"}"))
    }

    func testDeliberationMatchesTheSharedVector() throws {
        let records = ["executeCredential", "intentCredential", "escrowReceipt", "logReceipt", "credential"]
        func text(_ value: Any) throws -> Any { try value is String || value is NSNull ? value : write(value) }
        for item in try vector("deliberation/vector.json")["cases"] as! [[String: Any]] {
            var request: [String: Any] = [:]
            for (name, value) in item["request"] as! [String: Any] where name != "fn" {
                if records.contains(name) {
                    request[name] = try text(value)
                } else if name == "vetoes" || name == "otherIntents", let list = value as? [Any] {
                    request[name] = try list.map(text)
                } else {
                    request[name] = value
                }
            }
            let got = parse(try Reasoning.checkExecution(write(request)))
            XCTAssertEqual(got["reason"] as? String, item["expected"] as? String, "\(item["name"]!)")
        }
    }

    func testJustificationMatchesTheSharedVector() throws {
        let vector = try vector("justification/vector.json")
        for item in vector["verify"] as! [[String: Any]] {
            var request: [String: Any] = [
                "justification": try write(item["justification"]!),
                "credential": try write(item["credential"]!),
                "publicKey": vector["public_key_b64"]!,
            ]
            if let found = item["records"] as? [String: Any] {
                request["artifacts"] = found.mapValues { record -> Any in
                    record is NSNull ? record : [record is String ? "text" : "json": record]
                }
            }
            let got = parse(try Reasoning.verifyJustification(write(request)))
            XCTAssertEqual(got["reason"] as? String, item["expected_reason"] as? String, "\(item["name"]!)")
        }
    }

    func testTheAuditTrailShowsEveryChange() throws {
        let path = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString + ".jsonl").path
        defer { try? FileManager.default.removeItem(atPath: path) }
        let trail = try AuditTrail(path: path)
        for entry in try vector("audit-trail/vectors.json")["entries"] as! [[String: Any]] {
            let got = try trail.append(
                entry["action"] as! String, actor: entry["actor"] as? String,
                resource: entry["resource"] as? String, decision: entry["decision"] as? String,
                timestamp: entry["timestamp"] as? String)
            XCTAssertEqual(parse(got)["entryHash"] as? String, entry["entry_hash"] as? String)
        }
        let before = try String(contentsOfFile: path, encoding: .utf8)
        for bad in ["{\"n\":1e20}", "{\"n\":18446744073709551616}", "{\"a\":1,\"a\":2}", "[1]", "{},\"actor\":\"x\""] {
            XCTAssertThrowsError(try trail.append("x", metadataJson: bad), bad)
        }
        XCTAssertEqual(try String(contentsOfFile: path, encoding: .utf8), before)

        let head = try document(trail.signedHead(signer))
        XCTAssertTrue(ok(try trail.verify(signedHead: head, publicKey: key)))
        XCTAssertFalse(ok(try trail.verify(signedHead: head, publicKey: otherKey)))
        XCTAssertEqual(try AuditTrail(path: path, signedHead: head, publicKey: key).provenCount, 2)

        let exported = try document(trail.signedExport(signer))
        func holds(_ text: String, _ publicKey: String) throws -> Bool {
            ok(try Accountability.verifyExport(write(["document": text, "publicKey": publicKey])))
        }
        XCTAssertTrue(try holds(exported, key))
        XCTAssertFalse(try holds(exported, otherKey))
        XCTAssertFalse(try holds(exported.replacingOccurrences(of: "read_file", with: "rm_file"), key))

        try before.replacingOccurrences(of: "read_file", with: "rm_file")
            .write(toFile: path, atomically: false, encoding: .utf8)
        XCTAssertFalse(ok(try AuditTrail.read(path)))
        XCTAssertThrowsError(try AuditTrail(path: path))
        try (before.components(separatedBy: "\n")[0] + "\n")
            .write(toFile: path, atomically: false, encoding: .utf8)
        XCTAssertFalse(ok(try AuditTrail.read(path, signedHead: head, publicKey: key)))
    }

    func testOutcomesAreCommittedAndAttested() throws {
        let commit = try Accountability.commitOutcome(
            "{\"signer\":\(signer),\"claim\":{\"price\":10},"
                + "\"settlement\":{\"method\":\"oracle\",\"resolutionCriteria\":\"close\"}}")
        let commitment = try document(commit)
        func holds(_ text: String, _ publicKey: String) throws -> Bool {
            ok(try Accountability.verifyCommitment(write(["commitment": text, "publicKey": publicKey])))
        }
        XCTAssertTrue(try holds(commitment, key))
        XCTAssertFalse(try holds(commitment, otherKey))
        XCTAssertFalse(try holds(commitment.replacingOccurrences(of: "oracle", with: "friend"), key))
        XCTAssertThrowsError(
            try Accountability.attestOutcome(
                "{\"signer\":\(signer),\"commitment\":\(write(commitment)),\"outcome\":{},\"claim\":{\"price\":99}}"))
    }

    func testALimitedPermissionHoldsItsLimits() throws {
        let caveat = "{\"id\":\"c1\",\"type\":\"value_ceiling\",\"params\":{\"field\":\"amount\",\"max\":100}}"
        let link = try document(
            Reasoning.buildCapability(
                "{\"signer\":\(signer),\"to\":\"did:web:helper.example\",\"attenuation\":"
                    + write("{\"action\":[\"pay\"]}") + ",\"caveats\":[" + write(caveat)
                    + "],\"validFrom\":\"2026-01-01T00:00:00Z\",\"now\":\"2026-01-01T00:00:00Z\"}"))
        func ask(_ text: String, _ amount: Int) throws -> String {
            try write([
                "chain": [text], "context": "{\"action\":\"pay\",\"amount\":\(amount)}",
                "rootIssuer": did, "now": "2026-01-01T00:10:00Z",
            ])
        }
        let keyOf: (String) throws -> String? = { _ in self.multikey }
        XCTAssertTrue(ok(try Reasoning.verifyCapability(ask(link, 50), keyOf: keyOf)))
        XCTAssertFalse(ok(try Reasoning.verifyCapability(ask(link, 101), keyOf: keyOf)))
        XCTAssertFalse(ok(try Reasoning.verifyCapability(ask(link, 50))))
        let changed = link.replacingOccurrences(of: "helper.example", with: "thief.example")
        XCTAssertFalse(ok(try Reasoning.verifyCapability(ask(changed, 50), keyOf: keyOf)))
        let gone = try Reasoning.verifyCapability(ask(link, 50), keyOf: keyOf, revoked: { _ in true })
        XCTAssertEqual(parse(gone)["reason"] as? String, "capability_revoked")
        struct Down: Error {}
        XCTAssertFalse(ok(try Reasoning.verifyCapability(ask(link, 50), keyOf: keyOf, revoked: { _ in throw Down() })))
    }
}
