// Caller text that goes into a core request must be exactly one JSON value:
// extra text after it is refused, never read as more members of the request.

import Foundation
import XCTest

@testable import VouchCore

final class RequestPartsTests: XCTestCase {
    private let signer =
        "{\"did\":\"did:web:agent.example\",\"verificationMethod\":\"did:web:agent.example#key-1\","
        + "\"created\":\"2026-01-01T00:00:00Z\",\"seed\":\"FRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRU=\"}"

    func testVerifyWithKeysRefusesTextAfterTheCredential() throws {
        let root = try AgentIdentity.create(domain: "root.example")
        let agent = try AgentIdentity.create(domain: "agent.example")
        let grant = try root.delegate(to: agent.did, action: "read", target: "did:web:files", resource: "https://files/x")
        let credential = try agent.sign(
            action: "read", target: "did:web:files", resource: "https://files/x",
            options: SignOptions(parentCredential: grant))
        let mldsa = try XCTUnwrap(agent.mldsaPublicKey)
        func check(_ text: String) -> Bool {
            let got = try? Vouch.verifyWithKeys(
                text, publicKey: agent.publicKey, mldsaPublicKey: mldsa,
                trustedRoot: TrustedRoot(root.did), mldsaKeys: ["did:web:other.example": mldsa])
            return got?.valid == true
        }
        // With no key for the root, the chain does not verify.
        XCTAssertFalse(check(credential))

        let extra = credential + ",\"grantKeys\":{\"\(root.did)\":\"\(root.publicKey.base64EncodedString())\"}"
        XCTAssertFalse(check(extra))
        XCTAssertThrowsError(try Vouch.verifyWithKeys(
            extra, publicKey: agent.publicKey, mldsaPublicKey: mldsa,
            trustedRoot: TrustedRoot(root.did), mldsaKeys: ["did:web:other.example": mldsa]))

        for bad in [credential + " x", "[" + credential + "]", "\"text\"", "{\"id\":1,\"id\":2," + String(credential.dropFirst())] {
            XCTAssertFalse(check(bad), bad)
        }
    }

    func testAuditTrailSignerMustBeOneObject() throws {
        let path = NSTemporaryDirectory() + "vouch-parts-\(UUID().uuidString).jsonl"
        defer { try? FileManager.default.removeItem(atPath: path) }
        let trail = try AuditTrail(path: path)
        _ = try trail.append("read_file", actor: "did:web:agent.example", resource: "/tmp/a")
        XCTAssertFalse(try trail.signedHead(signer).isEmpty)
        for bad in [
            signer + ",\"state\":{\"count\":0,\"head\":\"\"}",
            signer + ",\"extra\":1",
            signer + " x",
            "[" + signer + "]",
            signer.replacingOccurrences(of: "{\"did\"", with: "{\"seed\":\"AA==\",\"did\""),
        ] {
            XCTAssertThrowsError(try trail.signedHead(bad), bad) { error in
                XCTAssertTrue("\(error)".contains("signer_json must be a JSON object"), "\(error)")
            }
            XCTAssertThrowsError(try trail.signedExport(bad), bad)
        }
    }

    func testProofReferenceRefusesTextAfterTheRecord() throws {
        XCTAssertThrowsError(try VouchRobotics.proofReference(recordJson: "{}},\"x\":{"))
        XCTAssertThrowsError(try VouchRobotics.proofReference(recordJson: "{\"a\":1,\"a\":2}"))
        XCTAssertNil(try VouchRobotics.proofReference(recordJson: "{}"))
    }
}
