import Foundation
import XCTest
@testable import VouchCore

/// Robot credentials carry two proofs by default: the Ed25519 proof and an
/// ML-DSA-44 proof beside it. Every check asks for both unless the caller opts
/// out. These tests run the real defaults, with no test switch.
final class VouchRoboticsBothProofsTests: XCTestCase {
    private let seed = Data(repeating: 0x03, count: 32)
    private let pub = Data(base64Encoded: "7UkoxijRwsbq6QM4kFmVYSlZJzpcY/k2NsFGFKyHN9E=")!
    private let seedB = Data(repeating: 0x04, count: 32)
    private let pubB = Data(base64Encoded: "ypOsFwUYcHHWe4PH/w7+gQjo7EUwV113JoeTM9vavnw=")!
    private let issuer = "did:web:assessor.example.com"
    private let now = "2026-06-01T00:00:00Z"
    private let action = "{\"forceN\":10.0,\"speedMps\":0.2,\"zone\":\"cell-3\"}"
    private let scope = """
        {"issuerDid":"did:web:assessor.example.com","subjectDid":"did:web:r","maxForceN":80.0,\
        "maxSpeedMps":1.5,"allowedZones":["cell-3"],"validFrom":"2026-01-01T00:00:00Z"
        """

    private func signer(_ keys: MlDsaKeyPair) -> String {
        "\"mldsaSecretKey\":\"\(keys.secretKey.base64EncodedString())\",\"mldsaPublicKey\":\"\(keys.publicKey.base64EncodedString())\""
    }

    private func pin(_ did: String, _ keys: MlDsaKeyPair, _ extra: String = "") throws -> String {
        "{\"mldsaKeys\":{\"\(did)\":\"\(try Multikey.encodeMldsaPublic(keys.publicKey))\"}\(extra)}"
    }

    private func object(_ json: String) throws -> [String: Any] {
        try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any])
    }

    private func text(_ value: Any) throws -> String {
        String(decoding: try JSONSerialization.data(withJSONObject: value), as: UTF8.self)
    }

    private func allowed(_ credential: String, _ rule: String?) throws -> Bool {
        let out = try VouchRobotics.checkSignedPhysicalAction(
            scopeCredentialJson: credential, actionJson: action, publicKey: pub, issuerDid: issuer,
            postQuantumJson: rule)
        return try object(out)["ok"] as? Bool == true
    }

    private func both(_ keys: MlDsaKeyPair) throws -> String {
        try VouchRobotics.buildPhysicalScopeCredential(signerSeed: seed, paramsJson: scope + "," + signer(keys) + "}")
    }

    func testABuilderSignsWithBothProofs() throws {
        let keys = try Vouch.generateMldsa()
        let proofs = try XCTUnwrap(try object(both(keys))["proof"] as? [[String: Any]])
        XCTAssertEqual(proofs.count, 2)
        XCTAssertEqual(proofs[0]["cryptosuite"] as? String, "eddsa-jcs-2022")
        XCTAssertEqual(proofs[1]["cryptosuite"] as? String, "mldsa44-jcs-2024")
        XCTAssertEqual(proofs[1]["verificationMethod"] as? String, issuer + "#key-2")
    }

    func testABuilderWithoutAnMldsaKeyIsRefused() throws {
        let keys = try Vouch.generateMldsa()
        let other = try Vouch.generateMldsa()
        XCTAssertThrowsError(try VouchRobotics.buildPhysicalScopeCredential(signerSeed: seed, paramsJson: scope + "}")) {
            XCTAssertTrue("\($0)".contains("postQuantum false"), "\($0)")
        }
        XCTAssertThrowsError(try VouchRobotics.buildPhysicalScopeCredential(
            signerSeed: seed, paramsJson: scope + ",\"mldsaPublicKey\":\"\(keys.publicKey.base64EncodedString())\"}"))
        XCTAssertThrowsError(try VouchRobotics.buildPhysicalScopeCredential(
            signerSeed: seed,
            paramsJson: scope + ",\"mldsaSecretKey\":\"\(keys.secretKey.base64EncodedString())\","
                + "\"mldsaPublicKey\":\"\(other.publicKey.base64EncodedString())\"}"))
    }

    func testTheCheckAsksForBothProofs() throws {
        let keys = try Vouch.generateMldsa()
        let other = try Vouch.generateMldsa()
        let credential = try both(keys)
        XCTAssertTrue(try allowed(credential, try pin(issuer, keys)))
        XCTAssertFalse(try allowed(credential, nil))
        XCTAssertFalse(try allowed(credential, try pin(issuer, other)))
        XCTAssertTrue(try allowed(credential, Classical.rule))
    }

    func testTheEd25519ProofAloneNeedsTheOptOut() throws {
        let keys = try Vouch.generateMldsa()
        let alone = try VouchRobotics.buildPhysicalScopeCredential(
            signerSeed: seed, paramsJson: scope + ",\"postQuantum\":false}")
        XCTAssertNotNil(try object(alone)["proof"] as? [String: Any])
        XCTAssertFalse(try allowed(alone, nil))
        XCTAssertTrue(try allowed(alone, Classical.rule))
        // A known ML-DSA key refuses the Ed25519 proof alone: a downgrade.
        XCTAssertFalse(try allowed(alone, try pin(issuer, keys, ",\"requirePostQuantum\":false")))
    }

    func testACutOrChangedMldsaProofIsRefused() throws {
        let keys = try Vouch.generateMldsa()
        var doc = try object(both(keys))
        let proofs = try XCTUnwrap(doc["proof"] as? [[String: Any]])
        // The control: the set written back out as it is still passes.
        XCTAssertTrue(try allowed(try text(doc), try pin(issuer, keys)))

        var cut = doc
        cut["proof"] = [proofs[0]]
        XCTAssertFalse(try allowed(try text(cut), try pin(issuer, keys)))

        var ml = proofs[1]
        var value = Array(try XCTUnwrap(ml["proofValue"] as? String))
        let mid = value.count / 2
        value[mid] = value[mid] == "A" ? "B" : "A"
        ml["proofValue"] = String(value)
        doc["proof"] = [proofs[0], ml]
        XCTAssertFalse(try allowed(try text(doc), try pin(issuer, keys)))
    }

    func testTheHandshakeCarriesBothProofsAtEachStep() throws {
        let a = "did:web:a.example.com", b = "did:web:b.example.com"
        let keysA = try Vouch.generateMldsa()
        let keysB = try Vouch.generateMldsa()
        let policy = "{\"trustedDomains\":[],\"acceptUnknown\":true}"
        let hello = try VouchRobotics.buildHello(
            signerSeed: seed,
            paramsJson: "{\"fromDid\":\"\(a)\",\"proposedScope\":[\"carry\"],\"nonce\":\"n1\",\"issuedAt\":\"\(now)\","
                + signer(keysA) + "}")
        let acceptParams = "{\"fromDid\":\"\(b)\",\"offeredScope\":[\"carry\"],\"sessionId\":\"s1\","
            + "\"validUntil\":\"2026-06-01T01:00:00Z\",\"created\":\"\(now)\",\"helloFromDid\":\"\(a)\"," + signer(keysB) + "}"
        // B refuses to answer a HELLO it cannot check with A's ML-DSA key.
        XCTAssertThrowsError(try VouchRobotics.buildAccept(
            signerSeed: seedB, helloJson: hello, helloPublicKey: pub, policyJson: policy, paramsJson: acceptParams))
        let accept = try VouchRobotics.buildAccept(
            signerSeed: seedB, helloJson: hello, helloPublicKey: pub, policyJson: policy, paramsJson: acceptParams,
            postQuantumJson: try pin(a, keysA))
        XCTAssertEqual((try object(accept)["proof"] as? [Any])?.count, 2)

        XCTAssertEqual(try VouchRobotics.verifyAccept(
            acceptJson: accept, acceptPublicKey: pubB, helloJson: hello, expectedNonce: "n1", policyJson: policy,
            responderDid: b, nowIso: now), "null")
        let session = try VouchRobotics.verifyAccept(
            acceptJson: accept, acceptPublicKey: pubB, helloJson: hello, expectedNonce: "n1", policyJson: policy,
            responderDid: b, nowIso: now, postQuantumJson: try pin(b, keysB))
        XCTAssertNotEqual(session, "null")

        XCTAssertThrowsError(try VouchRobotics.buildConfirm(
            signerSeed: seed, fromDid: a, sessionJson: session, created: now, paramsJson: "{}"))
        let confirm = try VouchRobotics.buildConfirm(
            signerSeed: seed, fromDid: a, sessionJson: session, created: now, paramsJson: "{" + signer(keysA) + "}")
        XCTAssertEqual((try object(confirm)["proof"] as? [Any])?.count, 2)
        XCTAssertTrue(try VouchRobotics.verifyConfirm(
            confirmJson: confirm, confirmPublicKey: pub, acceptJson: accept, initiatorDid: a, nowIso: now,
            postQuantumJson: try pin(a, keysA)))
        XCTAssertFalse(try VouchRobotics.verifyConfirm(
            confirmJson: confirm, confirmPublicKey: pub, acceptJson: accept, initiatorDid: a, nowIso: now))

        let alone = try VouchRobotics.buildConfirm(
            signerSeed: seed, fromDid: a, sessionJson: session, created: now, paramsJson: "{\"postQuantum\":false}")
        XCTAssertFalse(try VouchRobotics.verifyConfirm(
            confirmJson: alone, confirmPublicKey: pub, acceptJson: accept, initiatorDid: a, nowIso: now))
        XCTAssertTrue(try VouchRobotics.verifyConfirm(
            confirmJson: alone, confirmPublicKey: pub, acceptJson: accept, initiatorDid: a, nowIso: now,
            postQuantumJson: Classical.rule))
    }

    func testProofReferencesMatchTheVector() throws {
        var dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        var file: URL?
        for _ in 0..<8 {
            let candidate = dir.appendingPathComponent("test-vectors/robotics/proof_reference_vector.json")
            if FileManager.default.fileExists(atPath: candidate.path) { file = candidate; break }
            dir = dir.deletingLastPathComponent()
        }
        let doc = try object(String(contentsOf: try XCTUnwrap(file), encoding: .utf8))
        let cases = try XCTUnwrap(doc["cases"] as? [[String: Any]])
        XCTAssertGreaterThanOrEqual(cases.count, 13)
        for c in cases {
            let record = try text(try XCTUnwrap(c["record"]))
            XCTAssertEqual(try VouchRobotics.proofReference(recordJson: record), c["expect"] as? String, "\(c["name"] ?? "")")
        }
        XCTAssertThrowsError(try VouchRobotics.proofReference(recordJson: "{\"proof\":1},\"x\":{"))
    }
}
