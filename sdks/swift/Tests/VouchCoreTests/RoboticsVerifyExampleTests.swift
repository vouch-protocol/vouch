import XCTest

@testable import VouchCore

/// Verify-side example for the two robotics accountability flows, using only
/// the curated wrapper surface. Mirrors the producer-side
/// Python/TypeScript/Go/Rust examples (examples/robotics_ai_act_evidence_pack.py
/// and examples/robotics_vla_accountability_loop.py) from the consuming side:
///
/// - Regulatory evidence pack: `checkConformance` maps the shared interop
///   vector's Python-signed credential set onto all five built-in profiles,
///   reporting CONFORMS for the EU AI Act and the EU Machinery
///   Regulation and the exact open clause for the two profiles the set leaves
///   gaps in; `buildConformanceAttestation` then signs a point-in-time
///   attestation per profile and `verifyConformanceAttestation` checks it
///   offline.
/// - VLA accountability loop: `verifyRobotIdentity` / `verifyRobotCredential`
///   authenticate the robot before trusting it (the wrapper-side analogue of
///   provenance-on-load), and `checkSignedPhysicalAction` reproduces the pre-actuation scope
///   gate, denying the over-speed and out-of-zone actions and allowing the
///   safe ones.
final class RoboticsVerifyExampleTests: XCTestCase {
    private let allProfileIds = [
        "eu-ai-act-high-risk",
        "iso-10218",
        "iso-ts-15066",
        "eu-machinery-2023-1230",
        "ul-3300",
    ]

    // A fixed assessor signing seed (0x03 x 32), so the attestation
    // round-trip is deterministic like the Rust core tests.
    private let assessorSeed = Data(repeating: 3, count: 32)
    // The Ed25519 public key that seed derives (base64url-no-pad).
    private let assessorPub = "7UkoxijRwsbq6QM4kFmVYSlZJzpcY_k2NsFGFKyHN9E"

    private let assessorDid = "did:web:assessor.example.com"
    private let robotDid = "did:web:robot.example.com"

    // The gate checks a SIGNED scope credential, bound to the assessor.
    private func signedScope() throws -> String {
        try VouchRobotics.buildPhysicalScopeCredential(
            signerSeed: assessorSeed,
            paramsJson: Classical.params("""
                {"issuerDid":"did:web:assessor.example.com","subjectDid":"did:web:robot.example.com",\
                "maxForceN":80.0,"maxSpeedMps":1.5,"maxSpeedNearHumansMps":0.5,\
                "allowedZones":["cell-3"],"validFrom":"2026-01-01T00:00:00Z"}
                """)
        )
    }

    func testVerifiesTheRobotBeforeTrustingIt() throws {
        let v = try vector()
        let credential = try jsonString(v["robot_identity_credential"]!)
        let robotKey = try jwkPublicKey(v["robot_public_key_jwk"]!)

        let subject = try VouchRobotics.verifyRobotIdentity(credential, robotPublicKey: robotKey, issuerDid: robotDid, postQuantumJson: Classical.rule)
        XCTAssertNotEqual(subject, "null", "the Python-minted identity must verify")
        XCTAssertTrue(subject.contains("\"make\":\"Acme Robotics\""))

        // The vector's identity is classical: refused by default since 5.0,
        // verified with the opt-out.
        XCTAssertFalse(try VouchRobotics.verifyRobotCredential(credential, ed25519Public: robotKey, issuerDid: robotDid))
        XCTAssertTrue(
            try VouchRobotics.verifyRobotCredential(
                credential, ed25519Public: robotKey, issuerDid: robotDid, requirePostQuantum: false),
            "the identity credential proof must verify under the robot key"
        )
    }

    func testReportsConformanceAndGapsAcrossAllFiveProfiles() throws {
        let v = try vector()
        let credentials = try jsonString(v["conformance_credentials"]!)

        for pid in allProfileIds {
            let report = try VouchRobotics.checkConformance(
                credentialsJson: credentials,
                profileId: pid
            )
            XCTAssertTrue(report.contains("\"profileId\":\"\(pid)\""))
            if pid != "eu-ai-act-high-risk" && pid != "eu-machinery-2023-1230" {
                // The vector's five-credential set carries no heartbeat motion
                // digest and no perception provenance, so exactly these two
                // profiles must report the open clause.
                XCTAssertTrue(report.contains("\"conforms\":false"), "\(pid): \(report)")
            } else {
                XCTAssertTrue(report.contains("\"conforms\":true"), "\(pid): \(report)")
            }

            // CONFORMS says the evidence covers the clauses this profile maps,
            // which is weaker than compliance with the regulation. Every report
            // states how well-sourced its clause references are.
            XCTAssertTrue(report.contains("\"citations\":"), "\(pid): \(report)")
        }
    }

    func testUl3300ClausesAreDescriptiveNotCitable() throws {
        // UL 3300 is paywalled and no clause numbering was available, so the
        // profile must never present its topic names as clauses an assessor
        // can look up.
        let v = try vector()
        let credentials = try jsonString(v["conformance_credentials"]!)
        let report = try VouchRobotics.checkConformance(
            credentialsJson: credentials,
            profileId: "ul-3300"
        )
        XCTAssertTrue(report.contains("\"descriptive\":4"), report)
        XCTAssertTrue(report.contains("\"verified-primary\":0"), report)
    }

    func testSignsAndVerifiesOneAttestationPerProfile() throws {
        let v = try vector()
        let credentials = try jsonString(v["conformance_credentials"]!)
        let assessorKey = base64urlDecode(assessorPub)
        let robotKey = try jwkPublicKey(v["robot_public_key_jwk"]!)

        for pid in allProfileIds {
            let report = try VouchRobotics.checkConformance(
                credentialsJson: credentials,
                profileId: pid
            )
            let params = """
                {"issuerDid":"did:web:assessor.example.com",\
                "robotDid":"did:web:robot.example.com",\
                "report":\(report),\
                "validFrom":"2026-01-01T00:00:00Z"}
                """
            let attestation = try VouchRobotics.buildConformanceAttestation(
                signerSeed: assessorSeed,
                paramsJson: Classical.params(params)
            )

            let subject = try VouchRobotics.verifyConformanceAttestation(
                attestation,
                publicKey: assessorKey,
                issuerDid: assessorDid,
                postQuantumJson: Classical.rule
            )
            XCTAssertNotEqual(subject, "null", "\(pid) attestation must verify")
            XCTAssertTrue(subject.contains("\"profileId\":\"\(pid)\""))

            // A wrong key must not verify the attestation.
            XCTAssertEqual(
                try VouchRobotics.verifyConformanceAttestation(
                    attestation, publicKey: robotKey, issuerDid: assessorDid, postQuantumJson: Classical.rule),
                "null"
            )
        }
    }

    func testVlaGateAllowsSafeAndDeniesUnsafeActions() throws {
        let scope = try signedScope()
        let assessorKey = base64urlDecode(assessorPub)
        let pick = try VouchRobotics.checkSignedPhysicalAction(
            scopeCredentialJson: scope,
            actionJson: "{\"forceN\":20.0,\"speedMps\":0.3,\"nearHumans\":true,\"zone\":\"cell-3\"}",
            publicKey: assessorKey,
            issuerDid: assessorDid,
            robotDid: robotDid,
            postQuantumJson: Classical.rule
        )
        XCTAssertTrue(pick.contains("\"ok\":true"), "safe pick should pass: \(pick)")

        let hand = try VouchRobotics.checkSignedPhysicalAction(
            scopeCredentialJson: scope,
            actionJson: "{\"forceN\":10.0,\"speedMps\":0.2,\"nearHumans\":true,\"zone\":\"cell-3\"}",
            publicKey: assessorKey,
            issuerDid: assessorDid,
            robotDid: robotDid,
            postQuantumJson: Classical.rule
        )
        XCTAssertTrue(hand.contains("\"ok\":true"), "safe handover should pass: \(hand)")

        let sprint = try VouchRobotics.checkSignedPhysicalAction(
            scopeCredentialJson: scope,
            actionJson: "{\"speedMps\":2.5,\"nearHumans\":true,\"zone\":\"cell-3\"}",
            publicKey: assessorKey,
            issuerDid: assessorDid,
            robotDid: robotDid,
            postQuantumJson: Classical.rule
        )
        XCTAssertTrue(sprint.contains("\"ok\":false"), "over-speed sprint should fail: \(sprint)")
        XCTAssertTrue(sprint.contains("speed_exceeded"))

        let fetch = try VouchRobotics.checkSignedPhysicalAction(
            scopeCredentialJson: scope,
            actionJson: "{\"forceN\":15.0,\"speedMps\":0.5,\"zone\":\"loading-bay\"}",
            publicKey: assessorKey,
            issuerDid: assessorDid,
            robotDid: robotDid,
            postQuantumJson: Classical.rule
        )
        XCTAssertTrue(fetch.contains("\"ok\":false"), "out-of-zone fetch should fail: \(fetch)")
        XCTAssertTrue(fetch.contains("zone_not_allowed"))
    }

    // MARK: Fixture + JSON + key helpers

    private func vector() throws -> [String: Any] {
        let url = Bundle.module.url(forResource: "vector", withExtension: "json")!
        return try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as! [String: Any]
    }

    /// Decode a JWK OKP Ed25519 public key (its base64url-no-pad `x` member)
    /// into the raw 32-byte key `Data` the curated wrapper expects.
    private func jwkPublicKey(_ jwk: Any) throws -> Data {
        let x = (jwk as! [String: Any])["x"] as! String
        return base64urlDecode(x)
    }

    /// Standard base64 decoding of a base64url-no-pad string.
    private func base64urlDecode(_ s: String) -> Data {
        var b64 = s.replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        while b64.count % 4 != 0 { b64.append("=") }
        return Data(base64Encoded: b64)!
    }

    private func jsonString(_ value: Any) throws -> String {
        String(data: try JSONSerialization.data(withJSONObject: value), encoding: .utf8)!
    }
}
