import XCTest

@testable import VouchCore

final class VouchRoboticsTests: XCTestCase {
    // A signed scope from a fixed issuer seed (0x03 x 32): the gate only ever
    // uses a signed, issuer-bound scope credential.
    private let issuerSeed = Data(repeating: 3, count: 32)
    private let issuerDid = "did:web:assessor.example.com"
    private func signedScope() throws -> String {
        try VouchRobotics.buildPhysicalScopeCredential(
            signerSeed: issuerSeed,
            paramsJson: Classical.params("""
                {"issuerDid":"did:web:assessor.example.com","subjectDid":"did:web:r",\
                "maxForceN":80.0,"maxSpeedMps":1.5,"maxSpeedNearHumansMps":0.25,\
                "allowedZones":["cell-3"],"validFrom":"2026-01-01T00:00:00Z"}
                """)
        )
    }
    private func issuerKey() -> Data {
        Data(base64Encoded: "7UkoxijRwsbq6QM4kFmVYSlZJzpcY/k2NsFGFKyHN9E=")!
    }

    private let conformanceCredentials = """
        [{"type":["VerifiableCredential","RobotIdentityCredential"],\
        "credentialSubject":{"id":"did:web:r","make":"Acme","model":"AR-7","serial":"SN-1",\
        "hardwareRoot":{"kind":"TPM"}}},\
        {"type":["VerifiableCredential","ModelProvenanceAttestation"],\
        "credentialSubject":{"id":"did:web:r","vla":{"modelName":"M","weightsHash":"uW",\
        "safetyPolicy":"uP","configHash":"uC"}}},\
        {"type":["VerifiableCredential","PhysicalCapabilityScope"],\
        "credentialSubject":{"id":"did:web:r","physicalScope":{"maxForceN":80.0,"maxSpeedMps":1.5,\
        "maxSpeedNearHumansMps":0.25,"allowedZones":["cell-3"]}}},\
        {"type":["VerifiableCredential","RobotSafetyRecordCredential"],\
        "credentialSubject":{"id":"did:web:r","totalEvents":2,"logHead":"uHEAD"}},\
        {"type":["VerifiableCredential","KillSwitchCredential"],\
        "credentialSubject":{"id":"did:web:r","command":"emergency_stop"}}]
        """

    func testCheckActionAllowsWithinScope() throws {
        let report = try VouchRobotics.checkSignedPhysicalAction(
            scopeCredentialJson: try signedScope(),
            actionJson: "{\"forceN\":10.0,\"speedMps\":0.2,\"nearHumans\":true,\"zone\":\"cell-3\"}",
            publicKey: issuerKey(),
            issuerDid: issuerDid,
            postQuantumJson: Classical.rule
        )
        XCTAssertTrue(report.contains("\"ok\":true"))
    }

    func testCheckActionRejectsOverSpeedNearHumans() throws {
        let report = try VouchRobotics.checkSignedPhysicalAction(
            scopeCredentialJson: try signedScope(),
            actionJson: "{\"speedMps\":1.2,\"nearHumans\":true,\"zone\":\"cell-3\"}",
            publicKey: issuerKey(),
            issuerDid: issuerDid,
            postQuantumJson: Classical.rule
        )
        XCTAssertTrue(report.contains("\"ok\":false"))
    }

    func testCheckConformanceReportsFullCoverage() throws {
        let report = try VouchRobotics.checkConformance(
            credentialsJson: conformanceCredentials,
            profileId: "eu-ai-act-high-risk"
        )
        XCTAssertTrue(report.contains("\"conforms\":true"))
        XCTAssertTrue(report.contains("\"totalCount\":5"))
    }

    // MARK: Curated robotics interop vector (Phases 5.16-5.20)
    //
    // Load the shared cross-language fixture and drive the seven curated
    // access/perception/wear/consent/continuity/handoff methods against the
    // exact Python-minted inputs every other SDK verifies.

    private let interopNow = "2026-01-01T00:05:00Z"

    func testAuthorizeAccessAllowsVectorRequest() throws {
        let v = try vector()
        let params = try jsonString([
            "grant": v["access_grant_credential"]!,
            "request": v["access_request_credential"]!,
            // The request is checked against its 60 s age limit.
            "now": "2026-01-01T00:00:30Z",
            "operatorDid": (v["access_grant_credential"] as! [String: Any])["issuer"]!,
            "robotDid": (v["access_request_credential"] as! [String: Any])["issuer"]!,
        ])
        let result = try VouchRobotics.authorizeAccess(
            paramsJson: params,
            operatorPublicKey: try jwkPublicKey(v["access_operator_key"]!),
            robotPublicKey: try jwkPublicKey(v["access_robot_key"]!),
            postQuantumJson: Classical.rule
        )
        XCTAssertTrue(result.contains("\"ok\":true"))
    }

    func testVerifyFusedAttestationReturnsSubject() throws {
        let v = try vector()
        let subject = try VouchRobotics.verifyFusedAttestation(
            try jsonString(v["fused_perception_attestation"]!),
            publicKey: try jwkPublicKey(v["robot_public_key_jwk"]!),
            issuerDid: "did:web:robot.example.com",
            postQuantumJson: Classical.rule
        )
        XCTAssertNotEqual(subject, "null")
        XCTAssertTrue(subject.contains("occupancy-grid-v1"))
    }

    func testVerifyWearAttestationReturnsSubject() throws {
        let v = try vector()
        let chain = v["wear_chain"] as! [Any]
        let latest = try jsonString(chain.last!)
        let subject = try VouchRobotics.verifyWearAttestation(
            latest,
            publicKey: try jwkPublicKey(v["robot_public_key_jwk"]!),
            issuerDid: "did:web:robot.example.com",
            postQuantumJson: Classical.rule
        )
        XCTAssertNotEqual(subject, "null")
    }

    func testWearChainNeedsAFreshWholeHistory() throws {
        // The vector's chain starts the history and is fresh at wear_now. The core
        // refuses it once the newest reading is over a day old, and refuses a
        // history cut at the start.
        let v = try vector()
        let chain = v["wear_chain"] as! [Any]
        let key = try jwkPublicKey(v["robot_public_key_jwk"]!).base64EncodedString()
        func request(_ links: [Any], _ now: Any) throws -> String {
            try jsonString([
                "params": ["attestations": links, "robotDid": "did:web:robot.example.com"],
                "publicKey": key,
                "now": now,
                "requirePostQuantum": false,
            ])
        }
        let whole = try VouchRobotics.call(name: "verify_wear_chain", requestJson: request(chain, v["wear_now"]!))
        XCTAssertTrue(whole.contains("\"ok\":true"), whole)
        let stale = try VouchRobotics.call(name: "verify_wear_chain", requestJson: request(chain, "2026-03-01T00:00:00Z"))
        XCTAssertTrue(stale.contains("\"ok\":false"), stale)
        let cut = try VouchRobotics.call(name: "verify_wear_chain", requestJson: request(Array(chain.dropFirst()), v["wear_now"]!))
        XCTAssertTrue(cut.contains("\"ok\":false"), cut)
    }

    func testAttenuateForWearReproducesExpectedScope() throws {
        let v = try vector()
        let params = try jsonString([
            "scope": v["wear_input_scope"]!,
            "wearLevel": v["wear_attenuation_level"]!,
        ])
        let narrowed = try VouchRobotics.attenuateForWear(paramsJson: params)
        // Byte-identical to the fixture's expected scope after canonicalization.
        XCTAssertEqual(
            try Vouch.canonicalize(narrowed),
            try Vouch.canonicalize(try jsonString(v["expected_attenuated_scope"]!))
        )
    }

    func testVerifyConsentEvidenceReturnsSubject() throws {
        let v = try vector()
        let token = v["consent_token_credential"] as! [String: Any]
        let bystanderX = (v["consent_bystander_key"] as! [String: Any])["x"] as! String
        let params = try jsonString([
            "evidence": v["consent_evidence_credential"]!,
            "consentTokens": [token],
            "bystanderKeys": [token["issuer"] as! String: "u" + bystanderX],
            "robotDid": "did:web:robot.example.com",
            "now": interopNow,
        ])
        let subject = try VouchRobotics.verifyConsentEvidence(
            paramsJson: params,
            robotPublicKey: try jwkPublicKey(v["robot_public_key_jwk"]!),
            postQuantumJson: Classical.rule
        )
        XCTAssertNotEqual(subject, "null")
        XCTAssertTrue(subject.contains("explicit-consent"))
    }

    func testVerifyContinuityChainVerifies() throws {
        let v = try vector()
        let params = try jsonString([
            "embodiments": v["embodiment_chain"]!,
            "agentDid": "did:web:agent.example.com",
        ])
        let result = try VouchRobotics.verifyContinuityChain(
            paramsJson: params,
            agentPublicKey: try jwkPublicKey(v["embodiment_agent_key"]!),
            postQuantumJson: Classical.rule
        )
        XCTAssertTrue(result.contains("\"ok\":true"))
    }

    func testVerifyHandoffChainVerifies() throws {
        let v = try vector()
        // publicKeys maps each actor DID to its base64url-no-pad Ed25519 key: the
        // JWK `x` value carried straight through.
        let actorKeys = v["custody_actor_keys"] as! [String: [String: Any]]
        var publicKeys: [String: String] = [:]
        for (did, jwk) in actorKeys {
            publicKeys[did] = jwk["x"] as? String
        }
        let params = try jsonString([
            "handoffs": v["custody_chain"]!,
            "publicKeys": publicKeys,
            "originActor": v["custody_origin_actor"]!,
            "taskId": v["custody_task_id"]!,
        ])
        let result = try VouchRobotics.verifyHandoffChain(paramsJson: params, postQuantumJson: Classical.rule)
        XCTAssertTrue(result.contains("\"ok\":true"))
    }

    // MARK: Fixture + JSON + key helpers

    private func vector() throws -> [String: Any] {
        let url = Bundle.module.url(forResource: "vector", withExtension: "json")!
        return try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as! [String: Any]
    }

    /// Decode a JWK OKP Ed25519 public key (its base64url-no-pad `x` member) into
    /// the raw 32-byte key `Data` the curated wrapper expects.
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
