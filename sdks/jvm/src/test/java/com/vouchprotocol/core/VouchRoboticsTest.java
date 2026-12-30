package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/** JUnit suite for the robotics helpers (run via `gradle test`). Keyless and deterministic. */
class VouchRoboticsTest {

    // A signed scope from a fixed issuer seed (0x03 x 32): the gate only ever
    // uses a signed, issuer-bound scope credential.
    private static final String ISSUER_PUB_B64 = "7UkoxijRwsbq6QM4kFmVYSlZJzpcY/k2NsFGFKyHN9E=";
    private static final String ISSUER_DID = "did:web:assessor.example.com";
    private static final String SCOPE = VouchRobotics.buildPhysicalScopeCredential(
            "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=",
            Classical.params("{\"issuerDid\":\"did:web:assessor.example.com\",\"subjectDid\":\"did:web:r\","
            + "\"maxForceN\":80.0,\"maxSpeedMps\":1.5,"
            + "\"maxSpeedNearHumansMps\":0.25,\"allowedZones\":[\"cell-3\"],"
            + "\"validFrom\":\"2026-01-01T00:00:00Z\"}"));

    @Test
    void checkActionAllowsAndDenies() {
        String ok = VouchRobotics.checkSignedPhysicalAction(SCOPE,
                "{\"forceN\":10.0,\"speedMps\":0.2,\"nearHumans\":true,\"zone\":\"cell-3\"}",
                ISSUER_PUB_B64, ISSUER_DID, null, Classical.RULE);
        assertTrue(ok.contains("\"ok\":true"), "compliant action should pass: " + ok);

        String bad = VouchRobotics.checkSignedPhysicalAction(SCOPE,
                "{\"speedMps\":1.2,\"nearHumans\":true,\"zone\":\"cell-3\"}",
                ISSUER_PUB_B64, ISSUER_DID, null, Classical.RULE);
        assertTrue(bad.contains("\"ok\":false"), "over-speed near humans should fail: " + bad);
    }

    @Test
    void checkConformanceHighRisk() {
        String credentials = "["
                + "{\"type\":[\"VerifiableCredential\",\"RobotIdentityCredential\"],"
                + "\"credentialSubject\":{\"id\":\"did:web:r\",\"make\":\"Acme\",\"model\":\"AR-7\","
                + "\"serial\":\"SN-1\",\"hardwareRoot\":{\"kind\":\"TPM\"}}},"
                + "{\"type\":[\"VerifiableCredential\",\"ModelProvenanceAttestation\"],"
                + "\"credentialSubject\":{\"id\":\"did:web:r\",\"vla\":{\"modelName\":\"M\","
                + "\"weightsHash\":\"uW\",\"safetyPolicy\":\"uP\",\"configHash\":\"uC\"}}},"
                + "{\"type\":[\"VerifiableCredential\",\"PhysicalCapabilityScope\"],"
                + "\"credentialSubject\":{\"id\":\"did:web:r\",\"physicalScope\":{\"maxForceN\":80.0,"
                + "\"maxSpeedMps\":1.5,\"maxSpeedNearHumansMps\":0.25,\"allowedZones\":[\"cell-3\"]}}},"
                + "{\"type\":[\"VerifiableCredential\",\"RobotSafetyRecordCredential\"],"
                + "\"credentialSubject\":{\"id\":\"did:web:r\",\"totalEvents\":2,\"logHead\":\"uHEAD\"}},"
                + "{\"type\":[\"VerifiableCredential\",\"KillSwitchCredential\"],"
                + "\"credentialSubject\":{\"id\":\"did:web:r\",\"command\":\"emergency_stop\"}}"
                + "]";

        String report = VouchRobotics.checkConformance(credentials, "eu-ai-act-high-risk");
        assertTrue(report.contains("\"conforms\":true"), "all five requirements should be satisfied: " + report);
        assertTrue(report.contains("\"totalCount\":5"), "profile should have five requirements: " + report);
    }
}
