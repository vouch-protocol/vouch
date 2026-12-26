package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;
import org.junit.jupiter.api.Test;

/**
 * The shared robotics names. Each one must give the same answer as the short name it
 * stands beside, on a good input and on a bad one. The new calls (checkPhysicalAction,
 * checkRobotCredentialStatus, buildCustodyHead) are attacked too.
 */
class VouchRoboticsNamesTest {

    // Seed 0x03 repeated and its public key; seed 0x04 repeated and its key.
    private static final String SEED = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=";
    private static final String PUB = "7UkoxijRwsbq6QM4kFmVYSlZJzpcY/k2NsFGFKyHN9E=";
    private static final String PUB_URL = "7UkoxijRwsbq6QM4kFmVYSlZJzpcY_k2NsFGFKyHN9E";
    private static final String SEED2 = "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=";
    private static final String PUB2_URL = "ypOsFwUYcHHWe4PH_w7-gQjo7EUwV113JoeTM9vavnw";
    // A key that signed none of the credentials below.
    private static final String OTHER_PUB = "A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=";
    private static final String OTHER_PUB_URL = "A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg";
    private static final String DID = "did:web:robot.example.com";
    private static final String OTHER = "did:web:other.example.com";
    private static final String T0 = "2026-01-01T00:00:00Z";
    private static final String T1 = "2026-01-01T00:00:30Z";

    private static final String SCOPE_PARAMS =
        "{\"issuerDid\":\"did:web:robot.example.com\",\"subjectDid\":\"did:web:r\",\"maxForceN\":80.0,"
        + "\"maxSpeedMps\":1.5,\"maxSpeedNearHumansMps\":0.25,\"allowedZones\":[\"cell-3\"],"
        + "\"validFrom\":\"2026-01-01T00:00:00Z\"}";
    private static final String SCOPE_OBJECT =
        "{\"maxForceN\":80.0,\"maxSpeedMps\":1.5,\"maxSpeedNearHumansMps\":0.25,\"allowedZones\":[\"cell-3\"]}";
    private static final String GOOD_ACTION = "{\"forceN\":10.0,\"speedMps\":0.2,\"nearHumans\":true,\"zone\":\"cell-3\"}";
    private static final String FAST_ACTION = "{\"speedMps\":1.2,\"nearHumans\":true,\"zone\":\"cell-3\"}";

    /** "ok:" and the answer, or "error:" and the message. */
    private static String outcome(Supplier<Object> f) {
        try {
            return "ok:" + f.get();
        } catch (Vouch.VouchException e) {
            return "error:" + e.getMessage();
        }
    }

    private static boolean isOk(String o) { return o.startsWith("ok:"); }

    private static String body(String o) { return o.substring(o.indexOf(':') + 1); }

    private static boolean refused(String o) { return !isOk(o) || body(o).equals("null"); }

    /** Old name and new name on the same input: the same answer, word for word. */
    private static String same(Supplier<Object> oldName, Supplier<Object> newName) {
        String a = outcome(oldName);
        String b = outcome(newName);
        assertEquals(a, b);
        return a;
    }

    private static String read(String... parts) throws Exception {
        Path p = Paths.get("").toAbsolutePath().resolve(Paths.get("..", "..", "test-vectors", "robotics")).resolve(Paths.get("", parts)).normalize();
        return new String(Files.readAllBytes(p), StandardCharsets.UTF_8);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> vectorCase(Map<String, Object> doc, String name) {
        for (Object c : (List<Object>) doc.get("cases")) {
            Map<String, Object> m = (Map<String, Object>) c;
            if (name.equals(m.get("name"))) return m;
        }
        throw new IllegalStateException("vector case missing: " + name);
    }

    private static String stdB64(String url) {
        StringBuilder s = new StringBuilder(url.replace('-', '+').replace('_', '/'));
        while (s.length() % 4 != 0) s.append('=');
        return s.toString();
    }

    @Test
    @SuppressWarnings("unchecked")
    void identityNamesAgree() throws Exception {
        String mint = "{\"robotDid\":\"" + DID + "\",\"make\":\"Acme\",\"model\":\"AR-7\",\"serial\":\"SN-1\","
            + "\"rootKind\":\"TPM\",\"rootPublicMultibase\":\"z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK\","
            + "\"attestation\":\"uAAAA\",\"validFrom\":\"" + T0 + "\"}";
        assertTrue(isOk(same(() -> VouchRobotics.mintIdentity(SEED, mint), () -> VouchRobotics.mintRobotIdentity(SEED, mint))));
        assertFalse(isOk(same(() -> VouchRobotics.mintIdentity(SEED, "{}"), () -> VouchRobotics.mintRobotIdentity(SEED, "{}"))));

        Map<String, Object> vector = Json.parseObject(read("vector.json"));
        String cred = Json.write(vector.get("robot_identity_credential"));
        String pub = stdB64((String) ((Map<String, Object>) vector.get("robot_public_key_jwk")).get("x"));
        assertFalse(refused(same(() -> VouchRobotics.verifyIdentity(cred, pub, DID), () -> VouchRobotics.verifyRobotIdentity(cred, pub, DID))));
        assertTrue(refused(same(() -> VouchRobotics.verifyIdentity(cred, PUB, DID), () -> VouchRobotics.verifyRobotIdentity(cred, PUB, DID))));
        String edited = cred.replace("\"SN-000123\"", "\"SN-000124\"");
        assertNotEquals(cred, edited);
        assertTrue(refused(same(() -> VouchRobotics.verifyIdentity(edited, pub, DID), () -> VouchRobotics.verifyRobotIdentity(edited, pub, DID))));

        String maker = "{\"robotDid\":\"" + DID + "\",\"hardwareKeyMultibase\":\"z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK\","
            + "\"attributes\":{\"make\":\"Acme\"},\"validSeconds\":3600,\"credentialId\":\"urn:uuid:1\",\"created\":\"" + T0 + "\"}";
        assertTrue(isOk(same(() -> VouchRobotics.buildRobotIdentity(SEED2, maker), () -> VouchRobotics.buildRobotIdentityCredential(SEED2, maker))));
        assertFalse(isOk(same(() -> VouchRobotics.buildRobotIdentity(SEED2, "[]"), () -> VouchRobotics.buildRobotIdentityCredential(SEED2, "[]"))));
    }

    @Test
    void heartbeatKillswitchAndLeaseNamesAgree() {
        String hbParams = "{\"robotDid\":\"" + DID + "\",\"sessionId\":\"s1\",\"intervalIndex\":0,\"intervalSeconds\":60,"
            + "\"motionDigest\":{\"samples\":2,\"maxForceN\":20.0,\"maxSpeedMps\":0.4,\"maxSpeedNearHumansMps\":0.2,"
            + "\"zoneBreaches\":0,\"breachCount\":0,\"withinEnvelope\":true},\"validFrom\":\"" + T0 + "\"}";
        String hb = same(() -> VouchRobotics.buildHeartbeat(SEED, hbParams), () -> VouchRobotics.buildRobotHeartbeat(SEED, hbParams));
        assertTrue(isOk(hb));
        assertFalse(isOk(same(() -> VouchRobotics.buildHeartbeat(SEED, "{\"robotDid\":1}"), () -> VouchRobotics.buildRobotHeartbeat(SEED, "{\"robotDid\":1}"))));
        assertFalse(refused(same(() -> VouchRobotics.verifyHeartbeat(body(hb), PUB, DID, T1), () -> VouchRobotics.verifyRobotHeartbeat(body(hb), PUB, DID, T1))));
        assertTrue(refused(same(() -> VouchRobotics.verifyHeartbeat(body(hb), OTHER_PUB, DID, T1), () -> VouchRobotics.verifyRobotHeartbeat(body(hb), OTHER_PUB, DID, T1))));

        String ksParams = "{\"issuerDid\":\"" + DID + "\",\"target\":\"did:web:r2.example.com\",\"reason\":\"test\",\"validFrom\":\"" + T0 + "\"}";
        String ks = same(() -> VouchRobotics.buildKillswitch(SEED, ksParams), () -> VouchRobotics.buildKillswitchCredential(SEED, ksParams));
        assertTrue(isOk(ks));
        assertFalse(isOk(same(() -> VouchRobotics.buildKillswitch(SEED, "not json"), () -> VouchRobotics.buildKillswitchCredential(SEED, "not json"))));
        String trusted = "[\"" + DID + "\"]";
        String others = "[\"" + OTHER + "\"]";
        assertFalse(refused(same(() -> VouchRobotics.verifyKillswitch(body(ks), PUB, trusted, DID, T1), () -> VouchRobotics.verifyKillswitchCredential(body(ks), PUB, trusted, DID, T1))));
        assertTrue(refused(same(() -> VouchRobotics.verifyKillswitch(body(ks), PUB, others, DID, T1), () -> VouchRobotics.verifyKillswitchCredential(body(ks), PUB, others, DID, T1))));

        String leaseParams = "{\"issuerDid\":\"" + DID + "\",\"robotDid\":\"did:web:r2.example.com\",\"leaseId\":\"l1\","
            + "\"scope\":{\"maxForceN\":10.0},\"validFrom\":\"" + T0 + "\",\"validUntil\":\"2026-01-01T01:00:00Z\"}";
        String lease = same(() -> VouchRobotics.buildLease(SEED, leaseParams), () -> VouchRobotics.buildDelegationLease(SEED, leaseParams));
        assertTrue(isOk(lease));
        assertFalse(isOk(same(() -> VouchRobotics.buildLease("not base64!", leaseParams), () -> VouchRobotics.buildDelegationLease("not base64!", leaseParams))));
        assertFalse(refused(same(() -> VouchRobotics.verifyLease(body(lease), PUB, T1, null, DID, "did:web:r2.example.com"),
            () -> VouchRobotics.verifyDelegationLease(body(lease), PUB, T1, null, DID, "did:web:r2.example.com"))));
        assertTrue(refused(same(() -> VouchRobotics.verifyLease(body(lease), PUB, T1, null, DID, "did:web:r3.example.com"),
            () -> VouchRobotics.verifyDelegationLease(body(lease), PUB, T1, null, DID, "did:web:r3.example.com"))));
    }

    @Test
    void perceptionAndProvenanceNamesAgree() {
        String frame = "u_eq5rPNxA2K9JljNyaKej5x1f8-YEWA6jER80dkVEQg";
        String pcParams = "{\"robotDid\":\"" + DID + "\",\"sensorId\":\"cam\",\"modality\":\"camera\",\"frameHash\":\"" + frame + "\",\"validFrom\":\"" + T0 + "\"}";
        String pc = same(() -> VouchRobotics.buildPerception(SEED, pcParams), () -> VouchRobotics.buildPerceptionAttestation(SEED, pcParams));
        assertTrue(isOk(pc));
        assertFalse(isOk(same(() -> VouchRobotics.buildPerception(SEED, "{\"robotDid\":[]}"), () -> VouchRobotics.buildPerceptionAttestation(SEED, "{\"robotDid\":[]}"))));
        assertFalse(refused(same(() -> VouchRobotics.verifyPerception(body(pc), PUB, null, DID, T1), () -> VouchRobotics.verifyPerceptionAttestation(body(pc), PUB, null, DID, T1))));
        assertTrue(refused(same(() -> VouchRobotics.verifyPerception(body(pc), OTHER_PUB, null, DID, T1), () -> VouchRobotics.verifyPerceptionAttestation(body(pc), OTHER_PUB, null, DID, T1))));

        String pvParams = "{\"issuerDid\":\"" + DID + "\",\"robotDid\":\"did:web:r2.example.com\",\"modelName\":\"m\","
            + "\"weightsHash\":\"uW\",\"safetyPolicy\":\"uP\",\"validFrom\":\"" + T0 + "\",\"config\":{\"a\":1}}";
        String pv = same(() -> VouchRobotics.buildProvenance(SEED, pvParams), () -> VouchRobotics.buildProvenanceAttestation(SEED, pvParams));
        assertTrue(isOk(pv));
        assertFalse(isOk(same(() -> VouchRobotics.buildProvenance(SEED, "{\"modelName\":1}"), () -> VouchRobotics.buildProvenanceAttestation(SEED, "{\"modelName\":1}"))));
        assertFalse(refused(same(() -> VouchRobotics.verifyProvenance(body(pv), PUB, "{\"a\":1}", DID, T1), () -> VouchRobotics.verifyProvenanceAttestation(body(pv), PUB, "{\"a\":1}", DID, T1))));
        assertTrue(refused(same(() -> VouchRobotics.verifyProvenance(body(pv), PUB, "{\"a\":2}", DID, T1), () -> VouchRobotics.verifyProvenanceAttestation(body(pv), PUB, "{\"a\":2}", DID, T1))));
    }

    @Test
    void scopeNamesAgreeAndTheUnsignedCheckIsStrict() {
        String sc = same(() -> VouchRobotics.buildScope(SEED, SCOPE_PARAMS), () -> VouchRobotics.buildPhysicalScopeCredential(SEED, SCOPE_PARAMS));
        assertTrue(isOk(sc));
        assertFalse(isOk(same(() -> VouchRobotics.buildScope(SEED, "{\"maxForceN\":\"80\"}"), () -> VouchRobotics.buildPhysicalScopeCredential(SEED, "{\"maxForceN\":\"80\"}"))));
        String cred = body(sc);
        assertTrue(same(() -> VouchRobotics.checkAction(cred, GOOD_ACTION, PUB, DID, null), () -> VouchRobotics.checkSignedPhysicalAction(cred, GOOD_ACTION, PUB, DID, null)).contains("\"ok\":true"));
        String fast = same(() -> VouchRobotics.checkAction(cred, FAST_ACTION, PUB, DID, null), () -> VouchRobotics.checkSignedPhysicalAction(cred, FAST_ACTION, PUB, DID, null));
        assertTrue(fast.contains("\"ok\":false"));
        assertTrue(same(() -> VouchRobotics.checkAction(cred, GOOD_ACTION, OTHER_PUB, DID, null), () -> VouchRobotics.checkSignedPhysicalAction(cred, GOOD_ACTION, OTHER_PUB, DID, null)).contains("\"ok\":false"));

        assertTrue(VouchRobotics.checkPhysicalAction(SCOPE_OBJECT, GOOD_ACTION).contains("\"ok\":true"));
        assertEquals(body(fast), VouchRobotics.checkPhysicalAction(SCOPE_OBJECT, FAST_ACTION));
        assertTrue(VouchRobotics.checkPhysicalAction("{\"allowedZones\":[]}", GOOD_ACTION).contains("\"ok\":false"));
        assertTrue(VouchRobotics.checkPhysicalAction("{\"maxForceN\":\"80\"}", GOOD_ACTION).contains("\"ok\":false"));

        String[] notObjects = { "", "   ", "[]", "1", "\"x\"", "null", "true", "{", "{}}", "{\"a\":1}{\"b\":2}",
            "{\"maxForceN\":80,\"maxForceN\":800}", "{\"a\":1} // note", "{\"maxForceN\":1}\0\"x\"" };
        for (String s : notObjects) {
            assertFalse(isOk(outcome(() -> VouchRobotics.checkPhysicalAction(s, GOOD_ACTION))), "scope " + s);
            assertFalse(isOk(outcome(() -> VouchRobotics.checkPhysicalAction(SCOPE_OBJECT, s))), "action " + s);
        }
        assertThrows(Vouch.VouchException.class, () -> VouchRobotics.checkPhysicalAction(null, GOOD_ACTION));
        assertFalse(isOk(outcome(() -> VouchRobotics.checkPhysicalAction("{\"maxForceN\":1},\"action\":{\"forceN\":0.5}", GOOD_ACTION))));
        assertFalse(isOk(outcome(() -> VouchRobotics.checkPhysicalAction(SCOPE_OBJECT, "{\"forceN\":0.5},\"scope\":{}"))));
        assertFalse(isOk(outcome(() -> VouchRobotics.checkPhysicalAction(SCOPE_OBJECT, "{\"forceN\":1,\"extra\":true}"))));
        String deep = "{\"a\":" + "[".repeat(200) + "]".repeat(200) + "}";
        assertFalse(isOk(outcome(() -> VouchRobotics.checkPhysicalAction(deep, GOOD_ACTION))));
    }

    @Test
    @SuppressWarnings("unchecked")
    void statusNamesAgreeAndTheRobotCheckAlwaysChecksTheSignature() throws Exception {
        assertTrue(isOk(same(() -> VouchRobotics.buildStatusEntry("https://fleet.example.com/status/1", 42, "revocation", null),
            () -> VouchRobotics.buildStatusListEntry("https://fleet.example.com/status/1", 42, "revocation", null))));
        assertFalse(isOk(same(() -> VouchRobotics.buildStatusEntry("https://fleet.example.com/status/1", -1, "revocation", null),
            () -> VouchRobotics.buildStatusListEntry("https://fleet.example.com/status/1", -1, "revocation", null))));
        String scope = VouchRobotics.buildScope(SEED, SCOPE_PARAMS);
        String attach = "{\"statusListCredential\":\"https://fleet.example.com/status/1\",\"statusListIndex\":42,\"statusPurpose\":\"revocation\",\"created\":\"" + T0 + "\"}";
        assertTrue(isOk(same(() -> VouchRobotics.attachStatus(scope, SEED, attach), () -> VouchRobotics.attachCredentialStatus(scope, SEED, attach))));
        assertFalse(isOk(same(() -> VouchRobotics.attachStatus("[]", SEED, attach), () -> VouchRobotics.attachCredentialStatus("[]", SEED, attach))));

        Map<String, Object> parity = Json.parseObject(read("parity_vector.json"));
        Map<String, Object> set = vectorCase(parity, "a set bit in a signed list is revoked");
        Map<String, Object> clear = vectorCase(parity, "a clear bit in a signed list is not revoked");
        Map<String, Object> edited = vectorCase(parity, "an edited list fails its signature check");
        Map<String, Object> editedNoKeys = vectorCase(parity, "an edited list is read when no keys are given");
        Map<String, Object> foreign = vectorCase(parity, "a list from another issuer is an error");
        String keys = Json.write(set.get("keys"));
        String now = "2026-01-01T00:10:00Z";
        java.util.function.BiFunction<Map<String, Object>, String, String> check = (c, k) -> outcome(() ->
            VouchRobotics.checkRobotCredentialStatus(Json.write(c.get("credential")), Json.write(c.get("statusList")), k, "revocation", now));

        assertEquals("ok:true", check.apply(set, keys));
        assertEquals("ok:false", check.apply(clear, keys));
        assertEquals("ok:false", outcome(() -> VouchRobotics.checkRobotCredentialStatus(Json.write(set.get("credential")), Json.write(set.get("statusList")), keys, "suspension", now)));
        assertFalse(isOk(check.apply(edited, keys)));
        assertFalse(isOk(check.apply(editedNoKeys, keys)));
        assertFalse(isOk(check.apply(foreign, keys)));
        for (String k : new String[] { "{}", "null", "[]", "\"\"", "1", "" }) {
            assertFalse(isOk(check.apply(clear, k)), "keys " + k);
        }
        assertFalse(isOk(check.apply(clear, "{\"did:web:authority.example.com\":\"" + OTHER_PUB_URL + "\"}")));
        assertFalse(isOk(check.apply(clear, "{\"did:web:other.example.com\":\"" + PUB_URL + "\"}")));
        String clearCred = Json.write(clear.get("credential"));
        String clearList = Json.write(clear.get("statusList"));
        assertFalse(isOk(outcome(() -> VouchRobotics.checkRobotCredentialStatus(clearCred, clearList, keys, "", now))));
        assertFalse(isOk(outcome(() -> VouchRobotics.checkRobotCredentialStatus(clearCred, clearList, keys, null, now))));
        assertThrows(Vouch.VouchException.class, () -> VouchRobotics.checkRobotCredentialStatus(null, clearList, keys));
        assertFalse(isOk(outcome(() -> VouchRobotics.checkRobotCredentialStatus(clearCred + ",\"publicKeys\":{},\"statusPurpose\":\"suspension\"", clearList, keys, "revocation", now))));
        assertFalse(isOk(outcome(() -> VouchRobotics.checkRobotCredentialStatus(clearCred, clearList, keys + ",\"now\":\"2020-01-01T00:00:00Z\"", "revocation", now))));
        String quoted = outcome(() -> VouchRobotics.checkRobotCredentialStatus(clearCred, clearList, keys, "revocation\",\"publicKeys\":{}", now));
        assertTrue(quoted.equals("ok:false") || !isOk(quoted));

        // The bit-only call keeps its name and its answer.
        assertEquals("ok:true", outcome(() -> VouchRobotics.checkStatus(Json.write(editedNoKeys.get("credential")),
            Json.write(editedNoKeys.get("statusList")), "revocation")));
    }

    @Test
    void logNamesAgree() {
        String genesis = VouchRobotics.genesisPrevHash();
        String eOld = outcome(() -> VouchRobotics.blackboxAppend(SEED, 0, "start", "{\"a\":1}", T0, genesis));
        String eNew = outcome(() -> VouchRobotics.blackboxAppendEntry(SEED, 0, "start", "{\"a\":1}", T0, genesis));
        assertTrue(isOk(eOld) && isOk(eNew));
        // Each entry is sealed with a fresh nonce, so compare what they open to.
        String openedOld = same(() -> VouchRobotics.blackboxOpen(body(eOld), SEED), () -> VouchRobotics.blackboxOpenEntry(body(eOld), SEED));
        String openedNew = same(() -> VouchRobotics.blackboxOpen(body(eNew), SEED), () -> VouchRobotics.blackboxOpenEntry(body(eNew), SEED));
        assertTrue(isOk(openedOld));
        assertEquals(openedOld, openedNew);
        assertFalse(isOk(same(() -> VouchRobotics.blackboxAppend("short", 0, "start", "{}", T0, genesis), () -> VouchRobotics.blackboxAppendEntry("short", 0, "start", "{}", T0, genesis))));
        assertFalse(isOk(same(() -> VouchRobotics.blackboxOpen(body(eOld), SEED2), () -> VouchRobotics.blackboxOpenEntry(body(eOld), SEED2))));
        String one = "[" + body(eOld) + "]";
        String twice = "[" + body(eOld) + "," + body(eOld) + "]";
        String chain = same(() -> VouchRobotics.verifyChain(one, null), () -> VouchRobotics.verifyBlackboxChain(one, null));
        assertTrue(isOk(chain));
        assertNotEquals(chain, same(() -> VouchRobotics.verifyChain(twice, null), () -> VouchRobotics.verifyBlackboxChain(twice, null)));

        String safety = "{\"prevHash\":\"" + genesis + "\",\"seq\":0,\"eventType\":\"near_miss\",\"severity\":\"low\",\"timestamp\":\"" + T0 + "\"}";
        String s1 = same(() -> VouchRobotics.safetyAppend(safety), () -> VouchRobotics.safetyAppendEntry(safety));
        assertTrue(isOk(s1));
        assertFalse(isOk(same(() -> VouchRobotics.safetyAppend("{\"seq\":-1}"), () -> VouchRobotics.safetyAppendEntry("{\"seq\":-1}"))));
        String entries = "[" + body(s1) + "]";
        String sum = same(() -> VouchRobotics.summarizeSafety(entries, null), () -> VouchRobotics.summarizeEntries(entries, null));
        assertTrue(isOk(sum));
        assertNotEquals(sum, same(() -> VouchRobotics.summarizeSafety("{}", null), () -> VouchRobotics.summarizeEntries("{}", null)));

        String perception = "{\"prevHash\":\"" + genesis + "\",\"seq\":0,\"sensorId\":\"cam\",\"modality\":\"camera\","
            + "\"frameHash\":\"u_eq5rPNxA2K9JljNyaKej5x1f8-YEWA6jER80dkVEQg\",\"timestamp\":\"" + T0 + "\"}";
        assertTrue(isOk(same(() -> VouchRobotics.perceptionRecord(perception), () -> VouchRobotics.perceptionRecordEntry(perception))));
        assertFalse(isOk(same(() -> VouchRobotics.perceptionRecord("{\"sensorId\":7}"), () -> VouchRobotics.perceptionRecordEntry("{\"sensorId\":7}"))));
    }

    @Test
    void ownershipNamesAgreeAndTheHeadIsTheRobots() {
        String robot = DID;
        String seller = "did:web:owner-a.example.com";
        String buyer = "did:web:owner-b.example.com";
        String transfer = VouchRobotics.buildOwnershipTransfer(SEED2, "{\"issuerDid\":\"" + seller + "\",\"robotDid\":\"" + robot
            + "\",\"toOwner\":\"" + buyer + "\",\"fromOwner\":\"" + seller + "\",\"credentialId\":\"urn:uuid:t1\",\"validFrom\":\"" + T0 + "\"}");
        String headParams = "{\"robotDid\":\"" + robot + "\",\"owner\":\"" + buyer + "\",\"headTransferId\":\"urn:uuid:t1\",\"attestedAt\":\"" + T0 + "\",\"challenge\":\"c-1\"}";
        String head = same(() -> VouchRobotics.buildCustodyHead(SEED, headParams), () -> VouchRobotics.buildOwnershipHead(SEED, headParams));
        assertTrue(isOk(head));
        assertEquals(body(head), VouchRobotics.call("build_custody_head", "{\"robotSeed\":\"" + SEED + "\",\"params\":" + headParams + "}"));

        java.util.function.Function<String, String> chainParams = h -> "{\"transfers\":[" + transfer + "],\"publicKeys\":{\"" + seller + "\":\"" + PUB2_URL
            + "\",\"" + robot + "\":\"" + PUB_URL + "\"},\"robotDid\":\"" + robot + "\",\"originOwner\":\"" + seller
            + "\",\"custodyHead\":" + h + ",\"challenge\":\"c-1\",\"now\":\"" + T1 + "\"}";
        assertTrue(same(() -> VouchRobotics.verifyCustodyChain(chainParams.apply(body(head))), () -> VouchRobotics.verifyOwnershipChain(chainParams.apply(body(head)))).contains("\"ok\":true"));
        String stale = VouchRobotics.buildOwnershipHead(SEED, headParams.replace(buyer, seller));
        assertFalse(same(() -> VouchRobotics.verifyCustodyChain(chainParams.apply(stale)), () -> VouchRobotics.verifyOwnershipChain(chainParams.apply(stale))).contains("\"ok\":true"));
        String forged = VouchRobotics.buildOwnershipHead(SEED2, headParams);
        assertFalse(VouchRobotics.verifyOwnershipChain(chainParams.apply(forged)).contains("\"ok\":true"));

        assertFalse(isOk(outcome(() -> VouchRobotics.buildCustodyHead(SEED + "\",\"x\":\"", headParams))));
        assertFalse(isOk(outcome(() -> VouchRobotics.buildCustodyHead(SEED, "[]"))));
        assertFalse(isOk(outcome(() -> VouchRobotics.buildCustodyHead(SEED, headParams + ",\"robotSeed\":\"x\""))));
        assertFalse(isOk(outcome(() -> VouchRobotics.buildCustodyHead(SEED, "{\"robotDid\":\"" + robot + "\"}"))));
        assertFalse(isOk(outcome(() -> VouchRobotics.buildCustodyHead(SEED, headParams.replace(T0, "yesterday")))));
        assertFalse(isOk(outcome(() -> VouchRobotics.buildCustodyHead("", headParams))));
        assertThrows(Vouch.VouchException.class, () -> VouchRobotics.buildCustodyHead(null, headParams));
    }

    @Test
    void bundleCustodyNamesAgree() {
        String origin = "did:web:edge-origin.example.com";
        String p = "{\"relayDid\":\"" + DID + "\",\"bundleId\":\"bundle-1\",\"previousCustodian\":\"" + origin + "\",\"epoch\":1,\"created\":\"" + T0 + "\"}";
        String ct = same(() -> VouchRobotics.buildCustodyTransfer(SEED, p), () -> VouchRobotics.buildBundleCustodyTransfer(SEED, p));
        assertTrue(isOk(ct));
        assertFalse(isOk(same(() -> VouchRobotics.buildCustodyTransfer(SEED, "{\"relayDid\":\"x\"}"), () -> VouchRobotics.buildBundleCustodyTransfer(SEED, "{\"relayDid\":\"x\"}"))));
        java.util.function.Function<String, String> verify = key -> "{\"credential\":" + body(ct) + ",\"publicKeys\":{\"" + DID + "\":\"" + key + "\"},\"now\":\"" + T1 + "\"}";
        assertFalse(refused(same(() -> VouchRobotics.verifyCustodyTransfer(verify.apply(PUB_URL)), () -> VouchRobotics.verifyBundleCustodyTransfer(verify.apply(PUB_URL)))));
        assertTrue(refused(same(() -> VouchRobotics.verifyCustodyTransfer(verify.apply(OTHER_PUB_URL)), () -> VouchRobotics.verifyBundleCustodyTransfer(verify.apply(OTHER_PUB_URL)))));
        java.util.function.Function<String, String> chain = key -> "{\"transfers\":[" + body(ct) + "],\"publicKeys\":{\"" + DID + "\":\"" + key
            + "\"},\"bundleId\":\"bundle-1\",\"originator\":\"" + origin + "\",\"now\":\"" + T1 + "\"}";
        assertEquals("ok:true", same(() -> VouchRobotics.custodyChainOk(chain.apply(PUB_URL)), () -> VouchRobotics.bundleCustodyChainOk(chain.apply(PUB_URL))));
        assertNotEquals("ok:true", same(() -> VouchRobotics.custodyChainOk(chain.apply(OTHER_PUB_URL)), () -> VouchRobotics.bundleCustodyChainOk(chain.apply(OTHER_PUB_URL))));
    }

    @Test
    void postQuantumNamesAgree() {
        Map<String, Object> keys = Json.parseObject(Vouch.generateMldsa44());
        Map<String, Object> otherKeys = Json.parseObject(Vouch.generateMldsa44());
        String secret = (String) keys.get("secret_b64");
        String pub = (String) keys.get("public_b64");
        String otherPub = (String) otherKeys.get("public_b64");
        String cred = VouchRobotics.buildScope(SEED, SCOPE_PARAMS);

        String signedOld = outcome(() -> VouchRobotics.signPq(cred, SEED, secret, pub, T0));
        String signedNew = outcome(() -> VouchRobotics.signRobotPostQuantum(cred, SEED, secret, pub, T0));
        assertTrue(isOk(signedOld) && isOk(signedNew));
        // An ML-DSA-44 signature may differ each time, so check both verify alike.
        for (String s : new String[] { body(signedOld), body(signedNew) }) {
            assertEquals("ok:true", same(() -> VouchRobotics.verifyPq(s, PUB, pub), () -> VouchRobotics.verifyRobotPostQuantum(s, PUB, pub)));
            assertNotEquals("ok:true", same(() -> VouchRobotics.verifyPq(s, PUB, otherPub), () -> VouchRobotics.verifyRobotPostQuantum(s, PUB, otherPub)));
            assertEquals("ok:true", same(() -> VouchRobotics.isPq(s), () -> VouchRobotics.isPostQuantum(s)));
        }
        assertEquals("ok:false", same(() -> VouchRobotics.isPq(cred), () -> VouchRobotics.isPostQuantum(cred)));
        assertFalse(isOk(same(() -> VouchRobotics.isPq("not json"), () -> VouchRobotics.isPostQuantum("not json"))));
        assertFalse(isOk(same(() -> VouchRobotics.signPq(cred, SEED, "AAAA", pub, T0), () -> VouchRobotics.signRobotPostQuantum(cred, SEED, "AAAA", pub, T0))));

        String migrated = VouchRobotics.migrateToPostQuantum(cred, SEED, secret, pub, T0);
        assertEquals("true", VouchRobotics.verifyRobotPostQuantum(migrated, PUB, pub));
        assertTrue(isOk(outcome(() -> VouchRobotics.migrateToPq(cred, SEED, secret, pub, T0))));
        assertFalse(isOk(same(() -> VouchRobotics.migrateToPq("[]", SEED, secret, pub, T0), () -> VouchRobotics.migrateToPostQuantum("[]", SEED, secret, pub, T0))));
    }
}
