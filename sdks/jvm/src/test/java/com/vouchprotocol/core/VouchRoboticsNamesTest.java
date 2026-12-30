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
 * The robotics calls, each on a good input and on a bad one. The calls that build a
 * request from parts (checkPhysicalAction, checkRobotCredentialStatus,
 * buildOwnershipHead) are attacked too.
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
    void identityCalls() throws Exception {
        String mint = "{\"robotDid\":\"" + DID + "\",\"make\":\"Acme\",\"model\":\"AR-7\",\"serial\":\"SN-1\","
            + "\"rootKind\":\"TPM\",\"rootPublicMultibase\":\"z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK\","
            + "\"attestation\":\"uAAAA\",\"validFrom\":\"" + T0 + "\"}";
        assertTrue(isOk(outcome(() -> VouchRobotics.mintRobotIdentity(SEED, Classical.params(mint)))));
        assertFalse(isOk(outcome(() -> VouchRobotics.mintRobotIdentity(SEED, Classical.params("{}")))));

        Map<String, Object> vector = Json.parseObject(read("vector.json"));
        String cred = Json.write(vector.get("robot_identity_credential"));
        String pub = stdB64((String) ((Map<String, Object>) vector.get("robot_public_key_jwk")).get("x"));
        assertFalse(refused(outcome(() -> VouchRobotics.verifyRobotIdentity(cred, pub, DID, Classical.RULE))));
        assertTrue(refused(outcome(() -> VouchRobotics.verifyRobotIdentity(cred, PUB, DID, Classical.RULE))));
        String edited = cred.replace("\"SN-000123\"", "\"SN-000124\"");
        assertNotEquals(cred, edited);
        assertTrue(refused(outcome(() -> VouchRobotics.verifyRobotIdentity(edited, pub, DID, Classical.RULE))));

        String maker = "{\"robotDid\":\"" + DID + "\",\"hardwareKeyMultibase\":\"z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK\","
            + "\"attributes\":{\"make\":\"Acme\"},\"validSeconds\":3600,\"credentialId\":\"urn:uuid:1\",\"created\":\"" + T0 + "\"}";
        // Both proofs by default: with no ML-DSA key pair the request is refused.
        assertFalse(isOk(outcome(() -> VouchRobotics.buildRobotIdentityCredential(SEED2, maker))));
        String makerEd = maker.substring(0, maker.length() - 1) + ",\"postQuantum\":false}";
        assertTrue(isOk(outcome(() -> VouchRobotics.buildRobotIdentityCredential(SEED2, makerEd))));
        assertFalse(isOk(outcome(() -> VouchRobotics.buildRobotIdentityCredential(SEED2, "[]"))));
    }

    @Test
    void heartbeatKillswitchAndLeaseCalls() {
        String hbParams = "{\"robotDid\":\"" + DID + "\",\"sessionId\":\"s1\",\"intervalIndex\":0,\"intervalSeconds\":60,"
            + "\"motionDigest\":{\"samples\":2,\"maxForceN\":20.0,\"maxSpeedMps\":0.4,\"maxSpeedNearHumansMps\":0.2,"
            + "\"zoneBreaches\":0,\"breachCount\":0,\"withinEnvelope\":true},\"validFrom\":\"" + T0 + "\"}";
        String hb = outcome(() -> VouchRobotics.buildRobotHeartbeat(SEED, Classical.params(hbParams)));
        assertTrue(isOk(hb));
        assertFalse(isOk(outcome(() -> VouchRobotics.buildRobotHeartbeat(SEED, Classical.params("{\"robotDid\":1}")))));
        assertFalse(refused(outcome(() -> VouchRobotics.verifyRobotHeartbeat(body(hb), PUB, DID, T1, Classical.RULE))));
        assertTrue(refused(outcome(() -> VouchRobotics.verifyRobotHeartbeat(body(hb), OTHER_PUB, DID, T1, Classical.RULE))));

        String ksParams = "{\"issuerDid\":\"" + DID + "\",\"target\":\"did:web:r2.example.com\",\"reason\":\"test\",\"validFrom\":\"" + T0 + "\"}";
        String ks = outcome(() -> VouchRobotics.buildKillswitchCredential(SEED, Classical.params(ksParams)));
        assertTrue(isOk(ks));
        assertFalse(isOk(outcome(() -> VouchRobotics.buildKillswitchCredential(SEED, Classical.params("not json")))));
        String trusted = "[\"" + DID + "\"]";
        String others = "[\"" + OTHER + "\"]";
        assertFalse(refused(outcome(() -> VouchRobotics.verifyKillswitchCredential(body(ks), PUB, trusted, DID, T1, Classical.RULE))));
        assertTrue(refused(outcome(() -> VouchRobotics.verifyKillswitchCredential(body(ks), PUB, others, DID, T1, Classical.RULE))));

        String leaseParams = "{\"issuerDid\":\"" + DID + "\",\"robotDid\":\"did:web:r2.example.com\",\"leaseId\":\"l1\","
            + "\"scope\":{\"maxForceN\":10.0},\"validFrom\":\"" + T0 + "\",\"validUntil\":\"2026-01-01T01:00:00Z\"}";
        String lease = outcome(() -> VouchRobotics.buildDelegationLease(SEED, Classical.params(leaseParams)));
        assertTrue(isOk(lease));
        assertFalse(isOk(outcome(() -> VouchRobotics.buildDelegationLease("not base64!", Classical.params(leaseParams)))));
        assertFalse(refused(outcome(() -> VouchRobotics.verifyDelegationLease(body(lease), PUB, T1, null, DID, "did:web:r2.example.com", Classical.RULE))));
        assertTrue(refused(outcome(() -> VouchRobotics.verifyDelegationLease(body(lease), PUB, T1, null, DID, "did:web:r3.example.com", Classical.RULE))));
    }

    @Test
    void perceptionAndProvenanceCalls() {
        String frame = "u_eq5rPNxA2K9JljNyaKej5x1f8-YEWA6jER80dkVEQg";
        String pcParams = "{\"robotDid\":\"" + DID + "\",\"sensorId\":\"cam\",\"modality\":\"camera\",\"frameHash\":\"" + frame + "\",\"validFrom\":\"" + T0 + "\"}";
        String pc = outcome(() -> VouchRobotics.buildPerceptionAttestation(SEED, Classical.params(pcParams)));
        assertTrue(isOk(pc));
        assertFalse(isOk(outcome(() -> VouchRobotics.buildPerceptionAttestation(SEED, Classical.params("{\"robotDid\":[]}")))));
        assertFalse(refused(outcome(() -> VouchRobotics.verifyPerceptionAttestation(body(pc), PUB, null, DID, T1, Classical.RULE))));
        assertTrue(refused(outcome(() -> VouchRobotics.verifyPerceptionAttestation(body(pc), OTHER_PUB, null, DID, T1, Classical.RULE))));

        String pvParams = "{\"issuerDid\":\"" + DID + "\",\"robotDid\":\"did:web:r2.example.com\",\"modelName\":\"m\","
            + "\"weightsHash\":\"uW\",\"safetyPolicy\":\"uP\",\"validFrom\":\"" + T0 + "\",\"config\":{\"a\":1}}";
        String pv = outcome(() -> VouchRobotics.buildProvenanceAttestation(SEED, Classical.params(pvParams)));
        assertTrue(isOk(pv));
        assertFalse(isOk(outcome(() -> VouchRobotics.buildProvenanceAttestation(SEED, Classical.params("{\"modelName\":1}")))));
        assertFalse(refused(outcome(() -> VouchRobotics.verifyProvenanceAttestation(body(pv), PUB, "{\"a\":1}", DID, T1, Classical.RULE))));
        assertTrue(refused(outcome(() -> VouchRobotics.verifyProvenanceAttestation(body(pv), PUB, "{\"a\":2}", DID, T1, Classical.RULE))));
    }

    @Test
    void scopeCallsAndTheStrictUnsignedCheck() {
        String sc = outcome(() -> VouchRobotics.buildPhysicalScopeCredential(SEED, Classical.params(SCOPE_PARAMS)));
        assertTrue(isOk(sc));
        assertFalse(isOk(outcome(() -> VouchRobotics.buildPhysicalScopeCredential(SEED, Classical.params("{\"maxForceN\":\"80\"}")))));
        String cred = body(sc);
        assertTrue(outcome(() -> VouchRobotics.checkSignedPhysicalAction(cred, GOOD_ACTION, PUB, DID, null, Classical.RULE)).contains("\"ok\":true"));
        String fast = outcome(() -> VouchRobotics.checkSignedPhysicalAction(cred, FAST_ACTION, PUB, DID, null, Classical.RULE));
        assertTrue(fast.contains("\"ok\":false"));
        assertTrue(outcome(() -> VouchRobotics.checkSignedPhysicalAction(cred, GOOD_ACTION, OTHER_PUB, DID, null, Classical.RULE)).contains("\"ok\":false"));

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
    void statusCallsAndTheRobotCheckAlwaysChecksTheSignature() throws Exception {
        assertTrue(isOk(outcome(() -> VouchRobotics.buildStatusListEntry("https://fleet.example.com/status/1", 42, "revocation", null))));
        assertFalse(isOk(outcome(() -> VouchRobotics.buildStatusListEntry("https://fleet.example.com/status/1", -1, "revocation", null))));
        String scope = VouchRobotics.buildPhysicalScopeCredential(SEED, Classical.params(SCOPE_PARAMS));
        String attach = "{\"statusListCredential\":\"https://fleet.example.com/status/1\",\"statusListIndex\":42,\"statusPurpose\":\"revocation\",\"created\":\"" + T0 + "\"}";
        assertTrue(isOk(outcome(() -> VouchRobotics.attachCredentialStatus(scope, SEED, Classical.params(attach)))));
        assertFalse(isOk(outcome(() -> VouchRobotics.attachCredentialStatus("[]", SEED, Classical.params(attach)))));

        Map<String, Object> parity = Json.parseObject(read("parity_vector.json"));
        Map<String, Object> set = vectorCase(parity, "a set bit in a signed list is revoked");
        Map<String, Object> clear = vectorCase(parity, "a clear bit in a signed list is not revoked");
        Map<String, Object> edited = vectorCase(parity, "an edited list fails its signature check");
        Map<String, Object> editedNoKeys = vectorCase(parity, "an edited list is read when no keys are given");
        Map<String, Object> foreign = vectorCase(parity, "a list from another issuer is an error");
        String keys = Json.write(set.get("keys"));
        String now = "2026-01-01T00:10:00Z";
        java.util.function.BiFunction<Map<String, Object>, String, String> check = (c, k) -> outcome(() ->
            VouchRobotics.checkRobotCredentialStatus(Json.write(c.get("credential")), Json.write(c.get("statusList")), k, "revocation", now, Classical.RULE));

        assertEquals("ok:true", check.apply(set, keys));
        assertEquals("ok:false", check.apply(clear, keys));
        assertEquals("ok:false", outcome(() -> VouchRobotics.checkRobotCredentialStatus(Json.write(set.get("credential")), Json.write(set.get("statusList")), keys, "suspension", now, Classical.RULE)));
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
        assertFalse(isOk(outcome(() -> VouchRobotics.checkRobotCredentialStatus(clearCred, clearList, keys, "", now, Classical.RULE))));
        assertFalse(isOk(outcome(() -> VouchRobotics.checkRobotCredentialStatus(clearCred, clearList, keys, null, now, Classical.RULE))));
        assertThrows(Vouch.VouchException.class, () -> VouchRobotics.checkRobotCredentialStatus(null, clearList, keys));
        assertFalse(isOk(outcome(() -> VouchRobotics.checkRobotCredentialStatus(clearCred + ",\"publicKeys\":{},\"statusPurpose\":\"suspension\"", clearList, keys, "revocation", now, Classical.RULE))));
        assertFalse(isOk(outcome(() -> VouchRobotics.checkRobotCredentialStatus(clearCred, clearList, keys + ",\"now\":\"2020-01-01T00:00:00Z\"", "revocation", now, Classical.RULE))));
        String quoted = outcome(() -> VouchRobotics.checkRobotCredentialStatus(clearCred, clearList, keys, "revocation\",\"publicKeys\":{}", now, Classical.RULE));
        assertTrue(quoted.equals("ok:false") || !isOk(quoted));

        // The bit-only call.
        assertEquals("ok:true", outcome(() -> VouchRobotics.checkStatus(Json.write(editedNoKeys.get("credential")),
            Json.write(editedNoKeys.get("statusList")), "revocation")));
    }

    @Test
    void logCalls() {
        String genesis = VouchRobotics.genesisPrevHash();
        String eFirst = outcome(() -> VouchRobotics.blackboxAppendEntry(SEED, 0, "start", "{\"a\":1}", T0, genesis));
        String eSecond = outcome(() -> VouchRobotics.blackboxAppendEntry(SEED, 0, "start", "{\"a\":1}", T0, genesis));
        assertTrue(isOk(eFirst) && isOk(eSecond));
        // Each entry is sealed with a fresh nonce, so compare what they open to.
        String openedFirst = outcome(() -> VouchRobotics.blackboxOpenEntry(body(eFirst), SEED));
        String openedSecond = outcome(() -> VouchRobotics.blackboxOpenEntry(body(eSecond), SEED));
        assertTrue(isOk(openedFirst));
        assertEquals(openedFirst, openedSecond);
        assertFalse(isOk(outcome(() -> VouchRobotics.blackboxAppendEntry("short", 0, "start", "{}", T0, genesis))));
        assertFalse(isOk(outcome(() -> VouchRobotics.blackboxOpenEntry(body(eFirst), SEED2))));
        String one = "[" + body(eFirst) + "]";
        String twice = "[" + body(eFirst) + "," + body(eFirst) + "]";
        String chain = outcome(() -> VouchRobotics.verifyBlackboxChain(one, null));
        assertTrue(isOk(chain));
        assertNotEquals(chain, outcome(() -> VouchRobotics.verifyBlackboxChain(twice, null)));

        String safety = "{\"prevHash\":\"" + genesis + "\",\"seq\":0,\"eventType\":\"near_miss\",\"severity\":\"low\",\"timestamp\":\"" + T0 + "\"}";
        String s1 = outcome(() -> VouchRobotics.safetyAppendEntry(safety));
        assertTrue(isOk(s1));
        assertFalse(isOk(outcome(() -> VouchRobotics.safetyAppendEntry("{\"seq\":-1}"))));
        String entries = "[" + body(s1) + "]";
        String sum = outcome(() -> VouchRobotics.summarizeEntries(entries, null));
        assertTrue(isOk(sum));
        assertNotEquals(sum, outcome(() -> VouchRobotics.summarizeEntries("{}", null)));

        String perception = "{\"prevHash\":\"" + genesis + "\",\"seq\":0,\"sensorId\":\"cam\",\"modality\":\"camera\","
            + "\"frameHash\":\"u_eq5rPNxA2K9JljNyaKej5x1f8-YEWA6jER80dkVEQg\",\"timestamp\":\"" + T0 + "\"}";
        assertTrue(isOk(outcome(() -> VouchRobotics.perceptionRecordEntry(perception))));
        assertFalse(isOk(outcome(() -> VouchRobotics.perceptionRecordEntry("{\"sensorId\":7}"))));
    }

    @Test
    void ownershipCallsAndTheHeadIsTheRobots() {
        String robot = DID;
        String seller = "did:web:owner-a.example.com";
        String buyer = "did:web:owner-b.example.com";
        String transfer = VouchRobotics.buildOwnershipTransfer(SEED2, Classical.params("{\"issuerDid\":\"" + seller + "\",\"robotDid\":\"" + robot
            + "\",\"toOwner\":\"" + buyer + "\",\"fromOwner\":\"" + seller + "\",\"credentialId\":\"urn:uuid:t1\",\"validFrom\":\"" + T0 + "\"}"));
        String headParams = "{\"robotDid\":\"" + robot + "\",\"owner\":\"" + buyer + "\",\"headTransferId\":\"urn:uuid:t1\",\"attestedAt\":\"" + T0 + "\",\"challenge\":\"c-1\"}";
        String head = outcome(() -> VouchRobotics.buildOwnershipHead(SEED, Classical.params(headParams)));
        assertTrue(isOk(head));
        assertEquals(body(head), VouchRobotics.call("build_custody_head", "{\"robotSeed\":\"" + SEED + "\",\"params\":" + Classical.params(headParams) + "}"));

        java.util.function.Function<String, String> chainParams = h -> "{\"transfers\":[" + transfer + "],\"publicKeys\":{\"" + seller + "\":\"" + PUB2_URL
            + "\",\"" + robot + "\":\"" + PUB_URL + "\"},\"robotDid\":\"" + robot + "\",\"originOwner\":\"" + seller
            + "\",\"custodyHead\":" + h + ",\"challenge\":\"c-1\",\"now\":\"" + T1 + "\"}";
        assertTrue(outcome(() -> VouchRobotics.verifyOwnershipChain(chainParams.apply(body(head)), Classical.RULE)).contains("\"ok\":true"));
        String stale = VouchRobotics.buildOwnershipHead(SEED, Classical.params(headParams.replace(buyer, seller)));
        assertFalse(outcome(() -> VouchRobotics.verifyOwnershipChain(chainParams.apply(stale), Classical.RULE)).contains("\"ok\":true"));
        String forged = VouchRobotics.buildOwnershipHead(SEED2, Classical.params(headParams));
        assertFalse(VouchRobotics.verifyOwnershipChain(chainParams.apply(forged), Classical.RULE).contains("\"ok\":true"));

        assertFalse(isOk(outcome(() -> VouchRobotics.buildOwnershipHead(SEED + "\",\"x\":\"", Classical.params(headParams)))));
        assertFalse(isOk(outcome(() -> VouchRobotics.buildOwnershipHead(SEED, Classical.params("[]")))));
        assertFalse(isOk(outcome(() -> VouchRobotics.buildOwnershipHead(SEED, Classical.params(headParams + ",\"robotSeed\":\"x\"")))));
        assertFalse(isOk(outcome(() -> VouchRobotics.buildOwnershipHead(SEED, Classical.params("{\"robotDid\":\"" + robot + "\"}")))));
        assertFalse(isOk(outcome(() -> VouchRobotics.buildOwnershipHead(SEED, Classical.params(headParams.replace(T0, "yesterday"))))));
        assertFalse(isOk(outcome(() -> VouchRobotics.buildOwnershipHead("", Classical.params(headParams)))));
        assertThrows(Vouch.VouchException.class, () -> VouchRobotics.buildOwnershipHead(null, Classical.params(headParams)));
    }

    @Test
    void bundleCustodyCalls() {
        String origin = "did:web:edge-origin.example.com";
        String p = "{\"relayDid\":\"" + DID + "\",\"bundleId\":\"bundle-1\",\"previousCustodian\":\"" + origin + "\",\"epoch\":1,\"created\":\"" + T0 + "\"}";
        String ct = outcome(() -> VouchRobotics.buildBundleCustodyTransfer(SEED, Classical.params(p)));
        assertTrue(isOk(ct));
        assertFalse(isOk(outcome(() -> VouchRobotics.buildBundleCustodyTransfer(SEED, Classical.params("{\"relayDid\":\"x\"}")))));
        java.util.function.Function<String, String> verify = key -> "{\"credential\":" + body(ct) + ",\"publicKeys\":{\"" + DID + "\":\"" + key + "\"},\"now\":\"" + T1 + "\"}";
        assertFalse(refused(outcome(() -> VouchRobotics.verifyBundleCustodyTransfer(verify.apply(PUB_URL), Classical.RULE))));
        assertTrue(refused(outcome(() -> VouchRobotics.verifyBundleCustodyTransfer(verify.apply(OTHER_PUB_URL), Classical.RULE))));
        java.util.function.Function<String, String> chain = key -> "{\"transfers\":[" + body(ct) + "],\"publicKeys\":{\"" + DID + "\":\"" + key
            + "\"},\"bundleId\":\"bundle-1\",\"originator\":\"" + origin + "\",\"now\":\"" + T1 + "\"}";
        assertEquals("ok:true", outcome(() -> VouchRobotics.bundleCustodyChainOk(chain.apply(PUB_URL), Classical.RULE)));
        assertNotEquals("ok:true", outcome(() -> VouchRobotics.bundleCustodyChainOk(chain.apply(OTHER_PUB_URL), Classical.RULE)));
    }

    @Test
    void postQuantumCalls() {
        Map<String, Object> keys = Json.parseObject(Vouch.generateMldsa());
        Map<String, Object> otherKeys = Json.parseObject(Vouch.generateMldsa());
        String secret = (String) keys.get("secret_b64");
        String pub = (String) keys.get("public_b64");
        String otherPub = (String) otherKeys.get("public_b64");
        String cred = VouchRobotics.buildPhysicalScopeCredential(SEED, Classical.params(SCOPE_PARAMS));

        String signedFirst = outcome(() -> VouchRobotics.signRobotPostQuantum(cred, SEED, secret, pub, T0));
        String signedSecond = outcome(() -> VouchRobotics.signRobotPostQuantum(cred, SEED, secret, pub, T0));
        assertTrue(isOk(signedFirst) && isOk(signedSecond));
        // An ML-DSA-44 signature may differ each time, so check both verify alike.
        for (String s : new String[] { body(signedFirst), body(signedSecond) }) {
            assertEquals("ok:true", outcome(() -> VouchRobotics.verifyRobotPostQuantum(s, PUB, pub)));
            assertNotEquals("ok:true", outcome(() -> VouchRobotics.verifyRobotPostQuantum(s, PUB, otherPub)));
            assertEquals("ok:true", outcome(() -> VouchRobotics.isPostQuantum(s)));
        }
        assertEquals("ok:false", outcome(() -> VouchRobotics.isPostQuantum(cred)));
        assertFalse(isOk(outcome(() -> VouchRobotics.isPostQuantum("not json"))));
        assertFalse(isOk(outcome(() -> VouchRobotics.signRobotPostQuantum(cred, SEED, "AAAA", pub, T0))));

        String migrated = VouchRobotics.migrateToPostQuantum(cred, SEED, secret, pub, T0);
        assertEquals("true", VouchRobotics.verifyRobotPostQuantum(migrated, PUB, pub));
        assertTrue(isOk(outcome(() -> VouchRobotics.migrateToPostQuantum(cred, SEED, secret, pub, T0))));
        assertFalse(isOk(outcome(() -> VouchRobotics.migrateToPostQuantum("[]", SEED, secret, pub, T0))));
    }
}
