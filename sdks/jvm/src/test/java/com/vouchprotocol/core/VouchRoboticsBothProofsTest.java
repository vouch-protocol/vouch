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
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * Robot credentials carry two proofs by default: the Ed25519 proof and an
 * ML-DSA-44 proof beside it. Every check asks for both unless the caller opts
 * out. These tests run the real defaults, with no test switch.
 */
class VouchRoboticsBothProofsTest {

    private static final String SEED = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=";
    private static final String PUB = "7UkoxijRwsbq6QM4kFmVYSlZJzpcY/k2NsFGFKyHN9E=";
    private static final String SEED_B = "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=";
    private static final String PUB_B = "ypOsFwUYcHHWe4PH/w7+gQjo7EUwV113JoeTM9vavnw=";
    private static final String ISSUER = "did:web:assessor.example.com";
    private static final String NOW = "2026-06-01T00:00:00Z";
    private static final String ACTION = "{\"forceN\":10.0,\"speedMps\":0.2,\"zone\":\"cell-3\"}";
    private static final String SCOPE = "{\"issuerDid\":\"did:web:assessor.example.com\",\"subjectDid\":\"did:web:r\","
            + "\"maxForceN\":80.0,\"maxSpeedMps\":1.5,\"allowedZones\":[\"cell-3\"],\"validFrom\":\"2026-01-01T00:00:00Z\"";

    private static final Map<String, Object> KEYS = Json.parseObject(Vouch.generateMldsa());
    private static final Map<String, Object> OTHER = Json.parseObject(Vouch.generateMldsa());

    private static String signer(Map<String, Object> keys) {
        return "\"mldsaSecretKey\":\"" + keys.get("secret_b64") + "\",\"mldsaPublicKey\":\"" + keys.get("public_b64") + "\"";
    }

    private static String pin(String did, Map<String, Object> keys, String extra) {
        return "{\"mldsaKeys\":{\"" + did + "\":\"" + keys.get("multikey") + "\"}" + extra + "}";
    }

    private static String both() {
        return VouchRobotics.buildPhysicalScopeCredential(SEED, SCOPE + "," + signer(KEYS) + "}");
    }

    private static boolean allowed(String credential, String rule) {
        String out = VouchRobotics.checkSignedPhysicalAction(credential, ACTION, PUB, ISSUER, null, rule);
        return Boolean.TRUE.equals(Json.parseObject(out).get("ok"));
    }

    @SuppressWarnings("unchecked")
    private static List<Object> proofs(String credential) {
        return (List<Object>) Json.parseObject(credential).get("proof");
    }

    @Test
    @SuppressWarnings("unchecked")
    void aBuilderSignsWithBothProofs() {
        List<Object> proofs = proofs(both());
        assertEquals(2, proofs.size());
        assertEquals("eddsa-jcs-2022", ((Map<String, Object>) proofs.get(0)).get("cryptosuite"));
        assertEquals("mldsa44-jcs-2024", ((Map<String, Object>) proofs.get(1)).get("cryptosuite"));
        assertEquals(ISSUER + "#key-2", ((Map<String, Object>) proofs.get(1)).get("verificationMethod"));
    }

    @Test
    void aBuilderWithoutAnMldsaKeyIsRefused() {
        RuntimeException e = assertThrows(RuntimeException.class,
                () -> VouchRobotics.buildPhysicalScopeCredential(SEED, SCOPE + "}"));
        assertTrue(e.getMessage().contains("postQuantum false"), e.getMessage());
        assertThrows(RuntimeException.class, () -> VouchRobotics.buildPhysicalScopeCredential(SEED,
                SCOPE + ",\"mldsaPublicKey\":\"" + KEYS.get("public_b64") + "\"}"));
        assertThrows(RuntimeException.class, () -> VouchRobotics.buildPhysicalScopeCredential(SEED,
                SCOPE + ",\"mldsaSecretKey\":\"" + KEYS.get("secret_b64") + "\",\"mldsaPublicKey\":\""
                        + OTHER.get("public_b64") + "\"}"));
    }

    @Test
    void theCheckAsksForBothProofs() {
        String both = both();
        assertTrue(allowed(both, pin(ISSUER, KEYS, "")));
        assertFalse(allowed(both, null));
        assertFalse(VouchRobotics.checkSignedPhysicalAction(both, ACTION, PUB, ISSUER, null).contains("\"ok\":true"));
        assertFalse(allowed(both, pin(ISSUER, OTHER, "")));
        assertTrue(allowed(both, Classical.RULE));
    }

    @Test
    void theEd25519ProofAloneNeedsTheOptOut() {
        String alone = VouchRobotics.buildPhysicalScopeCredential(SEED, SCOPE + ",\"postQuantum\":false}");
        assertTrue(Json.parseObject(alone).get("proof") instanceof Map);
        assertFalse(allowed(alone, null));
        assertTrue(allowed(alone, Classical.RULE));
        // A known ML-DSA key refuses the Ed25519 proof alone: a downgrade.
        assertFalse(allowed(alone, pin(ISSUER, KEYS, ",\"requirePostQuantum\":false")));
    }

    @Test
    @SuppressWarnings("unchecked")
    void aCutOrChangedMldsaProofIsRefused() {
        Map<String, Object> doc = Json.parseObject(both());
        List<Object> proofs = (List<Object>) doc.get("proof");
        // The control: the set written back out as it is still passes.
        assertTrue(allowed(Json.write(doc), pin(ISSUER, KEYS, "")));

        Map<String, Object> cut = new LinkedHashMap<>(doc);
        List<Object> first = new ArrayList<>();
        first.add(proofs.get(0));
        cut.put("proof", first);
        assertFalse(allowed(Json.write(cut), pin(ISSUER, KEYS, "")));

        Map<String, Object> ml = new LinkedHashMap<>((Map<String, Object>) proofs.get(1));
        char[] value = ((String) ml.get("proofValue")).toCharArray();
        int mid = value.length / 2;
        value[mid] = value[mid] == 'A' ? 'B' : 'A';
        ml.put("proofValue", new String(value));
        List<Object> set = new ArrayList<>();
        set.add(proofs.get(0));
        set.add(ml);
        Map<String, Object> changed = new LinkedHashMap<>(doc);
        changed.put("proof", set);
        assertFalse(allowed(Json.write(changed), pin(ISSUER, KEYS, "")));
    }

    @Test
    void theHandshakeCarriesBothProofsAtEachStep() {
        String a = "did:web:a.example.com";
        String b = "did:web:b.example.com";
        Map<String, Object> keysB = Json.parseObject(Vouch.generateMldsa());
        String policy = "{\"trustedDomains\":[],\"acceptUnknown\":true}";
        String hello = VouchRobotics.buildHello(SEED, "{\"fromDid\":\"" + a
                + "\",\"proposedScope\":[\"carry\"],\"nonce\":\"n1\",\"issuedAt\":\"" + NOW + "\"," + signer(KEYS) + "}");
        String acceptParams = "{\"fromDid\":\"" + b + "\",\"offeredScope\":[\"carry\"],\"sessionId\":\"s1\","
                + "\"validUntil\":\"2026-06-01T01:00:00Z\",\"created\":\"" + NOW + "\",\"helloFromDid\":\"" + a + "\","
                + signer(keysB) + "}";
        // B refuses to answer a HELLO it cannot check with A's ML-DSA key.
        assertThrows(RuntimeException.class, () -> VouchRobotics.buildAccept(SEED_B, hello, PUB, policy, acceptParams));
        String accept = VouchRobotics.buildAccept(SEED_B, hello, PUB, policy, acceptParams, pin(a, KEYS, ""));
        assertEquals(2, proofs(accept).size());

        assertEquals("null", VouchRobotics.verifyAccept(accept, PUB_B, hello, "n1", policy, b, NOW));
        String session = VouchRobotics.verifyAccept(accept, PUB_B, hello, "n1", policy, b, NOW, pin(b, keysB, ""));
        assertNotEquals("null", session);

        assertThrows(RuntimeException.class, () -> VouchRobotics.buildConfirm(SEED, a, session, NOW, "{}"));
        String confirm = VouchRobotics.buildConfirm(SEED, a, session, NOW, "{" + signer(KEYS) + "}");
        assertEquals(2, proofs(confirm).size());
        assertEquals("true", VouchRobotics.verifyConfirm(confirm, PUB, accept, a, NOW, pin(a, KEYS, "")));
        assertEquals("false", VouchRobotics.verifyConfirm(confirm, PUB, accept, a, NOW));

        String alone = VouchRobotics.buildConfirm(SEED, a, session, NOW, "{\"postQuantum\":false}");
        assertEquals("false", VouchRobotics.verifyConfirm(alone, PUB, accept, a, NOW));
        assertEquals("true", VouchRobotics.verifyConfirm(alone, PUB, accept, a, NOW, Classical.RULE));
    }

    @Test
    @SuppressWarnings("unchecked")
    void proofReferencesMatchTheVector() throws Exception {
        Path p = Paths.get("").toAbsolutePath()
                .resolve(Paths.get("..", "..", "test-vectors", "robotics", "proof_reference_vector.json")).normalize();
        Map<String, Object> doc = Json.parseObject(new String(Files.readAllBytes(p), StandardCharsets.UTF_8));
        List<Object> cases = (List<Object>) doc.get("cases");
        assertTrue(cases.size() >= 13);
        for (Object o : cases) {
            Map<String, Object> c = (Map<String, Object>) o;
            assertEquals(c.get("expect"), VouchRobotics.proofReference(Json.write(c.get("record"))), (String) c.get("name"));
        }
        assertThrows(IllegalArgumentException.class, () -> VouchRobotics.proofReference("{\"proof\":1},\"x\":{"));
    }
}
