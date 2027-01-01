package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;

import org.junit.jupiter.api.Test;

/** The verifier's decision, the reference issuer, authority state, reasoned actions and the
 *  post-quantum proof set, through the same JSON entry points as every other SDK. */
class VouchDecisionTest {

    private static String now() { return Instant.now().truncatedTo(ChronoUnit.SECONDS).toString(); }

    private static Map<String, Object> key() { return Json.parseObject(Vouch.generateEd25519()); }

    private static String issue(Map<String, Object> k, String resource) {
        String did = (String) k.get("did_key");
        return Vouch.issueCredential("{\"issuer\":\"" + did + "\",\"intent\":{\"action\":\"read\",\"target\":\"t\",\"resource\":\""
                + resource + "\"},\"now\":\"" + now() + "\",\"validSeconds\":300,\"verificationMethod\":\"" + did
                + "#key-1\",\"ed25519Seed\":\"" + k.get("seed_b64") + "\"}");
    }

    // The credentials here carry the Ed25519 proof alone, so the check opts out.
    private static Map<String, Object> decide(String credential) {
        return decide(credential, false);
    }

    private static Map<String, Object> decide(String credential, boolean requirePostQuantum) {
        return Json.parseObject(Vouch.verifyDecision("{\"credential\":" + credential + ",\"now\":\"" + now()
                + "\",\"clockSkewSeconds\":30,\"requirePostQuantum\":" + requirePostQuantum + "}"));
    }

    @Test
    void issueThenDecide() {
        Map<String, Object> k = key();
        String credential = issue(k, "https://x/y");
        assertEquals(Boolean.TRUE, decide(credential).get("valid"));
        assertEquals(Boolean.FALSE, decide(credential, true).get("valid"), "a post-quantum proof is required by default");
        assertEquals(Boolean.FALSE, Json.parseObject(Vouch.verifyDecision("{\"credential\":" + credential + ",\"now\":\""
                + now() + "\",\"clockSkewSeconds\":30}")).get("valid"), "and when the request leaves it out");
        assertEquals(Boolean.FALSE, decide(credential.replace("https://x/y", "https://x/z")).get("valid"));
        Map<String, Object> plan = Json.parseObject(Vouch.verifyInputsNeeded(
                "{\"credential\":" + credential + ",\"now\":\"" + now() + "\",\"phase\":\"documents\"}"));
        assertNull(plan.get("refusal"));
        Map<String, Object> replay = Json.parseObject(Vouch.replayIdentity(
                "{\"credential\":" + credential + ",\"now\":\"" + now() + "\",\"clockSkewSeconds\":30}"));
        assertNotNull(replay.get("key"));
    }

    private static String checkParent(String grant) {
        return Vouch.checkParentGrants("{\"parentCredential\":" + grant + ",\"now\":\"" + now() + "\"}");
    }

    @Test
    void aGrantThatWasChangedIsRefused() {
        Map<String, Object> boss = key();
        String grant = Vouch.issueCredential("{\"issuer\":\"" + boss.get("did_key") + "\",\"intent\":{\"action\":\"read\","
                + "\"target\":\"t\",\"resource\":\"files\",\"delegatee\":\"" + key().get("did_key") + "\"},\"now\":\"" + now()
                + "\",\"validSeconds\":300,\"ed25519Seed\":\"" + boss.get("seed_b64") + "\"}");
        assertEquals("{\"refusal\":null,\"unchecked\":[]}", checkParent(grant));
        String refusal = (String) Json.parseObject(checkParent(grant.replace("\"files\"", "\"everything\""))).get("refusal");
        assertTrue(refusal.contains("the parent grant's signature does not verify"), refusal);
        assertThrows(Vouch.VouchException.class, () -> Vouch.checkParentGrants("not json"));
    }

    @Test
    void aRealCoreRefusalHasItsCode() {
        Map<String, Object> boss = key();
        Map<String, Object> agent = key();
        String grant = Vouch.issueCredential("{\"issuer\":\"" + boss.get("did_key") + "\",\"intent\":{\"action\":\"read\","
                + "\"target\":\"t\",\"resource\":\"files\",\"delegatee\":\"" + key().get("did_key") + "\"},\"now\":\"" + now()
                + "\",\"validSeconds\":300,\"ed25519Seed\":\"" + boss.get("seed_b64") + "\"}");
        String request = "{\"issuer\":\"" + agent.get("did_key") + "\",\"intent\":{\"action\":\"read\",\"target\":\"t\","
                + "\"resource\":\"files\"},\"now\":\"" + now() + "\",\"validSeconds\":60,\"ed25519Seed\":\""
                + agent.get("seed_b64") + "\",\"parentCredential\":" + grant + "}";
        // The core's refusal is its words alone, and has its code.
        Vouch.VouchException refused = assertThrows(Vouch.VouchException.class, () -> Vouch.issueCredential(request));
        assertTrue(refused.getMessage().startsWith("Delegation refused:"), refused.getMessage());
        assertEquals("subject_issuer_mismatch", refused.getCode());
    }

    @Test
    void malformedRequestsThrow() {
        assertThrows(Vouch.VouchException.class, () -> Vouch.verifyDecision("{\"now\": 1}"));
        assertThrows(Vouch.VouchException.class, () -> Vouch.issueCredential("not json"));
        assertThrows(Vouch.VouchException.class, () -> Vouch.reasoningRules("{\"fn\": \"nope\"}"));
        assertThrows(Vouch.VouchException.class, () -> Vouch.signAuthorityState("{}"));
    }

    @Test
    void authorityStateSignsAndVerifies() {
        Map<String, Object> k = key();
        String did = (String) k.get("did_key");
        String request = "{\"issuerDid\":\"" + did + "\",\"credentialId\":\"urn:uuid:00000000-0000-4000-8000-000000000001\","
                + "\"authorityEpoch\":3,\"status\":\"active\",\"validFrom\":\"2026-12-04T00:00:00Z\","
                + "\"validUntil\":\"2026-12-04T01:00:00Z\",\"seed\":\"" + k.get("seed_b64") + "\",\"verificationMethod\":\""
                + did + "#key-1\",\"created\":\"2026-12-04T00:00:00Z\",\"postQuantum\":false}";
        String state = Vouch.signAuthorityState(request);
        Map<String, Object> verdict = Json.parseObject(Vouch.authorityStateRules("{\"fn\":\"verify\",\"credential\":"
                + Json.write(state) + ",\"publicKey\":\"" + k.get("public_b64") + "\",\"now\":\"2026-12-04T00:30:00Z\",\"clockSkewSeconds\":30,\"requirePostQuantum\":false}"));
        assertEquals(Boolean.TRUE, verdict.get("valid"));
        assertThrows(Vouch.VouchException.class, () -> Vouch.signAuthorityState(request.replace("\"authorityEpoch\":3", "\"authorityEpoch\":-1")));
        assertNotNull(Json.parseObject(Vouch.livePassAuthorityProblem("{\"authorityStatus\":\"active\"}")).get("problem"));
    }

    @SuppressWarnings("unchecked")
    // The shared vector is written against the reference max seal ages
    // (300 seconds for the high tier, 60 for critical); a deployment opts in.
    private static String reference(int tier) {
        if (tier == 3) return ",\"requirement\":{\"requireFreshSeal\":true,\"maxAgeSeconds\":300}";
        if (tier == 4) return ",\"requirement\":{\"requireFreshSeal\":true,\"maxAgeSeconds\":60}";
        return "";
    }

    @Test
    void reasoningMatchesTheSharedVector() throws Exception {
        Map<String, Object> v = Json.parseObject(Files.readString(Path.of("../../test-vectors/intent-recheck/vector.json")));
        String escrow = Base64.getEncoder().encodeToString(HexFormat.of().parseHex((String) v.get("escrow_public_key_hex")));
        String agent = Base64.getEncoder().encodeToString(HexFormat.of().parseHex((String) v.get("public_key_hex")));
        String agentMl = Json.write(v.get("mldsa_public_key"));
        String escrowMl = Json.write(v.get("escrow_mldsa_public_key"));
        for (Object c : (List<Object>) v.get("cases")) {
            Map<String, Object> cs = (Map<String, Object>) c;
            String request = "{\"fn\":\"recheckIntentFreshness\",\"credential\":" + Json.write(cs.get("credential"))
                    + ",\"tier\":" + Json.write(cs.get("tier")) + ",\"lastPulse\":" + Json.write(cs.get("last_pulse"))
                    + ",\"now\":" + Json.write(cs.get("now")) + ",\"clockSkewSeconds\":30,\"escrowPublicKey\":\"" + escrow + "\""
                    + ",\"escrowMldsaPublicKey\":" + escrowMl
                    + reference(((Number) cs.get("tier")).intValue()) + "}";
            Map<String, Object> got = Json.parseObject(Vouch.reasoningRules(request));
            assertEquals(cs.get("expected_reason"), got.get("reason"), (String) cs.get("name"));
            String check = "{\"credential\":" + Json.write(cs.get("credential")) + ",\"publicKey\":\"" + agent
                    + "\",\"escrowPublicKey\":\"" + escrow + "\",\"mldsaPublicKey\":" + agentMl
                    + ",\"escrowMldsaPublicKey\":" + escrowMl + ",\"requireEscrow\":false,\"now\":"
                    + Json.write(cs.get("now")) + ",\"clockSkewSeconds\":30}";
            assertEquals(cs.get("expected_check_reason"),
                    Json.parseObject(Reasoning.checkReasonedAction(check)).get("reason"), (String) cs.get("name"));
        }
    }

    /** A justification is signed only for the action it names. */
    @Test
    void signingMatchesTheSharedJustificationVector() throws Exception {
        Map<String, Object> v = Json.parseObject(Files.readString(Path.of("../../test-vectors/justification/vector.json")));
        for (Object c : (List<Object>) v.get("sign")) {
            Map<String, Object> cs = (Map<String, Object>) c;
            String name = (String) cs.get("name");
            String request = "{\"fn\":\"signReasonedAction\",\"seed\":" + Json.write(v.get("seed_b64"))
                    + ",\"issuerDid\":" + Json.write(v.get("did"))
                    + ",\"verificationMethod\":" + Json.write(v.get("verification_method"))
                    + ",\"validFrom\":" + Json.write(v.get("signed_at")) + ",\"credentialId\":\"urn:uuid:1\""
                    + ",\"intent\":" + Json.write(cs.get("intent"))
                    + ",\"justification\":" + Json.write(cs.get("justification"))
                    + ",\"mldsaSecretKey\":" + Json.write(v.get("mldsa_secret_key_b64"))
                    + ",\"mldsaPublicKey\":" + Json.write(v.get("mldsa_public_key_b64")) + "}";
            String reason = (String) cs.get("expected_reason");
            if (reason == null) {
                Map<String, Object> signed = Json.parseObject(Vouch.reasoningRules(request));
                assertEquals(2, ((List<Object>) signed.get("proof")).size(), name);
                Map<String, Object> subject = (Map<String, Object>) signed.get("credentialSubject");
                Map<String, Object> block = (Map<String, Object>) subject.get("justification");
                assertEquals(cs.get("expected_digest"), ((Map<String, Object>) block.get("commitment")).get("digest"), name);
            } else {
                Vouch.VouchException refused = assertThrows(Vouch.VouchException.class, () -> Vouch.reasoningRules(request), name);
                assertTrue(refused.getMessage().contains(reason), name);
            }
        }
    }

    @Test
    void mldsaAndTheProofSet() {
        Map<String, Object> k = key();
        String did = (String) k.get("did_key");
        Map<String, Object> ml = Json.parseObject(Vouch.generateMldsa());
        String secret = (String) ml.get("secret_b64");
        String pub = (String) ml.get("public_b64");
        String message = Base64.getEncoder().encodeToString("hello".getBytes(StandardCharsets.UTF_8));
        String sig = Vouch.mldsaSign(secret, pub, message);
        assertTrue(Vouch.mldsaVerify(pub, message, sig));
        assertFalse(Vouch.mldsaVerify(pub, Base64.getEncoder().encodeToString("hellp".getBytes(StandardCharsets.UTF_8)), sig));
        String credential = "{\"@context\":[\"https://www.w3.org/ns/credentials/v2\"],\"type\":[\"VerifiableCredential\"],\"issuer\":\""
                + did + "\",\"credentialSubject\":{\"id\":\"" + did + "\"}}";
        String signed = Vouch.signDual(credential, (String) k.get("seed_b64"), secret, pub, did + "#key-1", did + "#key-2", "2026-12-04T00:00:00Z");
        assertTrue(Vouch.verifyDual(signed, (String) k.get("public_b64"), pub));
        assertFalse(Vouch.verifyDual(signed.replace("VerifiableCredential", "VerifiableCredentiaX"), (String) k.get("public_b64"), pub));
    }
    @Test
    @SuppressWarnings("unchecked")
    void aSignedDocumentHoldsOnlyExactWholeNumbers() throws Exception {
        Map<String, Object> v = Json.parseObject(Files.readString(Path.of("../../test-vectors/exact-numbers/vector.json")));
        String key = (String) v.get("publicKeyB64");
        for (Object item : (List<Object>) v.get("cases")) {
            Map<String, Object> c = (Map<String, Object>) item;
            String name = (String) c.get("name");
            String document = (String) c.get("document");
            String unsigned = (String) c.get("unsigned");
            Supplier<String> sign = () -> Vouch.attachProof(unsigned, (String) v.get("seedB64"),
                    (String) v.get("verificationMethod"), "2026-12-24T00:00:00Z");
            if (Boolean.TRUE.equals(c.get("accepted"))) {
                assertTrue(Vouch.verifyProof(document, key), name);
                assertTrue(Vouch.verifyProof(sign.get(), key), name);
                continue;
            }
            String message = (String) c.get("message");
            assertTrue(assertThrows(Vouch.VouchException.class, () -> Vouch.verifyProof(document, key))
                    .getMessage().endsWith(message), name);
            if (!c.containsKey("proofOnly")) {
                assertTrue(assertThrows(Vouch.VouchException.class, sign::get).getMessage().endsWith(message), name);
            }
        }
        for (Object item : (List<Object>) v.get("passportUris")) {
            Map<String, Object> p = (Map<String, Object>) item;
            String uri = (String) p.get("uri");
            if (Boolean.TRUE.equals(p.get("accepted"))) {
                assertTrue(VouchRobotics.decodePassport(uri).startsWith("{"), (String) p.get("name"));
                continue;
            }
            assertTrue(assertThrows(Vouch.VouchException.class, () -> VouchRobotics.decodePassport(uri))
                    .getMessage().endsWith((String) p.get("message")), (String) p.get("name"));
        }
    }
}
