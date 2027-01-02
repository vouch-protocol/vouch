package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

/** The shared authority-state and heartbeat-equivocation vectors through the JVM SDK. */
class VouchAuthorityLineageTest {

    @SuppressWarnings("unchecked")
    private static List<Object> list(Object v) {
        return (List<Object>) v;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> obj(Object v) {
        return (Map<String, Object>) v;
    }

    @Test
    void authorityStateByReferenceMatchesTheSharedCases() throws Exception {
        Map<String, Object> v = Json.parseObject(
                Files.readString(Path.of("../../test-vectors/authority-state/vector.json")));
        Map<String, Object> binding = obj(v.get("issuer_binding_cases"));
        String request = "{\"trustedAuthorities\":" + Json.write(binding.get("trusted_authorities"))
                + ",\"nowIso\":\"" + binding.get("now") + "\",\"clockSkewSeconds\":30,\"requirePostQuantum\":false}";
        for (Object c : list(binding.get("cases"))) {
            Map<String, Object> cs = obj(c);
            Map<String, Object> got = Json.parseObject(
                    Vouch.verifyAuthorityStateBound((String) cs.get("credential_text"), request));
            assertEquals(cs.get("expected_valid"), got.get("valid"), (String) cs.get("name"));
        }
        for (Object c : list(obj(v.get("digest_cases")).get("cases"))) {
            Map<String, Object> cs = obj(c);
            String text = (String) cs.get("credential_text");
            if (Boolean.TRUE.equals(cs.get("expected_error"))) {
                assertThrows(RuntimeException.class, () -> Vouch.authorityStateDigest(text));
            } else {
                assertEquals(cs.get("expected_digest"), Vouch.authorityStateDigest(text));
            }
        }
        String good = (String) obj(list(binding.get("cases")).get(0)).get("credential_text");
        String digest = Vouch.authorityStateDigest(good);
        String livePass = "{\"credentialSubject\":{\"authorityStateDigest\":\"" + digest
                + "\",\"authorityEpoch\":5,\"authorityStatus\":\"active\","
                + "\"authorityIssuer\":\"did:web:treasury.example.com\"}}";
        String attach = "{\"trustedAuthorities\":" + Json.write(binding.get("trusted_authorities"))
                + ",\"livePass\":" + livePass + ",\"caller\":\"did:web:treasury.example.com\","
                + "\"nowIso\":\"" + binding.get("now") + "\",\"requirePostQuantum\":false}";
        assertEquals(Boolean.TRUE, Json.parseObject(Vouch.checkAttachedAuthorityState(good, attach)).get("ok"));
        assertEquals("authority_state_missing",
                Json.parseObject(Vouch.checkAttachedAuthorityState(null, attach)).get("reason"));
        assertEquals("{\"authority\":null,\"problem\":null}",
                Vouch.livePassAuthority("{\"credentialSubject\":{\"authorityEpoch\":42}}"));
    }

    @Test
    void equivocationProofsMatchTheSharedCases() throws Exception {
        Map<String, Object> v = Json.parseObject(
                Files.readString(Path.of("../../test-vectors/heartbeat-equivocation/vector.json")));
        List<Object> cases = list(v.get("cases"));
        assertEquals(9, cases.size());
        String b64 = (String) obj(v.get("ed25519")).get("public_key_b64");
        for (Object c : cases) {
            Map<String, Object> cs = obj(c);
            for (String key : new String[] {(String) v.get("agent_did"), b64}) {
                // The shared heartbeats have the Ed25519 signature alone.
                Map<String, Object> got = Json.parseObject(Vouch.verifyEquivocationProof(Json.write(cs.get("proof")),
                        key, new RecordChecking().requirePostQuantum(false)));
                assertEquals(cs.get("expected_valid"), got.get("valid"), (String) cs.get("name"));
                assertEquals(cs.get("expected_reason"), got.get("reason"), (String) cs.get("name"));
            }
        }
    }
}
