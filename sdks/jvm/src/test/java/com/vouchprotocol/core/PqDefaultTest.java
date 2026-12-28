package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * Post-quantum by default, through the public Java API: the shared vector
 * test-vectors/pq-default/vector.json, then attacks on real credentials.
 */
class PqDefaultTest {
    // Signs with the Ed25519 key alone.
    private static final AgentIdentity.SignOptions CLASSICAL = new AgentIdentity.SignOptions().postQuantum(false);

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> cases() throws Exception {
        Map<String, Object> vector = Json.parseObject(Files.readString(Path.of("../../test-vectors/pq-default/vector.json")));
        return (List<Map<String, Object>>) (Object) vector.get("cases");
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object value) {
        return (Map<String, Object>) value;
    }

    // The core's verdict on one vector case, in the vector's shape.
    private static Map<String, Object> verdict(Map<String, Object> c, boolean optOut) {
        Map<String, Object> keys = map(c.get("keys"));
        Map<String, Object> request = new LinkedHashMap<>();
        request.put("credential", c.get("credential"));
        request.put("now", c.get("now"));
        request.put("publicKey", keys.get("ed25519"));
        if (keys.get("mldsa") != null) request.put("mldsaPublicKey", keys.get("mldsa"));
        if (optOut) request.put("requirePostQuantum", false);
        Map<String, Object> out = new LinkedHashMap<>();
        try {
            Map<String, Object> answer = Json.parseObject(Vouch.verifyDecision(Json.write(request)));
            out.put("valid", answer.get("valid"));
            if (!Boolean.TRUE.equals(answer.get("valid"))) out.put("reason", answer.get("reason"));
        } catch (Vouch.VouchException e) {
            out.put("error", e.getMessage().contains("missing_mldsa_key") ? "missing_mldsa_key" : e.getMessage());
        }
        return out;
    }

    @Test
    void everyCaseOfTheSharedVectorGetsItsVerdict() throws Exception {
        List<Map<String, Object>> cases = cases();
        assertTrue(cases.size() >= 21);
        List<String> wrong = new ArrayList<>();
        for (Map<String, Object> c : cases) {
            for (String which : new String[] {"default", "optOut"}) {
                Map<String, Object> got = verdict(c, "optOut".equals(which));
                Object want = map(c.get("expect")).get(which);
                if (!got.equals(want)) wrong.add(c.get("name") + " (" + which + "): got " + got + ", want " + want);
            }
        }
        assertTrue(wrong.isEmpty(), String.join("\n", wrong));

        // An ML-DSA key in the retired base58btc ("z") spelling is no Multikey here.
        String z = null;
        for (Map<String, Object> c : cases) {
            if ("z-ml-dsa-key".equals(c.get("name"))) z = (String) map(c.get("keys")).get("mldsa");
        }
        assertTrue(z != null && z.startsWith("z"), String.valueOf(z));
        String retired = z;
        assertThrows(RuntimeException.class, () -> Multikey.decode(retired));
    }

    // A verifier that pinned these identities' keys, made new for each check
    // so that no refusal is only the replay check.
    private static boolean accepted(String credential, AgentIdentity... pinned) {
        AgentIdentity fresh = AgentIdentity.create(null);
        for (AgentIdentity each : pinned) fresh.trust(each.did(), each.publicKeyB64(), each.mldsaPublicKeyB64());
        VerifyOutcome said = fresh.verify(credential, StatusCheck.NO_LISTS);
        assertNotEquals("this credential was already used", said.reason());
        return said.valid();
    }

    private static String withProof(Map<String, Object> credential, Object proof) {
        Map<String, Object> out = new LinkedHashMap<>(credential);
        out.put("proof", proof);
        return Json.write(out);
    }

    private static Map<String, Object> relabel(Object proof, String suite) {
        Map<String, Object> out = new LinkedHashMap<>(map(proof));
        out.put("cryptosuite", suite);
        return out;
    }

    @SuppressWarnings("unchecked")
    private static List<Object> proofs(Map<String, Object> credential) {
        return (List<Object>) credential.get("proof");
    }

    private static int bytes(String b64) {
        return Base64.getDecoder().decode(b64).length;
    }

    private static String publicOf(String pairJson) {
        return (String) Json.parseObject(pairJson).get("public_b64");
    }

    @Test
    void aProofSetIsMadeByDefaultAndEveryAttackOnItIsRefused() {
        AgentIdentity issuer = AgentIdentity.create(null);
        AgentIdentity other = AgentIdentity.create(null);
        String good = issuer.sign("read", "files", "a");
        Map<String, Object> credential = Json.parseObject(good);
        List<Object> proofs = proofs(credential);
        assertEquals(Arrays.asList("eddsa-jcs-2022", "mldsa44-jcs-2024"),
                Arrays.asList(map(proofs.get(0)).get("cryptosuite"), map(proofs.get(1)).get("cryptosuite")));
        assertTrue(accepted(good, issuer));
        Object ed = proofs.get(0);
        Object ml = proofs.get(1);

        // Strip a proof, as a list of one and as one object.
        assertFalse(accepted(withProof(credential, List.of(ed)), issuer));
        assertFalse(accepted(withProof(credential, ed), issuer));
        assertFalse(accepted(withProof(credential, List.of(ml)), issuer));
        assertFalse(accepted(withProof(credential, ml), issuer));

        // Swap proofs between two credentials of the same issuer.
        List<Object> second = proofs(Json.parseObject(issuer.sign("read", "files", "b")));
        assertFalse(accepted(withProof(credential, List.of(ed, second.get(1))), issuer));
        assertFalse(accepted(withProof(credential, List.of(second.get(0), ml)), issuer));

        // A tampered byte, in the document or in either proof.
        assertFalse(accepted(good.replace("\"files\"", "\"filez\""), issuer));
        for (int at = 0; at < 2; at++) {
            List<Object> both = new ArrayList<>(proofs);
            Map<String, Object> changed = new LinkedHashMap<>(map(both.get(at)));
            String value = (String) changed.get("proofValue");
            int mid = value.length() / 2;
            changed.put("proofValue", value.substring(0, mid) + (value.charAt(mid) == 'A' ? 'B' : 'A') + value.substring(mid + 1));
            both.set(at, changed);
            assertFalse(accepted(withProof(credential, both), issuer));
        }

        // The wrong ML-DSA key pinned.
        AgentIdentity misled = AgentIdentity.create(null);
        misled.trust(issuer.did(), issuer.publicKeyB64(), other.mldsaPublicKeyB64());
        assertFalse(misled.verify(good));
        assertFalse(AgentIdentity.verifyWith(good, issuer.publicKeyB64(), other.mldsaPublicKeyB64()));
        assertTrue(AgentIdentity.verifyWith(good, issuer.publicKeyB64(), issuer.mldsaPublicKeyB64()));

        // The old composite suite, in the set and alone.
        assertFalse(accepted(withProof(credential, List.of(ed, relabel(ml, "hybrid-eddsa-mldsa44-jcs-2026"))), issuer));
        assertFalse(accepted(withProof(credential, relabel(ml, "hybrid-eddsa-mldsa44-jcs-2026")), issuer));

        // ML-DSA-87 is off, as a label and as a level to sign with.
        assertFalse(accepted(withProof(credential, List.of(ed, relabel(ml, "mldsa87-jcs-2024"))), issuer));
        assertThrows(RuntimeException.class, () -> AgentIdentity.create(null, 300, "mldsa87-jcs-2024"));
        assertThrows(RuntimeException.class, () -> AgentIdentity.create(null, 300, "hybrid-eddsa-mldsa44-jcs-2026"));
    }

    @Test
    void anIdentityAtMlDsa65SignsAtThatLevelAndALevelMismatchIsRefused() {
        AgentIdentity strong = AgentIdentity.create(null, 300, "mldsa65-jcs-2024");
        assertEquals(1952, bytes(strong.mldsaPublicKeyB64()));
        String signed = strong.sign("read", "files", "a");
        Map<String, Object> high = Json.parseObject(signed);
        List<Object> proofs = proofs(high);
        assertEquals("mldsa65-jcs-2024", map(proofs.get(1)).get("cryptosuite"));
        assertTrue(strong.verify(signed));
        assertTrue(accepted(signed, strong));
        assertFalse(accepted(withProof(high, List.of(proofs.get(0), relabel(proofs.get(1), "mldsa44-jcs-2024"))), strong));

        AgentIdentity issuer = AgentIdentity.create(null);
        Map<String, Object> low = Json.parseObject(issuer.sign("read", "files", "a"));
        List<Object> lowProofs = proofs(low);
        assertFalse(accepted(withProof(low, List.of(lowProofs.get(0), relabel(lowProofs.get(1), "mldsa65-jcs-2024"))), issuer));
        AgentIdentity crossed = AgentIdentity.create(null);
        crossed.trust(issuer.did(), issuer.publicKeyB64(), strong.mldsaPublicKeyB64());
        assertFalse(crossed.verify(issuer.sign("read", "files", "b")));

        // Keys of each level, and keys that are none.
        assertEquals(1312, bytes(publicOf(Vouch.generateMldsa())));
        assertEquals(1312, bytes(publicOf(Vouch.generateMldsa(null))));
        assertEquals(1952, bytes(publicOf(Vouch.generateMldsa("ML-DSA-65"))));
        assertEquals(2592, bytes(publicOf(Vouch.generateMldsa("ML-DSA-87"))));
        assertThrows(Vouch.VouchException.class, () -> Vouch.generateMldsa("ML-DSA-12"));
        byte[] strongKey = Base64.getDecoder().decode(strong.mldsaPublicKeyB64());
        assertTrue(Multikey.encodeMldsaPublic(strongKey).startsWith("u"));
        assertEquals("ML-DSA-65", Multikey.decode(Multikey.encodeMldsaPublic(strongKey)).algorithm());
        AgentIdentity picky = AgentIdentity.create(null);
        assertThrows(IllegalArgumentException.class, () -> picky.trust(issuer.did(), issuer.publicKeyB64(), "AAAA"));
        assertThrows(IllegalArgumentException.class,
                () -> picky.trust(issuer.did(), issuer.publicKeyB64(), issuer.publicKeyB64()));
        assertThrows(IllegalArgumentException.class, () -> picky.trust(issuer.did(), issuer.publicKeyB64(), "not base64!"));
    }

    @Test
    void anEd25519OnlyCredentialPassesOnlyTheOptOutAndOnlyWhileNoMlDsaKeyIsKnown() throws Exception {
        AgentIdentity issuer = AgentIdentity.create(null);
        assertEquals("eddsa-jcs-2022",
                map(Json.parseObject(issuer.sign("read", "files", "a", CLASSICAL)).get("proof")).get("cryptosuite"));

        // The stranger trusts the Ed25519 key alone; the checker knows the ML-DSA key too.
        AgentIdentity stranger = AgentIdentity.create(null);
        stranger.trust(issuer.did(), issuer.publicKeyB64());
        AgentIdentity checker = AgentIdentity.create(null);
        checker.trust(issuer.did(), issuer.publicKeyB64(), issuer.mldsaPublicKeyB64());

        assertFalse(stranger.verify(issuer.sign("read", "files", "b", CLASSICAL)));
        assertTrue(stranger.verify(issuer.sign("read", "files", "c", CLASSICAL), StatusCheck.NO_LISTS, false).valid());
        assertFalse(checker.verify(issuer.sign("read", "files", "d", CLASSICAL), StatusCheck.NO_LISTS, false).valid());
        assertFalse(issuer.verify(issuer.sign("read", "files", "e", CLASSICAL), StatusCheck.NO_LISTS, false).valid());
        assertTrue(stranger.verifyWithOptions(issuer.sign("read", "files", "f", CLASSICAL),
                new AgentIdentity.AgentVerifyOptions().requirePostQuantum(false)).valid());
        assertFalse(checker.verifyWithOptions(issuer.sign("read", "files", "g", CLASSICAL),
                new AgentIdentity.AgentVerifyOptions().requirePostQuantum(false)).valid());
        assertFalse(stranger.verifyWithOptions(issuer.sign("read", "files", "h", CLASSICAL),
                new AgentIdentity.AgentVerifyOptions()).valid());

        // An identity with no ML-DSA key signs nothing by default, and says what to do.
        AgentIdentity old = AgentIdentity.create(null, 300, "");
        assertNull(old.mldsaPublicKeyB64());
        assertTrue(assertThrows(RuntimeException.class, () -> old.sign("read", "files", "a")).getMessage()
                .contains("postQuantum(false)"));
        assertTrue(assertThrows(RuntimeException.class, () -> old.delegate(issuer.did(), "read", "files", "a")).getMessage()
                .contains("postQuantum(false)"));
        assertEquals("eddsa-jcs-2022", map(Json.parseObject(old.sign("read", "files", "a", CLASSICAL)).get("proof")).get("cryptosuite"));

        // The defaults, as the shared names list says.
        assertTrue(flag(new AgentIdentity.SignOptions(), "postQuantum"));
        assertTrue(flag(new AgentIdentity.DelegateOptions(), "postQuantum"));
        assertTrue(new ReplicaOptions().postQuantum());
        assertTrue(flag(new AgentIdentity.AgentVerifyOptions(), "requirePostQuantum"));
        assertTrue(new VerifyOptions().requirePostQuantum);
        assertTrue(flag(new SidecarClient.SignOptions(), "postQuantum"));
    }

    // An option's value as the class holds it.
    private static boolean flag(Object options, String name) throws Exception {
        Field field = options.getClass().getDeclaredField(name);
        field.setAccessible(true);
        return field.getBoolean(options);
    }
}
