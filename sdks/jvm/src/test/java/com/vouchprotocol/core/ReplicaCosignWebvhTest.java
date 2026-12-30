package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.jna.Library;
import com.sun.jna.Pointer;
import com.sun.jna.ptr.PointerByReference;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** Replica identities, live authority co-signs and did:webvh create, against the shared vectors and under attack. */
class ReplicaCosignWebvhTest {
    private interface Rules extends Library {
        void vouch_string_free(Pointer s);

        Pointer vouch_identity_rules(String requestJson, PointerByReference err);
    }

    private static final Rules CORE = NativeText.load(Rules.class);

    private static String identityRules(String request) {
        PointerByReference err = new PointerByReference();
        Pointer out = CORE.vouch_identity_rules(request, err);
        if (out == null) {
            String message = NativeText.read(err.getValue());
            CORE.vouch_string_free(err.getValue());
            throw new Vouch.VouchException(message);
        }
        String text = NativeText.read(out);
        CORE.vouch_string_free(out);
        return text;
    }

    private static Map<String, Object> vector(String name) throws IOException {
        Path root = Path.of("").toAbsolutePath();
        while (!Files.isDirectory(root.resolve("test-vectors"))) root = root.getParent();
        return JsonReader.objectStrict(Files.readString(root.resolve("test-vectors/" + name)));
    }

    // A copy that can be changed, since parsed JSON cannot be.
    private static Map<String, Object> editable(String json) {
        return map(copy(JsonReader.parseStrict(json)));
    }

    private static Object copy(Object value) {
        if (value instanceof Map) {
            Map<String, Object> out = new LinkedHashMap<>();
            for (Map.Entry<?, ?> e : ((Map<?, ?>) value).entrySet()) out.put((String) e.getKey(), copy(e.getValue()));
            return out;
        }
        if (value instanceof List) {
            List<Object> out = new ArrayList<>();
            for (Object item : (List<?>) value) out.add(copy(item));
            return out;
        }
        return value;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object value) {
        return (Map<String, Object>) value;
    }

    @SuppressWarnings("unchecked")
    private static List<Object> list(Object value) {
        return (List<Object>) value;
    }

    private static byte[] seed(long n) {
        byte[] seed = new byte[32];
        for (int i = 0; i < 8; i++) seed[31 - i] = (byte) (n >> (8 * i));
        return seed;
    }

    // Ed25519 from the platform, so the core's own signer is not what checks itself.
    private static byte[] sign(byte[] seed, byte[] message) {
        try {
            byte[] prefix = {0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20};
            byte[] der = new byte[48];
            System.arraycopy(prefix, 0, der, 0, 16);
            System.arraycopy(seed, 0, der, 16, 32);
            PrivateKey key = KeyFactory.getInstance("Ed25519").generatePrivate(new PKCS8EncodedKeySpec(der));
            Signature s = Signature.getInstance("Ed25519");
            s.initSign(key);
            s.update(message);
            return s.sign();
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String jwk(String publicB64) {
        String x = Base64.getUrlEncoder().withoutPadding().encodeToString(Base64.getDecoder().decode(publicB64));
        return "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"" + x + "\"}";
    }

    // -- Replica identities ---------------------------------------------------

    @Test
    void everySharedReplicaCase() throws IOException {
        Map<String, Object> v = vector("replica-identity/vector.json");
        int ran = 0;
        for (String name : new String[] {"issue", "act"}) {
            for (Object one : list(v.get(name))) {
                Map<String, Object> c = map(one);
                Map<String, Object> expect = map(c.get("expect"));
                String request = GuardNative.write(c.get("request"));
                if (expect.get("error") != null) {
                    Vouch.VouchException e = assertThrows(Vouch.VouchException.class, () -> identityRules(request));
                    assertEquals(expect.get("error"), e.getMessage(), (String) c.get("name"));
                } else {
                    Map<String, Object> credential = map(editable(identityRules(request)).get("credential"));
                    assertTrue(((String) credential.get("id")).startsWith("urn:uuid:"));
                    String key = (String) map(map(c.get("request")).get("keys")).get("ed25519PublicKey");
                    assertTrue(Vouch.verifyProof(GuardNative.write(credential), key), (String) c.get("name"));
                    credential.put("id", null);
                    map(credential.get("proof")).put("proofValue", null);
                    assertEquals(expect.get("credential"), credential, (String) c.get("name"));
                }
                ran++;
            }
        }
        assertEquals(8, ran);
    }

    @Test
    void aReplicaActsInsideItsGrantAndNoFurther() {
        AgentIdentity parent = AgentIdentity.create(null);
        Map.Entry<AgentIdentity, String> made = parent.issueReplica("read", "crm", "customers");
        AgentIdentity copy = made.getKey();
        String grant = made.getValue();
        assertNotEquals(parent.did(), copy.did());
        Map<String, Object> intent = map(map(JsonReader.objectStrict(grant).get("credentialSubject")).get("intent"));
        assertEquals(parent.did(), intent.get("replicaOf"));
        assertEquals(copy.did(), intent.get("delegatee"));

        AgentIdentity.SignOptions under = new AgentIdentity.SignOptions().parentCredential(grant);
        String action = copy.sign("read", "crm", "customers/7", under);
        AgentIdentity verifier = AgentIdentity.create(null);
        verifier.trust(parent.did(), parent.publicKeyB64(), parent.mldsaPublicKeyB64());
        verifier.trust(copy.did(), copy.publicKeyB64(), copy.mldsaPublicKeyB64());
        assertTrue(verifier.verify(action));
        assertEquals(2, ((List<?>) JsonReader.objectStrict(action).get("proof")).size());
        // The replica remembers its grant: it signs under it with nothing given.
        assertTrue(verifier.verify(copy.sign("read", "crm", "customers/8")));
        assertThrows(RuntimeException.class, () -> copy.sign("read", "crm", "salaries/8"));

        assertThrows(RuntimeException.class, () -> copy.sign("read", "crm", "salaries/7", under));
        assertThrows(RuntimeException.class, () -> copy.sign("delete", "crm", "customers/7", under));
        AgentIdentity other = AgentIdentity.create(null);
        RuntimeException onward = assertThrows(RuntimeException.class, () -> copy.delegate(other.did(), "read", "crm",
                "customers", new AgentIdentity.DelegateOptions().parentCredential(grant)));
        assertTrue(onward.getMessage().contains("replica_chain_too_long"), onward.getMessage());
        assertThrows(RuntimeException.class, () -> other.sign("read", "crm", "customers/7", under));
        assertTrue(AgentIdentity.verifyWith(grant, parent.publicKeyB64(), parent.mldsaPublicKeyB64()));
        assertFalse(AgentIdentity.verifyWith(grant.replace("\"customers\"", "\"salaries\""), parent.publicKeyB64(),
                parent.mldsaPublicKeyB64()));
        assertFalse(AgentIdentity.verifyWith(grant, copy.publicKeyB64(), copy.mldsaPublicKeyB64()));
        assertFalse(AgentIdentity.verifyWith(grant, parent.publicKeyB64(), copy.mldsaPublicKeyB64()), "wrong ML-DSA key");
        // Told to, the grant carries the Ed25519 proof alone.
        String classical = parent.issueReplica("read", "crm", "customers", new ReplicaOptions().postQuantum(false)).getValue();
        assertEquals("eddsa-jcs-2022", map(JsonReader.objectStrict(classical).get("proof")).get("cryptosuite"));
    }

    @Test
    void aReplicaWithTheParentsDidIsRefused() {
        AgentIdentity parent = AgentIdentity.create(null);
        AgentIdentity same = AgentIdentity.load(parent.did(), parent.seedB64(), parent.publicKeyB64());
        RuntimeException e = assertThrows(RuntimeException.class,
                () -> parent.issueReplica("read", "crm", "customers", new ReplicaOptions().replica(same)));
        assertTrue(e.getMessage().contains("a replica needs a DID of its own"));
    }

    @Test
    void aStatusEntryAndALifetimeAreKept() {
        AgentIdentity parent = AgentIdentity.create(null);
        AgentIdentity copy = AgentIdentity.create(null);
        String status = "{\"id\":\"https://s.example.com/l#1\",\"type\":\"BitstringStatusListEntry\",\"statusPurpose\":"
                + "\"revocation\",\"statusListIndex\":\"1\",\"statusListCredential\":\"https://s.example.com/l\"}";
        Map.Entry<AgentIdentity, String> made = parent.issueReplica("read", "crm", "customers",
                new ReplicaOptions().replica(copy).validSeconds(600).credentialStatus(status));
        assertSame(copy, made.getKey());
        Map<String, Object> g = JsonReader.objectStrict(made.getValue());
        assertEquals("1", map(g.get("credentialStatus")).get("statusListIndex"));
        long seconds = Instant.parse((String) g.get("validUntil")).getEpochSecond()
                - Instant.parse((String) g.get("validFrom")).getEpochSecond();
        assertEquals(600, seconds);
        assertThrows(RuntimeException.class,
                () -> parent.issueReplica("read", "crm", "customers", new ReplicaOptions().credentialStatus("7")));
        assertThrows(RuntimeException.class,
                () -> parent.issueReplica("read", "crm", "customers", new ReplicaOptions().credentialStatus("{no")));
    }

    @Test
    void aParentWhoseKeyIsHeldElsewhereSignsAReplicaGrant() {
        AgentIdentity local = AgentIdentity.create(null);
        byte[] localSeed = Base64.getDecoder().decode(local.seedB64());
        AgentIdentity held = AgentIdentity.fromBackend(local.did(), jwk(local.publicKeyB64()), in -> sign(localSeed, in));
        // A key held elsewhere signs the grant with the Ed25519 key alone, once told to.
        RuntimeException pq = assertThrows(RuntimeException.class, () -> held.issueReplica("read", "crm", "customers"));
        assertTrue(pq.getMessage().contains("postQuantum(false)"), pq.getMessage());
        Map.Entry<AgentIdentity, String> made = held.issueReplica("read", "crm", "customers", new ReplicaOptions().postQuantum(false));
        assertTrue(Vouch.verifyProof(made.getValue(), local.publicKeyB64()));
        AgentIdentity bad = AgentIdentity.fromBackend(local.did(), jwk(local.publicKeyB64()), in -> sign(seed(5), in));
        assertThrows(RuntimeException.class, () -> bad.issueReplica("read", "crm", "customers",
                new ReplicaOptions().replica(made.getKey()).postQuantum(false)));
    }

    // -- Live authority co-signs ----------------------------------------------

    @Test
    void everySharedCosignCase() throws IOException {
        Map<String, Object> v = vector("live-cosign/vector.json");
        for (Object one : list(v.get("prepare"))) {
            Map<String, Object> c = map(one);
            String request = GuardNative.write(c.get("request"));
            Object error = map(c.get("expect")).get("error");
            if (error != null) {
                Vouch.VouchException e = assertThrows(Vouch.VouchException.class, () -> Vouch.authorityStateRules(request));
                assertEquals(error, e.getMessage());
            } else {
                assertEquals(c.get("expect"), JsonReader.objectStrict(Vouch.authorityStateRules(request)), (String) c.get("name"));
            }
        }
        for (Object one : list(v.get("build"))) {
            Map<String, Object> c = map(one);
            byte[] key = Base64.getDecoder().decode((String) c.get("seed"));
            String made = LiveCosign.build((String) c.get("authority"), ((Number) c.get("authorityEpoch")).longValue(),
                    in -> sign(key, in), (String) c.get("status"), (String) c.get("nonce"),
                    Instant.parse((String) c.get("created")));
            assertEquals(c.get("expect"), JsonReader.objectStrict(made), (String) c.get("name"));
        }
        int typed = 0;
        for (Object one : list(v.get("verify"))) {
            Map<String, Object> c = map(one);
            Map<String, Object> r = map(c.get("request"));
            Map<String, Object> expect = map(c.get("expect"));
            assertEquals(expect, JsonReader.objectStrict(Vouch.authorityStateRules(GuardNative.write(r))), (String) c.get("name"));
            if (r.get("maxAgeSeconds") instanceof Long) {
                LiveCosign.Result got = LiveCosign.verify(GuardNative.write(r.get("cosign")),
                        Base64.getDecoder().decode((String) r.get("groupPublicKey")), (String) r.get("expectedNonce"),
                        (Long) r.get("maxAgeSeconds"), Instant.parse((String) r.get("now")));
                assertEquals(expect.get("ok"), got.ok(), (String) c.get("name"));
                assertEquals(expect.get("reason"), got.reason(), (String) c.get("name"));
                assertEquals(expect.get("authorityEpoch"), got.authorityEpoch());
                assertEquals(expect.get("status"), got.status());
                typed++;
            }
        }
        assertTrue(typed >= 20);
    }

    @Test
    void aCosignIsGoodOnlyForItsNonceItsWindowAndItsGroup() throws IOException {
        byte[] group = seed(21);
        byte[] groupKey = Base64.getDecoder().decode((String) vector("live-cosign/vector.json").get("groupPublicKey"));
        Instant created = Instant.now();
        String cosign = LiveCosign.build("did:web:treasury.example.com", 4, in -> sign(group, in), "active", "action-1", created);
        assertTrue(LiveCosign.verify(cosign, groupKey, "action-1", 30, created.plusSeconds(1)).ok());
        assertEquals("cosign_nonce_mismatch", LiveCosign.verify(cosign, groupKey, "action-2", 30, created.plusSeconds(1)).reason());
        assertTrue(LiveCosign.verify(cosign, groupKey, "action-1", 30, created.plusSeconds(31)).reason().startsWith("cosign_stale"));
        assertEquals("cosign_future_dated", LiveCosign.verify(cosign, groupKey, "action-1", 30, created.minusSeconds(31)).reason());
        String outsider = LiveCosign.build("did:web:treasury.example.com", 4, in -> sign(seed(22), in), "active", "action-1", created);
        LiveCosign.Result no = LiveCosign.verify(outsider, groupKey, "action-1", 30, created.plusSeconds(1));
        assertFalse(no.ok());
        assertEquals("cosign_signature_invalid", no.reason());
        assertNull(no.authorityEpoch());
        Map<String, Object> changed = editable(cosign);
        changed.put("authorityEpoch", 5L);
        assertEquals("cosign_signature_invalid",
                LiveCosign.verify(GuardNative.write(changed), groupKey, "action-1", 30, created.plusSeconds(1)).reason());
        changed = editable(cosign);
        String pv = (String) changed.get("proofValue");
        changed.put("proofValue", pv.substring(0, pv.length() - 2) + (pv.endsWith("11") ? "22" : "11"));
        assertFalse(LiveCosign.verify(GuardNative.write(changed), groupKey, "action-1", 30, created.plusSeconds(1)).ok());
        assertEquals("cosign_malformed", LiveCosign.verify("{not json", groupKey, "action-1").reason());
        assertEquals("cosign_bad_key", LiveCosign.verify(cosign, new byte[31], "action-1", 30, created.plusSeconds(1)).reason());
        String a = LiveCosign.build("did:web:a.example", 1, in -> sign(group, in));
        String b = LiveCosign.build("did:web:a.example", 1, in -> sign(group, in), "active", "", null);
        assertEquals(32, ((String) JsonReader.objectStrict(a).get("nonce")).length());
        assertNotEquals(JsonReader.objectStrict(a).get("nonce"), JsonReader.objectStrict(b).get("nonce"));
    }

    @Test
    void aSignFunctionThatFailsNeverGivesACosign() {
        assertThrows(Vouch.VouchException.class, () -> LiveCosign.build("did:web:a.example", 1, in -> {
            throw new IllegalStateException("quorum not reached");
        }));
        assertThrows(Vouch.VouchException.class, () -> LiveCosign.build("did:web:a.example", 1, in -> new byte[10]));
        assertThrows(Vouch.VouchException.class, () -> LiveCosign.build("did:web:a.example", 1, in -> null));
        assertThrows(Vouch.VouchException.class,
                () -> LiveCosign.build("did:web:a.example", 1, in -> new byte[64], "paused", null, null));
        assertThrows(Vouch.VouchException.class, () -> LiveCosign.build("did:web:a.example", -1, in -> new byte[64]));
    }

    // -- did:webvh create -------------------------------------------------------

    private static Map<String, Object> verifyLog(String did, String log, String now) {
        Map<String, Object> request = new LinkedHashMap<>();
        request.put("did", did);
        request.put("log", log);
        request.put("now", now);
        return JsonReader.objectStrict(Vouch.verifyDidWebvhLog(GuardNative.write(request)));
    }

    @Test
    void everySharedCreateCase() throws IOException {
        int ran = 0;
        for (Object one : list(vector("did-webvh/vector.json").get("create"))) {
            Map<String, Object> c = map(one);
            List<String> path = new ArrayList<>();
            for (Object p : list(c.get("path"))) path.add((String) p);
            DidWebvh.Created made = DidWebvh.createLog(seed((Long) c.get("seed")), (String) c.get("domain"), path,
                    Instant.parse((String) c.get("now")));
            Map<String, Object> expected = map(c.get("expected"));
            assertEquals(expected.get("did"), made.did());
            assertEquals(expected.get("url"), made.url());
            assertEquals(expected.get("log"), made.log());
            Map<String, Object> resolved = verifyLog(made.did(), made.log(), (String) c.get("now"));
            assertNull(resolved.get("error"));
            assertEquals(made.did(), map(resolved.get("document")).get("id"));
            ran++;
        }
        assertEquals(3, ran);
    }

    @Test
    void aChangedLogIsRefused() {
        String now = "2026-01-01T00:00:00Z";
        DidWebvh.Created made = DidWebvh.createLog(seed(7), "example.com", null, Instant.parse(now));
        Map<String, Object> entry = editable(made.log().trim());
        String vid = (String) entry.get("versionId");
        entry.put("versionId", vid.substring(0, vid.length() - 1) + (vid.endsWith("a") ? "b" : "a"));
        assertNotNull(verifyLog(made.did(), GuardNative.write(entry) + "\n", now).get("error"));

        Map<String, Object> second = editable(made.log().trim());
        second.put("versionId", "2-QmUni12HE8NGkk9eSmijWiRnJKQqRh7A3mCQQanpKCa6hq");
        second.put("versionTime", "2026-01-01T00:00:01Z");
        assertNotNull(verifyLog(made.did(), made.log() + GuardNative.write(second) + "\n", "2026-01-01T00:00:02Z").get("error"));

        DidWebvh.Created other = DidWebvh.createLog(seed(8), "example.com", null, Instant.parse(now));
        assertNotNull(verifyLog(made.did(), other.log(), now).get("error"));
    }

    @Test
    void badDomainsSeedsAndKeysAreRefused() {
        for (String domain : new String[] {"localhost", "127.0.0.1", "example", "exa/mple.com", "a.com:1:2"}) {
            Vouch.VouchException e = assertThrows(Vouch.VouchException.class, () -> DidWebvh.createLog(seed(1), domain));
            assertTrue(e.getMessage().startsWith("invalidDid"), e.getMessage());
        }
        assertThrows(Vouch.VouchException.class,
                () -> DidWebvh.createLog(seed(1), "example.com", List.of("..", "x"), null));
        assertThrows(Vouch.VouchException.class, () -> DidWebvh.createLog(new byte[31], "example.com"));
        assertThrows(Vouch.VouchException.class, () -> DidWebvh.createLog((byte[]) null, "example.com"));

        AgentIdentity agent = AgentIdentity.create(null);
        DidWebvh.Created own = DidWebvh.createLog(agent, "example.com", null, null);
        assertTrue(own.did().startsWith("did:webvh:"));
        byte[] agentSeed = Base64.getDecoder().decode(agent.seedB64());
        AgentIdentity held = AgentIdentity.fromBackend(agent.did(), jwk(agent.publicKeyB64()), in -> sign(agentSeed, in));
        assertThrows(Vouch.VouchException.class, () -> DidWebvh.createLog(held, "example.com", null, null));
    }
}
