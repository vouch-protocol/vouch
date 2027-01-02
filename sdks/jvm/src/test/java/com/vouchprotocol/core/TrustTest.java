package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

/** The trust data calls against the shared answers, and what they refuse. */
@SuppressWarnings("unchecked")
class TrustTest {

    private static Map<String, Object> load(String name) {
        try {
            return JsonReader.objectStrict(Files.readString(Path.of("../../test-vectors/" + name)));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static final Map<String, Object> VECTORS = load("trust-wrappers/vector.json");

    private static Map<String, Object> obj(Object v, String key) {
        return (Map<String, Object>) ((Map<String, Object>) v).get(key);
    }

    private static List<Object> list(Object v, String key) {
        return (List<Object>) ((Map<String, Object>) v).get(key);
    }

    private static String text(Object v, String key) {
        return (String) ((Map<String, Object>) v).get(key);
    }

    private static long whole(Object v) {
        return ((Number) v).longValue();
    }

    private static byte[] bytes(Object v, String key) {
        return Base64.getDecoder().decode(text(v, key));
    }

    private static String write(Object v) {
        return GuardNative.write(v);
    }

    private static void same(String expected, Executable run) {
        assertEquals(expected, assertThrows(RuntimeException.class, run).getMessage());
    }

    @Test
    void keysReadAsTheReferenceWritesThem() {
        Map<String, Object> multikey = obj(VECTORS, "multikey");
        for (String name : new String[] {"ed25519", "mldsa", "slhdsa128"}) {
            byte[] key = bytes(obj(multikey, name), "publicKey");
            String encoded = name.equals("ed25519") ? Multikey.encodeEd25519Public(key)
                    : name.equals("mldsa") ? Multikey.encodeMldsaPublic(key)
                    : Multikey.encodeSlhdsa128Public(key);
            assertEquals(text(obj(multikey, name), "text"), encoded);
            assertArrayEquals(key, Multikey.decode(encoded).publicKey());
        }
        for (Object refused : list(multikey, "refused")) {
            same(text(refused, "error"), () -> Multikey.decode(text(refused, "text")));
        }
        Map<String, Object> didKey = obj(VECTORS, "did_key");
        assertEquals(text(didKey, "did"), DidKey.didKeyFromEd25519Public(bytes(didKey, "publicKey")));
        assertArrayEquals(bytes(didKey, "publicKey"), DidKey.ed25519PublicFromDidKey(text(didKey, "did")));
        assertThrows(Vouch.VouchException.class, () -> DidKey.didKeyFromEd25519Public(new byte[32]));
        same("Ed25519 public key must be 32 bytes", () -> DidKey.didKeyFromEd25519Public(new byte[31]));
        same("not a did:key identifier", () -> DidKey.ed25519PublicFromDidKey("did:web:a.example"));
    }

    @Test
    void timesReadOneWay() {
        Map<String, Object> time = load("time/vector.json");
        for (Object c : list(time, "parse")) {
            String input = text(c, "input");
            boolean valid = (Boolean) ((Map<String, Object>) c).get("valid");
            assertEquals(valid, ProtocolTime.isProtocolTime(input), input);
            if (!valid) continue;
            Instant at = ProtocolTime.parseProtocolTime(input);
            assertEquals(whole(((Map<String, Object>) c).get("epoch_seconds")), at.getEpochSecond());
            assertEquals(whole(((Map<String, Object>) c).get("nanos")), at.getNano());
        }
        for (Object c : list(time, "window")) {
            Object skew = ((Map<String, Object>) c).get("clockSkewSeconds");
            assertEquals(text(c, "expected"), ProtocolTime.windowState(text(c, "now"), text(c, "validFrom"),
                    text(c, "validUntil"), skew == null ? 0 : whole(skew)));
        }
        assertEquals("1970-01-01T00:00:00Z", ProtocolTime.formatProtocolTime(Instant.EPOCH));
        assertThrows(ProtocolTime.ProtocolTimeException.class, () -> ProtocolTime.checkClockSkew(121));
        assertThrows(ProtocolTime.ProtocolTimeException.class,
                () -> ProtocolTime.parseProtocolTime("2026-01-01T00:00:00Z\n"));
    }

    @Test
    void statusListsMatchAndRefuse() {
        Map<String, Object> v = obj(VECTORS, "status_list");
        String id = text(v, "id");
        StatusList list = new StatusList(id);
        for (Object i : list(v, "set")) list.revoke(whole(i));
        for (Object i : list(v, "allocated")) assertEquals(whole(i), list.allocateIndex());
        assertEquals(obj(v, "state"), JsonReader.objectStrict(list.toStateDict()));
        String issuer = text(obj(v, "credential"), "issuer");
        String built = StatusList.buildStatusListCredential(issuer, list, 30 * 24 * 60 * 60,
                ProtocolTime.parseProtocolTime(text(v, "validFrom")), null);
        assertEquals(obj(v, "credential"), JsonReader.objectStrict(built));
        assertEquals(obj(v, "entry"), JsonReader.objectStrict(StatusList.buildStatusListEntry(id, 7)));

        StatusList again = StatusList.fromStateDict(write(obj(v, "state")));
        assertTrue(again.isSet(131071));
        assertFalse(again.isSet(131070));
        assertEquals(3, again.allocateIndex());
        again.reinstate(0);
        assertFalse(again.getStatus(0));

        Map<String, Object> e = obj(v, "errors");
        same(text(e, "purpose"), () -> new StatusList(id, "other"));
        same(text(e, "short"), () -> new StatusList(id, "revocation", 8));
        same(text(e, "odd"), () -> new StatusList(id, "revocation", 131073));
        same(text(e, "noId"), () -> new StatusList(""));
        same(text(e, "index"), () -> list.revoke(131072));
        same(text(e, "negative"), () -> list.revoke(-1));
        same(text(e, "entryIndex"), () -> StatusList.buildStatusListEntry(id, -1));
        same(text(e, "entryUrl"), () -> StatusList.buildStatusListEntry("", 1));
        same(text(e, "validSeconds"), () -> StatusList.buildStatusListCredential(issuer, list, 0, null, null));
        assertThrows(StatusList.StatusListException.class, () -> StatusList.decode("junk", id, "revocation"));
        same("state must be a dict", () -> StatusList.fromStateDict("[]"));

        Map<String, Object> shared = load("bitstring-status-list/vector.json");
        StatusList other = new StatusList(text(shared, "status_list_id"));
        for (Object i : list(shared, "revoked_indices")) other.revoke(whole(i));
        assertEquals(text(shared, "expected_encoded_list"), other.encode());
    }

    private static LivePass.Options at(String time) {
        LivePass.Options options = new LivePass.Options();
        options.at = ProtocolTime.parseProtocolTime(time);
        // The shared live passes have the Ed25519 signature alone.
        options.requirePostQuantum = false;
        return options;
    }

    @Test
    void livePassesMatchTheReference() {
        Map<String, Object> v = obj(VECTORS, "livePass");
        for (Object c : list(v, "cases")) {
            String key = text(c, "key");
            LivePass.Check got = LivePass.verify(write(obj(c, "livePass")),
                    key.isEmpty() ? null : key, at(text(c, "now")));
            assertEquals(((Map<String, Object>) c).get("ok"), got.ok, text(c, "name"));
            assertEquals(text(c, "reason"), got.reason, text(c, "name"));
        }
        Map<String, Object> q = obj(v, "quorum");
        List<String> dids = new ArrayList<>();
        for (Object did : list(q, "vitals")) dids.add((String) did);
        String livePass = write(obj(q, "livePass"));
        LivePass.Check two = LivePass.verifyQuorum(livePass, dids, 2, at(text(q, "now")));
        assertFalse(two.ok);
        assertEquals(text(q, "reason"), two.reason);
        assertTrue(LivePass.verifyQuorum(livePass, dids, 1, at(text(q, "now"))).ok);
        same("threshold must be a whole number from 1 to 2",
                () -> LivePass.verifyQuorum(livePass, dids, 3, new LivePass.Options()));
        assertEquals("live_pass_malformed:not plain JSON", LivePass.verify("{", dids.get(0)).reason);

        Map<String, Object> t = obj(v, "trust");
        LivePass.TrustEvaluation trust = LivePass.evaluateTrust(write(obj(t, "livePass")), 0.5,
                ProtocolTime.parseProtocolTime(text(t, "now")));
        assertEquals(((Number) t.get("trust")).doubleValue(), trust.trust, 1e-12);
        assertEquals(t.get("passed"), trust.passed);
        assertThrows(LivePass.TrustEntropyException.class,
                () -> LivePass.evaluateTrust("{}", 0.5, null));
        assertThrows(LivePass.TrustEntropyException.class,
                () -> LivePass.evaluateTrust(write(obj(t, "livePass")), -1, null));
    }

    @Test
    void narrowingGivesTheSharedVerdicts() {
        for (Object c : list(load("delegation-attenuation/vector.json"), "cases")) {
            Map<String, Object> one = (Map<String, Object>) c;
            if (one.containsKey("inflate")) continue;
            String request = one.containsKey("requestJson") ? text(c, "requestJson") : write(one.get("request"));
            Map<String, Object> got = JsonReader.objectStrict(Attenuation.validateChainJson(request));
            for (Map.Entry<String, Object> want : obj(c, "expect").entrySet()) {
                assertEquals(want.getValue(), got.get(want.getKey()), text(c, "name") + ": " + want.getKey());
            }
        }
        Attenuation.Options options = new Attenuation.Options();
        options.nowIso = "2026-07-01T00:00:00Z";
        assertFalse(Attenuation.validateChain(List.of(), options).valid);
        assertEquals("malformed_delegation",
                Attenuation.validateChain(List.of("{\"a\":1},{\"b\":2}"), options).code);
        assertEquals("malformed_delegation",
                Attenuation.validateChain(List.of("{\"issuer\":\"a\",\"issuer\":\"b\"}"), options).code);
    }

    private static int proofs(String credential) {
        Object proof = JsonReader.objectStrict(credential).get("proof");
        return proof instanceof List ? ((List<?>) proof).size() : 1;
    }

    private static RootOfTrust.ChainOptions chainOptions(Map<String, String> pins, boolean requirePostQuantum) {
        RootOfTrust.ChainOptions options = new RootOfTrust.ChainOptions();
        options.mldsaKeys = pins;
        options.requirePostQuantum = requirePostQuantum;
        return options;
    }

    // The shared identity-chain pinned-keys vector: a pinned key finds a DID's
    // key and never makes that DID a starting point for the action's grants.
    @Test
    void aPinnedKeyFindsAKeyAndNeverStartsAChain() {
        Map<String, Object> v = load("identity-chain-pins/vector.json");
        Map<String, String> pins = new java.util.HashMap<>();
        obj(v, "pinnedKeysBase64").forEach((did, key) -> pins.put(did, (String) key));
        List<Object> cases = list(v, "cases");
        assertEquals(5, cases.size());
        for (Object c : cases) {
            String name = text(c, "name");
            String root = text(c, "trustedRoot");
            String recognized = write(obj(c, "recognized"));
            String identity = write(obj(c, "identity"));
            RootOfTrust.ChainOptions options = chainOptions(null, false);
            options.actionCredential = write(obj(c, "action"));
            options.pinnedKeys = pins;
            options.replay = false;
            RootOfTrust.ChainResult got = RootOfTrust.verifyIdentityChain(identity, recognized, root, options);
            Map<String, Object> expected = obj(c, "expected");
            assertEquals(expected.get("ok"), got.ok, name + ": " + got.reason);
            assertEquals(expected.get("reason"), got.reason, name);
            if (name.equals("did_web_agent_pinned_key_no_chain_passes")) {
                Map<String, String> unpinned = new java.util.HashMap<>(pins);
                unpinned.remove("did:web:agent.example");
                options.pinnedKeys = unpinned;
                assertFalse(RootOfTrust.verifyIdentityChain(identity, recognized, root, options).ok);
                Map<String, String> wrong = new java.util.HashMap<>(pins);
                wrong.put("did:web:agent.example", pins.get("did:web:pinned.example"));
                options.pinnedKeys = wrong;
                assertFalse(RootOfTrust.verifyIdentityChain(identity, recognized, root, options).ok);
            }
            if (name.equals("pinned_did_web_root_named_as_trusted_root_passes")) {
                Map<String, String> unpinned = new java.util.HashMap<>(pins);
                unpinned.remove("did:web:root.example");
                options.pinnedKeys = unpinned;
                assertFalse(RootOfTrust.verifyIdentityChain(identity, recognized, root, options).ok);
            }
        }
    }

    @Test
    void theRootOfTrustChainHoldsAndAnActionIsUsedOnce() {
        Map<String, Object> v = load("root-of-trust/vector.json");
        String root = text(v, "trustedRoot");
        String identity = write(obj(v, "agentIdentity"));
        String recognized = write(obj(v, "recognizedIssuer"));
        // The shared chain carries the Ed25519 proof alone.
        RootOfTrust.ChainOptions classical = chainOptions(null, false);
        RootOfTrust.ChainResult got = RootOfTrust.verifyIdentityChain(identity, recognized, root, classical);
        assertTrue(got.ok, got.reason);
        assertEquals(root, got.rootDid);
        assertEquals("recognized_issuer_post_quantum_required",
                RootOfTrust.verifyIdentityChain(identity, recognized, root).reason);
        assertFalse(RootOfTrust.verifyIdentityChain(identity, recognized, "did:key:z6Mkother", classical).ok);
        assertFalse(RootOfTrust.verifyIdentityChain(identity, recognized, "", classical).ok);
        assertFalse(RootOfTrust.verifyIdentityChain(recognized, identity, root, classical).ok);
        assertEquals("malformed_request", RootOfTrust.verifyIdentityChain("{", recognized, root, classical).reason);
        assertTrue(identity.contains("shopping"));
        assertFalse(RootOfTrust.verifyIdentityChain(identity.replace("shopping", "shipping"), recognized, root, classical).ok);

        // Build the whole chain here, with both proofs, act under it, and use
        // the action once.
        AgentIdentity rootKey = RootOfTrust.generateDidKeyIdentity();
        AgentIdentity issuer = RootOfTrust.generateDidKeyIdentity();
        AgentIdentity agent = RootOfTrust.generateDidKeyIdentity();
        String rootCredential = RootOfTrust.buildRootOfTrust(rootKey, "Test root", null, null);
        String rec = RootOfTrust.buildRecognizedIssuer(rootKey, issuer.did(), null, null);
        String id = RootOfTrust.buildAgentIdentityCredential(issuer, agent.did(), "{\"owner\":\"Acme\"}", null);
        assertEquals(2, proofs(rootCredential));
        assertEquals(2, proofs(rec));
        assertEquals(2, proofs(id));
        // A did:key names only its Ed25519 key: the ML-DSA keys are pinned.
        Map<String, String> pins = new java.util.HashMap<>();
        for (AgentIdentity a : List.of(rootKey, issuer, agent)) pins.put(a.did(), a.mldsaPublicKeyB64());
        RootOfTrust.ChainOptions pinned = chainOptions(pins, true);
        pinned.rootCredential = rootCredential;
        RootOfTrust.ChainResult chain = RootOfTrust.verifyIdentityChain(id, rec, rootKey.did(), pinned);
        assertTrue(chain.ok, chain.reason);
        assertEquals(agent.did(), chain.agentDid);
        assertEquals(issuer.did(), chain.issuerDid);
        // No pins: the ML-DSA proofs cannot be checked, with the opt-out too.
        assertEquals("recognized_issuer_mldsa_key_missing", RootOfTrust.verifyIdentityChain(id, rec, rootKey.did()).reason);
        assertEquals("recognized_issuer_mldsa_key_missing",
                RootOfTrust.verifyIdentityChain(id, rec, rootKey.did(), classical).reason);
        // The wrong ML-DSA key for the issuer.
        Map<String, String> crossed = new java.util.HashMap<>(pins);
        crossed.put(issuer.did(), agent.mldsaPublicKeyB64());
        assertEquals("identity_proof_invalid",
                RootOfTrust.verifyIdentityChain(id, rec, rootKey.did(), chainOptions(crossed, true)).reason);
        // The ML-DSA proof stripped from the identity: refused while its key
        // is pinned, even with the opt-out.
        Map<String, Object> cut = new java.util.LinkedHashMap<>(JsonReader.objectStrict(id));
        cut.put("proof", ((List<Object>) cut.get("proof")).get(0));
        for (boolean require : new boolean[] {true, false}) {
            assertEquals("identity_post_quantum_required", RootOfTrust.verifyIdentityChain(
                    write(cut), rec, rootKey.did(), chainOptions(pins, require)).reason);
        }
        // A pin that is not an ML-DSA key is the caller's mistake.
        Map<String, String> bad = new java.util.HashMap<>(pins);
        bad.put(issuer.did(), "AAAA");
        assertThrows(RuntimeException.class,
                () -> RootOfTrust.verifyIdentityChain(id, rec, rootKey.did(), chainOptions(bad, true)));

        // The opt-out builds Ed25519-only credentials, which the opt-out accepts.
        RootOfTrust.BuildOptions ed25519Only = new RootOfTrust.BuildOptions();
        ed25519Only.postQuantum = false;
        String rec1 = RootOfTrust.buildRecognizedIssuer(rootKey, issuer.did(), null, ed25519Only);
        String id1 = RootOfTrust.buildAgentIdentityCredential(issuer, agent.did(), "{\"owner\":\"Acme\"}", ed25519Only);
        assertEquals(1, proofs(rec1));
        assertTrue(RootOfTrust.verifyIdentityChain(id1, rec1, rootKey.did(), classical).ok);
        assertEquals("recognized_issuer_post_quantum_required", RootOfTrust.verifyIdentityChain(id1, rec1, rootKey.did()).reason);
        // A signer with no ML-DSA key: refused by default, and told how to opt out.
        AgentIdentity plain = AgentIdentity.create(null, 300, "");
        Vouch.VouchException said = assertThrows(Vouch.VouchException.class,
                () -> RootOfTrust.buildRecognizedIssuer(plain, issuer.did(), null, null));
        assertTrue(said.getMessage().contains("holds no post-quantum key"), said.getMessage());
        assertTrue(said.getMessage().contains("postQuantum = false"), said.getMessage());
        assertEquals(1, proofs(RootOfTrust.buildRecognizedIssuer(plain, issuer.did(), null, ed25519Only)));

        // The action: checked as verify checks a credential, post-quantum by
        // default, with the agent's pinned ML-DSA key.
        RootOfTrust.ChainOptions options = chainOptions(pins, true);
        options.actionCredential = agent.sign("read", "crm", "customers/1", new AgentIdentity.SignOptions().postQuantum(false));
        assertEquals("action_proof_invalid", RootOfTrust.verifyIdentityChain(id, rec, rootKey.did(), options).reason);
        options.actionCredential = agent.sign("read", "crm", "customers/1");
        RootOfTrust.ChainResult acted = RootOfTrust.verifyIdentityChain(id, rec, rootKey.did(), options);
        assertTrue(acted.ok, acted.reason);
        assertEquals("this credential was already used", RootOfTrust.verifyIdentityChain(id, rec, rootKey.did(), options).reason);
        Map<String, String> unpinned = new java.util.HashMap<>(pins);
        unpinned.remove(agent.did());
        RootOfTrust.ChainOptions noAgentKey = chainOptions(unpinned, true);
        noAgentKey.actionCredential = agent.sign("read", "crm", "customers/1");
        assertEquals("action_proof_invalid", RootOfTrust.verifyIdentityChain(id, rec, rootKey.did(), noAgentKey).reason);
        options.actionCredential = issuer.sign("read", "crm", "customers/1");
        assertFalse(RootOfTrust.verifyIdentityChain(id, rec, rootKey.did(), options).ok);
        RootOfTrust.ChainOptions revoked = chainOptions(pins, true);
        revoked.isRevoked = c -> c.equals(id);
        assertFalse(RootOfTrust.verifyIdentityChain(id, rec, rootKey.did(), revoked).ok);
        assertFalse(RootOfTrust.verifyIdentityChain(id, rec, agent.did(), chainOptions(pins, true)).ok);
        RootOfTrust.BuildOptions none = new RootOfTrust.BuildOptions();
        none.validSeconds = 0L;
        assertThrows(Vouch.VouchException.class,
                () -> RootOfTrust.buildRecognizedIssuer(rootKey, issuer.did(), null, none));
        assertThrows(Vouch.VouchException.class,
                () -> RootOfTrust.buildAgentIdentityCredential(issuer, issuer.did(), "{\"a\":1}", null));
        assertThrows(Vouch.VouchException.class,
                () -> RootOfTrust.buildAgentIdentityCredential(issuer, agent.did(), "{}", null));
    }
}
