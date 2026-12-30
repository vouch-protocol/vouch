package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.jna.Library;
import com.sun.jna.Pointer;
import com.sun.jna.ptr.PointerByReference;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.BiFunction;
import java.util.function.Function;
import org.junit.jupiter.api.Test;

/**
 * Post-quantum by default for calls, signed functions, fleets, media
 * identities and the rules: both proofs are made, both are needed, and each
 * place has its opt-out.
 */
@SuppressWarnings("unchecked")
class PqGapsTest {

    private interface Signing extends Library {
        Pointer vouch_ed25519_sign(String seedB64, String messageB64, PointerByReference err);
    }

    private static int proofs(Object credential) {
        Map<String, Object> doc = credential instanceof String
                ? JsonReader.objectStrict((String) credential) : (Map<String, Object>) credential;
        Object proof = doc.get("proof");
        return proof instanceof List ? ((List<?>) proof).size() : 1;
    }

    // An identity whose Ed25519 key is held elsewhere: here a seed the test keeps.
    private static AgentIdentity heldElsewhere() {
        Map<String, Object> pair = JsonReader.object(Vouch.generateEd25519());
        String seed = (String) pair.get("seed_b64");
        String did = (String) pair.get("did_key");
        Signing core = NativeText.load(Signing.class);
        return AgentIdentity.fromBackend(did, did.substring(8), input -> Base64.getDecoder().decode(NativeText.read(
                core.vouch_ed25519_sign(seed, Base64.getEncoder().encodeToString(input), new PointerByReference()))));
    }

    private static AgentIdentity ed25519Only() {
        return AgentIdentity.create(null, 300, "");
    }

    private static final String PAGE = "{\"tools\":[{\"name\":\"read\",\"inputSchema\":{\"type\":\"object\"},"
            + "\"_meta\":{\"com.vouch-protocol/intent\":{\"resource\":\"customers\"}}}]}";

    @Test
    void callsCarryBothProofsAndSayHowToOptOut() {
        List<McpSession.ToolRequest> sent = new ArrayList<>();
        McpSession session = new McpSession(cursor -> PAGE, request -> {
            sent.add(request);
            return "{}";
        });
        Function<Integer, Integer> sentProofs = i -> proofs(
                JsonReader.objectStrict(sent.get(sent.size() - 1).meta).get("com.vouch-protocol/credential"));
        AgentIdentity agent = AgentIdentity.create((String) null);
        agent.call(session, "read", "{}", "crm", null);
        assertEquals(2, sentProofs.apply(0));
        agent.call(session, "read", "{}", "crm", null, false);
        assertEquals(1, sentProofs.apply(0));
        for (AgentIdentity who : List.of(ed25519Only(), heldElsewhere())) {
            int before = sent.size();
            CallNotSentException refused = assertThrows(CallNotSentException.class,
                    () -> who.call(session, "read", "{}", "crm", null));
            assertTrue(refused.getMessage().contains("postQuantum(false)"), refused.getMessage());
            assertEquals(before, sent.size());
            who.call(session, "read", "{}", "crm", null, false);
            assertEquals(1, sentProofs.apply(0));
        }

        // Signed functions: the same rule, and a refused call does not run.
        int[] ran = {0};
        String[] credential = {null};
        Function<Object[], Map<String, Function<String, String>>> tools = a -> {
            Map<String, BiFunction<String, String, String>> fns = new LinkedHashMap<>();
            fns.put("read", (arguments, signed) -> {
                ran[0]++;
                credential[0] = signed;
                return "";
            });
            return VouchTools.signTools((AgentIdentity) a[0], fns, new VouchTools.SignToolsOptions()
                    .target("crm").resource("customers").postQuantum((Boolean) a[1]));
        };
        tools.apply(new Object[] {agent, true}).get("read").apply("{}");
        assertEquals(2, proofs(credential[0]));
        tools.apply(new Object[] {agent, false}).get("read").apply("{}");
        assertEquals(1, proofs(credential[0]));
        for (AgentIdentity who : List.of(ed25519Only(), heldElsewhere())) {
            int before = ran[0];
            SigningRefusedException refused = assertThrows(SigningRefusedException.class,
                    () -> tools.apply(new Object[] {who, true}).get("read").apply("{}"));
            assertTrue(refused.getMessage().contains("postQuantum(false)"), refused.getMessage());
            assertEquals(before, ran[0]);
            tools.apply(new Object[] {who, false}).get("read").apply("{}");
            assertEquals(before + 1, ran[0]);
        }
    }

    private static VouchFleet.ChainResult chain(String grant, String action, Map<String, String> roots,
            Map<String, String> pins, boolean requirePostQuantum) {
        return VouchFleet.verifyDelegatedChain(List.of(grant, action), roots, null, 30, null, null, null, true, null,
                pins, requirePostQuantum);
    }

    @Test
    void fleetChainsNeedTheirPinnedMldsaKeys() {
        AgentIdentity root = AgentIdentity.create((String) null);
        AgentIdentity device = AgentIdentity.create((String) null);
        String grant = VouchFleet.enrollDevice(root, device.did(), "read", "depot", "shelves");
        String action = device.sign("read", "depot", "shelves/3", new AgentIdentity.SignOptions().parentCredential(grant));
        assertEquals(2, proofs(grant));
        assertEquals(2, proofs(action));
        Map<String, String> roots = Map.of(root.did(), root.publicKeyB64());
        Map<String, String> pins = Map.of(root.did(), root.mldsaPublicKeyB64(), device.did(), device.mldsaPublicKeyB64());

        VouchFleet.ChainResult good = chain(grant, action, roots, pins, true);
        assertTrue(good.ok, good.reason);
        assertEquals("credential 0 needs an ML-DSA key", chain(grant, action, roots, null, true).reason);
        assertFalse(chain(grant, action, roots, null, false).ok);
        // The wrong ML-DSA key for the device.
        Map<String, String> crossed = new HashMap<>(pins);
        crossed.put(device.did(), root.mldsaPublicKeyB64());
        assertFalse(chain(grant, action, roots, crossed, true).ok);
        // The ML-DSA proof stripped from the action: refused while the device's
        // key is known, with the opt-out too.
        Map<String, Object> cut = new LinkedHashMap<>(JsonReader.objectStrict(action));
        cut.put("proof", ((List<Object>) cut.get("proof")).get(0));
        assertFalse(chain(grant, GuardNative.write(cut), roots, pins, true).ok);
        assertFalse(chain(grant, GuardNative.write(cut), roots, pins, false).ok);
        // A pin that is not an ML-DSA key is the caller's mistake.
        assertThrows(RuntimeException.class, () -> chain(grant, action, roots, Map.of(root.did(), "AAAA"), true));

        // Ed25519 alone: refused by default, accepted with the opt-out.
        String grant1 = VouchFleet.enrollDevice(root, device.did(), "read", "depot", "shelves", 3600, false);
        String action1 = device.sign("read", "depot", "shelves/3",
                new AgentIdentity.SignOptions().parentCredential(grant1).postQuantum(false));
        assertEquals(1, proofs(grant1));
        assertFalse(chain(grant1, action1, roots, null, true).ok);
        assertFalse(VouchFleet.verifyDelegatedChain(List.of(grant1, action1), roots).ok);
        assertTrue(chain(grant1, action1, roots, null, false).ok);

        // A root that cannot add the ML-DSA proof is told how to opt out.
        for (AgentIdentity who : List.of(ed25519Only(), heldElsewhere())) {
            Vouch.VouchException refused = assertThrows(Vouch.VouchException.class,
                    () -> VouchFleet.enrollDevice(who, device.did(), "read", "depot", "shelves"));
            assertTrue(refused.getMessage().contains("postQuantum false"), refused.getMessage());
        }
        assertEquals(1, proofs(VouchFleet.enrollDevice(ed25519Only(), device.did(), "read", "depot", "shelves", 3600, false)));
    }

    @Test
    void rulesPinEachKeyOnce() {
        AgentIdentity boss = AgentIdentity.create((String) null);
        AgentIdentity helper = AgentIdentity.create((String) null);
        String ml = Multikey.encodeMldsaPublic(Base64.getDecoder().decode(boss.mldsaPublicKeyB64()));
        String ed = boss.did().substring("did:key:".length());
        Function<Rules, Map<String, Object>> pinOf = rules -> (Map<String, Object>) ((Map<String, Object>)
                ((Map<String, Object>) JsonReader.objectStrict(rules.toJson()).get("trust")).get("keys")).get(boss.did());
        Map<String, Object> pin = pinOf.apply(new Rules().target("crm").trustKey(boss.did(), ed, ml));
        assertEquals(ed, pin.get("ed25519"));
        assertEquals(ml, pin.get("mldsa"));
        assertEquals(pin, pinOf.apply(new Rules().target("crm").trustKey(boss)));
        assertNull(pinOf.apply(new Rules().target("crm").trustKey(boss.did(), ed)).get("mldsa"));
        PolicyException twice = assertThrows(PolicyException.class,
                () -> new Rules().target("crm").trustKey(boss.did(), ed, ml).trustKey(boss));
        assertEquals("the keys of " + boss.did() + " are pinned twice: pin them once", twice.getMessage());

        // The README's guard: the caller's ML-DSA key pinned, the call runs.
        Guard gate = new Guard(new Rules().target("crm").issuers(helper.did()).trustKey(helper)
                .allow("read_customer", "customers/**"));
        Decision allowed = gate.check(helper.sign("read_customer", "crm", "customers/7"),
                new Call("read_customer", "customers/7"));
        assertTrue(allowed.allowed(), allowed.reason());
        // Without the pin the post-quantum proof cannot be checked.
        Guard bare = new Guard(new Rules().target("crm").issuers(helper.did()).allow("read_customer", "customers/**"));
        assertFalse(bare.check(helper.sign("read_customer", "crm", "customers/7"),
                new Call("read_customer", "customers/7")).allowed());
        // A grant from a trusted root: both keys pinned.
        String grant = boss.delegate(helper.did(), "read_customer", "crm", "customers");
        AgentIdentity.SignOptions under = new AgentIdentity.SignOptions().parentCredential(grant);
        Guard rooted = new Guard(new Rules().target("crm").trustedRoot(boss.did()).trustKey(boss).trustKey(helper)
                .allow("read_customer", "customers/**"));
        Decision ok = rooted.check(helper.sign("read_customer", "crm", "customers/7", under),
                new Call("read_customer", "customers/7"));
        assertTrue(ok.allowed(), ok.reason());
        // The root's ML-DSA key pinned wrong: refused.
        String wrong = Multikey.encodeMldsaPublic(Base64.getDecoder().decode(helper.mldsaPublicKeyB64()));
        Guard crossed = new Guard(new Rules().target("crm").trustedRoot(boss.did()).trustKey(boss.did(), ed, wrong)
                .trustKey(helper).allow("read_customer", "customers/**"));
        assertFalse(crossed.check(helper.sign("read_customer", "crm", "customers/7", under),
                new Call("read_customer", "customers/7")).allowed());
    }

    private static Map<String, Object> members() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("displayName", "Asha");
        m.put("media", "audio");
        m.put("claimSigner", "sha256:" + "0".repeat(64));
        m.put("title", "voice");
        return m;
    }

    private static int assertionProofs(Map<String, Object> bound) {
        Map<String, Object> assertion = JsonReader.objectStrict((String) bound.get("assertion"));
        return proofs(((Map<String, Object>) assertion.get("data")).get("vouch_credential"));
    }

    @Test
    void mediaIdentitiesBindBothProofsAndChecksNeedThem() {
        AgentIdentity agent = AgentIdentity.create((String) null);
        assertEquals(2, assertionProofs(VouchMedia.bindMediaIdentity(agent, members())));
        assertEquals(1, assertionProofs(VouchMedia.bindMediaIdentity(agent, members(), false)));
        // An identity with no ML-DSA key: refused, and told how to opt out.
        AgentIdentity plain = ed25519Only();
        RuntimeException alone = assertThrows(RuntimeException.class,
                () -> VouchMedia.bindMediaIdentity(plain, members()));
        assertTrue(alone.getMessage().contains("holds no post-quantum key"), alone.getMessage());
        assertTrue(alone.getMessage().contains("\"postQuantum\": false"), alone.getMessage());
        assertEquals(1, assertionProofs(VouchMedia.bindMediaIdentity(plain, members(), false)));
        // A key held elsewhere signs the Ed25519 proof alone: it needs the
        // opt-out, and then its key signs where it is held.
        AgentIdentity held = heldElsewhere();
        RuntimeException elsewhere = assertThrows(RuntimeException.class,
                () -> VouchMedia.bindMediaIdentity(held, members()));
        assertTrue(elsewhere.getMessage().contains("post_quantum: false"), elsewhere.getMessage());
        assertEquals(1, assertionProofs(VouchMedia.bindMediaIdentity(held, members(), false)));

        // The members by hand: the seed alone is refused, half a key too.
        Map<String, Object> keys = JsonReader.object(Vouch.generateEd25519());
        Map<String, Object> bySeed = members();
        bySeed.put("did", keys.get("did_key"));
        bySeed.put("seedB64", keys.get("seed_b64"));
        RuntimeException seedAlone = assertThrows(RuntimeException.class, () -> VouchMedia.bindMediaIdentity(bySeed));
        assertTrue(seedAlone.getMessage().contains("\"postQuantum\": false"), seedAlone.getMessage());
        Map<String, Object> half = new LinkedHashMap<>(bySeed);
        half.put("mldsaPublicKey", agent.mldsaPublicKeyB64());
        assertThrows(RuntimeException.class, () -> VouchMedia.bindMediaIdentity(half));

        // The check takes the post-quantum rule and the pinned keys, strictly.
        Map<String, Object> step = new LinkedHashMap<>();
        step.put("report", null);
        step.put("readError", "unreadable");
        step.put("mime", "audio/wav");
        step.put("media", "audio");
        step.put("canFetch", false);
        step.put("checkStatus", true);
        step.put("answers", new LinkedHashMap<>());
        VouchMedia.c2paStep(step);
        Map<String, Object> pinned = new LinkedHashMap<>(step);
        pinned.put("requirePostQuantum", false);
        pinned.put("mldsaKeys", Map.of(agent.did(),
                Multikey.encodeMldsaPublic(Base64.getDecoder().decode(agent.mldsaPublicKeyB64()))));
        VouchMedia.c2paStep(pinned);
        Object[][] bad = {
            {"requirePostQuantum", "no"}, {"mldsaKeys", new ArrayList<>()},
            {"mldsaKeys", Map.of(agent.did(), agent.did().substring(8))},
        };
        for (Object[] b : bad) {
            Map<String, Object> wrong = new LinkedHashMap<>(step);
            wrong.put((String) b[0], b[1]);
            assertThrows(RuntimeException.class, () -> VouchMedia.c2paStep(wrong), (String) b[0]);
        }
    }
}
