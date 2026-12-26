package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

/**
 * The names every Vouch Protocol SDK shares. The list is
 * test-vectors/names/names.json. The earlier names keep working and give the
 * same answer.
 */
class VouchNamesTest {

    private static Map<String, Object> shared(String... path) throws Exception {
        return Json.parseObject(Files.readString(Path.of("../../test-vectors", path)));
    }

    @SuppressWarnings("unchecked")
    private static List<Object> list(Object value) {
        return value == null ? Collections.emptyList() : (List<Object>) value;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object value) {
        return (Map<String, Object>) value;
    }

    private static Class<?> typeNamed(String name) throws Exception {
        Class<?> type = Class.forName("com.vouchprotocol.core." + name);
        assertTrue(Modifier.isPublic(type.getModifiers()), name);
        return type;
    }

    private static List<Method> calls(String type, String name) throws Exception {
        List<Method> found = new ArrayList<>();
        for (Method m : typeNamed(type).getMethods()) {
            if (m.getName().equals(name)) {
                found.add(m);
            }
        }
        return found;
    }

    private static boolean flag(String answer, String name) {
        return Boolean.TRUE.equals(Json.parseObject(answer).get(name));
    }

    @Test
    void everyNameInTheSharedListExists() throws Exception {
        Map<String, Object> doc = shared("names", "names.json");
        List<Object> rows = list(doc.get("linked"));
        assertTrue(rows.size() >= 19);
        int listed = 0;
        for (Object r : rows) {
            for (Object e : list(map(r).get("java"))) {
                Map<String, Object> entry = map(e);
                String name = (String) entry.get("name");
                String kind = (String) entry.get("kind");
                String of = (String) entry.get("of");
                switch (kind) {
                    case "type":
                        typeNamed(name);
                        break;
                    case "call":
                        boolean isStatic = false;
                        for (Method m : calls(of, name)) {
                            isStatic = isStatic || Modifier.isStatic(m.getModifiers());
                        }
                        assertTrue(isStatic, of + "." + name);
                        break;
                    case "option":
                        // A setter that hands the options back, so they chain.
                        boolean setter = false;
                        for (Method m : calls(of, name)) {
                            setter = setter || (m.getParameterCount() == 1 && m.getReturnType() == typeNamed(of));
                        }
                        assertTrue(setter, of + "." + name);
                        break;
                    default:
                        fail("names.json has a kind this test does not know: " + kind);
                }
                String old = (String) entry.get("old");
                if (old != null) {
                    int note = old.indexOf(" (");
                    for (String earlier : (note >= 0 ? old.substring(0, note) : old).split(",")) {
                        assertFalse(calls(of, earlier.trim()).isEmpty(), "the earlier name " + of + "." + earlier.trim() + " still exists");
                    }
                }
                listed++;
            }
        }
        assertTrue(listed >= 12, "only " + listed + " Java names were listed");

        // The shared shape: verifyWithKeys(credential, options).
        assertNotNull(Vouch.class.getMethod("verifyWithKeys", String.class, VerifyOptions.class));
        // The earlier positional forms are still there, in their order.
        assertNotNull(Vouch.class.getMethod("verifyWithKeys", String.class, String.class, String.class, String.class,
                long.class, String.class, boolean.class));
        assertNotNull(Vouch.class.getMethod("verifyWithKeys", String.class, String.class, String.class, String.class,
                String.class, long.class, String.class, boolean.class));
        // trustedRoot takes one DID, a list of DIDs, or a map from DID to key.
        assertNotNull(VerifyOptions.class.getMethod("trustedRoot", String.class));
        assertNotNull(VerifyOptions.class.getMethod("trustedRoot", java.util.Collection.class));
        assertNotNull(VerifyOptions.class.getMethod("trustedRoot", Map.class));
        // The two spellings are on different overloads: the call that takes the
        // options takes nothing else beside the credential.
        for (Method m : calls("Vouch", "verifyWithKeys")) {
            if (Arrays.asList(m.getParameterTypes()).contains(VerifyOptions.class)) {
                assertEquals(2, m.getParameterCount());
            }
        }
        // The fleet check takes its trusted root by position, so it has no entry.
        for (Object r : rows) {
            if (Double.valueOf(2).equals(map(r).get("row"))) {
                assertNull(map(r).get("java"));
                assertTrue(((String) map(r).get("note")).contains("Java"));
            }
        }
    }

    @Test
    void optionDefaultsAreTheSharedOnes() throws Exception {
        Map<String, String> defaults = new HashMap<>();
        for (Object r : list(shared("names", "names.json").get("linked"))) {
            if ("verifyWithKeys".equals(map(r).get("shared"))) {
                for (Object o : list(map(r).get("options"))) {
                    defaults.put((String) map(o).get("name"), (String) map(o).get("default"));
                }
            }
        }
        assertEquals(7, defaults.size());
        VerifyOptions fresh = new VerifyOptions();
        assertEquals("required", defaults.get("publicKeyB64"));
        assertNull(fresh.publicKeyB64);
        assertEquals("none", defaults.get("mldsa44PublicKeyB64"));
        assertNull(fresh.mldsa44PublicKeyB64);
        assertEquals("none", defaults.get("slhdsa128PublicKeyB64"));
        assertNull(fresh.slhdsa128PublicKeyB64);
        assertEquals("the current time", defaults.get("now"));
        assertNull(fresh.now);
        assertEquals(defaults.get("clockSkewSeconds"), Long.toString(fresh.clockSkewSeconds));
        assertEquals("nobody", defaults.get("trustedRoot"));
        assertTrue(fresh.trustedRootDids.isEmpty());
        assertNull(fresh.trustedRootKeys);
        assertEquals(defaults.get("requirePostQuantum"), Boolean.toString(fresh.requirePostQuantum));
    }

    private static final class ChainCase {
        String name;
        String credential;
        String key;
        String now;
        List<String> roots = new ArrayList<>();
        boolean expected;

        VerifyOptions options() {
            return new VerifyOptions().publicKeyB64(key).now(now);
        }
    }

    private static List<ChainCase> chainCases() throws Exception {
        return chainCases("flat.json");
    }

    private static List<ChainCase> chainCases(String file) throws Exception {
        List<ChainCase> cases = new ArrayList<>();
        for (Object o : list(shared("delegation-chain", file).get("cases"))) {
            Map<String, Object> c = map(o);
            ChainCase one = new ChainCase();
            one.name = (String) c.get("name");
            one.credential = Json.write(c.get("credential"));
            one.key = VouchAgent.publicKeyForIssuer((String) map(c.get("credential")).get("issuer"));
            assertNotNull(one.key, one.name);
            one.now = (String) c.get("now");
            for (Object root : list(c.get("trustedRoots"))) {
                one.roots.add((String) root);
            }
            one.expected = c.get("expected") == null;
            cases.add(one);
        }
        return cases;
    }

    private static ChainCase acceptedChain() throws Exception {
        for (ChainCase c : chainCases()) {
            if (c.expected && c.roots.size() == 1) {
                return c;
            }
        }
        throw new AssertionError("no accepted chain in the shared vectors");
    }

    /** What a check answered: its JSON, or the refusal the core threw. */
    private static String answer(java.util.function.Supplier<String> call) {
        try {
            return call.get();
        } catch (Vouch.VouchException refused) {
            return "refused: " + refused.getMessage();
        }
    }

    @Test
    void optionsFormGivesTheSameAnswerAsEachEarlierCall() throws Exception {
        List<ChainCase> cases = chainCases();
        List<ChainCase> wider = chainCases("vector.json");
        assertTrue(cases.size() >= 30 && wider.size() >= 70);
        cases.addAll(wider);
        int good = 0;
        int bad = 0;
        int single = 0;
        for (ChainCase c : cases) {
            String rootsJson = Json.write(c.roots);
            String withRoots = answer(() -> Vouch.verifyWithRoots(c.credential, c.key, c.now, 30, rootsJson));
            assertEquals(withRoots, answer(() -> Vouch.verifyWithKeys(c.credential, c.key, null, c.now, 30, rootsJson, false)), c.name);
            assertEquals(withRoots, answer(() -> Vouch.verifyWithKeys(c.credential, c.key, null, null, c.now, 30, rootsJson, false)), c.name);

            // A list of DIDs, as a list and as any other collection.
            assertEquals(withRoots, answer(() -> Vouch.verifyWithKeys(c.credential, c.options().trustedRoot(c.roots))), c.name);
            assertEquals(withRoots,
                    answer(() -> Vouch.verifyWithKeys(c.credential, c.options().trustedRoot(new HashSet<>(c.roots)))), c.name);
            // One DID is a list of one.
            if (c.roots.size() == 1) {
                assertEquals(withRoots,
                        answer(() -> Vouch.verifyWithKeys(c.credential, c.options().trustedRoot(c.roots.get(0)))), c.name);
                single++;
            }

            // A map from DID to key gives the answer of verifyWithRootKeys. A
            // root that is not a did:key has no key in these vectors.
            Map<String, String> keys = new LinkedHashMap<>();
            for (String root : c.roots) {
                String key = VouchAgent.publicKeyForIssuer(root);
                if (key != null) {
                    keys.put(root, key);
                }
            }
            if (keys.size() == c.roots.size()) {
                assertEquals(answer(() -> Vouch.verifyWithRootKeys(c.credential, c.key, c.now, 30, keys)),
                        answer(() -> Vouch.verifyWithKeys(c.credential, c.options().trustedRoot(keys))), c.name);
            }

            // A case the core refuses outright has no JSON answer.
            boolean valid = !withRoots.startsWith("refused: ") && flag(withRoots, "valid");
            assertEquals(c.expected, valid, c.name);
            if (c.expected) {
                good++;
            } else {
                bad++;
            }
        }
        assertTrue(good >= 10 && bad >= 60, good + " accepted and " + bad + " refused");
        assertTrue(single >= 5);
    }

    @Test
    void anEmptyListTrustsNobody() throws Exception {
        ChainCase c = acceptedChain();
        assertTrue(flag(Vouch.verifyWithKeys(c.credential, c.options().trustedRoot(c.roots.get(0))), "valid"));
        String refused = Vouch.verifyWithRoots(c.credential, c.key, c.now, 30, "[]");
        assertEquals("untrusted_principal", Json.parseObject(refused).get("chainReason"));
        assertFalse(flag(refused, "valid"));

        assertEquals(refused, Vouch.verifyWithKeys(c.credential, c.options()));
        assertEquals(refused, Vouch.verifyWithKeys(c.credential, c.options().trustedRoot(new ArrayList<>())));
        assertEquals(refused, Vouch.verifyWithKeys(c.credential, c.options().trustedRoot((String) null)));
        assertEquals(refused, Vouch.verifyWithKeys(c.credential, c.options().trustedRoot((List<String>) null)));
        assertEquals(refused, Vouch.verifyWithKeys(c.credential, c.options().trustedRoot("did:web:someone-else.example")));
        assertFalse(flag(Vouch.verifyWithKeys(c.credential, c.options().trustedRoot(new HashMap<>())), "valid"));
        assertFalse(flag(Vouch.verifyWithKeys(c.credential, c.options().trustedRoot((Map<String, String>) null)), "valid"));
        // The last trustedRoot set is the one used.
        assertEquals(refused, Vouch.verifyWithKeys(c.credential,
                c.options().trustedRoot(c.roots).trustedRoot(new ArrayList<>())));
        assertTrue(flag(Vouch.verifyWithKeys(c.credential,
                c.options().trustedRoot(new HashMap<>()).trustedRoot(c.roots)), "valid"));
        // A list that holds something that is not a DID is refused by the core.
        List<String> odd = new ArrayList<>();
        odd.add(null);
        assertThrows(Vouch.VouchException.class, () -> Vouch.verifyWithKeys(c.credential, c.options().trustedRoot(odd)));
        // Text that is not a DID is answered as the earlier call answers it,
        // and never accepted.
        for (String oddRoot : new String[] {"", " ", "not a did", "did:web:", "example.com"}) {
            String earlier = answer(() -> Vouch.verifyWithRoots(c.credential, c.key, c.now, 30, Json.write(Arrays.asList(oddRoot))));
            assertEquals(earlier, answer(() -> Vouch.verifyWithKeys(c.credential, c.options().trustedRoot(oddRoot))), oddRoot);
            assertFalse(earlier.contains("\"valid\":true"), oddRoot);
        }
        // A list is copied when it is set.
        List<String> roots = new ArrayList<>(c.roots);
        VerifyOptions options = c.options().trustedRoot(roots);
        roots.clear();
        assertTrue(flag(Vouch.verifyWithKeys(c.credential, options), "valid"));
    }

    @Test
    void aMapOfKeysCannotBeMixedWithAPostQuantumOption() throws Exception {
        ChainCase c = acceptedChain();
        Map<String, String> keys = new HashMap<>();
        keys.put(c.roots.get(0), VouchAgent.publicKeyForIssuer(c.roots.get(0)));
        assertTrue(flag(Vouch.verifyWithKeys(c.credential, c.options().trustedRoot(keys)), "valid"));

        List<VerifyOptions> mixes = Arrays.asList(
                c.options().trustedRoot(keys).requirePostQuantum(true),
                c.options().trustedRoot(keys).mldsa44PublicKeyB64("AAAA"),
                c.options().trustedRoot(keys).slhdsa128PublicKeyB64("AAAA"),
                c.options().requirePostQuantum(true).trustedRoot(new HashMap<>()));
        for (VerifyOptions mix : mixes) {
            IllegalArgumentException refused =
                    assertThrows(IllegalArgumentException.class, () -> Vouch.verifyWithKeys(c.credential, mix));
            assertTrue(refused.getMessage().contains("verifyCredentialRequest"));
            assertTrue(refused.getMessage().contains("grantKeys"));
        }
    }

    @Test
    void theIssuerKeyIsRequiredAndChecked() throws Exception {
        ChainCase c = acceptedChain();
        assertThrows(IllegalArgumentException.class, () -> Vouch.verifyWithKeys(c.credential, (VerifyOptions) null));
        for (String missing : new String[] {null, ""}) {
            IllegalArgumentException refused = assertThrows(IllegalArgumentException.class,
                    () -> Vouch.verifyWithKeys(c.credential, new VerifyOptions().publicKeyB64(missing).now(c.now).trustedRoot(c.roots)));
            assertTrue(refused.getMessage().contains("publicKeyB64 is required"));
        }
        String otherKey = (String) Json.parseObject(Vouch.generateEd25519()).get("public_b64");
        assertFalse(flag(Vouch.verifyWithKeys(c.credential,
                new VerifyOptions().publicKeyB64(otherKey).now(c.now).trustedRoot(c.roots)), "proofValid"));
        String changed = c.credential.replace("calendar", "calendaR");
        assertNotEquals(c.credential, changed);
        assertFalse(flag(Vouch.verifyWithKeys(changed, c.options().trustedRoot(c.roots)), "proofValid"));
        assertThrows(Vouch.VouchException.class, () -> Vouch.verifyWithKeys("not json", c.options()));
        assertThrows(Vouch.VouchException.class,
                () -> Vouch.verifyWithKeys(c.credential, new VerifyOptions().publicKeyB64("not base64!").now(c.now)));
    }

    @Test
    void theClockDefaultsToNowAndThirtySeconds() throws Exception {
        ChainCase c = acceptedChain();
        String answer = Vouch.verifyWithKeys(c.credential, c.options().trustedRoot(c.roots));
        assertEquals(answer, Vouch.verifyWithKeys(c.credential, c.options().trustedRoot(c.roots).clockSkewSeconds(30)));
        assertThrows(Vouch.VouchException.class,
                () -> Vouch.verifyWithKeys(c.credential, c.options().trustedRoot(c.roots).clockSkewSeconds(121)));
        assertFalse(flag(Vouch.verifyWithKeys(c.credential,
                c.options().trustedRoot(c.roots).now("2126-01-01T00:00:00Z")), "timeValid"));

        // With no time given, the check runs at the current time.
        VouchAgent agent = VouchAgent.create(null);
        String fresh = agent.sign("read", "t", "https://x/y");
        assertTrue(flag(Vouch.verifyWithKeys(fresh, new VerifyOptions().publicKeyB64(agent.publicKeyB64())), "valid"));
        String old = agent.sign("read", "t", "https://x/y", -600);
        assertFalse(flag(Vouch.verifyWithKeys(old, new VerifyOptions().publicKeyB64(agent.publicKeyB64())), "timeValid"));
    }

    private static List<String> suitesOf(String credentialJson) {
        Object proof = Json.parseObject(credentialJson).get("proof");
        List<String> suites = new ArrayList<>();
        for (Object p : proof instanceof List ? list(proof) : Collections.singletonList(proof)) {
            suites.add((String) map(p).get("cryptosuite"));
        }
        return suites;
    }

    @Test
    void theThreeSignaturesAreCheckedByName() throws Exception {
        Map<String, Object> all = shared("proof-set", "all-suites.json");
        Map<String, Object> hybrid = shared("hybrid-eddsa-mldsa44", "vector.json");
        Map<String, Object> slh = shared("slhdsa128-jcs-2024", "vector.json");
        String credential = Json.write(all.get("credential"));
        String now = (String) all.get("now");
        String ed = (String) map(hybrid.get("ed25519")).get("public_key_b64");
        String ml = (String) map(hybrid.get("mldsa44")).get("public_key_b64");
        String slhKey = (String) map(slh.get("keys")).get("publicKey_b64");
        String slhOther = (String) map(slh.get("otherKeys")).get("publicKey_b64");
        assertEquals(Arrays.asList("eddsa-jcs-2022", "mldsa44-jcs-2024", "slhdsa128-jcs-2024"), suitesOf(credential));

        // Ed25519, ML-DSA-44 and SLH-DSA: every signature present needs its key.
        String three = Vouch.verifyWithKeys(credential,
                new VerifyOptions().publicKeyB64(ed).mldsa44PublicKeyB64(ml).slhdsa128PublicKeyB64(slhKey).now(now));
        assertTrue(flag(three, "valid"));
        assertEquals(Vouch.verifyWithKeys(credential, ed, ml, slhKey, now, 30, "[]", false), three);
        assertTrue(flag(Vouch.verifyWithKeys(credential, new VerifyOptions().publicKeyB64(ed).mldsa44PublicKeyB64(ml)
                .slhdsa128PublicKeyB64(slhKey).now(now).requirePostQuantum(true)), "valid"));
        String noSlh = Vouch.verifyWithKeys(credential, new VerifyOptions().publicKeyB64(ed).mldsa44PublicKeyB64(ml).now(now));
        assertFalse(flag(noSlh, "proofValid"));
        assertEquals(Vouch.verifyWithKeys(credential, ed, ml, now, 30, "[]", false), noSlh);
        assertFalse(flag(Vouch.verifyWithKeys(credential,
                new VerifyOptions().publicKeyB64(ed).slhdsa128PublicKeyB64(slhKey).now(now)), "proofValid"));
        assertFalse(flag(Vouch.verifyWithKeys(credential, new VerifyOptions().publicKeyB64(ed).now(now)), "proofValid"));
        assertFalse(flag(Vouch.verifyWithKeys(credential,
                new VerifyOptions().publicKeyB64(ed).mldsa44PublicKeyB64(ml).slhdsa128PublicKeyB64(slhOther).now(now)), "proofValid"));
        assertThrows(Vouch.VouchException.class, () -> Vouch.verifyWithKeys(credential,
                new VerifyOptions().publicKeyB64(ed).mldsa44PublicKeyB64(ml).slhdsa128PublicKeyB64(ed + "AA").now(now)));

        // One signature (Ed25519): a post-quantum key given, or
        // requirePostQuantum, asks for a signature it does not have.
        Map<String, Object> pair = Json.parseObject(Vouch.generateEd25519());
        String pub = (String) pair.get("public_b64");
        String unsigned = VouchCredentials.build("did:web:names.example", "read", "t", "https://x/y",
                "2026-12-01T10:00:00Z", "2026-12-01T10:05:00Z", "urn:uuid:1");
        String one = Vouch.attachProof(unsigned, (String) pair.get("seed_b64"), "did:web:names.example#key-1", "2026-12-01T10:00:00Z");
        assertEquals(Collections.singletonList("eddsa-jcs-2022"), suitesOf(one));
        String at = "2026-12-01T10:01:00Z";
        assertTrue(flag(Vouch.verifyWithKeys(one, new VerifyOptions().publicKeyB64(pub).now(at)), "valid"));
        assertFalse(flag(Vouch.verifyWithKeys(one, new VerifyOptions().publicKeyB64(pub).now(at).requirePostQuantum(true)), "proofValid"));
        assertFalse(flag(Vouch.verifyWithKeys(one, new VerifyOptions().publicKeyB64(pub).now(at).mldsa44PublicKeyB64(ml)), "proofValid"));
        assertFalse(flag(Vouch.verifyWithKeys(one, new VerifyOptions().publicKeyB64(pub).now(at).slhdsa128PublicKeyB64(slhKey)), "proofValid"));
    }

    @Test
    void attachProofIsSignUnderTheSharedName() throws Exception {
        Map<String, Object> pair = Json.parseObject(Vouch.generateEd25519());
        String seed = (String) pair.get("seed_b64");
        String pub = (String) pair.get("public_b64");
        String vm = "did:web:names.example#key-1";
        String created = "2026-12-01T10:00:00Z";
        String unsigned = VouchCredentials.build("did:web:names.example", "read", "t", "https://x/y",
                created, "2026-12-01T10:05:00Z", "urn:uuid:1");

        // One signature, Ed25519, and the same bytes as the earlier name gives.
        String attached = Vouch.attachProof(unsigned, seed, vm, created);
        assertEquals(Vouch.sign(unsigned, seed, vm, created), attached);
        assertEquals(Collections.singletonList("eddsa-jcs-2022"), suitesOf(attached));
        assertEquals(Json.parseObject(Vouch.buildProof(unsigned, seed, vm, created)).get("proofValue"),
                map(Json.parseObject(attached).get("proof")).get("proofValue"));
        assertTrue(Vouch.verifyProof(attached, pub));

        // A proof that was already there is replaced, on one signature and on a set.
        Map<String, Object> second = Json.parseObject(Vouch.generateEd25519());
        String again = Vouch.attachProof(attached, (String) second.get("seed_b64"), vm, created);
        assertEquals(Collections.singletonList("eddsa-jcs-2022"), suitesOf(again));
        assertTrue(Vouch.verifyProof(again, (String) second.get("public_b64")));
        assertFalse(Vouch.verifyProof(again, pub));
        String set = Json.write(shared("proof-set", "all-suites.json").get("credential"));
        assertEquals(3, suitesOf(set).size());
        assertEquals(Collections.singletonList("eddsa-jcs-2022"),
                suitesOf(Vouch.attachProof(set, seed, "did:web:pq.example#key-1", created)));

        // The same refusals under both names.
        assertThrows(Vouch.VouchException.class, () -> Vouch.attachProof(unsigned, "AAAA", vm, created));
        assertThrows(Vouch.VouchException.class, () -> Vouch.sign(unsigned, "AAAA", vm, created));
        assertThrows(Vouch.VouchException.class, () -> Vouch.attachProof("not json", seed, vm, created));
        assertThrows(Vouch.VouchException.class, () -> Vouch.sign("not json", seed, vm, created));
    }

    @Test
    void generateSlhdsa128IsSlhdsa128GenerateUnderTheSharedName() {
        Map<String, Object> made = Json.parseObject(Vouch.generateSlhdsa128());
        Map<String, Object> earlier = Json.parseObject(Vouch.slhdsa128Generate());
        for (Map<String, Object> keys : Arrays.asList(made, earlier)) {
            assertEquals(32, Base64.getDecoder().decode((String) keys.get("publicKey")).length);
            assertEquals(64, Base64.getDecoder().decode((String) keys.get("secretKey")).length);
            assertTrue(((String) keys.get("publicKeyMultibase")).startsWith("u"));
        }
        assertEquals(made.keySet(), earlier.keySet());
        String signed = Vouch.slhdsa128Sign("{\"secretKey\":\"" + made.get("secretKey") + "\",\"message\":\"AQID\"}");
        String signature = (String) Json.parseObject(signed).get("signature");
        assertEquals("{\"valid\":true}", Vouch.slhdsa128Verify(
                "{\"publicKey\":\"" + made.get("publicKey") + "\",\"message\":\"AQID\",\"signature\":\"" + signature + "\"}"));
        assertEquals("{\"valid\":false}", Vouch.slhdsa128Verify(
                "{\"publicKey\":\"" + earlier.get("publicKey") + "\",\"message\":\"AQID\",\"signature\":\"" + signature + "\"}"));
    }

    @Test
    void theFleetCheckTakesItsTrustedRootByPosition() throws Exception {
        for (Object o : list(shared("delegation-chain", "flat.json").get("fleet"))) {
            Map<String, Object> c = map(o);
            if (!"fleet_valid".equals(c.get("name"))) {
                continue;
            }
            List<String> credentials = new ArrayList<>();
            for (Object credential : list(c.get("credentials"))) {
                credentials.add(Json.write(credential));
            }
            Map<String, String> trustedRoot = new HashMap<>();
            for (String did : map(c.get("trustedRoots")).keySet()) {
                trustedRoot.put(did, VouchAgent.publicKeyForIssuer(did));
            }
            assertTrue(VouchFleet.verifyDelegatedChain(credentials, trustedRoot).ok);
            // An empty map trusts nobody.
            assertFalse(VouchFleet.verifyDelegatedChain(credentials, new HashMap<>()).ok);
            // The right DID under another key is refused.
            String did = trustedRoot.keySet().iterator().next();
            Map<String, String> wrongKey = new HashMap<>();
            wrongKey.put(did, VouchAgent.create(null).publicKeyB64());
            assertFalse(VouchFleet.verifyDelegatedChain(credentials, wrongKey).ok);
            return;
        }
        fail("the shared fleet case was not found");
    }
}
