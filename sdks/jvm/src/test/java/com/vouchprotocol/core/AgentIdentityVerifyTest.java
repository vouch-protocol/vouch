package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.IntStream;

import org.junit.jupiter.api.Test;

/** What AgentIdentity.load and AgentIdentity.verify answer, from the cases every SDK runs
 *  ({@code test-vectors/agent-verify/vector.json}). */
@SuppressWarnings("unchecked")
class AgentIdentityVerifyTest {

    private static final String NOT_TOGETHER = "the DID, the seed and the public key do not belong together";

    private static final Map<String, Object> VECTOR = read();

    private static Map<String, Object> read() {
        try {
            return Json.parseObject(Files.readString(Path.of("../../test-vectors/agent-verify/vector.json")));
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    private static List<Map<String, Object>> cases(String name) {
        return (List<Map<String, Object>>) VECTOR.get(name);
    }

    // Signs with the Ed25519 key alone.
    private static final AgentIdentity.SignOptions CLASSICAL = new AgentIdentity.SignOptions().postQuantum(false);

    // An Ed25519-only credential checks only with the post-quantum opt-out.
    private static boolean verifiesClassical(String credential, String publicB64) {
        return Vouch.verifyWithKeys(credential, new VerifyOptions().publicKeyB64(publicB64).requirePostQuantum(false))
                .contains("\"valid\":true");
    }

    @Test
    void whichKeysMakeAnIdentity() {
        for (Map<String, Object> c : cases("load")) {
            String name = (String) c.get("name");
            String did = (String) c.get("did");
            String seed = (String) c.get("seedB64");
            String pub = (String) c.get("publicKeyB64");
            if (Boolean.TRUE.equals(c.get("loads"))) {
                AgentIdentity agent = AgentIdentity.load(did, seed, pub);
                // The core does not take every DID as a trusted name, so the
                // credential is checked under the agent's own key, and it signs
                // nothing for a DID no verifier takes.
                String made = null;
                try {
                    made = agent.sign("read", "t", "r", CLASSICAL);
                } catch (AgentIdentity.AgentIdentityException e) {
                    assertTrue(e.getMessage().contains("the identity's DID is not one a verifier takes"),
                            name + ": " + e.getMessage());
                }
                if (made != null) assertTrue(verifiesClassical(made, agent.publicKeyB64()), name);
            } else {
                assertEquals(NOT_TOGETHER, assertThrows(AgentIdentity.AgentIdentityException.class,
                        () -> AgentIdentity.load(did, seed, pub), name).getMessage(), name);
            }
        }
        AgentIdentity own = AgentIdentity.create(null);
        assertThrows(AgentIdentity.AgentIdentityException.class, () -> AgentIdentity.load(null, own.seedB64(), own.publicKeyB64()));
        assertThrows(AgentIdentity.AgentIdentityException.class, () -> AgentIdentity.load(own.did(), null, own.publicKeyB64()));
        assertThrows(AgentIdentity.AgentIdentityException.class, () -> AgentIdentity.load(own.did(), own.seedB64(), null));
    }

    @Test
    void whatVerifySaysAboutAStatusList() {
        for (Map<String, Object> c : cases("status")) {
            String name = (String) c.get("name");
            AgentIdentity agent = AgentIdentity.create(null);
            ((Map<String, Object>) VECTOR.get("trusted")).forEach((did, pub) -> agent.trust(did, (String) pub));
            String credential = (String) c.get("credential");
            Map<String, String> lists = "lists".equals(c.get("check"))
                    ? (Map<String, String>) c.get("statusLists") : Map.of();
            // The credentials carry the Ed25519 proof alone; each case says
            // whether the post-quantum proof is required (left out: it is).
            boolean requirePq = !Boolean.FALSE.equals(c.get("requirePostQuantum"));
            VerifyOutcome outcome = agent.verify(credential,
                    "byCaller".equals(c.get("check")) ? StatusCheck.byCaller() : StatusCheck.lists(lists), requirePq);
            Map<String, Object> expect = (Map<String, Object>) c.get("expect");
            assertEquals(expect.get("valid"), outcome.valid(), name + ": " + outcome.reason());
            assertEquals(expect.get("reason"), outcome.reason(), name);
            if ("none".equals(c.get("check"))) {
                assertEquals(Boolean.TRUE.equals(expect.get("valid")) && requirePq, agent.verify(credential), name);
                // No StatusCheck at all never means that the status is skipped.
                assertEquals(expect.get("valid"), agent.verify(credential, null, requirePq).valid(), name);
            }
        }
    }

    @Test
    void whichAnswersOfTheCoreAreAYes() {
        for (Map<String, Object> c : cases("answers")) {
            String name = (String) c.get("name");
            AgentIdentity agent = AgentIdentity.create(null);
            VerifyOutcome outcome = agent.accept((String) c.get("answer"));
            assertEquals(c.get("valid"), outcome.valid(), name);
            if (!outcome.valid()) {
                assertEquals(c.getOrDefault("reason", "credential did not verify"), outcome.reason(), name);
                assertFalse(agent.accept((String) c.get("answer")).valid(), name);
            }
        }
    }

    private static String namesAList(AgentIdentity signer) {
        return Vouch.issueCredential("{\"issuer\":\"" + signer.did()
                + "\",\"intent\":{\"action\":\"read\",\"target\":\"t\",\"resource\":\"r\"},\"now\":\""
                + Instant.now().truncatedTo(ChronoUnit.SECONDS) + "\",\"validSeconds\":300,\"ed25519Seed\":\""
                + signer.seedB64() + "\",\"credentialStatus\":{\"id\":\"https://a.example/1#7\","
                + "\"type\":\"BitstringStatusListEntry\",\"statusPurpose\":\"revocation\",\"statusListIndex\":\"7\","
                + "\"statusListCredential\":\"https://a.example/1\"}}");
    }

    @Test
    void aRefusalOverTheStatusDoesNotUseUpTheCredential() {
        // Loaded from its Ed25519 key alone, so no ML-DSA key of its own is known.
        AgentIdentity own = AgentIdentity.create(null);
        AgentIdentity agent = AgentIdentity.load(own.did(), own.seedB64(), own.publicKeyB64());
        String credential = namesAList(agent);
        // It carries the Ed25519 proof alone, so these opt out.
        assertFalse(agent.verify(credential, StatusCheck.NO_LISTS, false).valid());
        assertFalse(agent.verify(credential, StatusCheck.byCaller()).valid());
        assertTrue(agent.verify(credential, StatusCheck.byCaller(), false).valid());
        VerifyOutcome again = agent.verify(credential, StatusCheck.byCaller(), false);
        assertFalse(again.valid());
        assertEquals("this credential was already used", again.reason());
    }

    @Test
    void manyThreadsOneCredentialOneYes() {
        AgentIdentity agent = AgentIdentity.create(null);
        String credential = agent.sign("read", "t", "r");
        assertEquals(1, IntStream.range(0, 16).parallel().filter(n -> agent.verify(credential)).count());
    }

    @Test
    void aBase64UrlPublicKeyLoads() {
        AgentIdentity own = AgentIdentity.create(null);
        String url = own.publicKeyB64().replace('+', '-').replace('/', '_').replace("=", "");
        AgentIdentity agent = AgentIdentity.load(own.did(), own.seedB64(), url);
        assertEquals(url, agent.publicKeyB64());
        assertTrue(agent.verify(agent.sign("read", "t", "r", CLASSICAL), StatusCheck.NO_LISTS, false).valid());
    }

    @Test
    void trustTakesOnlyAKeyInBase64() {
        AgentIdentity own = AgentIdentity.create(null);
        String pub = own.publicKeyB64();
        AgentIdentity agent = AgentIdentity.create(null);
        for (String key : new String[] {null, "", "AAAA", pub + "\",\"use\":\"sig", pub.substring(0, 42) + "!", pub + "==",
                pub.substring(0, 42) + "B="}) {
            assertThrows(IllegalArgumentException.class, () -> agent.trust("did:web:other.example", key));
        }
        assertThrows(IllegalArgumentException.class, () -> agent.trust("", pub));
        agent.trust("did:web:other.example", pub);
        assertTrue(agent.verify(agent.sign("read", "t", "r")));
    }

    @Test
    void theReaderTakesOnlyJsonNumbers() {
        for (String good : new String[] {"0", "-0", "7", "-12", "1.5", "1e9", "1E+9", "2.5e-3", "4102444800.0"}) {
            assertEquals(Double.parseDouble(good), (Double) JsonReader.parse(good), good);
        }
        for (String bad : new String[] {"+1", "01", "-01", "1.", ".5", "-", "1e", "1e+", "1.e5", "--1", "1-2", "Infinity", "NaN"}) {
            assertThrows(IllegalArgumentException.class, () -> JsonReader.parse(bad), bad);
        }
    }

    @Test
    void anIdentityThatOnlySignsIsMadeAsBefore() {
        // create takes any domain: the keys are its own.
        assertEquals("did:web:agent.example/x", AgentIdentity.create("agent.example/x").did());
        assertFalse(AgentIdentity.create("a.example").sign("read", "t", "r").isEmpty());
        // A credential must last at least a second.
        assertThrows(AgentIdentity.AgentIdentityException.class,
                () -> AgentIdentity.create("a.example", 0).sign("read", "t", "r"));
    }

    @Test
    void textThatIsNotACredentialIsRefused() {
        AgentIdentity agent = AgentIdentity.create(null);
        for (String text : List.of("", "null", "[]", "{", "\0", "\ud800", "\"},\"checkStatus\":false,\"x\":\"")) {
            assertFalse(agent.verify(text));
            VerifyOutcome outcome = agent.verify(text, StatusCheck.lists(Map.of("u", text)));
            assertFalse(outcome.valid());
            assertFalse(outcome.reason().isEmpty());
        }
    }

    @Test
    void aListThatCannotBeReadIsLeftOut() {
        AgentIdentity agent = AgentIdentity.create(null);
        for (String odd : new String[] {null, "", "\ud800", "{\"a\":\"\\ud800\"}", "[".repeat(100000)}) {
            Map<String, String> lists = new HashMap<>();
            lists.put("u", odd);
            lists.put(null, "{}");
            VerifyOutcome outcome = agent.verify(agent.sign("read", "t", "r"), StatusCheck.lists(lists));
            assertTrue(outcome.valid(), outcome.reason());
        }
    }

    // An ML-DSA key pinned for the identity's own DID counts: a credential of
    // that DID with the Ed25519 proof alone is refused, under requirePostQuantum
    // false too.
    @Test
    @SuppressWarnings("unchecked")
    void aKeyPinnedForTheOwnDidRequiresItsProof() {
        AgentIdentity agent = AgentIdentity.create(null, 300, "");
        assertEquals(null, agent.mldsaPublicKeyB64());
        AgentIdentity.SignOptions classical = new AgentIdentity.SignOptions().postQuantum(false);
        AgentIdentity.AgentVerifyOptions loose = new AgentIdentity.AgentVerifyOptions().requirePostQuantum(false);
        assertTrue(agent.verify(agent.sign("read", "t", "r", classical), StatusCheck.NO_LISTS, false).valid());
        assertTrue(agent.verifyWithOptions(agent.sign("read", "t", "r", classical), loose).valid());

        Map<String, Object> ml = (Map<String, Object>) JsonReader.parse(Vouch.generateMldsa());
        String pinned = (String) ml.get("public_b64");
        agent.trust(agent.did(), agent.publicKeyB64(), pinned);
        assertFalse(agent.verify(agent.sign("read", "t", "r", classical), StatusCheck.NO_LISTS, false).valid());
        assertFalse(agent.verifyWithOptions(agent.sign("read", "t", "r", classical), loose).valid());

        // An identity with an ML-DSA key of its own checks with that key.
        AgentIdentity both = AgentIdentity.create(null);
        both.trust(both.did(), both.publicKeyB64(), pinned);
        assertTrue(both.verify(both.sign("read", "t", "r"), StatusCheck.NO_LISTS, true).valid());
        assertTrue(both.verifyWithOptions(both.sign("read", "t", "r"), new AgentIdentity.AgentVerifyOptions()).valid());
    }
}
