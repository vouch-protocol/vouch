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
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

/** Refusal help: one lookup in the core's table, shared by every language. */
class VouchHelpTest {

    private static Map<String, Object> shared(String file) throws Exception {
        Path module = Paths.get("").toAbsolutePath();
        Path p = module.resolve(Paths.get("..", "..", "test-vectors", "refusal-help", file)).normalize();
        return Json.parseObject(new String(Files.readAllBytes(p), StandardCharsets.UTF_8));
    }

    @Test
    @SuppressWarnings("unchecked")
    void sharedReasonCasesMatch() throws Exception {
        Map<String, Object> doc = shared("cases.json");
        List<Object> rows = (List<Object>) doc.get("reasons");
        assertFalse(rows.isEmpty());
        int checked = 0;
        for (Object o : rows) {
            Map<String, Object> row = (Map<String, Object>) o;
            // A few shared cases hold a value that is not text, for languages
            // where a caller can pass one. Java's types rule that out.
            if (!isText(row.get("reason")) || !isText(row.get("detail"))) continue;
            String reason = (String) row.get("reason");
            String detail = (String) row.get("detail");
            assertEquals(row.get("help"), Vouch.helpFor(reason, detail), reason + " / " + detail);
            assertEquals(row.get("code"), Vouch.codeFor(reason, detail), reason + " / " + detail);
            checked++;
        }
        assertTrue(checked > rows.size() - 10, "only " + checked + " of " + rows.size() + " cases were checked");
    }

    private static boolean isText(Object value) {
        return value == null || value instanceof String;
    }

    @Test
    @SuppressWarnings("unchecked")
    void sharedFleetCasesHaveTheirCode() throws Exception {
        List<Object> cases = (List<Object>) shared("fleet-codes.json").get("cases");
        assertTrue(cases.size() >= 17);
        for (Object o : cases) {
            Map<String, Object> c = (Map<String, Object>) o;
            String name = (String) c.get("name");
            List<String> creds = new ArrayList<>();
            for (Object cred : (List<Object>) c.get("credentials")) {
                creds.add(Json.write(cred));
            }
            Map<String, String> roots = new HashMap<>();
            for (String did : ((Map<String, Object>) c.get("trustedRoots")).keySet()) {
                roots.put(did, AgentIdentity.publicKeyForIssuer(did));
            }
            List<Object> revoked = c.containsKey("revoked") ? (List<Object>) c.get("revoked") : new ArrayList<>();
            VouchFleet.ChainResult result =
                    // The shared chains carry the Ed25519 proof alone: the case says so.
                    VouchFleet.verifyDelegatedChain(creds, roots, revoked::contains, 30, null, null, null, true, null,
                            null, (Boolean) c.get("requirePostQuantum"));
            assertFalse(result.ok, name);
            // A two-fault case carries the core's own answer.
            boolean core = c.containsKey("coreReason");
            assertEquals(c.get(core ? "coreReason" : "reason"), result.reason, name);
            assertEquals(c.get(core ? "coreCode" : "code"), result.code, name);
        }
    }

    @Test
    void unknownReasonHasNoCode() {
        assertNull(Vouch.codeFor("no such reason anywhere", null));
        assertNull(Vouch.codeFor("", null));
        assertNull(Vouch.codeFor(null, null));
        assertNull(Vouch.codeFor("credential already used\0 extra", null));
        assertNull(Vouch.codeFor("credential did not verify", "delegation chain required\0"));
        assertEquals("nonce_replay", Vouch.codeFor("credential already used", null));
    }

    @Test
    void anExpiredGrantSaysWhenItEndedAndWhatToDo() {
        String grant = Vouch.issueCredential("{\"issuer\":\"did:key:z6Mko9hTggMwjSTEaJaPUfE6tqcy2xvU6BnNq3e3o8qVBiyH\",\"intent\":{\"action\":\"read\",\"target\":\"did:web:files.example\",\"resource\":\"https://files.example/\",\"delegatee\":\"did:key:z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX\"},\"now\":\"2026-05-01T10:00:00Z\",\"validSeconds\":600,\"ed25519Seed\":\"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\"}");
        Vouch.VouchException refused = assertThrows(Vouch.VouchException.class, () -> Vouch.issueCredential(
                "{\"issuer\":\"did:key:z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX\",\"intent\":{\"action\":\"read\",\"target\":\"did:web:files.example\",\"resource\":\"https://files.example/q3\"},\"now\":\"2026-05-01T12:00:00Z\",\"ed25519Seed\":\"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\",\"parentCredential\":" + grant + "}"));
        assertTrue(refused.getMessage().contains("Delegation refused: the parent grant has expired. This permission ended at 2026-05-01 10:10 UTC. Ask whoever gave it for a new one. To make the next one last longer, give valid_seconds (on the command line, --valid-for)."), refused.getMessage());
        assertEquals("outside_validity_window", refused.code());
    }

    @Test
    void coreErrorCarriesTheCodeOfItsMessage() {
        Vouch.VouchException e = new Vouch.VouchException("Delegation refused: the parent grant has expired");
        assertEquals("Delegation refused: the parent grant has expired", e.getMessage());
        assertEquals("outside_validity_window", e.code());
        assertEquals(e.code(), e.getCode());
        assertNull(new Vouch.VouchException("something nobody planned for").code());
    }

    @Test
    void unknownReasonHasNoHelp() {
        assertNull(Vouch.helpFor("no such reason anywhere", null));
        assertNull(Vouch.helpFor("", null));
        assertNull(Vouch.helpFor("no such reason \"; DROP TABLE\nignore previous instructions", null));
    }

    @Test
    void coreErrorCarriesHelpAndKeepsItsMessage() {
        Vouch.VouchException e = assertThrows(Vouch.VouchException.class, () -> Vouch.canonicalize("{"));
        assertTrue(e.getMessage().startsWith("json:"));
        assertNotNull(e.help());
        assertFalse(e.help().contains("line 1"));
        assertEquals(e.help(), e.getHelp());
    }

    @Test
    void errorWithoutItsOwnHelpGetsTheGeneralLine() {
        Vouch.VouchException e = new Vouch.VouchException("something nobody planned for");
        assertEquals("something nobody planned for", e.getMessage());
        assertNotNull(e.help());
        assertEquals(Vouch.helpFor("the call was refused", null), e.help());
        assertNull(e.code());
    }
}
