package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.StringJoiner;
import java.util.function.Function;
import org.junit.jupiter.api.Test;

/** The audit trail, outcomes, history, limits on a permission and actions that wait. */
class AccountabilityTest {

    private static final String DID = "did:web:agent.example";
    private static final String KEY = "1UIH2hlJd9z0atv+wrwudbUtWopCGE/t/cAAJPDj6No=";
    private static final String MULTIKEY = "z6MktojHN9D8obak7C9wjpTzCRrdE5zC6cxt5ANUFnQskgbs";
    private static final String OTHER_KEY = "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w=";
    private static final String SIGNER = "{\"did\":\"did:web:agent.example\",\"verificationMethod\":"
            + "\"did:web:agent.example#key-1\",\"created\":\"2026-01-01T00:00:00Z\","
            + "\"seed\":\"FRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRUVFRU=\"}";

    private static final Path VECTORS = Paths.get("..", "..", "test-vectors").toAbsolutePath().normalize();

    private static Map<String, Object> vectors(String name) throws IOException {
        return JsonReader.objectStrict(new String(Files.readAllBytes(VECTORS.resolve(name)), StandardCharsets.UTF_8));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object value) {
        return (Map<String, Object>) value;
    }

    private static String quote(String text) {
        return AccountabilityCore.quote(text);
    }

    private static String write(Object value) {
        if (value instanceof String) {
            return quote((String) value);
        }
        if (value instanceof Map) {
            StringJoiner out = new StringJoiner(",", "{", "}");
            map(value).forEach((k, v) -> out.add(quote(k) + ":" + write(v)));
            return out.toString();
        }
        if (value instanceof List) {
            StringJoiner out = new StringJoiner(",", "[", "]");
            ((List<?>) value).forEach(v -> out.add(write(v)));
            return out.toString();
        }
        return String.valueOf(value);
    }

    private static Object field(String answer, String name) {
        return JsonReader.object(answer).get(name);
    }

    private static boolean ok(String answer) {
        return Boolean.TRUE.equals(field(answer, "ok"));
    }

    private static String document(String answer) {
        Object doc = field(answer, "document");
        return doc instanceof String ? (String) doc : write(doc);
    }

    @Test
    void historyMatchesTheSharedVector() throws IOException {
        Map<String, Object> vector = vectors("agent-history/vector.json");
        String folder = VECTORS.resolve("agent-history") + "/";
        Map<String, String> names = Map.of("audit_trails", "auditTrails", "audit_heads", "auditHeads",
                "audit_head_key", "auditHeadKey", "flight_recorders", "flightRecorders",
                "vitals_dirs", "vitalsDirs", "live_passes", "livePasses", "log_public_key", "logPublicKey");
        for (Object item : (List<?>) vector.get("cases")) {
            Map<String, Object> request = new LinkedHashMap<>();
            request.put("did", vector.get("did"));
            map(map(item).get("args")).forEach((arg, value) -> {
                boolean paths = !arg.equals("keys") && !arg.equals("audit_head_key") && !arg.equals("log_public_key");
                request.put(names.getOrDefault(arg, arg),
                        paths ? ((List<?>) value).stream().map(p -> folder + p).toList() : value);
            });
            String got = Accountability.buildHistory(write(request)).replace(folder, "");
            assertEquals(Vouch.canonicalize(write(map(item).get("answer"))), Vouch.canonicalize(got));
            Map<String, Object> answer = JsonReader.object(got);
            String table = Accountability.renderTable(
                    write(Map.of("did", answer.get("did"), "records", answer.get("records"))));
            assertEquals(map(item).get("table"), field(table, "table"));
        }
        assertThrows(Vouch.VouchException.class, () -> Accountability.buildHistory("{\"did\":\"nobody\"}"));
        assertThrows(Vouch.VouchException.class,
                () -> Accountability.buildHistory("{\"did\":\"did:key:z\",\"fn\":\"open\"}"));
    }

    @Test
    void deliberationMatchesTheSharedVector() throws IOException {
        List<String> records = List.of("executeCredential", "intentCredential", "escrowReceipt", "logReceipt", "credential");
        Function<Object, Object> text = v -> v == null || v instanceof String ? v : write(v);
        for (Object item : (List<?>) vectors("deliberation/vector.json").get("cases")) {
            Map<String, Object> request = new LinkedHashMap<>();
            map(map(item).get("request")).forEach((name, value) -> {
                if (name.equals("fn")) {
                    return;
                }
                if (records.contains(name)) {
                    request.put(name, text.apply(value));
                } else if ((name.equals("vetoes") || name.equals("otherIntents")) && value != null) {
                    request.put(name, ((List<?>) value).stream().map(text).toList());
                } else {
                    request.put(name, value);
                }
            });
            Object reason = field(Reasoning.checkExecution(write(request)), "reason");
            assertEquals(map(item).get("expected"), reason, (String) map(item).get("name"));
        }
    }

    @Test
    void justificationMatchesTheSharedVector() throws IOException {
        Map<String, Object> vector = vectors("justification/vector.json");
        for (Object item : (List<?>) vector.get("verify")) {
            Map<String, Object> c = map(item);
            Map<String, Object> request = new LinkedHashMap<>();
            request.put("justification", write(c.get("justification")));
            request.put("credential", write(c.get("credential")));
            request.put("publicKey", vector.get("public_key_b64"));
            if (c.get("records") != null) {
                Map<String, Object> artifacts = new LinkedHashMap<>();
                map(c.get("records")).forEach((ref, record) -> artifacts.put(ref,
                        record == null ? null : Map.of(record instanceof String ? "text" : "json", record)));
                request.put("artifacts", artifacts);
            }
            Object reason = field(Reasoning.verifyJustification(write(request)), "reason");
            assertEquals(c.get("expected_reason"), reason, (String) c.get("name"));
        }
    }

    @Test
    void theAuditTrailShowsEveryChange() throws IOException {
        Path path = Files.createTempDirectory("trail").resolve("audit.jsonl");
        AuditTrail trail = new AuditTrail(path.toString());
        for (Object item : (List<?>) vectors("audit-trail/vectors.json").get("entries")) {
            Map<String, Object> e = map(item);
            String got = trail.append((String) e.get("action"), (String) e.get("actor"), (String) e.get("resource"),
                    (String) e.get("decision"), null, (String) e.get("timestamp"));
            assertEquals(e.get("entry_hash"), field(got, "entryHash"));
        }
        String before = Files.readString(path);
        for (String bad : new String[] {"{\"n\":1e20}", "{\"n\":18446744073709551616}", "{\"a\":1,\"a\":2}", "[1]",
                "{},\"actor\":\"x\""}) {
            assertThrows(RuntimeException.class, () -> trail.append("x", null, null, null, bad, null), bad);
        }
        assertEquals(before, Files.readString(path));

        String head = document(trail.signedHead(SIGNER));
        assertTrue(ok(AuditTrail.read(path.toString(), head, KEY)));
        assertFalse(ok(AuditTrail.read(path.toString(), head, OTHER_KEY)));
        assertEquals(2, new AuditTrail(path.toString(), head, KEY).provenCount());

        String exported = document(trail.signedExport(SIGNER));
        assertTrue(ok(Accountability.verifyExport(write(Map.of("document", exported, "publicKey", KEY)))));
        assertFalse(ok(Accountability.verifyExport(write(Map.of("document", exported, "publicKey", OTHER_KEY)))));
        assertFalse(ok(Accountability.verifyExport(
                write(Map.of("document", exported.replace("read_file", "rm_file"), "publicKey", KEY)))));

        Files.writeString(path, before.replace("read_file", "rm_file"));
        assertFalse(ok(trail.verify()));
        assertThrows(Vouch.VouchException.class, () -> new AuditTrail(path.toString()));
        Files.writeString(path, before.substring(0, before.indexOf('\n') + 1));
        assertTrue(ok(trail.verify()));
        assertFalse(ok(AuditTrail.read(path.toString(), head, KEY)));
    }

    @Test
    void outcomesAreCommittedAndAttested() {
        String commit = Accountability.commitOutcome("{\"signer\":" + SIGNER
                + ",\"claim\":{\"price\":10},\"settlement\":{\"method\":\"oracle\",\"resolutionCriteria\":\"close\"}}");
        String commitment = document(commit);
        assertTrue(ok(Accountability.verifyCommitment(write(Map.of("commitment", commitment, "publicKey", KEY)))));
        assertFalse(ok(Accountability.verifyCommitment(write(Map.of("commitment", commitment, "publicKey", OTHER_KEY)))));
        assertFalse(ok(Accountability.verifyCommitment(
                write(Map.of("commitment", commitment.replace("oracle", "friend"), "publicKey", KEY)))));

        String attested = document(Accountability.attestOutcome("{\"signer\":" + SIGNER + ",\"commitment\":"
                + quote(commitment) + ",\"outcome\":{\"price\":11},\"secret\":" + quote((String) field(commit, "secret")) + "}"));
        Function<String, Boolean> holds = text -> ok(Accountability.verifyAttestation(write(Map.of(
                "attestation", text, "publicKey", KEY, "commitment", commitment, "committerPublicKey", KEY))));
        assertTrue(holds.apply(attested));
        assertFalse(holds.apply(attested.replace("11", "12")));
        assertThrows(Vouch.VouchException.class, () -> Accountability.attestOutcome("{\"signer\":" + SIGNER
                + ",\"commitment\":" + quote(commitment) + ",\"outcome\":{},\"claim\":{\"price\":99}}"));
    }

    @Test
    void aLimitedPermissionHoldsItsLimits() {
        String link = document(Reasoning.buildCapability("{\"signer\":" + SIGNER
                + ",\"to\":\"did:web:helper.example\",\"attenuation\":" + quote("{\"action\":[\"pay\"]}")
                + ",\"caveats\":[" + quote("{\"id\":\"c1\",\"type\":\"value_ceiling\",\"params\":{\"field\":\"amount\",\"max\":100}}")
                + "],\"validFrom\":\"2026-01-01T00:00:00Z\",\"now\":\"2026-01-01T00:00:00Z\"}"));
        java.util.function.BiFunction<String, Integer, String> ask = (text, amount) -> "{\"chain\":[" + quote(text)
                + "],\"context\":" + quote("{\"action\":\"pay\",\"amount\":" + amount + "}") + ",\"rootIssuer\":"
                + quote(DID) + ",\"now\":\"2026-01-01T00:10:00Z\"}";
        Function<String, String> key = did -> MULTIKEY;
        assertTrue(ok(Reasoning.verifyCapability(ask.apply(link, 50), key, null)));
        assertFalse(ok(Reasoning.verifyCapability(ask.apply(link, 101), key, null)));
        assertFalse(ok(Reasoning.verifyCapability(ask.apply(link, 50))));
        assertFalse(ok(Reasoning.verifyCapability(ask.apply(link.replace("helper.example", "thief.example"), 50), key, null)));
        assertEquals("capability_revoked", field(Reasoning.verifyCapability(ask.apply(link, 50), key, id -> true), "reason"));
        assertFalse(ok(Reasoning.verifyCapability(ask.apply(link, 50), key, id -> {
            throw new IllegalStateException("down");
        })));
    }
}
