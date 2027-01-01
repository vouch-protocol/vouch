package com.vouchprotocol.core;

import static com.vouchprotocol.core.TrustNative.map;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Signed records carry two signatures, Ed25519 and ML-DSA, and a check asks for both. */
@SuppressWarnings("unchecked")
class RecordProofsTest {

    private static Map<String, Object> read(String... path) throws IOException {
        Path file = Paths.get("..", "..");
        for (String part : path) file = file.resolve(part);
        return JsonReader.objectStrict(Files.readString(file));
    }

    private static Map<String, Object> object(Object value) {
        return (Map<String, Object>) value;
    }

    private static String key(AgentIdentity who) {
        return Multikey.encodeEd25519Public(Base64.getDecoder().decode(who.publicKeyB64()));
    }

    private static String mldsa(AgentIdentity who) {
        return Multikey.encodeMldsaPublic(Base64.getDecoder().decode(who.mldsaPublicKeyB64()));
    }

    private static RecordChecking both(AgentIdentity who) {
        return new RecordChecking().mldsaPublicKey(mldsa(who));
    }

    private static AgentIdentity oneKey() {
        return AgentIdentity.create(null, 300, "");
    }

    // -- the shared vector ------------------------------------------------------

    private static Object filled(Object value, Map<String, Object> given) {
        if (value instanceof Map) {
            Map<String, Object> out = new LinkedHashMap<>();
            object(value).forEach((name, member) -> {
                Object filled = filled(member, given);
                // A member that is not given is left out.
                if (filled != null || member == null) out.put(name, filled);
            });
            return out;
        }
        if (value instanceof List) {
            List<Object> out = new ArrayList<>();
            for (Object member : (List<?>) value) out.add(filled(member, given));
            return out;
        }
        return value instanceof String && given.containsKey(value) ? given.get(value) : value;
    }

    private static RecordChecking checking(Map<String, Object> r, String keyName) {
        RecordChecking out = new RecordChecking();
        if (r.get(keyName) != null) out.mldsaPublicKey((String) r.get(keyName));
        if (r.get("requirePostQuantum") != null) out.requirePostQuantum((Boolean) r.get("requirePostQuantum"));
        return out;
    }

    // The request through the public function a program calls; null when this SDK has none.
    private static Map<String, Object> run(String door, Map<String, Object> r, Path dir) throws IOException {
        String fn = (String) r.get("fn");
        Map<String, Object> params = new LinkedHashMap<>(r);
        params.remove("fn");
        String json = GuardNative.write(params);
        String record = (String) (r.containsKey("record") ? r.get("record") : r.get("credential"));
        String publicKey = (String) r.get("publicKey");
        Instant at = r.get("at") == null ? null : Instant.parse((String) r.get("at"));
        try {
            switch (fn) {
                case "verifyExport":
                    return JsonReader.objectStrict(Accountability.verifyExport(json));
                case "trailRead": {
                    Path trail = dir.resolve("trail.jsonl");
                    Files.writeString(trail, (String) r.get("text"));
                    return JsonReader.objectStrict(AuditTrail.read(trail.toString(), (String) r.get("signedHead"),
                            publicKey, checking(r, "mldsaPublicKey")));
                }
                case "verifyOversight":
                    return JsonReader.objectStrict(Accountability.verifyOversight(json));
                case "verifyCommitment":
                    return JsonReader.objectStrict(Accountability.verifyCommitment(json));
                case "verifyAttestation":
                    return JsonReader.objectStrict(Accountability.verifyAttestation(json));
                case "verifyTreeHead":
                    return JsonReader.objectStrict(Accountability.verifyTreeHead(json));
                case "budget.check": {
                    BudgetVerdict v = new BudgetVerifier(record, publicKey, (String) r.get("agentDid"),
                            new MemoryLimitStore(), null, checking(r, "mldsaPublicKey"))
                            .checkPayment(new BudgetVerifier.Payment("5").currency("USD")
                                    .now(Instant.parse((String) r.get("now"))));
                    // A yes of the rule is "read the totals", which the verifier then does.
                    return map("next", v.allowed() ? "read" : "done", "reasons", v.reasons());
                }
                case "reputation.verify": {
                    RecordChecking c = checking(r, "mldsaPublicKey");
                    RecordCheck found;
                    switch ((String) r.get("type")) {
                        case "state": found = Reputation.verifyStateReceipt(record, publicKey, c); break;
                        case "penalty": found = Reputation.verifyPenaltyReceipt(record, publicKey, c); break;
                        case "dispute": found = Reputation.verifyDispute(record, publicKey, c); break;
                        case "resolution": found = Reputation.verifyDisputeResolution(record, publicKey, c); break;
                        case "snapshot":
                            found = Reputation.verifyReputationCredential(record, publicKey, null, at, c);
                            break;
                        default:
                            found = Reputation.verifyReputationProof(record, publicKey, null, null,
                                    (String) r.get("audience"), at, c);
                    }
                    return map("allowed", found.allowed(), "reasons", found.reasons());
                }
                case "governor.verifyRecord": {
                    Governor.DecisionCheck found = Governor.verifyDecisionRecord(record,
                            (String) r.get("governor"), publicKey, checking(r, "mldsaPublicKey"));
                    return map("ok", found.ok(), "reason", found.reason());
                }
                case "verifyCapability": {
                    Map<String, Object> keys = object(object(params.remove("answers")).get("keys"));
                    return JsonReader.objectStrict(Reasoning.verifyCapability(GuardNative.write(params),
                            did -> keys.containsKey(did) ? GuardNative.write(keys.get(did)) : null, null));
                }
                case "verifyIntent":
                    return JsonReader.objectStrict(Reasoning.verifyIntent(json));
                case "provenanceVerify":
                    return VouchMedia.verifyInferenceProvenance(params);
                case "attributionVerify":
                    return VouchMedia.verifyAttributionManifest(params);
                case "verify":
                    return JsonReader.objectStrict(Vouch.authorityStateRules(GuardNative.write(r)));
                case "toolCheck":
                    return VouchTools.checkTool(params);
                case "integrationVerify":
                    return null;
                default:
                    throw new AssertionError("no door for " + fn + " at " + door);
            }
        } catch (Vouch.VouchException e) {
            // The authority state rule refuses a malformed set of proofs this way.
            assertEquals("verify", fn, e.getMessage());
            return map("error", e.getMessage());
        }
    }

    @Test
    void everyRecordNeedsBothProofs(@TempDir Path dir) throws IOException {
        Map<String, Object> vector = read("test-vectors", "record-proofs", "vector.json");
        Map<String, Object> signer = object(object(vector.get("keys")).get("signer"));
        Map<String, Object> stranger = object(object(vector.get("keys")).get("stranger"));
        List<String> wrong = new ArrayList<>();
        int checked = 0;
        for (Map.Entry<String, Object> entry : object(vector.get("records")).entrySet()) {
            Map<String, Object> record = object(entry.getValue());
            Map<String, Object> check = object(record.get("check"));
            if (check.get("door") == null) continue; // Python alone checks this one.
            for (Object o : (List<?>) vector.get("cases")) {
                Map<String, Object> one = object(o);
                Map<String, Object> proofs = object(record.get("proofs"));
                Object proof;
                if (one.get("proof") instanceof List) {
                    List<Object> set = new ArrayList<>();
                    for (Object name : (List<?>) one.get("proof")) set.add(proofs.get(name));
                    proof = set;
                } else {
                    proof = proofs.get(one.get("proof"));
                }
                Map<String, Object> document = new LinkedHashMap<>(object(record.get("document")));
                document.put("proof", proof);
                Map<String, Object> given = new LinkedHashMap<>();
                given.put("$document", GuardNative.write(document));
                given.put("$key", signer.get("ed25519"));
                given.put("$keyBase64", signer.get("ed25519Base64"));
                given.put("$mldsa", "both".equals(one.get("keys")) ? signer.get("mldsa")
                        : "wrongMldsa".equals(one.get("keys")) ? stranger.get("mldsa") : null);
                given.put("$both", one.get("requirePostQuantum"));
                Map<String, Object> got = run((String) check.get("door"),
                        object(filled(check.get("request"), given)), dir);
                if (got == null) continue;
                boolean yes = object(check.get("yes")).entrySet().stream()
                        .allMatch(e -> e.getValue().equals(got.get(e.getKey())));
                boolean named = one.get("reason") == null || !Boolean.TRUE.equals(check.get("reasons"))
                        || String.valueOf(got).contains((String) one.get("reason"));
                if (yes != (Boolean) one.get("ok") || !named) {
                    wrong.add(entry.getKey() + ": " + one.get("name") + ": " + got);
                }
                checked++;
            }
        }
        assertTrue(wrong.isEmpty(), String.join("\n", wrong));
        assertTrue(checked > 500, checked + " cases");
    }

    // -- the typed wrappers -----------------------------------------------------

    private static int proofs(String record) {
        Object proof = JsonReader.objectStrict(record).get("proof");
        return proof instanceof List ? ((List<?>) proof).size() : 1;
    }

    /** The record with one proof removed. */
    private static String one(String record) {
        Map<String, Object> read = new LinkedHashMap<>(JsonReader.objectStrict(record));
        read.put("proof", ((List<?>) read.get("proof")).get(0));
        return GuardNative.write(read);
    }

    /** The record with the second proof's value changed. */
    private static String changed(String record) {
        Map<String, Object> read = new LinkedHashMap<>(JsonReader.objectStrict(record));
        List<Object> set = new ArrayList<>((List<?>) read.get("proof"));
        Map<String, Object> second = new LinkedHashMap<>(object(set.get(1)));
        set.set(1, second);
        read.put("proof", set);
        String value = (String) second.get("proofValue");
        int at = value.length() / 2;
        second.put("proofValue",
                value.substring(0, at) + (value.charAt(at) == 'A' ? 'B' : 'A') + value.substring(at + 1));
        return GuardNative.write(read);
    }

    private interface Check {
        boolean ok(String record, RecordChecking checking);
    }

    private static void needsBoth(String record, AgentIdentity signer, Check check) {
        assertEquals(2, proofs(record), record);
        assertTrue(check.ok(record, both(signer)), record);
        assertFalse(check.ok(one(record), both(signer)));
        assertFalse(check.ok(changed(record), both(signer)));
        assertFalse(check.ok(record, new RecordChecking()));
        assertFalse(check.ok(record, null));
        assertFalse(check.ok(record, both(AgentIdentity.create((String) null))));
    }

    private static void refusedWithTheFix(Runnable sign) {
        Vouch.VouchException e = assertThrows(Vouch.VouchException.class, sign::run);
        assertTrue(e.getMessage().contains("--add-post-quantum-key"), e.getMessage());
        assertTrue(e.getMessage().contains("postQuantum false"), e.getMessage());
    }

    @Test
    void reputationRecordsCarryBoth() {
        AgentIdentity bank = AgentIdentity.create((String) null);
        String agent = "did:web:agent.example";
        String state = Reputation.buildStateReceipt(bank, agent, "i-1", "pay", "success", true);
        needsBoth(state, bank, (r, c) -> Reputation.verifyStateReceipt(r, key(bank), c).allowed());
        assertEquals(List.of("reputation_post_quantum_required"),
                Reputation.verifyStateReceipt(one(state), key(bank), both(bank)).reasons());
        assertEquals(List.of("reputation_mldsa_key_missing"),
                Reputation.verifyStateReceipt(state, key(bank)).reasons());
        needsBoth(Reputation.buildPenaltyReceipt(bank, agent, "i-2", "sla_breach", null, null), bank,
                (r, c) -> Reputation.verifyPenaltyReceipt(r, key(bank), c).allowed());
        String dispute = Reputation.buildDispute(bank, state, "not me");
        needsBoth(dispute, bank, (r, c) -> Reputation.verifyDispute(r, key(bank), c).allowed());
        needsBoth(Reputation.buildDisputeResolution(bank, dispute, true, null), bank,
                (r, c) -> Reputation.verifyDisputeResolution(r, key(bank), c).allowed());
        String score = "{\"version\":\"1\",\"composite\":72,\"dimensions\":{}}";
        String snapshot = Reputation.buildReputationCredential(bank, agent, score, null, null, 600L);
        needsBoth(snapshot, bank,
                (r, c) -> Reputation.verifyReputationCredential(r, key(bank), agent, null, c).allowed());
        needsBoth(snapshot, bank, (r, c) -> Reputation.evaluateReputation(r, key(bank),
                new ReputationPolicy(1, null, null), agent, null, c).allowed());
        needsBoth(Reputation.buildReputationProof(bank, agent, score,
                "[{\"path\":\"composite\",\"op\":\">=\",\"value\":50}]", null, null, 600L), bank,
                (r, c) -> Reputation.verifyReputationProof(r, key(bank), agent, null, null, null, c).allowed());

        AgentIdentity old = oneKey();
        refusedWithTheFix(() -> Reputation.buildStateReceipt(old, agent, "i-1", "pay", "success", true));
        refusedWithTheFix(() -> Reputation.buildDispute(old, state, "not me"));
        refusedWithTheFix(() -> Reputation.buildReputationCredential(old, agent, score, null, null, null));
        String alone = Reputation.buildStateReceipt(old, agent, "i-1", "pay", "success", true, false);
        assertEquals(1, proofs(alone));
        assertTrue(Reputation.verifyStateReceipt(alone, key(old),
                new RecordChecking().requirePostQuantum(false)).allowed());
        assertFalse(Reputation.verifyStateReceipt(alone, key(old), both(bank)).allowed());
    }

    @Test
    void theLedgerChecksBoth() {
        AgentIdentity bank = AgentIdentity.create((String) null);
        String agent = "did:web:agent.example";
        String receipt = Reputation.buildStateReceipt(bank, agent, "i-1", "pay", "success", true);
        ReputationLedger ledger = new ReputationLedger(did -> key(bank), did -> mldsa(bank));
        assertThrows(LimitRefusedException.class, () -> ledger.append(one(receipt)));
        assertThrows(LimitRefusedException.class, () -> ledger.append(changed(receipt)));
        assertThrows(LimitRefusedException.class,
                () -> new ReputationLedger(did -> key(bank)).append(receipt));
        assertTrue(ledger.append(receipt));
        assertEquals(1, ledger.count(agent));
        needsBoth(ledger.snapshot(bank, agent, 600L), bank,
                (r, c) -> Reputation.verifyReputationCredential(r, key(bank), agent, null, c).allowed());
        Map<String, String> keys = Map.of(bank.did(), key(bank));
        Map<String, String> second = Map.of(bank.did(), mldsa(bank));
        assertTrue(Reputation.aggregateReceipts(agent, List.of(receipt), keys, null, second)
                .contains("\"receiptCount\":1"));
        assertTrue(Reputation.aggregateReceipts(agent, List.of(receipt), keys, null)
                .contains("\"receiptCount\":0"));
        assertTrue(Reputation.aggregateReceipts(agent, List.of(one(receipt)), keys, null, second)
                .contains("\"receiptCount\":0"));

        String resolution = Reputation.buildDisputeResolution(bank,
                Reputation.buildDispute(bank, receipt, "no"), true, null);
        assertThrows(LimitRefusedException.class, () -> ledger.applyResolution(one(resolution), key(bank)));
        assertTrue(ledger.applyResolution(resolution, key(bank)));
    }

    @Test
    void budgetsCarryBoth() {
        AgentIdentity boss = AgentIdentity.create((String) null);
        String agent = "did:web:agent.example";
        String budget = Budgets.buildBudgetCredential(boss,
                new Budgets.NewBudget(agent, "USD").perTransaction("100"));
        needsBoth(budget, boss, (r, c) -> new BudgetVerifier(r, key(boss), agent, new MemoryLimitStore(), null, c)
                .checkAndRecord(new BudgetVerifier.Payment("5").currency("USD")).allowed());
        needsBoth(budget, boss, (r, c) -> Budgets.verifyMandateWithinBudget(r,
                "{\"amount\":\"5\",\"currency\":\"USD\"}", key(boss), agent, null, null, c).allowed());
        AgentIdentity old = oneKey();
        refusedWithTheFix(() -> Budgets.buildBudgetCredential(old, new Budgets.NewBudget(agent, "USD")));
        String alone = Budgets.buildBudgetCredential(old,
                new Budgets.NewBudget(agent, "USD").perTransaction("100").postQuantum(false));
        assertEquals(1, proofs(alone));
    }

    private static final String ANCHORS = "[{\"type\":\"artifact\",\"ref\":\"urn:request:1\",\"claim\":\"asked\","
            + "\"evidenceHash\":\"uCWUMFI8OuBNbW_sy1_lVe1s72UYrdaXJp0sdl2Hm5l8\"}]";

    @Test
    void governorRecordsCarryBoth() {
        AgentIdentity governor = AgentIdentity.create((String) null);
        AgentIdentity old = oneKey();
        Instant now = Instant.now();
        assertEquals(2, proofs(Governor.signOwnerRequest(governor, "hello", "did:web:g.example", 60, now)));
        assertEquals(2, proofs(Governor.peerGrant(governor, "did:web:p.example", List.of("data"),
                "did:web:g.example", 60, now)));
        assertEquals(2, proofs(Governor.signPeerMessage(governor, "hello", "read", "did:web:g.example", ANCHORS,
                null, 60, now)));
        refusedWithTheFix(() -> Governor.signOwnerRequest(old, "hello", "did:web:g.example", 60, now));
        refusedWithTheFix(() -> Governor.peerGrant(old, "did:web:p.example", List.of("data"),
                "did:web:g.example", 60, now));
        refusedWithTheFix(() -> Governor.signPeerMessage(old, "hello", "read", "did:web:g.example", ANCHORS,
                null, 60, now));
        assertEquals(1, proofs(Governor.signOwnerRequest(old, "hello", "did:web:g.example", 60, now, false)));

        String record = "{\"type\":\"ToolGovernorDecisionRecord\",\"governor\":\"" + governor.did() + "\"}";
        String signed = Governor.signDecisionRecord(record, governor);
        assertEquals(2, proofs(signed));
        refusedWithTheFix(() -> Governor.signDecisionRecord(
                "{\"governor\":\"" + old.did() + "\"}", old));

        AgentIdentity held = AgentIdentity.fromBackend(old.did(), key(old), input -> old.signBytes(input));
        Vouch.VouchException e = assertThrows(Vouch.VouchException.class,
                () -> Governor.signOwnerRequest(held, "hello", "did:web:g.example", 60, now));
        assertTrue(e.getMessage().contains("held elsewhere"), e.getMessage());
    }

    @Test
    void theSharedDecisionRecordShapeChecksBothProofs() throws IOException {
        Map<String, Object> vector = read("test-vectors", "record-proofs", "vector.json");
        Map<String, Object> document = object(object(object(vector.get("records")).get("governorDecision"))
                .get("document"));
        AgentIdentity governor = AgentIdentity.create((String) null);
        document = new LinkedHashMap<>(document);
        document.put("governor", governor.did());
        needsBoth(Governor.signDecisionRecord(GuardNative.write(document), governor), governor,
                (r, c) -> Governor.verifyDecisionRecord(r, governor.did(), null, c).ok());
    }

    @Test
    void authorityStatesCarryBoth() {
        AgentIdentity governor = AgentIdentity.create((String) null);
        AgentIdentity old = oneKey();
        List<String> sent = new ArrayList<>();
        AuthorityEpochs tool = new AuthorityEpochs(didKey(governor), Map.of(governor.did(), mldsa(governor)));
        IssuingEpochs epochs = new IssuingEpochs(governor, state -> {
            sent.add(state);
            return List.of(tool.publish(state));
        }, new MemoryLimitStore(), null);
        assertEquals(0, epochs.start("did:web:w.example"));
        assertEquals(1, epochs.cancel("did:web:w.example"));
        String state = sent.get(sent.size() - 1);
        assertEquals(2, proofs(state));
        assertThrows(IllegalArgumentException.class, () -> tool.publish(one(state)));
        assertThrows(IllegalArgumentException.class, () -> tool.publish(changed(state)));
        assertThrows(IllegalArgumentException.class,
                () -> new AuthorityEpochs(governor.did()).publish(state));
        assertThrows(IllegalArgumentException.class,
                () -> new AuthorityEpochs(didKey(governor), Map.of("did:web:other.example", mldsa(governor))));

        IssuingEpochs refused = new IssuingEpochs(old, s -> List.of(0L), new MemoryLimitStore(), null);
        refusedWithTheFix(() -> refused.start("did:web:w.example"));
        List<String> alone = new ArrayList<>();
        AuthorityEpochs reads = new AuthorityEpochs(didKey(old), null, false);
        new IssuingEpochs(old, s -> {
            alone.add(s);
            return List.of(reads.publish(s));
        }, new MemoryLimitStore(), null, false).start("did:web:w.example");
        assertEquals(1, proofs(alone.get(0)));
    }

    // A did:key authority: no Ed25519 key is given.
    private static Map<String, String> didKey(AgentIdentity authority) {
        Map<String, String> out = new LinkedHashMap<>();
        out.put(authority.did(), null);
        return out;
    }

    @Test
    void auditHeadsCarryBoth(@TempDir Path dir) {
        AgentIdentity signer = AgentIdentity.create((String) null);
        String path = dir.resolve("trail.jsonl").toString();
        AuditTrail trail = new AuditTrail(path);
        trail.append("read", "did:web:a.example", "doc", "allow");
        String head = (String) JsonReader.objectStrict(trail.signedHead(GuardNative.write(TrustNative.map(
                "did", signer.did(), "verificationMethod", signer.did() + "#key-1",
                "created", "2026-12-01T09:00:00Z", "seed", signer.seedB64(),
                "mldsaSecretKey", signer.mldsaSecretKeyB64(), "mldsaPublicKey", signer.mldsaPublicKeyB64()))))
                .get("document");
        needsBoth(head, signer, (r, c) -> Boolean.TRUE.equals(
                JsonReader.objectStrict(AuditTrail.read(path, r, key(signer), c)).get("ok")));
        assertEquals(1, new AuditTrail(path, head, key(signer), both(signer)).provenCount());
        assertThrows(Vouch.VouchException.class, () -> new AuditTrail(path, head, key(signer)));
    }

    // -- records of 5.0.0 -------------------------------------------------------

    @Test
    void theOptOutReadsRecordsOf500(@TempDir Path dir) throws IOException {
        Map<String, Object> vector = read("test-vectors", "records-5.0.0", "vector.json");
        Map<String, Object> records = object(vector.get("records"));
        Map<String, Object> issuer = object(object(vector.get("keys")).get("issuer"));
        String key = (String) issuer.get("ed25519");
        RecordChecking alone = new RecordChecking().requirePostQuantum(false);
        String state = GuardNative.write(records.get("stateReceipt"));
        assertTrue(Reputation.verifyStateReceipt(state, key, alone).allowed());
        assertFalse(Reputation.verifyStateReceipt(state, key).allowed());
        String penalty = GuardNative.write(records.get("penaltyReceipt"));
        assertTrue(Reputation.verifyPenaltyReceipt(penalty, key, alone).allowed());
        assertFalse(Reputation.verifyPenaltyReceipt(penalty, key).allowed());
        Map<String, Object> decision = object(records.get("governorDecision"));
        String signed = GuardNative.write(decision);
        String governor = (String) decision.get("governor");
        assertTrue(Governor.verifyDecisionRecord(signed, governor, key, alone).ok(),
                Governor.verifyDecisionRecord(signed, governor, key, alone).reason());
        assertFalse(Governor.verifyDecisionRecord(signed, governor, key).ok());
    }
}
