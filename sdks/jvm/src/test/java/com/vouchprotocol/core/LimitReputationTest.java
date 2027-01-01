package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Reputation: the shared vectors, the kept score, and the ledger. */
class LimitReputationTest {

    private static String key(AgentIdentity who) {
        return Multikey.encodeEd25519Public(java.util.Base64.getDecoder().decode(who.publicKeyB64()));
    }

    private static String mldsa(AgentIdentity who) {
        return Multikey.encodeMldsaPublic(java.util.Base64.getDecoder().decode(who.mldsaPublicKeyB64()));
    }

    private static RecordChecking both(AgentIdentity who) {
        return new RecordChecking().mldsaPublicKey(mldsa(who));
    }

    /** Every member expected is there; numbers agree within 1e-12. */
    static void holds(Object want, Object got, String where) {
        if (want instanceof Map) {
            assertTrue(got instanceof Map, where + ": " + got);
            ((Map<?, ?>) want).forEach((name, value) -> {
                assertTrue(((Map<?, ?>) got).containsKey(name), where + " lacks " + name + ": " + got);
                holds(value, ((Map<?, ?>) got).get(name), where + "." + name);
            });
        } else if (want instanceof List) {
            assertEquals(((List<?>) want).size(), ((List<?>) got).size(), where);
            for (int i = 0; i < ((List<?>) want).size(); i++) {
                holds(((List<?>) want).get(i), ((List<?>) got).get(i), where + "[" + i + "]");
            }
        } else if (want instanceof Number && got instanceof Number) {
            assertEquals(((Number) want).doubleValue(), ((Number) got).doubleValue(), 1e-12, where);
        } else {
            assertEquals(want, got, where);
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void theSharedVectors() throws Exception {
        Map<String, Object> vector = JsonReader.objectStrict(
                Files.readString(Paths.get("..", "..", "test-vectors", "reputation", "vector.json")));
        Map<String, LimitStore> stores = new HashMap<>();
        for (Object o : (List<Object>) vector.get("cases")) {
            Map<String, Object> one = (Map<String, Object>) o;
            Map<String, Object> request = (Map<String, Object>) one.get("request");
            // The shared receipts have the Ed25519 signature alone.
            String fn = (String) request.get("fn");
            if (fn.equals("reputation.score") || fn.equals("reputation.admit") || fn.equals("reputation.verify")
                    || (fn.equals("reputation.evaluate") && request.containsKey("snapshot"))) {
                request = new java.util.LinkedHashMap<>(request);
                request.put("requirePostQuantum", false);
            }
            Map<String, Object> asked = request;
            Object got;
            try {
                got = one.get("store") == null
                        ? LimitRules.ask(asked)
                        : LimitRules.run(stores.computeIfAbsent((String) one.get("store"),
                                name -> new MemoryLimitStore()), asked);
            } catch (Vouch.VouchException e) {
                got = Map.of("error", e.getMessage());
            }
            Object want = one.get("expect");
            if (((Map<?, ?>) want).containsKey("error")) {
                assertTrue(((Map<?, ?>) got).containsKey("error"), one.get("name") + ": " + got);
            } else {
                holds(want, got, (String) one.get("name"));
            }
        }
    }

    @Test
    void aKeptScoreSurvivesARestartAndADeadStoreIsNoScore(@TempDir Path dir) {
        Path file = dir.resolve("scores.json");
        assertEquals(48.0, new ReputationEngine(new FileLimitStore(file), null)
                .recordFailure("did:web:a.example").score());
        ReputationEngine again = new ReputationEngine(new FileLimitStore(file), null);
        assertEquals(48.0, again.getScore("did:web:a.example").score());
        assertThrows(IllegalArgumentException.class, () -> again.slash("did:web:a.example", Double.NaN));
        LimitStore down = new LimitStore() {
            @Override
            public String read(String key) {
                throw new IllegalStateException("down");
            }

            @Override
            public boolean swap(String key, String old, String next, java.time.Instant keepUntil) {
                throw new IllegalStateException("down");
            }
        };
        assertThrows(LimitRefusedException.class,
                () -> new ReputationEngine(down, null).getScore("did:web:a.example"));
    }

    @Test
    void aReceiptCountsOnceAndAnUpheldDisputeLeavesItOut() {
        AgentIdentity bank = AgentIdentity.create(null);
        AgentIdentity arbiter = AgentIdentity.create(null);
        String agent = "did:web:agent.example";
        ReputationLedger ledger = new ReputationLedger(
                did -> did.equals(bank.did()) ? key(bank) : null, did -> did.equals(bank.did()) ? mldsa(bank) : null);
        String receipt = Reputation.buildStateReceipt(bank, agent, "i-1", "pay", "success", true);
        assertTrue(Reputation.verifyStateReceipt(receipt, key(bank), both(bank)).allowed());
        assertFalse(Reputation.verifyStateReceipt(receipt, key(arbiter), both(bank)).allowed());
        assertTrue(ledger.append(receipt));
        assertFalse(ledger.append(receipt));
        assertThrows(LimitRefusedException.class, () -> ledger.append(receipt.replace("i-1", "i-2")));
        assertEquals(1, ledger.count(agent));

        String snapshot = ledger.snapshot(bank, agent, 600L);
        RecordCheck check = Reputation.verifyReputationCredential(snapshot, key(bank), agent, null, both(bank));
        assertTrue(check.allowed(), check.reasons().toString());
        assertTrue(Reputation.evaluateReputation(snapshot, key(bank),
                new ReputationPolicy(1, null, null), agent, null, both(bank)).allowed());
        assertFalse(Reputation.evaluateReputation(snapshot, key(bank),
                new ReputationPolicy(1, java.util.Map.of("safety", 90.0), null), agent, null, both(bank)).allowed());

        String dispute = Reputation.buildDispute(arbiter, receipt, "not me");
        assertTrue(Reputation.verifyDispute(dispute, key(arbiter), both(arbiter)).allowed());
        String resolution = Reputation.buildDisputeResolution(arbiter, dispute, true, null);
        assertThrows(LimitRefusedException.class, () -> ledger.applyResolution(resolution, key(bank)));
        assertTrue(ledger.applyResolution(resolution, key(arbiter), both(arbiter)));
        assertEquals(0, ledger.count(agent));
        assertTrue(resolution.contains(Reputation.receiptDigest(receipt)), resolution);

        String proof = Reputation.buildReputationProof(bank, agent, "{\"composite\":80,\"dimensions\":{}}",
                "[{\"path\":\"composite\",\"op\":\">=\",\"value\":70}]", null, null, 600L);
        RecordCheck shown = Reputation.verifyReputationProof(proof, key(bank), agent, null, null, null, both(bank));
        assertTrue(shown.allowed(), shown.reasons().toString());
    }

    @Test
    void aDisputedReceiptSignedAgainIsLeftOutWhereTheOriginalNeverArrived() {
        AgentIdentity bank = AgentIdentity.create(null);
        AgentIdentity shop = AgentIdentity.create(null);
        AgentIdentity arbiter = AgentIdentity.create(null);
        String agent = "did:web:agent.example";
        Map<String, String> keys = Map.of(bank.did(), key(bank), shop.did(), key(shop));
        Map<String, String> second = Map.of(bank.did(), mldsa(bank), shop.did(), mldsa(shop));
        ReputationLedger ledger = new ReputationLedger(keys::get, second::get);
        String original = Reputation.buildStateReceipt(bank, agent, "i-1", "pay", "failure", null);
        String resolution = Reputation.buildDisputeResolution(arbiter,
                Reputation.buildDispute(arbiter, original, "not so"), true, null);
        String again = Reputation.buildStateReceipt(bank, agent, "i-1", "pay", "failure", null);
        assertFalse(again.equals(original));
        for (String one : List.of(again, Reputation.buildStateReceipt(bank, agent, "i-2", "pay", "failure", null),
                Reputation.buildStateReceipt(shop, agent, "i-1", "pay", "failure", null))) {
            assertTrue(ledger.append(one));
        }
        assertFalse(ledger.applyResolution(resolution, key(arbiter), both(arbiter)));
        // Another receipt from the same issuer, and the other issuer's about the same interaction, still count.
        assertEquals(2, ledger.count(agent));
        List<?> leftOut = (List<?>) JsonReader.objectStrict(ledger.score(agent, null)).get("leftOut");
        assertEquals(1, leftOut.size());
        Map<?, ?> first = (Map<?, ?>) leftOut.get(0);
        assertEquals("0", String.valueOf(first.get("index")));
        assertEquals("reputation_receipt_excluded", first.get("reason"));
    }
}
