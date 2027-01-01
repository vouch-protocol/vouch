package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigDecimal;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Budgets: the shared scenarios, and the ways around a limit. */
class LimitBudgetsTest {

    private final AgentIdentity boss = AgentIdentity.create(null);
    private final AgentIdentity agent = AgentIdentity.create(null);
    private final String key = Multikey.encodeEd25519Public(java.util.Base64.getDecoder().decode(boss.publicKeyB64()));

    private RecordChecking checking() {
        return new RecordChecking().mldsaPublicKey(
                Multikey.encodeMldsaPublic(java.util.Base64.getDecoder().decode(boss.mldsaPublicKeyB64())));
    }

    private String budget(String daily) {
        return Budgets.buildBudgetCredential(boss,
                new Budgets.NewBudget(agent.did(), "USD").daily(daily));
    }

    private BudgetVerifier verifier(String credential, LimitStore store) {
        return new BudgetVerifier(credential, key, agent.did(), store, null, checking());
    }

    private static BudgetVerifier.Payment usd(String amount) {
        return new BudgetVerifier.Payment(amount).currency("USD");
    }

    @Test
    @SuppressWarnings("unchecked")
    void theSharedScenarios() throws Exception {
        Map<String, Object> vector = JsonReader.objectStrict(
                Files.readString(Paths.get("..", "..", "test-vectors", "limits", "budget.json")));
        String agentDid = (String) vector.get("agentDid");
        for (Object o : (List<Object>) vector.get("scenarios")) {
            Map<String, Object> scenario = (Map<String, Object>) o;
            LimitStore store = new MemoryLimitStore();
            List<Object> credentials = (List<Object>) scenario.get("credentials");
            Map<String, BudgetVerifier> verifiers = new java.util.HashMap<>();
            int at = 0;
            for (Object s : (List<Object>) scenario.get("steps")) {
                Map<String, Object> step = (Map<String, Object>) s;
                String where = scenario.get("name") + ", step " + at++;
                Object c = step.getOrDefault("credential", 0L);
                BudgetVerifier v = verifiers.computeIfAbsent(c + "/" + step.getOrDefault("verifier", 0L),
                        k -> new BudgetVerifier(
                                GuardNative.write(credentials.get(((Number) c).intValue())),
                                // The shared budgets have the Ed25519 signature alone.
                                (String) scenario.get("publicKey"), agentDid, store, null,
                                new RecordChecking().requirePostQuantum(false)));
                Instant now = Instant.parse((String) step.get("now"));
                String op = (String) step.get("op");
                boolean allowed = true;
                List<String> reasons = List.of();
                if (op.equals("reset")) {
                    try {
                        v.resetTotals(now);
                    } catch (LimitRefusedException e) {
                        allowed = false;
                        reasons = e.reasons();
                    }
                } else {
                    BudgetVerifier.Payment payment =
                            new BudgetVerifier.Payment((String) step.get("amount")).now(now);
                    if (step.get("counterparty") != null) payment.counterparty((String) step.get("counterparty"));
                    if (step.get("scope") != null) payment.scope((String) step.get("scope"));
                    if (op.equals("record")) {
                        try {
                            v.recordPayment(payment);
                        } catch (LimitRefusedException e) {
                            allowed = false;
                            reasons = e.reasons();
                        }
                    } else {
                        if (step.get("currency") != null) payment.currency((String) step.get("currency"));
                        BudgetVerdict verdict =
                                op.equals("spend") ? v.checkAndRecord(payment) : v.checkPayment(payment);
                        allowed = verdict.allowed();
                        reasons = verdict.reasons();
                    }
                }
                assertEquals(step.get("allowed"), allowed, where + " " + reasons);
                assertEquals(step.get("reasons"), reasons, where);
            }
        }
    }

    @Test
    void anOverspendIsRefusedAndAReplayedPaymentCountsAgain() {
        BudgetVerifier v = verifier(budget("100"), new MemoryLimitStore());
        assertTrue(v.checkAndRecord(usd("60")).allowed());
        BudgetVerdict again = v.checkAndRecord(usd("60"));
        assertFalse(again.allowed());
        assertEquals(List.of("over_daily"), again.reasons());
        assertNotNull(again.numbers());
        assertFalse(v.checkAndRecord(new BudgetVerifier.Payment(new BigDecimal("40.0000001")).currency("USD"))
                .allowed());
        assertTrue(v.checkAndRecord(usd("40")).allowed());
        assertThrows(LimitRefusedException.class,
                () -> verifier("{}", new MemoryLimitStore()).recordPayment(usd("1")));
    }

    @Test
    void theTotalSurvivesARestart(@TempDir Path dir) throws Exception {
        String credential = budget("100");
        Path file = dir.resolve("limits.json");
        assertTrue(verifier(credential, new FileLimitStore(file)).checkAndRecord(usd("70")).allowed());
        BudgetVerifier restarted = verifier(credential, new FileLimitStore(file));
        assertEquals(List.of("over_daily"), restarted.checkAndRecord(usd("40")).reasons());
        assertTrue(restarted.checkAndRecord(usd("30")).allowed());

        Files.writeString(file, "not json");
        assertFalse(restarted.checkAndRecord(usd("1")).allowed());
        assertThrows(IllegalArgumentException.class, () -> new FileLimitStore(Paths.get("limits.json")));
    }

    // Another program holds the folder: a change waits as long as it was
    // told, then fails and writes nothing.
    @Test
    void aFileStoreWaitsAsLongAsItIsTold(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("limits.json");
        assertThrows(IllegalArgumentException.class, () -> new FileLimitStore(file, -1));
        assertThrows(IllegalArgumentException.class, () -> new FileLimitStore(file, 86401));
        FileLimitStore quick = new FileLimitStore(file, 0.2);
        assertTrue(quick.swap("k", null, "one", null));
        Path held = dir.resolve(".vouch-revoked.lock");
        Files.writeString(held, "held");
        long started = System.nanoTime();
        assertThrows(RuntimeException.class, () -> quick.swap("k", "one", "two", null));
        assertTrue(System.nanoTime() - started < 5_000_000_000L);
        Files.delete(held);
        assertTrue(quick.swap("k", "one", "two", null));
    }

    @Test
    void aLimitFileThatWentAwayRefuses(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("limits.json");
        BudgetVerifier verifier = verifier(budget("100"), new FileLimitStore(file));
        assertTrue(verifier.checkAndRecord(usd("70")).allowed());
        Files.delete(file);
        assertFalse(verifier.checkAndRecord(usd("70")).allowed());
        assertFalse(Files.exists(file));
    }

    @Test
    void aStoreThatThrowsRefuses() {
        LimitStore down = new LimitStore() {
            @Override
            public String read(String key) throws Exception {
                throw new java.io.IOException("down");
            }

            @Override
            public boolean swap(String key, String old, String next, Instant keepUntil) throws Exception {
                throw new java.io.IOException("down");
            }
        };
        assertEquals(List.of("limit_store_unavailable"),
                verifier(budget("100"), down).checkAndRecord(usd("1")).reasons());
        LimitStore neverWrites = new LimitStore() {
            @Override
            public String read(String key) {
                return null;
            }

            @Override
            public boolean swap(String key, String old, String next, Instant keepUntil) {
                return false;
            }
        };
        assertEquals(List.of("limit_store_busy"),
                verifier(budget("100"), neverWrites).checkAndRecord(usd("1")).reasons());
    }

    @Test
    void twoSpendsAtOnceNeverPassTheLimit(@TempDir Path dir) throws Exception {
        String credential = budget("100");
        for (LimitStore store : new LimitStore[] {new MemoryLimitStore(),
                new FileLimitStore(dir.resolve("together.json"))}) {
            ExecutorService pool = Executors.newFixedThreadPool(8);
            try {
                List<Future<Boolean>> spent = new ArrayList<>();
                for (int i = 0; i < 24; i++) {
                    spent.add(pool.submit(() -> verifier(credential, store).checkAndRecord(usd("10")).allowed()));
                }
                int yes = 0;
                for (Future<Boolean> one : spent) yes += one.get() ? 1 : 0;
                assertTrue(yes >= 1 && yes <= 10, "spent " + yes + " times");
            } finally {
                pool.shutdown();
            }
        }
    }

    @Test
    void anOutsideMandateIsHeldToTheLimits() {
        String credential = budget("100");
        assertTrue(Budgets.verifyMandateWithinBudget(
                credential, "{\"amount\":\"100\",\"currency\":\"USD\"}", key, agent.did(), null, null, checking()).allowed());
        assertFalse(Budgets.verifyMandateWithinBudget(
                credential, "{\"amount\":\"100.000000000000000001\",\"currency\":\"USD\"}", key, agent.did(), null, null,
                checking()).allowed());
        assertFalse(Budgets.verifyMandateWithinBudget(credential, "not json", key, agent.did(), null, null, checking()).allowed());
    }

    @Test
    void aFullMemoryStoreNeverDropsALiveRecord() {
        MemoryLimitStore store = new MemoryLimitStore(1);
        assertTrue(store.swap("a", null, "1", null));
        assertThrows(IllegalStateException.class, () -> store.swap("b", null, "1", null));
        assertEquals("1", store.read("a"));
    }
}
