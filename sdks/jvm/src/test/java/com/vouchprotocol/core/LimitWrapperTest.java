package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** The thin wrapper around the core's limit rules: the store loop, the answers it trusts, and the stores. */
@SuppressWarnings("unchecked")
class LimitWrapperTest {

    private final AgentIdentity boss = AgentIdentity.create(null);
    private final AgentIdentity agent = AgentIdentity.create(null);
    private final String key = Multikey.encodeEd25519Public(java.util.Base64.getDecoder().decode(boss.publicKeyB64()));

    private static BudgetVerifier.Payment usd(String amount) {
        return new BudgetVerifier.Payment(amount).currency("USD");
    }

    private RecordChecking checking() {
        return new RecordChecking().mldsaPublicKey(
                Multikey.encodeMldsaPublic(java.util.Base64.getDecoder().decode(boss.mldsaPublicKeyB64())));
    }

    /** One spend, asked again while the store says it is busy, so only the limit can refuse it. */
    private static BudgetVerdict spendPastBusy(BudgetVerifier verifier, String amount) {
        for (;;) {
            BudgetVerdict verdict = verifier.checkAndRecord(usd(amount));
            if (!verdict.reasons().equals(List.of("limit_store_busy"))) return verdict;
        }
    }

    private void spendTheCapExactly(java.util.function.Supplier<LimitStore> stores) throws Exception {
        String credential = Budgets.buildBudgetCredential(boss, new Budgets.NewBudget(agent.did(), "USD").daily("100"));
        int threads = 16;
        int tries = 40;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch go = new CountDownLatch(1);
        AtomicInteger allowed = new AtomicInteger();
        List<Future<?>> all = new ArrayList<>();
        try {
            for (int i = 0; i < tries; i++) {
                all.add(pool.submit(() -> {
                    go.await();
                    BudgetVerdict verdict = spendPastBusy(new BudgetVerifier(credential, key, agent.did(),
                            stores.get(), null, checking()), "10");
                    if (verdict.allowed()) {
                        allowed.incrementAndGet();
                    } else {
                        assertEquals(List.of("over_daily"), verdict.reasons());
                    }
                    return null;
                }));
            }
            go.countDown();
            for (Future<?> one : all) one.get();
        } finally {
            pool.shutdown();
        }
        assertEquals(10, allowed.get(), "a daily limit of 100 holds exactly ten spends of 10");
        // The total is 100 to the cent: nothing was counted twice or lost.
        BudgetVerifier after = new BudgetVerifier(credential, key, agent.did(), stores.get(), null, checking());
        assertEquals(List.of("over_daily"), spendPastBusy(after, "0.01").reasons());
    }

    @Test
    void manySpendersAtOnceSpendExactlyTheCapInMemory() throws Exception {
        MemoryLimitStore store = new MemoryLimitStore();
        spendTheCapExactly(() -> store);
    }

    @Test
    void manySpendersAtOnceSpendExactlyTheCapInOneFile(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("limits.json");
        // A store object for each spender, as separate programs would hold.
        spendTheCapExactly(() -> new FileLimitStore(file));
    }

    @Test
    void manyWritersOnOneMemoryKeyNeverLoseAWrite() throws Exception {
        MemoryLimitStore store = new MemoryLimitStore();
        int threads = 8;
        int each = 200;
        AtomicLong swapped = new AtomicLong();
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        try {
            List<Future<?>> all = new ArrayList<>();
            for (int t = 0; t < threads; t++) {
                all.add(pool.submit(() -> {
                    for (int i = 0; i < each; i++) {
                        for (;;) {
                            String old = store.read("n");
                            String next = String.valueOf(old == null ? 1 : Long.parseLong(old) + 1);
                            if (store.swap("n", old, next, null)) {
                                swapped.incrementAndGet();
                                break;
                            }
                        }
                    }
                    return null;
                }));
            }
            for (Future<?> one : all) one.get();
        } finally {
            pool.shutdown();
        }
        assertEquals(threads * each, swapped.get());
        assertEquals(String.valueOf(threads * each), store.read("n"));
    }

    // -- the store loop ----------------------------------------------------------------

    /** A store that says yes to anything, even a key that is not there. */
    private static final class SaysYes implements LimitStore {
        final AtomicInteger asked = new AtomicInteger();

        @Override
        public String read(String key) {
            asked.incrementAndGet();
            return null;
        }

        @Override
        public boolean swap(String key, String old, String next, Instant keepUntil) {
            asked.incrementAndGet();
            return true;
        }
    }

    @Test
    void aStepWithoutAKeyNeverReachesTheStore() {
        SaysYes store = new SaysYes();
        Map<String, Object> noKey = new LinkedHashMap<>();
        noKey.put("new", "{}");
        noKey.put("old", null);
        assertNull(LimitRules.swap(store, noKey), "a swap with no key is a store that could not say");
        Map<String, Object> numberKey = new LinkedHashMap<>(noKey);
        numberKey.put("key", 7L);
        assertNull(LimitRules.swap(store, numberKey));
        Map<String, Object> numberOld = new LinkedHashMap<>(noKey);
        numberOld.put("key", "k");
        numberOld.put("old", 7L);
        assertNull(LimitRules.swap(store, numberOld));
        assertNull(LimitRules.readStored(store, null));
        assertNull(LimitRules.readStored(store, 7L));
        assertEquals(0, store.asked.get());
    }

    // -- answers that only look like a yes ---------------------------------------------------

    @Test
    void onlyAJsonTrueAllows() {
        Map<String, Object> answer = new LinkedHashMap<>();
        answer.put("allowed", "true");
        answer.put("reasons", List.of());
        assertFalse(new BudgetVerdict(answer).allowed());
        answer.put("allowed", 1L);
        assertFalse(new BudgetVerdict(answer).allowed());
        answer.remove("reasons");
        answer.put("allowed", true);
        assertThrows(RuntimeException.class, () -> new BudgetVerdict(answer));
    }

    @Test
    void aPaceAnswerWithoutItsCandidatesIsRefused() {
        Map<String, Object> answer = new LinkedHashMap<>();
        answer.put("allowed", true);
        answer.put("reasons", List.of());
        assertThrows(RuntimeException.class, () -> new PaceAnswer(answer));
        answer.put("candidates", List.of(List.of()));
        assertTrue(new PaceAnswer(answer).allowed());
    }

    @Test
    void anEpochMustBeAWholeNumberOfZeroOrMore() {
        for (Object epoch : new Object[] {1.5, -1L, "3", null}) {
            Map<String, Object> answer = new LinkedHashMap<>();
            answer.put("allowed", true);
            answer.put("reasons", List.of());
            Map<String, Object> numbers = new LinkedHashMap<>();
            numbers.put("epoch", epoch);
            answer.put("numbers", numbers);
            assertThrows(LimitRefusedException.class, () -> IssuingEpochs.epochOf(answer), String.valueOf(epoch));
        }
        Map<String, Object> answer = new LinkedHashMap<>();
        answer.put("allowed", "true");
        answer.put("reasons", List.of());
        answer.put("numbers", Map.of("epoch", 3L));
        assertThrows(LimitRefusedException.class, () -> IssuingEpochs.epochOf(answer));
        answer.put("allowed", true);
        assertEquals(3L, IssuingEpochs.epochOf(answer));
    }

    // -- pacing: what is not known stays not known --------------------------------------------

    @Test
    void anUnknownLastObservationTakesTheStaleRate() {
        Instant now = Instant.now();
        String record = Pacing.paceEpoch(new Pacing.Epoch(1, 0.001).effectiveFrom(now.minusSeconds(60)));
        Pacing.LambdaOptions unknown = new Pacing.LambdaOptions().maxAgeSeconds(600).staleLambda(0.5).at(now);
        assertEquals(0.5, Pacing.effectiveLambda(record, unknown), "an observation not known is stale");
        Pacing.LambdaOptions fresh = new Pacing.LambdaOptions().maxAgeSeconds(600).staleLambda(0.5).at(now)
                .lastObserved(now.minusSeconds(5));
        assertEquals(0.001, Pacing.effectiveLambda(record, fresh));
        assertThrows(NullPointerException.class, () -> Pacing.effectiveStanding(null, 1.0, 0.001, now));
    }

    // -- the memory store and the clock ------------------------------------------------------

    @Test
    void aRecordRewrittenAfterTheClockJumpsAheadIsStillLive() {
        long start = Instant.parse("2026-12-01T00:00:00Z").toEpochMilli();
        AtomicLong wall = new AtomicLong(start);
        MemoryLimitStore store = new MemoryLimitStore(2, wall::get);
        Instant hourOn = Instant.ofEpochMilli(start).plusSeconds(3600);
        assertTrue(store.swap("total", null, "10", hourOn));
        wall.addAndGet(48L * 3600 * 1000); // the clock is set two days ahead
        assertTrue(store.swap("total", "10", "20", hourOn));
        assertTrue(store.swap("other", null, "1", null));
        // Only a few milliseconds have run: the total is live, so the store is full.
        assertThrows(IllegalStateException.class, () -> store.swap("third", null, "1", null));
        assertEquals("20", store.read("total"));
    }

    // -- text both ways ------------------------------------------------------------------

    @Test
    void textGoesToTheCoreAndBackWhole(@TempDir Path dir) throws Exception {
        String words = "Zoë Ångström 東京 \uD83D\uDE80";
        String hex = HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256")
                .digest(words.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        assertTrue(Governor.contentHash(words).endsWith(hex), Governor.contentHash(words));

        Path folder = Files.createDirectory(dir.resolve("café"));
        FileLimitStore store = new FileLimitStore(folder.resolve("límites.json"));
        assertTrue(store.swap("clé " + words, null, "{\"n\":\"" + words + "\"}", null));
        assertEquals("{\"n\":\"" + words + "\"}", new FileLimitStore(folder.resolve("límites.json"))
                .read("clé " + words));

        String credential = Budgets.buildBudgetCredential(boss, new Budgets.NewBudget(agent.did(), "USD").daily("100"));
        BudgetVerifier verifier = new BudgetVerifier(credential, key, agent.did(), new MemoryLimitStore());
        // A zero character or half of a character pair is refused, by the core or before it.
        for (String payee : new String[] {"Zo\u0000e", "half \uD83D"}) {
            try {
                assertFalse(verifier.checkAndRecord(usd("1").counterparty(payee)).allowed(), payee);
            } catch (Vouch.VouchException refused) {
                // refused before the core
            }
        }
        assertThrows(RuntimeException.class, () -> store.read("half \uD83D"));
    }

    // -- the grant chain of a task -------------------------------------------------------------

    private static AgentIdentity person(Map<String, Object> v, String name) {
        Map<String, Object> p = (Map<String, Object>) ((Map<String, Object>) v.get("people")).get(name);
        String did = (String) p.get("did");
        java.util.Base64.Encoder base64 = java.util.Base64.getEncoder();
        return AgentIdentity.load(did, base64.encodeToString(HexFormat.of().parseHex((String) p.get("seed"))),
                        base64.encodeToString(Multikey.decode(did.substring("did:key:".length())).publicKey()))
                .withMldsaKeys((String) p.get("mldsaSecretKey"), (String) p.get("mldsaPublicKey"));
    }

    @Test
    void aTaskGrantChainIsTheOneTheCoreMakes() throws Exception {
        Map<String, Object> v = JsonReader.objectStrict(
                Files.readString(Paths.get("..", "..", "test-vectors", "governor", "vector.json")));
        Map<String, Object> c = (Map<String, Object>) ((Map<String, Object>) v.get("compile")).get("request");
        AgentIdentity governor = person(v, "governor");
        AgentIdentity worker = person(v, "worker");
        Instant now = Instant.parse((String) c.get("now"));
        String tools = GuardNative.write(c.get("tools"));
        String assignment = GuardNative.write(c.get("assignment"));
        String standing = (String) c.get("standing");

        TaskPlan plan = Governor.compileTask(governor,
                new Governor.TaskRequest(tools, assignment, standing, worker.did(), "bank-tool").now(now));
        for (String chain : plan.grants().values()) {
            List<Object> links = (List<Object>) JsonReader.parseStrict(chain);
            assertEquals(JsonReader.parseStrict(standing), links.get(0));
            assertEquals(2, links.size());
        }

        // A standing grant whose own chain is not a list is no parent to sign under.
        Map<String, Object> broken = new LinkedHashMap<>(JsonReader.objectStrict(standing));
        Map<String, Object> subject = new LinkedHashMap<>((Map<String, Object>) broken.get("credentialSubject"));
        subject.put("delegationChain", "not a list");
        broken.put("credentialSubject", subject);
        assertThrows(RuntimeException.class, () -> Governor.compileTask(governor,
                new Governor.TaskRequest(tools, assignment, GuardNative.write(broken), worker.did(), "bank-tool")
                        .now(now)));
    }
}
