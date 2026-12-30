package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The job card vectors (test-vectors/job/), played in Java: the suggester
 * gives the same bytes as Python, TypeScript and Rust, the YAML round trips,
 * the card, call resource, call digest and job step are the core's, and a
 * memory counter and a folder counter play the counter vector step by step.
 */
@SuppressWarnings("unchecked")
class JobVectorsTest {

    @TempDir
    Path temp;

    static Map<String, Object> load(String name) throws Exception {
        return JsonReader.objectStrict(Files.readString(Paths.get("..", "..", "test-vectors", "job", name)));
    }

    static String json(Object value) {
        return GuardNative.write(value);
    }

    static Map<String, Object> map(Object value) {
        return (Map<String, Object>) value;
    }

    static List<Object> list(Object value) {
        return (List<Object>) value;
    }

    static Map<String, Object> rule(String fn, Object... pairs) {
        Map<String, Object> members = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) members.put((String) pairs[i], pairs[i + 1]);
        return JsonReader.objectStrict(Job.rule(fn, json(members)));
    }

    /** The two values are the same JSON, compared by their JCS text. */
    static void same(Object expected, Object actual, String what) {
        String got = actual instanceof String ? (String) actual : json(actual);
        assertEquals(Vouch.canonicalize(json(expected)), Vouch.canonicalize(got), what);
    }

    /** A copy that can be changed, all the way down. */
    static Object mutable(Object value) {
        if (value instanceof Map) {
            Map<String, Object> out = new LinkedHashMap<>();
            map(value).forEach((k, v) -> out.put(k, mutable(v)));
            return out;
        }
        if (value instanceof List) {
            List<Object> out = new ArrayList<>();
            for (Object v : list(value)) out.add(mutable(v));
            return out;
        }
        return value;
    }

    static Map<String, Object> withoutUsedApproval(String taken) {
        Map<String, Object> said = new LinkedHashMap<>(JsonReader.objectStrict(taken));
        said.remove("usedApproval");
        return said;
    }

    static Map<String, Object> stripState(Object request) {
        Map<String, Object> out = new LinkedHashMap<>(map(request));
        out.remove("approved");
        out.remove("used");
        return out;
    }

    static List<Object> byDid(Object members) {
        List<Object> out = new ArrayList<>(list(members));
        out.sort(Comparator.comparing(m -> (String) map(m).get("did")));
        return out;
    }

    // -- the suggester --------------------------------------------------------

    @Test
    void theSuggesterGivesTheCardInTheVector() throws Exception {
        for (Object c : list(load("suggest.json").get("cases"))) {
            Map<String, Object> one = map(c);
            Map<String, Object> got = JsonReader.objectStrict(Job.rule("job.suggest", json(one.get("request"))));
            String prompt = String.valueOf(map(one.get("request")).get("prompt"));
            same(one.get("body"), got.get("body"), prompt);
            same(one.get("why"), got.get("why"), prompt);
            assertEquals(one.get("text"), rule("job.toText", "body", one.get("body")).get("text"), prompt);
        }
    }

    @Test
    void theSuggesterGivesTheSameBytesInAnyToolOrder() throws Exception {
        Map<String, Object> request = map(map(list(load("suggest.json").get("cases")).get(0)).get("request"));
        String first = Vouch.canonicalize(Job.rule("job.suggest", json(request)));
        for (int i = 0; i < 50; i++) {
            assertEquals(first, Vouch.canonicalize(Job.rule("job.suggest", json(request))));
        }
        Random random = new Random(20261228);
        for (int round = 0; round < 20; round++) {
            Map<String, Object> shuffled = new LinkedHashMap<>(request);
            List<Object> tools = new ArrayList<>(list(request.get("tools")));
            Collections.shuffle(tools, random);
            shuffled.put("tools", tools);
            assertEquals(first, Vouch.canonicalize(Job.rule("job.suggest", json(shuffled))));
        }
    }

    // -- the card text --------------------------------------------------------

    @Test
    void theCardTextRoundTrips() throws Exception {
        Map<String, Object> text = load("text.json");
        for (Object c : list(text.get("cases"))) {
            Map<String, Object> one = map(c);
            Map<String, Object> request = new LinkedHashMap<>();
            request.put("body", one.get("body"));
            if (one.containsKey("target")) request.put("target", one.get("target"));
            assertEquals(one.get("text"), JsonReader.objectStrict(Job.rule("job.toText", json(request))).get("text"));
            same(one.get("body"), rule("job.fromText", "text", one.get("text")).get("body"), "read back");
        }
        for (Object c : list(text.get("refused"))) {
            Map<String, Object> one = map(c);
            Vouch.VouchException refused = assertThrows(Vouch.VouchException.class,
                    () -> rule("job.fromText", "text", one.get("text")), String.valueOf(one.get("text")));
            if (one.get("line") != null) {
                assertTrue(refused.getMessage().contains("line " + one.get("line")), refused.getMessage());
            }
        }
    }

    @Test
    void theScreenSaysWhetherTheFenceIsOnAndTheKeyLocked() throws Exception {
        Object body = map(list(load("suggest.json").get("cases")).get(0)).get("body");
        String on = (String) rule("job.show", "body", body, "agentDid", "did:key:z6Mkagent", "labels", Map.of(),
                "fence", "on", "keyLocked", true).get("text");
        assertTrue(on.contains("Fence: on (Linux)"), on);
        assertFalse(on.contains("Your key is not locked"), on);
        String off = (String) rule("job.show", "body", body, "agentDid", "did:key:z6Mkagent", "labels", Map.of(),
                "fence", "off", "keyLocked", false).get("text");
        assertTrue(off.contains("Fence: off. Your agent's own code could reach anything you can."), off);
        assertTrue(off.contains("Your key is not locked. An agent that reads it can sign as you."), off);
    }

    @Test
    void aRuleRequestMustBeAnObjectWithoutItsOwnFn() {
        assertThrows(IllegalArgumentException.class, () -> Job.rule("job.newIds", "[]"));
        assertThrows(IllegalArgumentException.class, () -> Job.rule("job.newIds", "{\"fn\":\"job.check\"}"));
        assertThrows(Vouch.VouchException.class, () -> Job.rule("job.nothing", null));
        Map<String, Object> ids = JsonReader.objectStrict(Job.rule("job.newIds", null));
        assertTrue(((String) ids.get("storeId")).startsWith("st_"));
    }

    // -- the card on the wire -------------------------------------------------

    @Test
    void theCardOnTheWireIsAsTheVectorSays() throws Exception {
        Map<String, Object> wire = load("wire.json");
        for (Object c : list(wire.get("issue"))) {
            same(map(c).get("answer"), Job.rule("job.issue", json(map(c).get("request"))), "issue");
        }
        for (Object c : list(wire.get("callResource"))) {
            Map<String, Object> one = map(c);
            assertEquals(one.get("resource"), Job.callResource((String) one.get("cardId"), json(one.get("arguments"))));
        }
        for (Object c : list(wire.get("callDigest"))) {
            Map<String, Object> one = map(c);
            assertEquals(one.get("callDigest"), rule("job.callDigest", "action", one.get("action"), "target",
                    one.get("target"), "resource", one.get("resource")).get("callDigest"));
        }
        for (Object c : list(wire.get("check"))) {
            Map<String, Object> one = map(c);
            same(one.get("check"), rule("job.check", "credential", one.get("credential"), "call", one.get("call"),
                    "storeId", one.get("storeId")), "check");
        }
    }

    @Test
    void argumentsThatHoldTheCredentialNameAreRefused() {
        assertThrows(Vouch.VouchException.class, () -> Job.callResource("CsFXbjXghw9E3bxgTZwZkQ", "{\"credential\":\"x\"}"));
        assertThrows(IllegalArgumentException.class, () -> Job.callResource("CsFXbjXghw9E3bxgTZwZkQ", "[1]"));
    }

    // -- the family counter ---------------------------------------------------

    /** Play counter.json on a store: every step's answer at its time, the yes, the stop and the end. */
    static void playCounter(JobStore store) throws Exception {
        Map<String, Object> counter = load("counter.json");
        Object card = counter.get("card");
        List<Object> steps = list(counter.get("steps"));
        for (int i = 0; i < steps.size(); i++) {
            for (Object e : list(counter.get("events"))) {
                Map<String, Object> event = map(e);
                if (((Number) event.get("after")).intValue() != i) continue;
                if ("stop".equals(event.get("kind"))) {
                    store.stop();
                    continue;
                }
                long n = ((Number) event.get("n")).longValue();
                Object request = list(JsonReader.objectStrict(store.read()).get("requests")).get((int) n - 1);
                Object approval = rule("approval.build", "card", card, "request", stripState(request), "now",
                        event.get("now"), "seconds", event.get("seconds"), "seed", event.get("seed"),
                        "mldsaSecretKey", event.get("mldsaSecretKey")).get("approval");
                store.approve(n, json(approval), json(card), (String) event.get("now"));
            }
            Map<String, Object> step = map(steps.get(i));
            Map<String, Object> check = map(step.get("check"));
            String taken = "free".equals(check.get("kind"))
                    ? store.free(json(check))
                    : store.take(json(check), json(step.get("arguments")), (String) step.get("now"));
            String what = i + ": " + step.get("what");
            same(step.get("taken"), withoutUsedApproval(taken), what);
            same(step.get("answer"), rule("job.answer", "check", check, "taken", JsonReader.objectStrict(taken)), what);
        }
        Map<String, Object> end = map(counter.get("end"));
        Map<String, Object> held = JsonReader.objectStrict(store.read());
        same(end.get("lines"), held.get("lines"), "lines");
        List<Object> requests = new ArrayList<>();
        for (Object r : list(held.get("requests"))) {
            Map<String, Object> one = new LinkedHashMap<>(map(r));
            one.remove("requestId");
            requests.add(one);
        }
        same(end.get("requests"), requests, "requests");
        same(byDid(end.get("members")), byDid(held.get("members")), "members");
        same(end.get("family"), rule("job.family", "members", held.get("members")), "family");
    }

    @Test
    void theCounterVectorOnAMemoryCounter() throws Exception {
        playCounter(new MemoryJobStore((String) load("counter.json").get("storeId")));
    }

    @Test
    void theCounterVectorOnAFolderCounter() throws Exception {
        String id = (String) load("counter.json").get("storeId");
        FileJobStore store = new FileJobStore(id, temp.resolve("jobs").resolve(id).toString(), true);
        playCounter(store);
        assertTrue(Files.isDirectory(temp.resolve("jobs").resolve(id)));
    }

    @Test
    void aFolderStoreThatIsNotThereIsUnavailable() throws Exception {
        Map<String, Object> step = map(list(load("counter.json").get("steps")).get(0));
        FileJobStore missing = new FileJobStore("st_nothere", temp.resolve("none").toString());
        Map<String, Object> said = JsonReader.objectStrict(
                missing.take(json(step.get("check")), json(step.get("arguments")), (String) step.get("now")));
        assertEquals("unavailable", said.get("answer"));
        assertEquals("unavailable", JsonReader.objectStrict(missing.free(json(step.get("check")))).get("answer"));
    }

    @Test
    void theDefaultFolderIsUnderVouchDir() {
        java.util.function.Function<Void, Map<String, String>> before = AgentIdentity.environmentSource;
        Map<String, String> env = new HashMap<>();
        env.put("VOUCH_DIR", temp.toString());
        AgentIdentity.environmentSource = none -> env;
        try {
            assertEquals(temp.resolve("jobs").resolve("st_x").toAbsolutePath().toString(),
                    new FileJobStore("st_x").folder());
            env.put("VOUCH_DIR", "");
            env.put("HOME", temp.resolve("home").toString());
            assertEquals(temp.resolve("home").resolve(".vouch").resolve("jobs").resolve("st_x").toString(),
                    new FileJobStore("st_x").folder());
        } finally {
            AgentIdentity.environmentSource = before;
        }
    }

    @Test
    void aCallCountedAtAnotherStoreIsRefused() throws Exception {
        Map<String, Object> step = map(list(load("counter.json").get("steps")).get(0));
        MemoryJobStore store = new MemoryJobStore();
        String taken = store.take(json(step.get("check")), json(step.get("arguments")));
        same(Map.of("answer", "wrong_store"), taken, "wrong store");
        assertEquals("job_wrong_store",
                rule("job.answer", "check", step.get("check"), "taken", Map.of("answer", "wrong_store")).get("code"));
    }

    private static Map<String, Object> firstAsk(Map<String, Object> counter) {
        for (Object s : list(counter.get("steps"))) {
            if ("ask".equals(map(map(s).get("check")).get("kind"))) return map(s);
        }
        throw new AssertionError("no ask step");
    }

    private static Object build(Map<String, Object> counter, Object request, String seed, long seconds) {
        return rule("approval.build", "card", counter.get("card"), "request", request, "now",
                map(counter.get("owner")).get("now"), "seconds", seconds, "seed", seed,
                "mldsaSecretKey", map(counter.get("owner")).get("mldsaSecretKey")).get("approval");
    }

    @Test
    void aYesThatIsNotTheOwnersOrNotForThisRequestIsRefused() throws Exception {
        Map<String, Object> counter = load("counter.json");
        String now = (String) map(counter.get("owner")).get("now");
        String seed = (String) map(counter.get("owner")).get("seed");
        String card = json(counter.get("card"));
        MemoryJobStore store = new MemoryJobStore((String) counter.get("storeId"));
        Map<String, Object> ask = firstAsk(counter);
        store.take(json(ask.get("check")), json(ask.get("arguments")), now);
        Map<String, Object> request = stripState(list(JsonReader.objectStrict(store.read()).get("requests")).get(0));
        // Another key cannot even make one.
        Vouch.VouchException other = assertThrows(Vouch.VouchException.class,
                () -> build(counter, request, "11".repeat(32), 300));
        assertTrue(other.getMessage().contains("do not both verify"), other.getMessage());
        // The owner's yes to another request is not a yes to this one.
        Map<String, Object> elsewhere = new LinkedHashMap<>(request);
        elsewhere.put("requestId", "AAAAAAAAAAAAAAAAAAAAAA");
        Object wrong = build(counter, elsewhere, seed, 300);
        assertThrows(Vouch.VouchException.class, () -> store.approve(1, json(wrong), card, now));
        assertEquals(false, map(list(JsonReader.objectStrict(store.read()).get("requests")).get(0)).get("approved"));
        store.approve(1, json(build(counter, request, seed, 300)), card, now);
        assertEquals(true, map(list(JsonReader.objectStrict(store.read()).get("requests")).get(0)).get("approved"));
        Vouch.VouchException again = assertThrows(Vouch.VouchException.class,
                () -> store.approve(1, json(build(counter, request, seed, 300)), card, now));
        assertTrue(again.getMessage().contains("approved already"), again.getMessage());
        assertThrows(Vouch.VouchException.class, () -> store.approve(2, json(wrong), card, now));
    }

    @Test
    void aYesThatRanOutIsNoYes() throws Exception {
        Map<String, Object> counter = load("counter.json");
        String now = (String) map(counter.get("owner")).get("now");
        String seed = (String) map(counter.get("owner")).get("seed");
        MemoryJobStore store = new MemoryJobStore((String) counter.get("storeId"));
        Map<String, Object> ask = firstAsk(counter);
        assertEquals(1L, JsonReader.objectStrict(store.take(json(ask.get("check")), json(ask.get("arguments")), now))
                .get("request"));
        Map<String, Object> request = stripState(list(JsonReader.objectStrict(store.read()).get("requests")).get(0));
        store.approve(1, json(build(counter, request, seed, 60)), json(counter.get("card")), now);
        // Two minutes on, the yes ran out: the call is asked about again.
        Map<String, Object> late = JsonReader.objectStrict(
                store.take(json(ask.get("check")), json(ask.get("arguments")), "2026-12-28T12:07:00Z"));
        assertEquals("need_approval", late.get("answer"));
        assertEquals(2L, late.get("request"));
        assertEquals(false, map(list(JsonReader.objectStrict(store.read()).get("requests")).get(0)).get("used"));
    }

    @Test
    void aYesCannotBeUsedByAnotherAgentAskingForTheSameCall() throws Exception {
        Map<String, Object> counter = load("counter.json");
        String now = (String) map(counter.get("owner")).get("now");
        String seed = (String) map(counter.get("owner")).get("seed");
        MemoryJobStore store = new MemoryJobStore((String) counter.get("storeId"));
        List<Map<String, Object>> asks = new ArrayList<>();
        for (Object s : list(counter.get("steps"))) {
            if ("ask".equals(map(map(s).get("check")).get("kind"))) asks.add(map(s));
        }
        Map<String, Object> lead = asks.get(0);
        Map<String, Object> other = asks.stream()
                .filter(s -> !map(s.get("check")).get("caller").equals(map(lead.get("check")).get("caller")))
                .findFirst().orElseThrow();
        assertEquals(map(lead.get("check")).get("callDigest"), map(other.get("check")).get("callDigest"));
        store.take(json(lead.get("check")), json(lead.get("arguments")), now);
        Map<String, Object> request = stripState(list(JsonReader.objectStrict(store.read()).get("requests")).get(0));
        store.approve(1, json(build(counter, request, seed, 300)), json(counter.get("card")), now);
        assertEquals("need_approval", JsonReader.objectStrict(
                store.take(json(other.get("check")), json(other.get("arguments")), now)).get("answer"));
        assertEquals("allowed", JsonReader.objectStrict(
                store.take(json(lead.get("check")), json(lead.get("arguments")), now)).get("answer"));
    }

    // -- devices that count on their own --------------------------------------

    @Test
    void theEdgeVectorOnMemoryCounters() throws Exception {
        Map<String, Object> edge = load("edge.json");
        String card = json(edge.get("card"));
        Map<String, MemoryJobStore> stores = new HashMap<>();
        // Boot text "": the vector's request ids are the ones with no boot text.
        java.util.function.Function<String, MemoryJobStore> at =
                id -> stores.computeIfAbsent(id, made -> new MemoryJobStore(made, ""));
        List<Object> steps = list(edge.get("steps"));
        for (int i = 0; i < steps.size(); i++) {
            for (Object e : list(edge.get("events"))) {
                Map<String, Object> event = map(e);
                if (((Number) event.get("after")).intValue() != i) continue;
                MemoryJobStore store = at.apply((String) event.get("store"));
                if ("approve".equals(event.get("kind"))) {
                    store.approve(((Number) event.get("n")).longValue(), json(event.get("approval")), card,
                            (String) event.get("now"));
                } else {
                    // A stop is checked against the event's own card, when it has one.
                    String forCard = event.containsKey("card") ? json(event.get("card")) : card;
                    store.stop(json(event.get("stop")), forCard, (String) event.get("now"));
                }
            }
            Map<String, Object> step = map(steps.get(i));
            String what = "step " + i + ": " + step.get("what");
            Map<String, Object> checked = rule("job.check", "credential", step.get("credential"), "call",
                    step.get("call"), "storeId", step.get("store"));
            same(step.get("check"), checked, what);
            Map<String, Object> taken;
            if (checked.containsKey("refusal")) {
                taken = new LinkedHashMap<>(Map.of("answer", "unavailable"));
            } else if ("free".equals(checked.get("kind"))) {
                taken = JsonReader.objectStrict(at.apply((String) step.get("store")).free(json(checked)));
            } else {
                taken = withoutUsedApproval(at.apply((String) step.get("store")).take(json(checked),
                        json(map(step.get("call")).get("arguments")), (String) step.get("now")));
            }
            same(step.get("taken"), taken, what);
            same(step.get("answer"), rule("job.answer", "check", checked, "taken", taken), what);
        }
        Map<String, Object> end = map(edge.get("end"));
        for (Object id : list(edge.get("alone"))) {
            same(end.get(id), at.apply((String) id).read(), "end at " + id);
        }
        String hub = (String) edge.get("hub");
        same(map(end.get(hub)).get("lines"), JsonReader.objectStrict(at.apply(hub).read()).get("lines"), "hub lines");
    }

    @Test
    void aStopFileThatIsNotTheOwnersOrForACardNotCountedHereIsRefused() throws Exception {
        Map<String, Object> edge = load("edge.json");
        Object stop = null;
        for (Object e : list(edge.get("events"))) {
            if ("stop".equals(map(e).get("kind")) && !map(e).containsKey("card")) stop = map(e).get("stop");
        }
        Map<String, Object> forged = map(mutable(stop));
        map(forged.get("credentialSubject")).put("job", "uEiAnother");
        String card = json(edge.get("card"));
        MemoryJobStore device = new MemoryJobStore((String) list(edge.get("alone")).get(0));
        assertThrows(Vouch.VouchException.class, () -> device.stop(json(forged), card, "2026-12-28T10:30:00Z"));
        String real = json(stop);
        assertThrows(Vouch.VouchException.class,
                () -> new MemoryJobStore((String) edge.get("other")).stop(real, card, "2026-12-28T10:30:00Z"));
        assertEquals(false, JsonReader.objectStrict(device.read()).get("stopped"));
    }

    @Test
    void aStrangersStopForACardOfTheirOwnStopsOnlyThatCard() throws Exception {
        Map<String, Object> edge = load("edge.json");
        Map<String, Object> stranger = null;
        for (Object e : list(edge.get("events"))) {
            if ("stop".equals(map(e).get("kind")) && map(e).containsKey("card")) stranger = map(e);
        }
        String deviceId = (String) list(edge.get("alone")).get(0);
        Map<String, Object> free = null;
        for (Object s : list(edge.get("steps"))) {
            if ("device B, a free line".equals(map(s).get("what"))) free = map(s);
        }
        JobStore[] devices = {new MemoryJobStore(deviceId, ""),
                new FileJobStore(deviceId, temp.resolve("stranger").toString(), true)};
        for (JobStore device : devices) {
            device.stop(json(stranger.get("stop")), json(stranger.get("card")), (String) stranger.get("now"));
            Map<String, Object> held = JsonReader.objectStrict(device.read());
            assertEquals(false, held.get("stopped"));
            assertEquals(1, list(held.get("stoppedCards")).size());
            Map<String, Object> checked = rule("job.check", "credential", free.get("credential"), "call", free.get("call"),
                    "storeId", deviceId);
            assertEquals("allowed", JsonReader.objectStrict(device.free(json(checked))).get("answer"));
            Map<String, Object> own = stranger;
            assertThrows(Vouch.VouchException.class,
                    () -> device.stop(json(own.get("stop")), json(edge.get("card")), (String) own.get("now")));
        }
    }

    @Test
    void eachStartOfAMemoryStoreGivesItsOwnRequestIds() throws Exception {
        Map<String, Object> edge = load("edge.json");
        Map<String, Object> asked = null;
        for (Object s : list(edge.get("steps"))) {
            if ("device A asks the owner".equals(map(s).get("what"))) asked = map(s);
        }
        List<Object> ids = new ArrayList<>();
        for (int i = 0; i < 2; i++) {
            MemoryJobStore device = new MemoryJobStore((String) list(edge.get("alone")).get(0));
            device.take(json(asked.get("check")), json(map(asked.get("call")).get("arguments")), (String) asked.get("now"));
            ids.add(map(list(JsonReader.objectStrict(device.read()).get("requests")).get(0)).get("requestId"));
        }
        assertFalse(ids.get(0).equals(ids.get(1)));
    }

    // -- two proofs: Ed25519 and ML-DSA-44 ------------------------------------

    @Test
    void everyPostQuantumCaseInTheVector() throws Exception {
        List<Object> cases = list(map(load("edge.json").get("postQuantum")).get("cases"));
        assertTrue(cases.size() >= 20, "only " + cases.size() + " cases");
        for (Object c : cases) {
            Map<String, Object> one = map(c);
            Map<String, Object> request = new LinkedHashMap<>(map(one.get("request")));
            String fn = (String) request.remove("fn");
            String what = (String) one.get("what");
            if (one.containsKey("error")) {
                Vouch.VouchException refused =
                        assertThrows(Vouch.VouchException.class, () -> Job.rule(fn, json(request)), what);
                assertTrue(refused.getMessage().contains((String) one.get("error")), what + ": " + refused.getMessage());
            } else {
                same(one.get("answer"), Job.rule(fn, json(request)), what);
            }
        }
    }

    // -- AgentIdentity.jobCard ------------------------------------------------

    static final String TOOLS = "[{\"name\":\"crm_lookup\",\"arguments\":[\"customer_id\"]},{\"name\":\"deploy\"}]";

    static final String CEILING = "{\"version\":1,\"target\":\"acme\",\"trust\":{\"issuers\":[\"did:web:acme.com\"]},"
            + "\"rules\":[{\"did\":\"*\",\"allow\":[{\"action\":\"read_sales\",\"resource\":\"**\"},"
            + "{\"action\":\"read_salaries\",\"resource\":\"**\",\"tier\":\"critical\"}]}]}";
    static final String CEILING_TOOLS =
            "[{\"name\":\"run_sql\"},{\"name\":\"read_sales\"},{\"name\":\"read_salaries\"},{\"name\":\"deploy\"}]";

    /** {action: free, limited or ask} of a drafted card body. */
    static Map<String, String> groups(String body) {
        Map<String, String> out = new java.util.TreeMap<>();
        for (Object l : (List<?>) JsonReader.objectStrict(body).get("lines")) {
            Map<?, ?> line = (Map<?, ?>) l;
            String group = Boolean.TRUE.equals(line.get("ask")) ? "ask"
                    : line.containsKey("max") || line.containsKey("total") ? "limited" : "free";
            out.put((String) line.get("action"), group);
        }
        return out;
    }

    @Test
    void jobCardDraftNeverGoesPastTheOwnersPolicy() {
        AgentIdentity owner = AgentIdentity.create(null);
        AgentIdentity agent = AgentIdentity.create(null);
        String[] body = {null};
        owner.jobCard("Compare sales and salaries this year", new AgentIdentity.JobCardOptions().to(agent.did())
                .tools(CEILING_TOOLS).target("acme").store(new MemoryJobStore()).policy(CEILING)
                .approve((screen, b) -> {
                    body[0] = b;
                    return true;
                }));
        assertEquals(Map.of("read_sales", "free", "read_salaries", "ask"), groups(body[0]));
        // Adversarial: a policy that does not load is refused, not ignored.
        assertThrows(RuntimeException.class, () -> owner.jobCard("Compare sales", new AgentIdentity.JobCardOptions()
                .to(agent.did()).tools(CEILING_TOOLS).target("acme").store(new MemoryJobStore())
                .policy("{\"version\":9}").approve((screen, b) -> true)));
    }

    @Test
    void jobCardSignsOnlyOnAYes() {
        AgentIdentity owner = AgentIdentity.create(null);
        AgentIdentity agent = AgentIdentity.create(null);
        MemoryJobStore store = new MemoryJobStore();
        java.util.function.Supplier<AgentIdentity.JobCardOptions> base = () -> new AgentIdentity.JobCardOptions()
                .to(agent.did()).tools(TOOLS).target("acme-dev").store(store);
        AgentIdentity.AgentIdentityException nobody = assertThrows(AgentIdentity.AgentIdentityException.class,
                () -> owner.jobCard("Look up 20 customers", base.get()));
        assertTrue(nobody.getMessage().contains("run: vouch job"), nobody.getMessage());
        AgentIdentity.AgentIdentityException no = assertThrows(AgentIdentity.AgentIdentityException.class,
                () -> owner.jobCard("Look up 20 customers", base.get().approve((screen, body) -> false)));
        assertTrue(no.getMessage().contains("said no"), no.getMessage());
        String[] shown = {null, null};
        String card = owner.jobCard("Look up 20 customers", base.get().approve((screen, body) -> {
            shown[0] = screen;
            shown[1] = body;
            return true;
        }));
        assertTrue(shown[0].contains("Your key is not locked"), shown[0]);
        assertTrue(JsonReader.objectStrict(shown[1]).containsKey("lines"));
        Map<String, Object> parsed = JsonReader.objectStrict(card);
        assertEquals(owner.did(), parsed.get("issuer"));
        Map<String, Object> job = map(map(map(map(parsed.get("credentialSubject")).get("intent")).get("policy")).get("job"));
        same(Map.of("store", store.storeId()), job.get("countedAt"), "countedAt");
        assertTrue(owner.verify(card));
    }

    @Test
    void jobCardTakesTheOwnersModelThroughTheFloorAndItsEndsIn() {
        AgentIdentity owner = AgentIdentity.create(null);
        AgentIdentity agent = AgentIdentity.create(null);
        String[] asked = {null};
        String card = owner.jobCard("Look up 20 customers", new AgentIdentity.JobCardOptions().to(agent.did())
                .tools(TOOLS).target("acme-dev").store(new MemoryJobStore()).endsIn(600)
                .suggest(request -> {
                    asked[0] = request;
                    return "{\"title\":\"Look up customers\",\"endsIn\":3600,"
                            + "\"lines\":[{\"action\":\"crm_lookup\"},{\"action\":\"deploy\"}]}";
                })
                .approve((screen, body) -> true));
        assertEquals("Look up 20 customers", JsonReader.objectStrict(asked[0]).get("prompt"));
        Map<String, Object> parsed = JsonReader.objectStrict(card);
        assertTrue(owner.verify(card));
        java.time.Duration lasts = java.time.Duration.between(
                java.time.Instant.parse((String) parsed.get("validFrom")),
                java.time.Instant.parse((String) parsed.get("validUntil")));
        assertEquals(600, lasts.getSeconds());
        // The floor put deploy back behind a yes.
        assertTrue(json(parsed.get("credentialSubject")).contains("\"ask\":true"), card);
    }

    @Test
    void jobCardKeepsTheCardInAFolderStoreItIsGiven() throws Exception {
        FileJobStore store = new FileJobStore((String) Job.newIds().get("storeId"), temp.resolve("given").toString(), true);
        String card = AgentIdentity.create(null).jobCard("Look up 20 customers", new AgentIdentity.JobCardOptions()
                .to(AgentIdentity.create(null).did()).tools(TOOLS).target("acme-dev").store(store).approve((s, b) -> true));
        assertEquals(card, Files.readString(temp.resolve("given").resolve("card.json")));
    }

    @Test
    void jobCardWithoutAStoreMakesAFolderAndKeepsTheCardThere() {
        java.util.function.Function<Void, Map<String, String>> before = AgentIdentity.environmentSource;
        Map<String, String> env = new HashMap<>();
        env.put("VOUCH_DIR", temp.toString());
        AgentIdentity.environmentSource = none -> env;
        try {
            AgentIdentity owner = AgentIdentity.create(null);
            String card = owner.jobCard("Look up 20 customers", new AgentIdentity.JobCardOptions()
                    .to(AgentIdentity.create(null).did()).tools(TOOLS).target("acme-dev").approve((s, b) -> true));
            Map<String, Object> job = map(map(map(map(JsonReader.objectStrict(card).get("credentialSubject"))
                    .get("intent")).get("policy")).get("job"));
            String storeId = (String) map(job.get("countedAt")).get("store");
            Path folder = temp.resolve("jobs").resolve(storeId);
            assertTrue(Files.isRegularFile(folder.resolve("card.json")));
            assertEquals(false, JsonReader.objectStrict(new FileJobStore(storeId).read()).get("stopped"));
        } finally {
            AgentIdentity.environmentSource = before;
        }
    }

    @Test
    void jobCardSignsWithAKeyHeldElsewhere() throws Exception {
        // A key held elsewhere signs with Ed25519 alone, so this owner has no ML-DSA key.
        AgentIdentity local = AgentIdentity.create(null, 300, null);
        byte[] seed = Base64.getDecoder().decode(local.seedB64());
        AgentIdentity held = AgentIdentity.fromBackend(local.did(), jwk(local.publicKeyB64()),
                in -> Base64.getDecoder().decode(Heartbeats.ed25519Sign(Base64.getEncoder().encodeToString(seed), Base64.getEncoder().encodeToString(in))));
        String card = held.jobCard("Look up 20 customers", new AgentIdentity.JobCardOptions()
                .to(AgentIdentity.create(null).did()).tools(TOOLS).target("acme-dev").store(new MemoryJobStore())
                .approve((s, b) -> true));
        assertTrue(local.verify(card, StatusCheck.NO_LISTS, false).valid());
        AgentIdentity wrong = AgentIdentity.fromBackend(local.did(), jwk(local.publicKeyB64()),
                in -> Base64.getDecoder().decode(Heartbeats.ed25519Sign(AgentIdentity.create(null).seedB64(), Base64.getEncoder().encodeToString(in))));
        assertThrows(AgentIdentity.AgentIdentityException.class, () -> wrong.jobCard("Look up 20 customers",
                new AgentIdentity.JobCardOptions().to(AgentIdentity.create(null).did()).tools(TOOLS).target("acme-dev")
                        .store(new MemoryJobStore()).approve((s, b) -> true)));
    }

    static String jwk(String publicB64) {
        String x = Base64.getUrlEncoder().withoutPadding().encodeToString(Base64.getDecoder().decode(publicB64));
        return "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"" + x + "\"}";
    }

    static String hexSeed(AgentIdentity identity) {
        return HexFormat.of().formatHex(Base64.getDecoder().decode(identity.seedB64()));
    }
}
