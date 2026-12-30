package com.vouchprotocol.core;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.jna.Native;

import java.io.IOException;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** The guard: only a yes of the core, for a credential that was not used before, lets a call run. */
class GuardTest {

    static final Instant NOW = Instant.parse("2026-12-01T10:01:00Z");
    static final long LATER = NOW.getEpochSecond() + 300;
    static final Call READ = new Call("read", "reports/q3");
    static final String FAILED = "signature, issuer binding, or validity window failed";

    static final List<Throwable> THROWN = Arrays.asList(new IllegalStateException("redis://user:secret@host"),
            new NullPointerException(), new StackOverflowError(), new OutOfMemoryError("test"),
            new UnsatisfiedLinkError("vouch_guard_rules"), new AssertionError("no"));

    static Guard.Options quiet() {
        return new Guard.Options().clock(Clock.fixed(NOW, ZoneOffset.UTC)).replayStore(new MemoryReplayStore())
                .log((line, decision) -> { });
    }

    static Guard guard(FakeCore core, Guard.Options options) {
        return new Guard(Policy.fromJson("{}", core), options);
    }

    static Guard guard(Object... answers) {
        return guard(FakeCore.with(answers), quiet());
    }

    static <X extends Throwable> void raise(Throwable e) throws X {
        @SuppressWarnings("unchecked")
        X x = (X) e;
        throw x;
    }

    static void refused(Decision d, String reason, String detail) {
        assertFalse(d.allowed());
        assertEquals(reason, d.reason());
        assertEquals(detail, d.detail());
        assertNull(d.arguments());
    }

    // -- a yes, and the ways to get none ----------------------------------------

    @Test
    void aFirstUseIsAllowedOnce() {
        Guard gate = guard(FakeCore.mark("k", LATER));
        Decision first = gate.check("{}", READ);
        assertTrue(first.allowed());
        assertNull(first.reason());
        assertEquals("did:key:zA", first.issuer());
        assertEquals("did:key:zA", first.passport().get("issuer"));
        refused(gate.check("{}", READ), GuardReason.ALREADY_USED, null);
    }

    @Test
    void thePassportRefusesTheOldIssuerName() {
        Decision d = guard(FakeCore.mark("k", LATER)).check("{}", READ);
        Map<String, Object> passport = d.passport();
        for (Runnable read : new Runnable[] {
            () -> passport.get("iss"),
            () -> passport.containsKey("iss"),
            () -> passport.getOrDefault("iss", "x"),
        }) {
            IllegalArgumentException e = assertThrows(IllegalArgumentException.class, read::run);
            assertEquals("iss was renamed: use issuer", e.getMessage());
        }
        assertThrows(UnsupportedOperationException.class, () -> passport.put("issuer", "did:key:zB"));
        assertEquals("did:key:zA", passport.get("issuer"));
    }

    @Test
    void theStepRequestHoldsWhatTheCoreNeeds() {
        FakeCore core = FakeCore.with(FakeCore.mark("k", LATER));
        guard(core, quiet().fetchStatusList(url -> null).escrowKey("z6Mk")).check("a \"text\"\u0000\ud83d\ude00",
                new Call("transfer", "accounts/7").target("bank").tier("critical").amount(2.5)
                        .livePass("[{\"a\":1}]"));
        Map<String, Object> asked = core.asked("step").get(0);
        assertEquals("a \"text\"\u0000\ud83d\ude00", asked.get("credential"));
        assertEquals("{\"action\":\"transfer\",\"resource\":\"accounts/7\",\"target\":\"bank\",\"tier\":\"critical\","
                + "\"amount\":2.5,\"consume\":true,\"livePass\":[{\"a\":1}]}", GuardNative.write(asked.get("call")));
        assertEquals("2026-12-01T10:01:00Z", asked.get("now"));
        assertEquals(Collections.singletonList("statusLists"), asked.get("can"));
        assertEquals("{}", asked.get("policy"));
        assertEquals("z6Mk", asked.get("escrowKey"));
        assertTrue(asked.containsKey("revokedList") && asked.get("revokedList") == null);
        assertEquals(Collections.emptyMap(), asked.get("answers"));
        assertEquals(Collections.singletonList("statusLists"), core.asked("start").get(0).get("can"));
    }

    @Test
    void anEmptyTargetIsGivenAndAResourceThatCouldNotBeMadeStaysNull() {
        FakeCore core = FakeCore.with(FakeCore.mark("k", LATER));
        guard(core, quiet()).check("{}", new Call("read", "reports/q3").target(""));
        assertEquals("", JsonReader.member(core.asked("step").get(0).get("call"), "target"));
        String call = "{\"action\":\"read\",\"resource\":null,\"resourceError\":\"OwnCredential\",\"laterRound\":true}";
        core = FakeCore.with("{\"credential\":null,\"call\":" + call + ",\"arguments\":{}}", FakeCore.done(FakeCore.NO));
        guard(core, quiet()).checkToolCall(PARAMS);
        assertEquals(call, GuardNative.write(core.asked("step").get(0).get("call")));
    }

    @Test
    void aCallWithoutAnAmountDoesNotNameOne() {
        FakeCore core = FakeCore.with(FakeCore.mark("k", LATER));
        guard(core, quiet()).check("{}", READ);
        assertEquals("{\"action\":\"read\",\"resource\":\"reports/q3\",\"consume\":true}",
                GuardNative.write(core.asked("step").get(0).get("call")));
    }

    @Test
    void whateverTheCoreThrowsIsARefusal() {
        for (Throwable e : THROWN) {
            Decision d = guard(e).check("{}", READ);
            refused(d, GuardReason.DID_NOT_VERIFY, FAILED);
            assertEquals(e.getClass().getSimpleName(), d.note());
            assertFalse(d.log().contains("secret"));
        }
        refused(guard(new Vouch.VouchException("no\nsuch \"fn\"")).check("{}", READ), GuardReason.DID_NOT_VERIFY, FAILED);
    }

    @Test
    void whateverTheStoreThrowsIsARefusal() {
        for (Throwable e : THROWN) {
            Guard gate = guard(FakeCore.with(FakeCore.mark("k", LATER)), quiet().replayStore((key, until, now) -> {
                GuardTest.<RuntimeException>raise(e);
                return true;
            }));
            Decision d = gate.check("{}", READ);
            refused(d, GuardReason.DID_NOT_VERIFY, "replay store unavailable");
            assertEquals(e.getClass().getSimpleName(), d.note());
            assertTrue(d.log().endsWith("[" + e.getClass().getSimpleName() + "]"));
        }
        refused(guard(FakeCore.with(FakeCore.mark("k", LATER)), quiet().replayStore((key, until, now) -> {
            throw new IOException("timeout");
        })).check("{}", READ), GuardReason.DID_NOT_VERIFY, "replay store unavailable");
    }

    @Test
    void aStoreThatAlwaysSaysUsedLetsNothingIn() {
        Guard gate = guard(FakeCore.with(FakeCore.mark("k", LATER)), quiet().replayStore((key, until, now) -> false));
        refused(gate.check("{}", READ), GuardReason.ALREADY_USED, null);
    }

    @Test
    void anInterruptedStoreIsARefusalAndStaysInterrupted() {
        Guard gate = guard(FakeCore.with(FakeCore.mark("k", LATER)), quiet().replayStore((key, until, now) -> {
            throw new InterruptedException();
        }));
        refused(gate.check("{}", READ), GuardReason.DID_NOT_VERIFY, "replay store unavailable");
        assertTrue(Thread.interrupted());
    }

    @Test
    void whateverTheClockThrowsIsARefusal() {
        for (Throwable e : THROWN) {
            AtomicInteger marked = new AtomicInteger();
            Guard gate = guard(FakeCore.with(FakeCore.mark("k", LATER)), quiet().clock(new Clock() {
                @Override public ZoneId getZone() { return ZoneOffset.UTC; }
                @Override public Clock withZone(ZoneId zone) { return this; }
                @Override public Instant instant() {
                    GuardTest.<RuntimeException>raise(e);
                    return NOW;
                }
            }).replayStore((key, until, now) -> marked.incrementAndGet() > 0));
            refused(gate.check("{}", READ), GuardReason.DID_NOT_VERIFY, FAILED);
            assertEquals(0, marked.get());
        }
    }

    @Test
    void whateverTheLogThrowsIsARefusal() {
        for (Throwable e : THROWN) {
            Guard gate = guard(FakeCore.with(FakeCore.mark("k", LATER)),
                    quiet().log((line, decision) -> GuardTest.<RuntimeException>raise(e)));
            refused(gate.check("{}", READ), GuardReason.DID_NOT_VERIFY, FAILED);
        }
    }

    @Test
    void eachDecisionIsLoggedOnce() {
        List<String> lines = new ArrayList<>();
        Guard gate = guard(FakeCore.with(FakeCore.mark("k", LATER)), quiet().log((line, d) -> lines.add(line)));
        gate.check("{}", READ);
        gate.check("{}", READ);
        assertEquals(Arrays.asList("ALLOW  did:key:zA  read  reports/q3",
                "DENY   did:key:zA  read  reports/q3  credential already used"), lines);
        guard(FakeCore.with("[]"), quiet().log((line, d) -> lines.add(line))).check("{}", new Call("a\nb", "c"));
        assertEquals("DENY   -  <unprintable>  -  credential did not verify (" + FAILED + ") [IllegalArgumentException]",
                lines.get(2));
    }

    @Test
    void aCallThatCannotBeReadIsARefusal() {
        for (Call call : Arrays.asList(null, READ, new Call("read", "\ud800"), new Call("read", "x").amount(Double.NaN),
                new Call("read", "x").amount(Double.POSITIVE_INFINITY), new Call("read", "x").livePass("{"),
                new Call("read", "x").livePass("{\"a\":1,\"a\":2}"))) {
            String credential = call == READ ? "half \udc00" : "{}";
            FakeCore core = FakeCore.with(FakeCore.mark("k", LATER));
            GuardNative.Core encodes = new GuardNative.Core() {
                @Override public String policyRules(String request) { return core.policyRules(request); }
                @Override public String guardRules(String request) {
                    GuardNative.utf8(request);
                    return core.guardRules(request);
                }
                @Override public String guardAudit(String request) { return core.guardAudit(request); }
            };
            Guard gate = new Guard(Policy.fromJson("{}", encodes), quiet());
            refused(gate.check(credential, call), GuardReason.DID_NOT_VERIFY, FAILED);
        }
    }

    // -- answers that are no good -------------------------------------------------

    @Test
    void anAnswerThatIsNoGoodIsARefusal() {
        String good = FakeCore.mark("k", LATER);
        for (String answer : Arrays.asList(null, "", " ", "{", "null", "true", "1", "\"yes\"", "[]", "{}", "{\"next\":null}",
                "{\"next\":\"allow\"}", "{\"next\":\"done\"}", "{\"allowed\":true}", "{\"next\":true,\"allowed\":true}",
                FakeCore.done("null"), FakeCore.done("true"), FakeCore.done("{}"), FakeCore.done("[]"),
                FakeCore.done("{\"allowed\":\"true\"}"), FakeCore.done("{\"allowed\":1}"), FakeCore.done("{\"allowed\":null}"),
                FakeCore.done("{\"allowed\":[true]}"), FakeCore.done("{\"allowed\":true,\"allowed\":true}"),
                FakeCore.done("{\"allowed\":false,\"allowed\":true}"), FakeCore.done("{\"Allowed\":true}"),
                // It says yes and gives a reason to refuse, or no without one.
                FakeCore.done("{\"allowed\":true,\"reason\":\"credential revoked\"}"), FakeCore.done("{\"allowed\":false}"),
                FakeCore.done("{\"allowed\":true,\"passport\":[]}"), FakeCore.done("{\"allowed\":true,\"issuer\":{}}"),
                // A yes for a credential nobody marked as used.
                FakeCore.done(FakeCore.YES), FakeCore.done(FakeCore.YES) + "x",
                // A mark that does not say what to mark, or that turns a used one into a yes.
                good.replace("\"k\"", "\"\""), good.replace("\"k\"", "null"), good.replace("\"expiresAt\":" + LATER, "\"x\":1"),
                good.replace(":" + LATER, ":\"" + LATER + "\""), good.replace(":" + LATER, ":1e400"),
                good.replace("ifUsed", "ifMaybe"), good.replace("ifFailed", "ifMaybe"), good.replace("ifFirst", "ifMaybe"),
                good.replace(FakeCore.no("credential already used", null), FakeCore.YES),
                good.replace(FakeCore.no("credential did not verify", "replay store unavailable"), FakeCore.YES),
                "{\"next\":\"fetch\"}", "{\"next\":\"fetch\",\"fetch\":{}}", "{\"next\":\"fetch\",\"fetch\":[]}",
                "{\"next\":\"fetch\",\"fetch\":{\"secrets\":[\"a\"]}}", "{\"next\":\"fetch\",\"fetch\":{\"documents\":[\"a\"]}}",
                "{\"next\":\"fetch\",\"fetch\":{\"statusLists\":\"a\"}}", "{\"next\":\"fetch\",\"fetch\":{\"statusLists\":[1]}}",
                good.replace("\"seen\":{},", ""), good.replace("\"seen\":{}", "\"seen\":null"), good.replace("\"seen\":{}", "\"seen\":[]"),
                "{\"error\":\"stopped\"}", deep(100_000), "{\"next\":\"done\"")) {
            AtomicInteger marked = new AtomicInteger();
            Guard gate = guard(FakeCore.with(answer == null ? new NullPointerException() : answer),
                    quiet().fetchStatusList(url -> "{}").replayStore((key, until, now) -> marked.incrementAndGet() > 0));
            Decision d = gate.check("{}", READ);
            refused(d, GuardReason.DID_NOT_VERIFY, FAILED);
            assertEquals(0, marked.get(), answer);
        }
    }

    private static String deep(int levels) {
        return String.join("", Collections.nCopies(levels, "["));
    }

    @Test
    void aCredentialThatIsShownAgainAndAgainIsNotMarked() {
        FakeCore core = FakeCore.with(FakeCore.done(FakeCore.YES));
        Guard gate = guard(core, quiet());
        assertTrue(gate.check("{}", new Call("operate", "card").consume(false)).allowed());
        assertTrue(gate.check("{}", new Call("operate", "card").consume(false)).allowed());
        assertFalse(gate.check("{}", new Call("operate", "card")).allowed());
    }

    @Test
    void aCredentialThatEndedDuringTheCheckIsNotMarked() {
        AtomicInteger marked = new AtomicInteger();
        Guard gate = guard(FakeCore.with(FakeCore.mark("k", NOW.getEpochSecond() - 1)),
                quiet().replayStore((key, until, now) -> marked.incrementAndGet() > 0));
        refused(gate.check("{}", READ), GuardReason.DID_NOT_VERIFY, FAILED);
        assertEquals(0, marked.get());
    }

    @Test
    void theClockIsReadJustBeforeTheMarkAndJustAfterIt() {
        Instant ends = Instant.ofEpochSecond(LATER);
        for (long[] past : new long[][] {{0, 0}, {1, 1}, {0, 1}}) {
            FakeCore core = FakeCore.with(FakeCore.mark("k", LATER));
            // The core still sees the credential's last moment. The mark, or its answer, comes then or just after.
            List<Instant> times = new ArrayList<>(Arrays.asList(ends, ends.plus(past[0], ChronoUnit.MICROS),
                    ends.plus(past[1], ChronoUnit.MICROS)));
            List<Instant> marked = new ArrayList<>();
            Decision d = guard(core, quiet().clock(new Clock() {
                @Override public ZoneId getZone() { return ZoneOffset.UTC; }
                @Override public Clock withZone(ZoneId zone) { return this; }
                @Override public Instant instant() { return times.remove(0); }
            }).replayStore((key, until, now) -> marked.add(now))).check("{}", READ);
            assertEquals(past[0] == 0 ? 0 : 1, times.size(), "how often the clock was not read");
            assertEquals(ends.toString(), core.asked("step").get(0).get("now"));
            assertEquals(past[1] == 0, d.allowed());
            assertEquals(past[0] == 0 ? 1 : 0, marked.size());
        }
    }

    @Test
    void aSlowStorePastTheEndGivesAUsedCredentialNoSecondYes() {
        Instant[] now = {NOW};
        // It drops ended keys by its own clock, as a shared store does, and the second answer takes long.
        MemoryReplayStore kept = new MemoryReplayStore();
        int[] wait = {0};
        Guard gate = guard(FakeCore.with(FakeCore.mark("k", LATER)), quiet().clock(new Clock() {
            @Override public ZoneId getZone() { return ZoneOffset.UTC; }
            @Override public Clock withZone(ZoneId zone) { return this; }
            @Override public Instant instant() { return now[0]; }
        }).replayStore((key, until, asked) -> {
            now[0] = now[0].plusSeconds(wait[0]);
            return kept.checkAndMark(key, until, now[0]);
        }));
        assertTrue(gate.check("{}", READ).allowed());
        wait[0] = 301;
        Decision d = gate.check("{}", READ);
        refused(d, GuardReason.DID_NOT_VERIFY, FAILED);
        assertEquals("the credential ended during the check", d.note());
    }

    @Test
    void aSlowFetchPastTheEndGivesAUsedCredentialNoSecondYes() {
        Instant[] now = {NOW};
        Guard.Options options = quiet().clock(new Clock() {
            @Override public ZoneId getZone() { return ZoneOffset.UTC; }
            @Override public Clock withZone(ZoneId zone) { return this; }
            @Override public Instant instant() { return now[0]; }
        }).fetchStatusList(url -> "{}");
        assertTrue(guard(FakeCore.with(FakeCore.mark("k", LATER)), options).check("{}", READ).allowed());
        // The core answers as if the time it was told were still the first one.
        FakeCore core = FakeCore.with(askFor("statusLists", "https://a.example/1"), FakeCore.mark("k", LATER));
        Decision d = guard(core, options.fetchStatusList(url -> {
            now[0] = Instant.ofEpochSecond(LATER + 1);
            return "{}";
        })).check("{}", READ);
        refused(d, GuardReason.DID_NOT_VERIFY, FAILED);
        assertEquals("the credential ended during the check", d.note());
        assertEquals(Instant.ofEpochSecond(LATER + 1).toString(), core.asked("step").get(1).get("now"));
    }

    // -- fetching -----------------------------------------------------------------

    @Test
    void whatIsFetchedGoesBackAsText() {
        FakeCore core = FakeCore.with("{\"next\":\"fetch\",\"fetch\":{\"documents\":[\"did:web:a.example\"]}}",
                "{\"next\":\"fetch\",\"fetch\":{\"statusLists\":[\"https://a.example/1\",\"https://a.example/2\"]}}",
                FakeCore.mark("k", LATER));
        // The text would close the member it is in, if it were pasted into the request.
        String hostile = "{}},\"policy\":\"{}\",\"x\":{\"a\":{}";
        Guard gate = guard(core, quiet().fetchDocument(did -> hostile).fetchStatusList(url -> url.endsWith("1") ? "{}" : null));
        assertTrue(gate.check("{}", READ).allowed());
        Map<String, Object> last = core.asked("step").get(2);
        assertEquals("{}", last.get("policy"));
        assertFalse(last.containsKey("x"));
        assertEquals("{\"documents\":{\"did:web:a.example\":" + GuardNative.write(hostile) + "},"
                + "\"statusLists\":{\"https://a.example/1\":\"{}\",\"https://a.example/2\":null}}",
                GuardNative.write(last.get("answers")));
    }

    @Test
    void theOtherSourcesGoBackAsTheCoreReadsThem() {
        FakeCore core = FakeCore.with("{\"next\":\"fetch\",\"fetch\":{\"authority\":[\"did:key:zA\"],"
                + "\"lastPulse\":[\"did:key:zA\",\"did:key:zB\"],\"epochs\":[\"did:key:zA\",\"did:key:zB\"]}}",
                FakeCore.mark("k", LATER));
        List<String> handed = new ArrayList<>();
        Guard gate = guard(core, quiet().authoritySource((did, livePass) -> {
            handed.add(did + " " + livePass);
            return "{\"lastSeenEpoch\":{\"by\":{\"did:web:b.example\":3}}}";
        }).lastPulse(did -> did.endsWith("A") ? NOW : null)
                .epochs(did -> did.endsWith("A") ? Collections.singletonMap("did:web:b.example", 3L) : null));
        assertTrue(gate.check("{}", new Call("read", "reports/q3").livePass(" {\"a\": 1}")).allowed());
        assertEquals(Collections.singletonList("did:key:zA {\"a\":1}"), handed);
        assertEquals("{\"authority\":{\"did:key:zA\":{\"lastSeenEpoch\":{\"by\":{\"did:web:b.example\":3}}}},"
                + "\"lastPulse\":{\"did:key:zA\":{\"at\":\"2026-12-01T10:01:00Z\"},\"did:key:zB\":{\"at\":null}},"
                + "\"epochs\":{\"did:key:zA\":{\"by\":{\"did:web:b.example\":3}},\"did:key:zB\":{\"by\":{}}}}",
                GuardNative.write(core.asked("step").get(1).get("answers")));
    }

    @Test
    void aFetchThatThrowsIsANullAnswer() {
        // As in the core, Rust, Swift and .NET: the core decides on a null answer.
        String fetch = "{\"next\":\"fetch\",\"fetch\":{\"statusLists\":[\"https://a.example/1\"]}}";
        for (Throwable e : THROWN) {
            FakeCore core = FakeCore.with(fetch, FakeCore.mark("k", LATER));
            Guard gate = guard(core, quiet().fetchStatusList(url -> {
                GuardTest.<RuntimeException>raise(e);
                return "{}";
            }));
            Decision d = gate.check("{}", READ);
            if (e instanceof Exception) {
                assertTrue(d.allowed(), e.toString());
                assertNull(GuardNative.object(core.asked("step").get(1).get("answers")).get("https://a.example/1"));
            } else {
                // An Error, such as running out of memory, is never a yes.
                refused(d, GuardReason.DID_NOT_VERIFY, FAILED);
            }
        }
        // The core's own reason stays.
        FakeCore core = FakeCore.with(fetch, FakeCore.done(FakeCore.no("revocation status unavailable", null)));
        Decision d = guard(core, quiet().fetchStatusList(url -> { throw new IOException("secret"); })).check("{}", READ);
        refused(d, GuardReason.STATUS_UNAVAILABLE, null);
        assertNull(GuardNative.object(core.asked("step").get(1).get("answers")).get("https://a.example/1"));
    }

    private static String askFor(String kind, String what) {
        return "{\"next\":\"fetch\",\"fetch\":{\"" + kind + "\":[\"" + what + "\"]}}";
    }

    @Test
    void theSameQuestionTwiceIsARefusal() {
        FakeCore core = FakeCore.with(askFor("statusLists", "https://a.example/1"));
        AtomicInteger fetched = new AtomicInteger();
        refused(guard(core, quiet().fetchStatusList(url -> "{}" + fetched.incrementAndGet())).check("{}", READ),
                GuardReason.DID_NOT_VERIFY, FAILED);
        assertEquals(2, core.asked("step").size());
        assertEquals(1, fetched.get());
    }

    @Test
    void tooManyRoundsIsARefusal() {
        for (int questions : new int[] {Guard.MAX_ROUNDS - 1, Guard.MAX_ROUNDS}) {
            FakeCore core = new FakeCore();
            for (int i = 0; i < questions; i++) {
                core.answers.add(askFor("documents", "did:web:a" + i + ".example"));
            }
            core.answers.add(FakeCore.mark("k", LATER));
            Decision d = guard(core, quiet().fetchDocument(did -> "{}")).check("{}", READ);
            assertEquals(questions < Guard.MAX_ROUNDS, d.allowed());
            assertEquals(Guard.MAX_ROUNDS, core.asked("step").size());
        }
    }

    @Test
    void nothingIsFetchedOnceTheTimeIsUsedUp() {
        FakeCore core = FakeCore.with(askFor("documents", "did:web:a.example"), FakeCore.done(FakeCore.NO));
        core.load = FakeCore.POLICY.replace("20s", "0s");
        AtomicInteger fetched = new AtomicInteger();
        guard(core, quiet().fetchDocument(did -> "{}" + fetched.incrementAndGet())).check("{}", READ);
        assertEquals(0, fetched.get());
        assertEquals("{\"documents\":{\"did:web:a.example\":null}}",
                GuardNative.write(core.asked("step").get(1).get("answers")));
    }

    @Test
    void theTimeNeverGoesBackDuringACheck() {
        FakeCore core = FakeCore.with(askFor("documents", "did:web:a.example"), FakeCore.mark("k", LATER));
        List<Instant> times = new ArrayList<>(Arrays.asList(NOW, NOW.minusSeconds(3600), NOW.minusSeconds(7200), NOW.minusSeconds(9000)));
        List<Instant> marked = new ArrayList<>();
        assertTrue(guard(core, quiet().fetchDocument(did -> "{}").clock(new Clock() {
            @Override public ZoneId getZone() { return ZoneOffset.UTC; }
            @Override public Clock withZone(ZoneId zone) { return this; }
            @Override public Instant instant() { return times.remove(0); }
        }).replayStore((key, until, now) -> marked.add(now))).check("{}", READ).allowed());
        assertEquals("2026-12-01T10:01:00Z", core.asked("step").get(1).get("now"));
        assertEquals(Collections.singletonList(NOW), marked);
    }

    @Test
    void aClockThatGoesBackBetweenCallsGivesNoSecondYes() {
        Instant[] now = {NOW};
        FakeCore core = FakeCore.with(FakeCore.mark("k", LATER), FakeCore.mark("other", LATER + 900), FakeCore.mark("k", LATER));
        Guard gate = guard(core, quiet().clock(new Clock() {
            @Override public ZoneId getZone() { return ZoneOffset.UTC; }
            @Override public Clock withZone(ZoneId zone) { return this; }
            @Override public Instant instant() { return now[0]; }
        }));
        assertTrue(gate.check("{}", READ).allowed());
        now[0] = NOW.plusSeconds(600);
        assertTrue(gate.check("{}", READ).allowed(), "this drops the first one, which has ended");
        now[0] = NOW;
        refused(gate.check("{}", READ), GuardReason.DID_NOT_VERIFY, "replay store unavailable");
    }

    @Test
    void theLanguageOfTheComputerChangesNothing() {
        Locale before = Locale.getDefault();
        try {
            for (String tag : Arrays.asList("ar-EG-u-nu-arab", "hi-IN-u-nu-deva", "th-TH-u-ca-buddhist-nu-thai", "tr-TR", "de-DE")) {
                Locale.setDefault(Locale.forLanguageTag(tag));
                FakeCore core = FakeCore.with(askFor("lastPulse", "did:key:zA"), FakeCore.mark("k", LATER));
                assertTrue(guard(core, quiet().lastPulse(did -> NOW.plusNanos(123_000_000))).check("a\u0001",
                        new Call("I", "i").amount(1234567.5)).allowed(), tag);
                Map<String, Object> last = core.asked("step").get(1);
                assertEquals("2026-12-01T10:01:00Z", last.get("now"));
                assertEquals("{\"action\":\"I\",\"resource\":\"i\",\"amount\":1234567.5,\"consume\":true}",
                        GuardNative.write(last.get("call")));
                assertEquals("{\"lastPulse\":{\"did:key:zA\":{\"at\":\"2026-12-01T10:01:00.123Z\"}}}",
                        GuardNative.write(last.get("answers")));
                assertEquals("\"\\u0001\"", GuardNative.write("\u0001"));
                assertThrows(PolicyException.class, () -> Policy.load("POLICY.YML"));
            }
        } finally {
            Locale.setDefault(before);
        }
    }

    // -- the versions of a DID's log ------------------------------------------------

    static final String WEBVH = "did:webvh:Qm:a.example";

    private static Guard.Options logs(DidVersions versions) {
        Guard.Options options = quiet().fetchDidLog(did -> "the log");
        options.versions = versions;
        return options;
    }

    private static String seen(String answer, String version) {
        return answer.replace("\"seen\":{}", "\"seen\":{\"" + WEBVH + "\":" + version + "}");
    }

    @Test
    void theVersionOfALogIsKeptAndHandedBack() {
        DidVersions versions = new DidVersions(10);
        for (String[] turn : new String[][] {{"\"2-Qm\"", "null"}, {"\"3-Qm\"", "\"2-Qm\""}, {"\"3-Qm\"", "\"3-Qm\""}}) {
            FakeCore core = FakeCore.with(askFor("logs", WEBVH), seen(FakeCore.mark("k", LATER), turn[0]));
            assertTrue(guard(core, logs(versions)).check("{}", READ).allowed());
            assertEquals("{\"logs\":{\"" + WEBVH + "\":{\"text\":\"the log\",\"seen\":" + turn[1] + "}}}",
                    GuardNative.write(core.asked("step").get(1).get("answers")));
        }
    }

    @Test
    void aRefusalKeepsTheVersionToo() {
        DidVersions versions = new DidVersions(10);
        guard(FakeCore.with(askFor("logs", WEBVH), seen(FakeCore.done(FakeCore.NO), "\"4-Qm\"")), logs(versions)).check("{}", READ);
        assertEquals("4-Qm", versions.get(WEBVH));
    }

    @Test
    void aLogOlderThanOneSeenMeanwhileIsARefusal() {
        for (String version : Arrays.asList("\"4-Qm\"", "\"5-other\"", "null", "5", "\"five\"", "\"0-Qm\"", "\"5\"", "[]")) {
            DidVersions versions = new DidVersions(10);
            versions.put(WEBVH, "5-Qm");
            AtomicInteger marked = new AtomicInteger();
            for (String answer : Arrays.asList(FakeCore.mark("k", LATER), FakeCore.done(FakeCore.YES))) {
                Guard gate = guard(FakeCore.with(seen(answer, version)),
                        logs(versions).replayStore((key, until, now) -> marked.incrementAndGet() > 0));
                refused(gate.check("{}", new Call("read", "x").consume(false)), GuardReason.DID_NOT_VERIFY, FAILED);
            }
            assertEquals(0, marked.get());
            assertEquals("5-Qm", versions.get(WEBVH));
        }
    }

    @Test
    void ofTwoCallsWithTwoVersionsOfOneLogTheOlderIsRefused() {
        DidVersions versions = new DidVersions(10);
        AtomicInteger marked = new AtomicInteger();
        Decision[] newer = {null};
        // While the first call fetches the older log, a second one is decided on the newer log.
        FakeCore second = FakeCore.with(askFor("logs", WEBVH), seen(FakeCore.mark("b", LATER), "\"3-Qm\""));
        FakeCore first = FakeCore.with(askFor("logs", WEBVH), seen(FakeCore.mark("a", LATER), "\"2-Qm\""));
        Guard.Options options = logs(versions).replayStore((key, until, now) -> marked.incrementAndGet() > 0);
        options.fetchDidLog(did -> {
            Guard.Options other = quiet().fetchDidLog(same -> "the newer log");
            other.versions = versions;
            newer[0] = guard(second, other).check("{}", READ);
            return "the older log";
        });
        Decision older = guard(first, options).check("{}", READ);
        assertTrue(newer[0].allowed());
        refused(older, GuardReason.DID_NOT_VERIFY, FAILED);
        assertEquals("a DID's log is older than one that was seen before", older.note());
        assertEquals(0, marked.get());
        assertEquals("3-Qm", versions.get(WEBVH));
        // The core was told of the newer one too.
        assertTrue(GuardNative.write(first.asked("step").get(1).get("answers")).contains("\"seen\":\"3-Qm\""));
    }

    @Test
    void aFailedLogIsNullAndNotAnEmptyOne() {
        FakeCore core = FakeCore.with(askFor("logs", WEBVH), FakeCore.done(FakeCore.NO));
        guard(core, quiet().fetchDidLog(did -> null)).check("{}", READ);
        assertEquals("{\"logs\":{\"" + WEBVH + "\":null}}", GuardNative.write(core.asked("step").get(1).get("answers")));
    }

    @Test
    void theRecordForgetsNoRootAndNoNewerVersion() {
        DidVersions versions = new DidVersions(2);
        versions.put("did:webvh:root", "7-a");
        versions.keep(Arrays.asList("did:webvh:root", "did:webvh:later", "did:key:zA"));
        for (int i = 0; i < 100; i++) {
            assertTrue(versions.put("did:webvh:" + i, "1-a"));
        }
        assertEquals("7-a", versions.get("did:webvh:root"));
        assertNull(versions.get("did:webvh:later"));
        assertTrue(versions.put("did:webvh:later", "1-a"));
        assertFalse(versions.put("did:webvh:root", "6-a"));
        assertFalse(versions.put("did:webvh:root", "7-b"));
        assertTrue(versions.put("did:webvh:root", "7-a"));
        assertTrue(versions.put("did:webvh:root", "10-a"));
        assertEquals("10-a", versions.get("did:webvh:root"));
        assertNull(versions.get("did:webvh:1"));
        assertEquals("1-a", versions.get("did:webvh:99"));
    }

    @Test
    void theRootsOfThePolicyAreKept() {
        FakeCore core = new FakeCore();
        core.load = FakeCore.POLICY.replace("\"checks\":{}", "\"checks\":{},\"trust\":{\"roots\":[\"" + WEBVH + "\"]}");
        DidVersions versions = new DidVersions(1);
        assertNotNull(guard(core, logs(versions)));
        versions.put(WEBVH, "2-a");
        versions.put("did:webvh:x", "1-a");
        versions.put("did:webvh:y", "1-a");
        assertEquals("2-a", versions.get(WEBVH));
    }

    // -- run, and tool calls --------------------------------------------------------

    @Test
    void runRunsOnlyOnAYes() {
        AtomicInteger ran = new AtomicInteger();
        Guard gate = guard(FakeCore.mark("k", LATER));
        assertEquals("row 1", gate.run("{}", READ, () -> "row " + ran.incrementAndGet()));
        RefusedException e = assertThrows(RefusedException.class, () -> gate.run("{}", READ, ran::incrementAndGet));
        assertEquals(GuardReason.ALREADY_USED, e.reason());
        assertEquals(e.reason(), e.getMessage());
        assertEquals(1, ran.get());
        for (Throwable thrown : THROWN) {
            assertThrows(RefusedException.class, () -> guard(thrown).run("{}", READ, ran::incrementAndGet));
        }
        assertEquals(1, ran.get());
        Guard fresh = guard(FakeCore.mark("k", LATER));
        assertThrows(NullPointerException.class, () -> fresh.run("{}", READ, null));
        assertThrows(IOException.class, () -> fresh.run("{}", READ, () -> { throw new IOException("its own"); }));
    }

    @Test
    void theExceptionDoesNotCarryTheDetail() {
        Guard gate = guard(FakeCore.done(FakeCore.no("untrusted issuer", "did:key:zSecret")));
        RefusedException e = assertThrows(RefusedException.class, () -> gate.run("{}", READ, () -> 1));
        assertFalse(e.toString().contains("zSecret"));
    }

    static final String PARAMS = "{\"name\":\"read\",\"arguments\":{\"path\":\"q3\",\"credential\":\"x\"},\"_meta\":{}}";

    @Test
    void aToolCallGivesTheArgumentsThatWereChecked() {
        String call = "{\"action\":\"read\",\"resource\":\"reports/q3\",\"amount\":\"12\",\"big\":18446744073709551615,\"f\":1.0}";
        FakeCore core = FakeCore.with("{\"credential\":\"text\",\"call\":" + call + ",\"arguments\":{\"path\":\"q3\",\"n\":7}}",
                FakeCore.mark("k", LATER));
        Decision d = guard(core, quiet()).checkToolCall(PARAMS, "reports/{path}");
        assertTrue(d.allowed());
        assertEquals("q3", d.arguments().get("path"));
        assertEquals(7L, d.arguments().get("n"));
        assertThrows(UnsupportedOperationException.class, () -> d.arguments().put("path", "salaries"));
        Map<String, Object> read = core.asked("toolCall").get(0);
        assertEquals(PARAMS, GuardNative.write(read.get("params")));
        assertEquals("reports/{path}", read.get("resource"));
        assertTrue(read.containsKey("amount") && read.get("amount") == null);
        assertTrue(read.containsKey("inputSchema") && read.get("inputSchema") == null);
        assertTrue(read.containsKey("schemaDefaults") && read.get("schemaDefaults") == null);
        // The call comes back to the core exactly as the core wrote it.
        assertEquals(call, GuardNative.write(core.asked("step").get(0).get("call")));
        assertEquals("text", core.asked("step").get(0).get("credential"));
    }

    @Test
    void aRefusedToolCallHasNoArguments() {
        Guard gate = guard("{\"credential\":null,\"call\":{\"action\":\"read\"},\"arguments\":{\"path\":\"q3\"}}",
                FakeCore.done(FakeCore.no("no credential", null)));
        refused(gate.checkToolCall(PARAMS), GuardReason.NO_CREDENTIAL, null);
    }

    @Test
    void aToolCallThatCannotBeReadIsARefusal() {
        String good = "{\"credential\":\"text\",\"call\":{\"action\":\"read\"},\"arguments\":{}}";
        for (String params : Arrays.asList(null, "", "{", "[]", "null", "{\"name\":\"a\",\"name\":\"b\"}",
                "{\"arguments\":{\"path\":\"q3\",\"path\":\"q4\"}}", "{} {}", deep(1000))) {
            FakeCore core = FakeCore.with(good, FakeCore.mark("k", LATER));
            refused(guard(core, quiet()).checkToolCall(params), GuardReason.DID_NOT_VERIFY, FAILED);
            assertEquals(0, core.asked("toolCall").size());
        }
        for (String read : Arrays.asList("{}", "[]", good.replace("\"text\"", "{}"), good.replace("{\"action\":\"read\"}", "null"),
                good.replace("\"arguments\":{}", "\"arguments\":null"), good.replace("\"arguments\":{}", "\"x\":1"))) {
            refused(guard(read, FakeCore.mark("k", LATER)).checkToolCall(PARAMS), GuardReason.DID_NOT_VERIFY, FAILED);
        }
        refused(guard(good, FakeCore.mark("k", LATER)).checkToolCall(PARAMS, (Guard.Tool) null), GuardReason.DID_NOT_VERIFY, FAILED);
        refused(guard(good, FakeCore.mark("k", LATER)).checkToolCall(PARAMS, new Guard.Tool().inputSchema("[]")),
                GuardReason.DID_NOT_VERIFY, FAILED);
        refused(guard(new UnsatisfiedLinkError("old")).checkToolCall(PARAMS), GuardReason.DID_NOT_VERIFY, FAILED);
    }

    // -- many threads -----------------------------------------------------------------

    /** Asks from 100 threads at one moment, and counts the yeses. */
    static int from100Threads(Supplier<Boolean> ask) throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(100);
        try {
            CountDownLatch go = new CountDownLatch(1);
            List<Future<Boolean>> all = new ArrayList<>();
            for (int i = 0; i < 100; i++) {
                all.add(pool.submit(() -> {
                    go.await();
                    return ask.get();
                }));
            }
            go.countDown();
            int yes = 0;
            for (Future<Boolean> one : all) {
                if (one.get()) yes++;
            }
            return yes;
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void oneCredentialFrom100ThreadsIsOneYes() throws Exception {
        for (int round = 0; round < 20; round++) {
            Guard gate = guard(FakeCore.mark("k", LATER));
            assertEquals(1, from100Threads(() -> gate.check("{}", READ).allowed()));
        }
    }

    @Test
    void twoGuardsShareOneStoreByDefault() {
        String key = "shared-" + System.nanoTime();
        Guard.Options options = new Guard.Options().clock(Clock.fixed(NOW, ZoneOffset.UTC)).log((line, d) -> { });
        assertTrue(guard(FakeCore.with(FakeCore.mark(key, LATER)), options).check("{}", READ).allowed());
        assertFalse(guard(FakeCore.with(FakeCore.mark(key, LATER)), options).check("{}", READ).allowed());
    }

    // -- making a guard ------------------------------------------------------------------

    @Test
    void aGuardIsNotMadeWhenTheCoreCannotStart() {
        for (Object start : Arrays.asList("{\"errors\":[\"the guard has no rules\"]}", "[]", "", "{\"errors\":null}",
                "{\"errors\":\"none\"}", "{\"errors\":[1]}", new UnsatisfiedLinkError("vouch_guard_rules"),
                new Vouch.VouchException("no"))) {
            FakeCore core = FakeCore.with(FakeCore.mark("k", LATER));
            core.start = start;
            assertThrows(PolicyException.class, () -> guard(core, quiet()), String.valueOf(start));
        }
    }

    @Test
    void aLibraryWithoutTheFunctionsMakesNoGuard() {
        GuardNative.Core old = GuardNative.over(Native.load("c", GuardNative.Lib.class));
        assertThrows(PolicyException.class, () -> Policy.fromJson("{}", old));
        FakeCore fake = new FakeCore();
        Policy policy = Policy.fromJson("{}", new GuardNative.Core() {
            @Override public String policyRules(String request) { return fake.policyRules(request); }
            @Override public String guardRules(String request) { return old.guardRules(request); }
        });
        assertThrows(PolicyException.class, () -> new Guard(policy, quiet()));
    }

    @Test
    void aSharedStoreInThePolicyNeedsOneFromYou() {
        FakeCore core = new FakeCore();
        core.load = FakeCore.POLICY.replace("\"memory\"", "\"redis://user:secret@host\"");
        PolicyException e = assertThrows(PolicyException.class, () -> new Guard(Policy.fromJson("{}", core)));
        assertFalse(e.getMessage().contains("secret"));
        assertNotNull(guard(core, quiet()));
    }

    // -- the shared vectors ------------------------------------------------------------

    static Map<String, Object> vectors(String name) throws IOException {
        Path file = Paths.get("..", "..", "test-vectors", name).toAbsolutePath().normalize();
        return JsonReader.objectStrict(new String(Files.readAllBytes(file), StandardCharsets.UTF_8));
    }

    @SuppressWarnings("unchecked")
    static List<Map<String, Object>> list(Object value) {
        return (List<Map<String, Object>>) value;
    }

    /** Numbers by value, so that 1 and 1.0 are the same, as in JSON. */
    static Object plain(Object value) {
        if (value instanceof Number) return new BigDecimal(value.toString()).stripTrailingZeros();
        if (value instanceof Map) {
            Map<Object, Object> out = new LinkedHashMap<>();
            ((Map<?, ?>) value).forEach((k, v) -> out.put(k, plain(v)));
            return out;
        }
        if (value instanceof List) {
            List<Object> out = new ArrayList<>();
            ((List<?>) value).forEach(v -> out.add(plain(v)));
            return out;
        }
        return value;
    }

    /** Settings that answer as a case says, and keep what was asked. */
    static Guard.Options host(Map<String, Object> c, Map<String, List<String>> asked, List<Object> replay) {
        Map<String, Object> answers = GuardNative.object(c.get("answers"));
        Guard.Options options = new Guard.Options().clock(Clock.fixed(Instant.parse((String) c.get("now")), ZoneOffset.UTC))
                .log((line, d) -> { })
                .replayStore((key, until, now) -> {
                    Map<String, Object> marked = new LinkedHashMap<>();
                    marked.put("key", key);
                    marked.put("expiresAt", until.getEpochSecond() + until.getNano() / 1e9);
                    replay.add(marked);
                    if ("error".equals(c.get("store"))) throw new IOException("no answer");
                    return "first".equals(c.get("store"));
                });
        if (c.get("escrowKey") != null) options.escrowKey((String) c.get("escrowKey"));
        options.versions = new DidVersions(100);
        List<String> kinds = new ArrayList<>(GuardNative.texts(c.get("can")));
        if (kinds.contains("statusLists")) kinds.add("freshStatusLists");
        for (String kind : kinds) {
            boolean fetched = kind.equals("documents") || kind.endsWith("tatusLists");
            options.sources.put(kind, (what, livePass) -> {
                asked.computeIfAbsent(kind, k -> new ArrayList<>()).add(what);
                Object found = answers.get(kind) == null ? null : GuardNative.object(answers.get(kind)).get(what);
                if (kind.equals("logs") && found instanceof Map) {
                    Map<String, Object> log = GuardNative.object(found);
                    if (log.get("seen") != null) options.versions.put(what, (String) log.get("seen"));
                    found = log.get("text");
                }
                // A list the host had kept is said to be one. Everything else that is fetched is text.
                boolean asIs = !fetched || found == null || JsonReader.member(found, "kept") != null;
                return asIs ? found : GuardNative.write(found);
            });
        }
        return options;
    }

    static void same(Map<String, Object> expect, Decision d, boolean freeNote, String name) {
        same(expect, d, freeNote, name, true);
    }

    static void same(Map<String, Object> expect, Decision d, boolean freeNote, String name, boolean coreHelp) {
        assertEquals(expect.get("allowed"), d.allowed(), name);
        assertEquals(expect.get("reason"), d.reason(), name);
        assertEquals(expect.get("detail"), d.detail(), name);
        // The help is not in the vector: it comes from the shared table.
        if (coreHelp) {
            assertEquals(d.allowed() || d.reason() == null ? null : Vouch.helpFor(d.reason(), d.detail()), d.help(), name);
        }
        assertEquals(expect.get("code"), d.code(), name);
        assertEquals(expect.get("issuer"), d.issuer(), name);
        assertEquals(expect.get("ruleId"), d.ruleId(), name);
        assertEquals(expect.get("tier"), d.tier(), name);
        assertEquals(plain(expect.get("passport")), plain(d.passport()), name);
        if (!freeNote) {
            assertEquals(expect.get("note"), d.note(), name);
            assertEquals(expect.get("log"), d.log(), name);
        }
    }

    @Test
    void theRoundsOfTheSharedVectors() throws Exception {
        Map<String, Object> steps = vectors("guard-decision/steps.json");
        Map<String, Map<String, Object>> cases = new LinkedHashMap<>();
        for (Map<String, Object> c : list(vectors("guard-decision/vector.json").get("cases"))) {
            cases.put((String) c.get("name"), c);
        }
        int ran = 0;
        for (Map<String, Object> one : list(steps.get("cases"))) {
            String name = (String) one.get("case");
            Map<String, Object> c = cases.get(name);
            List<Map<String, Object>> rounds = list(one.get("rounds"));
            FakeCore core = new FakeCore();
            for (Map<String, Object> round : rounds) {
                core.answers.add(GuardNative.write(round.get("reply")));
            }
            Guard.Options options = host(c, new LinkedHashMap<>(), new ArrayList<>());
            Guard gate = guard(core, options);
            Decision d = gate.checkJson((String) c.get("credential"), GuardNative.object(c.get("call")));
            // The core's replies in steps.json leave out the help, which the
            // core adds from the shared table: the whole cases check it.
            same(GuardNative.object(c.get("expect")), d, Boolean.TRUE.equals(c.get("freeNote")), name, false);
            keptVersions(c, options);
            List<Map<String, Object>> asked = core.asked("step");
            assertEquals(rounds.size(), asked.size(), name);
            for (int i = 0; i < rounds.size(); i++) {
                assertEquals(plain(rounds.get(i).get("answers")), plain(opened(asked.get(i).get("answers"))), name);
            }
            ran++;
        }
        assertTrue(ran > 20, "only " + ran + " cases ran");
    }

    /** Answers with each fetched text read again, as the core reads it. */
    private static Object opened(Object answers) {
        Map<String, Object> out = new LinkedHashMap<>();
        GuardNative.object(answers).forEach((kind, found) -> {
            Map<String, Object> read = new LinkedHashMap<>();
            GuardNative.object(found).forEach((what, value) -> read.put(what,
                    value instanceof String ? JsonReader.parseStrict((String) value) : value));
            out.put(kind, read);
        });
        return out;
    }

    /** The guard kept what the case says it must keep. */
    static void keptVersions(Map<String, Object> c, Guard.Options options) {
        GuardNative.object(c.get("seen")).forEach((did, version) ->
                assertEquals(version, options.versions.get(did), (String) c.get("name")));
    }

    @Test
    void theBadRepliesOfTheSharedVectors() throws Exception {
        Map<String, Object> steps = vectors("guard-decision/steps.json");
        Map<String, Object> expect = GuardNative.object(steps.get("notUsable"));
        List<Map<String, Object>> replies = list(steps.get("badReplies"));
        assertTrue(replies.size() > 15);
        for (Map<String, Object> bad : replies) {
            String reply = (String) bad.get("reply");
            Guard gate = guard(FakeCore.with(reply), quiet().fetchDocument(did -> "{}")
                    .fetchDidLog(did -> "").fetchStatusList(url -> "{}"));
            Decision d = gate.check("{}", READ);
            assertFalse(d.allowed(), (String) bad.get("name"));
            assertEquals(expect.get("reason"), d.reason(), (String) bad.get("name"));
            assertEquals(expect.get("detail"), d.detail(), (String) bad.get("name"));
        }
    }

    @Test
    void theDecisionsOfTheSharedVectors(@TempDir Path dir) throws Exception {
        Map<String, Object> vectors = vectors("guard-decision/vector.json");
        int ran = 0;
        for (Map<String, Object> c : list(vectors.get("cases"))) {
            if (c.containsKey("languages") && !GuardNative.texts(c.get("languages")).contains("java")) continue;
            String name = (String) c.get("name");
            Path folder = Files.createDirectory(dir.resolve("case-" + ran));
            Path file = folder.resolve("vouch-policy.json");
            Files.write(file, ((String) c.get("policy")).getBytes(StandardCharsets.UTF_8));
            Map<String, List<String>> asked = new LinkedHashMap<>();
            List<Object> replay = new ArrayList<>();
            Guard.Options options = host(c, asked, replay);
            Guard gate = new Guard(Policy.load(file), options);
            if (c.get("revokedList") != null) {
                Files.write(folder.resolve("vouch-revoked.json"), ((String) c.get("revokedList")).getBytes(StandardCharsets.UTF_8));
            }
            Decision d = gate.checkJson((String) c.get("credential"), GuardNative.object(c.get("call")));
            same(GuardNative.object(c.get("expect")), d, Boolean.TRUE.equals(c.get("freeNote")), name);
            keptVersions(c, options);
            assertEquals(plain(c.get("replay")), replay.isEmpty() ? null : plain(replay.get(0)), name);
            assertEquals(plain(c.get("asked")), plain(asked), name);
            ran++;
        }
        assertTrue(ran > 300, "only " + ran + " cases ran");
        for (Map<String, Object> c : list(vectors.get("start"))) {
            if (c.containsKey("languages") && !GuardNative.texts(c.get("languages")).contains("java")) continue;
            Map<String, Object> asCase = new LinkedHashMap<>(c);
            asCase.put("answers", Collections.emptyMap());
            asCase.put("now", "2026-12-01T10:01:00Z");
            String error = null;
            try {
                assertNotNull(new Guard(Policy.fromJson((String) c.get("policy")), host(asCase, new LinkedHashMap<>(), new ArrayList<>())));
            } catch (PolicyException e) {
                error = e.getMessage().replace("<memory>", "<vector>");
            }
            assertEquals(c.get("error"), error, (String) c.get("name"));
        }
    }

    @Test
    void theToolCallsOfTheSharedVectors() throws Exception {
        Map<String, Object> vectors = vectors("resource-template/tool-call.json");
        List<Map<String, Object>> stepped = new ArrayList<>();
        List<Map<String, Object>> read = new ArrayList<>();
        // The real core, with a look at what goes between it and the guard.
        GuardNative.Core core = new GuardNative.Core() {
            @Override public String policyRules(String request) { return GuardNative.CORE.policyRules(request); }
            @Override public String guardRules(String request) {
                Map<String, Object> asked = JsonReader.objectStrict(request);
                if ("step".equals(asked.get("fn"))) stepped.add(asked);
                String answer = GuardNative.CORE.guardRules(request);
                if ("toolCall".equals(asked.get("fn"))) read.add(JsonReader.objectStrict(answer));
                return answer;
            }
        };
        Guard gate = new Guard(Policy.fromJson(PolicyTest.GOOD, core), quiet());
        int ran = 0;
        for (Map<String, Object> c : list(vectors.get("cases"))) {
            if (c.containsKey("languages") && !GuardNative.texts(c.get("languages")).contains("java")) continue;
            String name = (String) c.get("name");
            stepped.clear();
            read.clear();
            Decision d = gate.checkToolCall((String) c.get("params"), new Guard.Tool().resource((String) c.get("resource"))
                    .amount((String) c.get("amount")).schemaDefaults(GuardNative.write(c.get("schemaDefaults"))));
            // None of them holds a real credential.
            assertFalse(d.allowed(), name);
            assertNull(d.arguments(), name);
            Map<String, Object> expect = GuardNative.object(c.get("expect"));
            ran++;
            if (Boolean.TRUE.equals(expect.get("refused"))) {
                // Refused whatever its credential says: there is nothing a credential could match.
                assertTrue(stepped.isEmpty() || JsonReader.member(stepped.get(0).get("call"), "resource") == null, name);
                continue;
            }
            Map<String, Object> expectCall = new LinkedHashMap<>(GuardNative.object(expect.get("call")));
            Map<String, Object> call = new LinkedHashMap<>(GuardNative.object(stepped.get(0).get("call")));
            if (expectCall.get("amount") instanceof String) {
                // Any text stands for an amount that is no number.
                assertTrue(expectCall.remove("amount") instanceof String && call.remove("amount") instanceof String, name);
            }
            assertEquals(plain(expectCall), plain(call), name);
            assertEquals(expect.get("credential"), stepped.get(0).get("credential"), name);
            assertEquals(plain(expect.get("arguments")), plain(read.get(0).get("arguments")), name);
        }
        assertTrue(ran > 50, "only " + ran + " cases ran");
    }

    @Test
    void theReasonsAreTheCoresOwn() {
        Map<String, Object> answer = GuardNative.ask(GuardNative.CORE::guardRules, Collections.singletonMap("fn", "reasons"));
        assertEquals(new HashSet<>(GuardReason.ALL), new HashSet<>(GuardNative.texts(answer.get("reasons"))));
    }

    private static String toolCall(String arguments, String credential) {
        return "{\"name\":\"read_customer\",\"arguments\":" + arguments
                + ",\"_meta\":{\"com.vouch-protocol/credential\":" + GuardNative.write(credential) + "}}";
    }

    @Test
    void theToolsOwnSchemaCounts() {
        AgentIdentity boss = AgentIdentity.create(null);
        Guard gate = new Guard(PinnedKeys.pin(new Rules().target("crm"), boss).issuers(boss.did()).allow("read_customer", "**"),
                new Guard.Options().replayStore(new MemoryReplayStore()).log((line, d) -> { }));
        Supplier<String> signed = () -> boss.sign("read_customer", "crm", "customers/7");
        Guard.Tool tool = new Guard.Tool().resource("customers/{id}")
                .inputSchema("{\"type\":\"object\",\"properties\":{\"id\":{\"type\":\"integer\"},\"limit\":{\"default\":10}}}");
        Decision d = gate.checkToolCall(toolCall("{\"id\":7}", signed.get()), tool);
        assertTrue(d.allowed(), d.toString());
        assertEquals("{\"id\":7,\"limit\":10}", GuardNative.write(new TreeMap<>(d.arguments())));

        // The defaults alone do the same. A schema and other defaults do not go together.
        assertTrue(gate.checkToolCall(toolCall("{\"id\":7}", signed.get()),
                new Guard.Tool().resource("customers/{id}").schemaDefaults("{\"limit\":10}")).allowed());
        String schema = "{\"properties\":{\"id\":{},\"limit\":{\"default\":10}}}";
        refused(gate.checkToolCall(toolCall("{\"id\":7}", signed.get()), new Guard.Tool().resource("customers/{id}")
                .inputSchema(schema).schemaDefaults("{\"limit\":10}")), GuardReason.DID_NOT_VERIFY, FAILED);
        assertTrue(gate.checkToolCall(toolCall("{\"id\":7}", signed.get()), new Guard.Tool().resource("customers/{id}")
                .inputSchema(schema).schemaDefaults("{}")).allowed());

        // The template names an argument that this tool does not read.
        Guard.Tool other = new Guard.Tool().resource("customers/{id}").inputSchema("{\"properties\":{\"customer\":{}}}");
        assertEquals(GuardReason.MISMATCH, gate.checkToolCall(toolCall("{\"id\":7,\"customer\":8}", signed.get()), other).reason());

        // The tool has a credential argument of its own, and the guard would take it away.
        Guard.Tool own = new Guard.Tool().resource("customers/{id}").inputSchema("{\"properties\":{\"id\":{},\"credential\":{}}}");
        assertEquals(GuardReason.NOT_PROTECTED,
                gate.checkToolCall(toolCall("{\"id\":7,\"credential\":\"the tool's\"}", signed.get()), own).reason());

        // The answer to a question the tool asked is a new call, and needs a new credential.
        String once = signed.get();
        assertTrue(gate.checkToolCall(toolCall("{\"id\":7}", once), tool).allowed());
        String again = toolCall("{\"id\":7}", once).replace("\"_meta\"", "\"requestState\":\"s\",\"_meta\"");
        refused(gate.checkToolCall(again, tool), GuardReason.ALREADY_USED, "each round of a call needs a new credential");
    }

    // -- from signing to a decision, on the real core -------------------------------------

    @Test
    void aSignedCallIsAllowedOnceAndNothingElseIs() throws Exception {
        AgentIdentity boss = AgentIdentity.create(null);
        AgentIdentity other = AgentIdentity.create(null);
        Guard gate = new Guard(PinnedKeys.pin(new Rules().target("crm"), boss).issuers(boss.did()).allow("read_customer", "customers/**"),
                new Guard.Options().replayStore(new MemoryReplayStore()).log((line, d) -> { }));
        Call call = new Call("read_customer", "customers/7");
        String signed = boss.sign("read_customer", "crm", "customers/7");
        refused(gate.check(signed.replace("customers/7", "customers/8"), new Call("read_customer", "customers/8")),
                GuardReason.DID_NOT_VERIFY, FAILED);
        assertEquals(GuardReason.MISMATCH, gate.check(signed, new Call("read_customer", "customers/8")).reason());
        assertEquals(GuardReason.MISMATCH, gate.check(signed, new Call("delete_customer", "customers/7")).reason());
        assertEquals(GuardReason.UNTRUSTED_ISSUER, gate.check(other.sign("read_customer", "crm", "customers/7"), call).reason());
        assertEquals(GuardReason.RESOURCE_OUTSIDE_SCOPE, gate.check(boss.sign("read_customer", "crm", "salaries/7"),
                new Call("read_customer", "salaries/7")).reason());
        refused(gate.check(null, call), GuardReason.NO_CREDENTIAL, null);
        assertEquals(1, from100Threads(() -> gate.check(signed, call).allowed()));
        refused(gate.check(signed, call), GuardReason.ALREADY_USED, null);
        // An empty target is a target, and nobody signed for that one.
        assertFalse(gate.check(boss.sign("read_customer", "crm", "customers/7"),
                new Call("read_customer", "customers/7").target("")).allowed());
        assertEquals("row 7", gate.run(boss.sign("read_customer", "crm", "customers/7"), call, () -> "row 7"));
        String params = toolCall("{\"id\":7}", boss.sign("read_customer", "crm", "customers/7"));
        Decision tool = gate.checkToolCall(params, "customers/{id}");
        assertTrue(tool.allowed(), tool.toString());
        assertEquals(Collections.singletonMap("id", 7L), tool.arguments());
        assertFalse(gate.checkToolCall(params, "customers/{id}").allowed());
        // Some JSON libraries read "ID" into a field called id, so a call with both is refused.
        String both = toolCall("{\"id\":7,\"ID\":8}", boss.sign("read_customer", "crm", "customers/7"));
        assertFalse(gate.checkToolCall(both, "customers/{id}").allowed());
    }
}
