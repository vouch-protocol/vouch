package com.vouchprotocol.core;

import static com.vouchprotocol.core.TrustNative.map;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/** Heartbeats through the SDK, and what an attacker would send. */
class HeartbeatTest {

    private static final String ELSEWHERE = "did:web:vitals.example.com";

    private final List<AgentIdentity> made = new ArrayList<>();

    private AgentIdentity agent() {
        AgentIdentity agent = AgentIdentity.create(null);
        made.add(agent);
        return agent;
    }

    @AfterEach
    void stop() {
        made.forEach(AgentIdentity::stopHeartbeats);
    }

    private Vitals service(AgentIdentity... known) {
        return new Vitals(agent(), new Vitals.Options().agentKeys(known));
    }

    private static HeartbeatRefused refused(Vitals vitals, String heartbeat) {
        return assertThrows(HeartbeatRefused.class, () -> vitals.check(heartbeat));
    }

    private static String changed(String heartbeat, String member, Object value) {
        Map<String, Object> out = new LinkedHashMap<>(JsonReader.objectStrict(heartbeat));
        if (value == null) out.remove(member);
        else out.put(member, value);
        return GuardNative.write(out);
    }

    private static String message(Runnable run) {
        return assertThrows(AgentIdentity.AgentIdentityException.class, run::run).getMessage();
    }

    @Test
    void givesALivePassForAHeartbeatAndTheNextOne() {
        AgentIdentity a = agent();
        Vitals vitals = service(a);
        String pass = vitals.check(a.heartbeat(vitals.did()));
        Map<String, Object> read = JsonReader.objectStrict(pass);
        assertTrue(((List<?>) read.get("type")).contains("LivePass"));
        assertEquals(a.did(), JsonReader.member(read.get("credentialSubject"), "id"));
        assertNotNull(read.get("proof"));
        vitals.check(a.heartbeat(vitals.did()));
        assertEquals(1, vitals.knownSessions().size());
    }

    @Test
    void refusesAChangedHeartbeat() {
        AgentIdentity a = agent();
        Vitals vitals = service(a);
        String heartbeat = a.heartbeat(vitals.did());
        Map<String, Object> digest = new LinkedHashMap<>(GuardNative.object(
                JsonReader.objectStrict(heartbeat).get("behavioralDigest")));
        digest.put("apiCalls", 99L);
        assertEquals(List.of("signature_invalid"),
                refused(vitals, changed(heartbeat, "behavioralDigest", digest)).reasons());
        assertEquals(List.of("signature_missing"), refused(vitals, changed(heartbeat, "proof", null)).reasons());
    }

    @Test
    void refusesTheSameHeartbeatTwice() {
        AgentIdentity a = agent();
        Vitals vitals = service(a);
        String heartbeat = a.heartbeat(vitals.did());
        vitals.check(heartbeat);
        HeartbeatRefused e = refused(vitals, heartbeat);
        assertTrue(e.reasons().get(0).startsWith("stale_interval_index"), e.reasons().toString());
        assertTrue(e.getMessage().contains("already has a later heartbeat"), e.getMessage());
        assertTrue(e.answer().contains("stale_interval_index"));
    }

    @Test
    void refusesAHeartbeatUnderAnotherAgentsName() {
        AgentIdentity a = agent();
        AgentIdentity b = agent();
        Vitals vitals = service(a);
        HeartbeatRefused e = refused(vitals, changed(a.heartbeat(vitals.did()), "subject_did", b.did()));
        assertTrue(e.reasons().get(0).startsWith("signature_"), e.reasons().toString());
    }

    @Test
    void refusesAHeartbeatMeantForAnotherServiceAndKeepsToTheFirstOne() {
        AgentIdentity a = agent();
        Vitals one = service(a);
        Vitals two = service(a);
        assertEquals(List.of("audience_mismatch"), refused(two, a.heartbeat(one.did())).reasons());
        String said = message(() -> a.heartbeat(two.did()));
        assertTrue(said.contains("already sends its heartbeats to"), said);
    }

    @Test
    void neverLetsAnAgentBeItsOwnVitalsService() {
        AgentIdentity a = agent();
        String said = message(() -> a.heartbeat(a.did()));
        assertTrue(said.contains("cannot be its own vitals service"), said);
        // A heartbeat made by hand under the service's own DID and key.
        Vitals vitals = new Vitals(a, new Vitals.Options().requirePostQuantum(false));
        Map<String, Object> start = Heartbeats.ask("fn", "agentStart", "asText", true, "did", a.did(),
                "postQuantum", false,
                "publicKey", Heartbeats.multikey(a), "sessionId", "urn:uuid:00000000-0000-4000-8000-000000000001",
                "audience", vitals.did());
        CanaryChain.Step step = new CanaryChain().next();
        Map<String, Object> built = Heartbeats.ask("fn", "agentStep", "agent", start.get("agent"),
                "event", map("type", "build", "now", Heartbeats.now(), "commitment", step.commitment()));
        String signature = Heartbeats.sign(a, JsonReader.member(built.get("sign"), "signingInput"));
        Map<String, Object> done = Heartbeats.ask("fn", "agentStep", "agent", built.get("agent"),
                "event", map("type", "signed", "signature", signature));
        assertEquals(List.of("subject_is_vitals"),
                refused(vitals, GuardNative.write(done.get("request"))).reasons());
    }

    @Test
    void refusesHeartbeatsOutOfOrder() {
        AgentIdentity a = agent();
        Vitals vitals = service(a);
        HeartbeatSession session = new HeartbeatSession(a, vitals.did());
        session.recordAction("submit_claim:HC-001");
        session.recordApiCall("https://files/x", 12, "reports/q3");
        String first = session.build();
        assertTrue(first.contains("\"lastCallAt\":\""));
        assertFalse(first.contains("intentDriftScore"));
        String second = session.build();
        String third = session.build();
        vitals.check(first);
        vitals.check(third);
        assertTrue(refused(vitals, second).reasons().get(0).startsWith("stale_interval_index"));
        assertEquals(3, session.intervalIndex());
        assertNotNull(vitals.sessionState(a.did(), session.sessionId()));
        assertNotNull(vitals.lineage(a.did()));
    }

    @Test
    void lapsesASessionThatMissedTooManyHeartbeats() {
        AgentIdentity a = agent();
        Vitals vitals = new Vitals(agent(),
                new Vitals.Options().settings(Map.of("maxMissed", 0)).agentKeys(a));
        HeartbeatSession session = new HeartbeatSession(a, vitals.did());
        String first = session.build();
        session.build();
        String third = session.build();
        vitals.check(first);
        assertEquals(List.of("missed_heartbeats:1>0"), refused(vitals, third).reasons());
        assertEquals(List.of("session_lapsed"), refused(vitals, session.build()).reasons());
        assertTrue(vitals.resetSession(a.did(), session.sessionId()));
    }

    @Test
    void refusesSettingsItCannotUse() {
        AgentIdentity service = agent();
        String said = message(() -> new Vitals(service, new Vitals.Options().settings(Map.of("refuseOwn", false))));
        assertEquals("a vitals service takes refuseOwn from its identity: leave it out", said);
        for (double every : new double[] {0, -1, Double.NaN, Double.POSITIVE_INFINITY}) {
            assertEquals("every must be a number of seconds above 0",
                    message(() -> new Vitals(service, new Vitals.Options().every(every))));
            assertEquals("every must be a number of seconds above 0",
                    message(() -> agent().startHeartbeats(ELSEWHERE, h -> "{}", every, null)));
        }
    }

    @Test
    void aSignerThatFailsMovesNothing() {
        AgentIdentity keys = agent();
        boolean[] works = {true};
        Function<byte[], byte[]> sign = input -> {
            if (!works[0]) throw new IllegalStateException("no key service");
            return Base64.getDecoder().decode(
                    Heartbeats.ed25519Sign(keys.seedB64(), Base64.getEncoder().encodeToString(input)));
        };
        AgentIdentity a = AgentIdentity.fromBackend(keys.did(), Heartbeats.multikey(keys), sign);
        made.add(a);
        // A key held elsewhere signs with the Ed25519 key alone.
        Vitals vitals = new Vitals(agent(), new Vitals.Options().postQuantum(false).requirePostQuantum(false));
        HeartbeatSession session = new HeartbeatSession(a, vitals.did(), null, false);
        vitals.check(session.build());
        works[0] = false;
        assertEquals("the signing backend did not sign", message(session::build));
        assertEquals(1, session.intervalIndex());
        works[0] = true;
        // The same step again, and the canary chain still follows.
        vitals.check(session.build());
    }

    @Test
    void refusesACanaryStepThatDoesNotFollowTheChain() {
        HeartbeatSession session = new HeartbeatSession(agent(), ELSEWHERE);
        session.build();
        session.replaceChain(new CanaryChain());
        String said = message(session::build);
        assertTrue(said.contains("must show the canary secret"), said);
        assertEquals(1, session.intervalIndex());
        CanaryChain chain = new CanaryChain();
        assertNull(chain.next().reveal());
        assertTrue(chain.hasPendingReveal());
        assertNotNull(chain.next().reveal());
    }

    @Test
    void keepsALivePassOnATimerAndTellsAboutProblems() {
        AgentIdentity a = agent();
        Vitals vitals = service(a);
        a.startHeartbeats(vitals);
        assertNotNull(a.livePass());
        assertTrue(message(() -> a.heartbeat(vitals.did())).contains("run on a timer"));
        assertTrue(message(() -> a.startHeartbeats(vitals)).contains("already run on a timer"));
        a.stopHeartbeats();
        assertNull(a.livePass());

        AgentIdentity b = agent();
        List<String> problems = new ArrayList<>();
        b.startHeartbeats(ELSEWHERE, h -> {
            throw new IllegalStateException("no network here");
        }, 60, problems::add);
        assertEquals(List.of("the heartbeat was not delivered: no network here"), problems);
    }

    // A timer against a send function: the session id and interval of the first
    // three heartbeats it was sent. The problem handler fails every time.
    private List<String> beats(Function<String, String> answer) throws InterruptedException {
        AgentIdentity a = agent();
        List<String> seen = Collections.synchronizedList(new ArrayList<>());
        List<String> problems = Collections.synchronizedList(new ArrayList<>());
        CountDownLatch three = new CountDownLatch(3);
        a.startHeartbeats(ELSEWHERE, heartbeat -> {
            Map<String, Object> sent = JsonReader.objectStrict(heartbeat);
            seen.add(sent.get("session_id") + " " + sent.get("interval_index"));
            three.countDown();
            return answer.apply(heartbeat);
        }, 0.03, problem -> {
            problems.add(problem);
            throw new IllegalStateException("a failing handler");
        }, false);
        assertTrue(three.await(20, TimeUnit.SECONDS), "the timer stopped");
        a.stopHeartbeats();
        int count = seen.size();
        assertEquals(count, problems.size());
        Thread.sleep(100);
        assertEquals(count, seen.size(), "a beat after stopHeartbeats");
        return seen.subList(0, 3);
    }

    private static void same(List<String> seen) {
        assertEquals(Collections.nCopies(seen.size(), seen.get(0)), seen);
    }

    @Test
    void startsNoNewSessionWhenTheCanaryChainIsBroken() throws InterruptedException {
        same(beats(h -> "{\"ok\":false,\"reasons\":[\"canary_chain_broken\"]}"));
    }

    @Test
    void followsALapsedSessionWithANewOne() throws InterruptedException {
        List<String> seen = beats(h -> "{\"ok\":false,\"reasons\":[\"session_lapsed\"]}");
        assertNotEquals(seen.get(0), seen.get(1));
        for (String s : seen) assertTrue(s.endsWith(" 0"), s);
    }

    @Test
    void sendsARefusedHeartbeatAgain() throws InterruptedException {
        same(beats(h -> "{\"ok\":false,\"reasons\":[\"request_too_old\"]}"));
    }

    @Test
    void sendsAHeartbeatAgainWhenTheAnswerCannotBeRead() throws InterruptedException {
        same(beats(h -> "not json"));
        same(beats(h -> null));
        same(beats(h -> "{\"ok\":true,\"ok\":false}"));
    }

    @Test
    void sendsAHeartbeatAgainWhenAnOkAnswerHasNoLivePass() throws InterruptedException {
        same(beats(h -> "{\"ok\":true,\"words\":{\"toString\":1}}"));
        same(beats(h -> "{\"ok\":false,\"words\":[1],\"reasons\":{\"a\":1}}"));
    }

    @Test
    void keepsTheFirstLivePassWithAVeryLongInterval() {
        AgentIdentity a = agent();
        a.startHeartbeats(ELSEWHERE, h -> "{\"ok\":true,\"livePass\":{\"id\":\"p\",\"validUntil\":\"2999-01-01T00:00:00Z\"}}", 1e18, null, false);
        assertTrue(a.livePass().contains("\"p\""));
        a.stopHeartbeats();
    }

    @Test
    void survivesAnErrorFromTheSender() {
        AgentIdentity a = agent();
        List<String> problems = Collections.synchronizedList(new ArrayList<>());
        a.startHeartbeats(ELSEWHERE, h -> {
            throw new AssertionError("odd");
        }, 60, problems::add);
        assertEquals(List.of("the heartbeat was not delivered: odd"), problems);
        a.stopHeartbeats();
    }

    @Test
    void theNextSessionFollowsTheOneThatEnded() {
        AgentIdentity a = agent();
        String first = a.heartbeat(ELSEWHERE);
        a.stopHeartbeats();
        Map<String, Object> next = JsonReader.objectStrict(a.heartbeat(ELSEWHERE));
        assertEquals(JsonReader.objectStrict(first).get("session_id"),
                JsonReader.member(next.get("predecessor"), "session"));
        assertFalse(next.get("session_id").equals(JsonReader.objectStrict(first).get("session_id")));
    }
}
