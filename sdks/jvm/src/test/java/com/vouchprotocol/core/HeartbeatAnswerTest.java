package com.vouchprotocol.core;

import static com.vouchprotocol.core.TrustNative.map;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * What a heartbeat timer does about a vitals service's answer: the cases of
 * core/vouch-core/tests/heartbeat_answer.rs.
 */
@SuppressWarnings("unchecked")
class HeartbeatAnswerTest {

    private static final String VITALS = "did:web:vitals.example.com";
    private static final String NOW = "2026-03-01T12:00:00Z";
    private static final AgentIdentity AGENT = AgentIdentity.create(null);

    private static String sid(int n) {
        return String.format("urn:uuid:00000000-0000-4000-8000-%012x", n);
    }

    private static final class Beat {
        final String agent;
        final Map<String, Object> request;

        Beat(String agent, Map<String, Object> request) {
            this.agent = agent;
            this.request = request;
        }
    }

    private static String start(AgentIdentity who, String did, String session, String predecessor) {
        Map<String, Object> request = map("fn", "agentStart", "did", did,
                "publicKey", Heartbeats.multikey(who), "sessionId", session, "audience", VITALS, "asText", true,
                "postQuantum", false);
        if ("genesis".equals(predecessor)) {
            request.put("predecessor", predecessor);
        } else if (predecessor != null) {
            request.put("predecessor", map("session", predecessor));
        }
        return (String) JsonReader.objectStrict(Heartbeats.rules(GuardNative.write(request))).get("agent");
    }

    private static String start(String session, String predecessor) {
        return start(AGENT, AGENT.did(), session, predecessor);
    }

    private static Map<String, Object> step(String agent, Object event) {
        return Heartbeats.ask("fn", "agentStep", "agent", agent, "event", event);
    }

    // The agent after it built and signed its next heartbeat, and that heartbeat.
    private static Beat beat(AgentIdentity who, String agent) {
        String commitment = Heartbeats.canaryCommitment(Heartbeats.canarySecret());
        Map<String, Object> out = step(agent, map("type", "build", "now", NOW, "commitment", commitment));
        String signature = Heartbeats.sign(who, JsonReader.member(out.get("sign"), "signingInput"));
        Map<String, Object> done = step((String) out.get("agent"), map("type", "signed", "signature", signature));
        return new Beat((String) done.get("agent"), (Map<String, Object>) done.get("request"));
    }

    private static Beat beat(String agent) {
        return beat(AGENT, agent);
    }

    private static Map<String, Object> answer(String agent, Object... given) {
        return step(agent, map("type", "answer", "answer", map(given), "newSessionId", sid(99)));
    }

    private static List<String> reasons(String... codes) {
        return Arrays.asList(codes);
    }

    private static String problem(Map<String, Object> out) {
        return (String) out.get("problem");
    }

    private static Object predecessor(Map<String, Object> out) {
        return beat((String) out.get("agent")).request.get("predecessor");
    }

    private static boolean attaches(Map<String, Object> out) {
        return Boolean.TRUE.equals(JsonReader.member(JsonReader.objectStrict((String) out.get("agent")),
                "attachLineage"));
    }

    @Test
    void anAcceptedHeartbeatIsAPass() {
        Map<String, Object> out = answer(beat(start(sid(1), null)).agent, "ok", true, "livePass", map());
        assertEquals("pass", out.get("outcome"));
        assertEquals(false, out.get("resend"));
        assertEquals(sid(1), out.get("sessionId"));
    }

    @Test
    void anOkAnswerWithNoLivePassIsNotAPass() {
        String agent = beat(start(sid(1), null)).agent;
        assertEquals("refused", answer(agent, "ok", true).get("outcome"));
        assertEquals("refused", answer(agent, "ok", true, "livePass", "pass").get("outcome"));
        assertEquals("refused", answer(agent, "ok", true, "live_pass", map()).get("outcome"));
    }

    @Test
    void aBrokenChainOrAFrozenAgentStartsNothing() {
        String agent = beat(start(sid(1), null)).agent;
        String[][] cases = {{"canary_chain_broken", "chainBroken"}, {"agent_frozen", "frozen"}};
        for (String[] c : cases) {
            Map<String, Object> out = answer(agent, "ok", false, "reasons", reasons(c[0]));
            assertEquals(c[1], out.get("outcome"), c[0]);
            assertEquals(true, out.get("resend"));
            assertEquals(sid(1), out.get("sessionId"));
            assertTrue(problem(out).contains(c[0]));
        }
    }

    @Test
    void aLapseStartsANewSessionThatFollowsThisOne() {
        String agent = beat(start(sid(1), null)).agent;
        for (String reason : new String[] {"session_lapsed", "missed_heartbeats:3>2",
                "missed_heartbeats_unverifiable", "session_superseded"}) {
            Map<String, Object> out = answer(agent, "ok", false, "reasons", reasons(reason));
            assertEquals("newSession", out.get("outcome"), reason);
            assertEquals(false, out.get("resend"));
            assertEquals(sid(99), out.get("sessionId"));
            assertEquals(map("session", sid(1)), predecessor(out));
        }
    }

    @Test
    void anotherRefusalSendsTheSameHeartbeatAgain() {
        Map<String, Object> out = answer(beat(start(sid(1), null)).agent,
                "ok", false, "reasons", reasons("request_too_old"), "words", "Too old.");
        assertEquals("refused", out.get("outcome"));
        assertEquals(true, out.get("resend"));
        assertEquals("Too old.", problem(out));
    }

    @Test
    void aSessionWithNoPredecessorFollowsTheChainHead() {
        Map<String, Object> out = answer(beat(start(sid(1), null)).agent, "ok", false,
                "reasons", reasons("lineage_required"), "lineageHead", map("session", sid(5)));
        assertEquals("newSession", out.get("outcome"));
        assertEquals(map("session", sid(5)), predecessor(out));
    }

    @Test
    void aSessionThatNamedItsPredecessorSendsItsOpeningsInstead() {
        Map<String, Object> out = answer(beat(start(sid(2), sid(1))).agent, "ok", false,
                "reasons", reasons("lineage_required"), "lineageHead", map("session", sid(5)));
        assertEquals("refused", out.get("outcome"));
        assertEquals(true, out.get("resend"));
        assertEquals(sid(2), out.get("sessionId"));
        assertTrue(attaches(out));
    }

    private static Map<String, Object> mismatch(String agent, int session, Object opening) {
        return answer(agent, "ok", false, "reasons", reasons("predecessor_mismatch"),
                "lineageHead", map("session", sid(session), "opening", opening));
    }

    @Test
    void aChainHeadThisAgentNeverSignedIsAKeyCopy() {
        // Another holder of the same key opened a session first.
        Map<String, Object> theirs = beat(start(sid(7), "genesis")).request;
        Map<String, Object> out = mismatch(beat(start(sid(1), "genesis")).agent, 7, theirs);
        assertEquals("keyCopy", out.get("outcome"), out.toString());
        assertEquals(sid(1), out.get("sessionId"));
        // Its own opening as the head is no key copy.
        Beat own = beat(start(sid(8), "genesis"));
        assertNotEquals("keyCopy", mismatch(own.agent, 8, own.request).get("outcome"));
    }

    @Test
    void aSupersededSessionIsFollowedByANewOne() {
        Map<String, Object> out = answer(beat(start(sid(1), null)).agent,
                "ok", false, "reasons", reasons("session_superseded"));
        assertEquals("newSession", out.get("outcome"));
        assertEquals(sid(99), out.get("sessionId"));
        assertTrue(problem(out).contains("session_superseded"));
        assertEquals(map("session", sid(1)), predecessor(out));
    }

    @Test
    void aLineageRefusalWithNoHeadSendsTheOpenings() {
        for (String reason : new String[] {"lineage_required", "predecessor_mismatch", "predecessor_lapsed"}) {
            Map<String, Object> out = answer(beat(start(sid(1), null)).agent,
                    "ok", false, "reasons", reasons(reason));
            assertEquals("refused", out.get("outcome"), reason);
            assertEquals(true, out.get("resend"));
            assertEquals(sid(1), out.get("sessionId"));
            assertTrue(attaches(out));
        }
    }

    @Test
    void aHeadSignedByAnUnknownKeyIsNoKeyCopy() {
        AgentIdentity other = AgentIdentity.create(null);
        Map<String, Object> theirs =
                beat(other, start(other, "did:web:agent.example.com", sid(7), "genesis")).request;
        Map<String, Object> out = mismatch(beat(start(sid(1), "genesis")).agent, 7, theirs);
        assertNotEquals("keyCopy", out.get("outcome"));
    }

    @Test
    void aHeadSignedUnderAnotherKeyNameIsAKeyCopy() {
        Map<String, Object> theirs = new LinkedHashMap<>(beat(start(sid(7), "genesis")).request);
        theirs.remove("proof");
        Object resigned = JsonReader.objectStrict(
                Vouch.attachProof(GuardNative.write(theirs), AGENT.seedB64(), AGENT.did() + "#second", NOW));
        Map<String, Object> out = mismatch(beat(start(sid(1), "genesis")).agent, 7, resigned);
        assertEquals("keyCopy", out.get("outcome"), out.toString());
    }

    private static Map<String, Object> proof(Object a, Object b) {
        return map("type", "VouchHeartbeatEquivocation", "agent", AGENT.did(), "heartbeats", Arrays.asList(a, b));
    }

    private static String frozen(String agent, Object proof) {
        return problem(answer(agent, "ok", false, "reasons", reasons("agent_frozen"), "equivocation", proof));
    }

    @Test
    void onlyAProvenFreezeSaysToRotateTheKey() {
        Beat mine = beat(start(sid(1), sid(0)));
        Object theirsA = beat(start(sid(7), sid(0))).request;
        Object theirsB = beat(start(sid(8), sid(0))).request;
        String said = frozen(mine.agent, proof(theirsA, theirsB));
        assertTrue(said.endsWith("(proven): rotate the key"), said);

        Map<String, Object> next = step(mine.agent, map("type", "newSession", "sessionId", sid(2), "follow", sid(0)));
        Beat second = beat((String) next.get("agent"));
        said = frozen(second.agent, proof(mine.request, second.request));
        assertTrue(said.contains("both openings in the proof are this agent's own"), said);

        said = frozen(start(sid(3), null), proof(theirsA, theirsB));
        assertTrue(said.contains("keeps no record of the openings"), said);
        assertFalse(said.contains("rotate"), said);

        for (Object bad : new Object[] {null, proof(theirsA, theirsA), map("agent", AGENT.did())}) {
            said = frozen(second.agent, bad);
            assertTrue(said.endsWith("shows no proof that holds under this agent's key"), said);
        }
    }

    private static String broken(String agent, Object evidence) {
        Map<String, Object> out = answer(agent,
                "ok", false, "reasons", reasons("canary_chain_broken"), "evidence", evidence);
        assertEquals("chainBroken", out.get("outcome"));
        return problem(out);
    }

    @Test
    void aBrokenChainClaimSaysWhetherItWasProven() {
        Beat own = beat(start(sid(1), null));
        Object theirs = beat(start(sid(1), null)).request;
        String said = broken(own.agent, List.of(theirs));
        assertTrue(said.contains("never signed: a second copy"), said);
        Map<String, Object> changed = new LinkedHashMap<>(own.request);
        changed.put("interval_index", 5L);
        for (Object unchecked : new Object[] {
                List.of(own.request), List.of(changed), List.of(), null, List.of("x")}) {
            said = broken(own.agent, unchecked);
            assertTrue(said.contains("could not be checked"), said);
        }
    }

    @Test
    void whatAServiceSaysIsCutAndEscaped() {
        String agent = beat(start(sid(1), null)).agent;
        Map<String, Object> out = answer(agent,
                "ok", false, "reasons", reasons("a\nb\u202e"), "words", "x".repeat(500));
        assertEquals("x".repeat(200), problem(out));
        out = answer(agent, "ok", false, "reasons", reasons("canary_chain_broken", "a\nb\u202e"));
        assertTrue(problem(out).endsWith("canary_chain_broken, a\\nb\\u202e"), out.toString());
    }
}
