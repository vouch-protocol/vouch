package com.vouchprotocol.core;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * One agent's heartbeat session: it makes each heartbeat, signs it with the
 * agent's key and keeps the canary chain going. A signer that fails moves
 * nothing: the next build makes the same heartbeat.
 *
 * <pre>
 *   HeartbeatSession session = new HeartbeatSession(agent, vitals.did());
 *   session.recordAction("submit_claim:HC-001");
 *   String livePass = vitals.check(session.build());
 * </pre>
 */
public final class HeartbeatSession {

    private final AgentIdentity identity;
    private String state;
    private CanaryChain chain = new CanaryChain();

    /** A session for the vitals service whose DID is {@code to}. */
    public HeartbeatSession(AgentIdentity identity, String to) {
        this(identity, to, null, true);
    }

    /** A session for the DIDs of several vitals services (a quorum). */
    public HeartbeatSession(AgentIdentity identity, List<String> to) {
        this(identity, to, null, true);
    }

    /** A session that follows the session {@code follow}. */
    public HeartbeatSession(AgentIdentity identity, String to, String follow) {
        this(identity, to, follow, true);
    }

    /** A quorum session that follows the session {@code follow}. */
    public HeartbeatSession(AgentIdentity identity, List<String> to, String follow) {
        this(identity, to, follow, true);
    }

    // to: a DID, or a list of DIDs; the core judges it. The flag only sets this
    // constructor apart from the public ones.
    HeartbeatSession(AgentIdentity identity, Object to, String follow, boolean own) {
        this.identity = identity;
        Map<String, Object> start = TrustNative.map(
                "fn", "agentStart", "did", identity.did(), "publicKey", Heartbeats.multikey(identity),
                "sessionId", Heartbeats.newId(), "to", to, "asText", true);
        if (follow != null) start.put("predecessor", TrustNative.map("session", follow));
        this.state = (String) JsonReader.objectStrict(Heartbeats.rules(GuardNative.write(start))).get("agent");
    }

    private Map<String, Object> view() {
        return JsonReader.objectStrict(state);
    }

    private Map<String, Object> step(Map<String, Object> event) {
        return Heartbeats.ask("fn", "agentStep", "agent", state, "event", event);
    }

    /**
     * Package-private: give a session that opens under a job card its key,
     * before its first heartbeat is built. {@code last} is the last key; gives
     * back the session's.
     */
    @SuppressWarnings("unchecked")
    synchronized Map<String, Object> keyFor(Object card, Map<String, Object> last) {
        Map<String, Object> made = Job.ask("job.sessionKeyFor", "agent", state, "card", card, "last", last);
        if (!(made.get("event") instanceof Map)) return last;
        keepStep((Map<String, Object>) made.get("event"));
        return (Map<String, Object>) made.get("key");
    }

    private Map<String, Object> keepStep(Map<String, Object> event) {
        Map<String, Object> out = step(event);
        state = (String) out.get("agent");
        return out;
    }

    /** This session's id. */
    public synchronized String sessionId() {
        return (String) view().get("sessionId");
    }

    /** The number of the next heartbeat in this session, from 0. */
    public synchronized int intervalIndex() {
        return ((Number) view().get("intervalIndex")).intValue();
    }

    /** Record one action the agent took. The next heartbeat reports it. */
    public synchronized void recordAction(String action) {
        keepStep(TrustNative.map("type", "record", "actions", List.of(action)));
    }

    /** Record one call the agent made, for the activity summary. */
    public void recordApiCall(String endpoint) {
        recordApiCall(endpoint, 0, null);
    }

    /**
     * The same with the tokens used, and the resource (may be null). The next
     * heartbeat's lastCallAt is now.
     */
    public synchronized void recordApiCall(String endpoint, long tokens, String resource) {
        Map<String, Object> call = TrustNative.map(
                "endpoint", endpoint, "tokens", tokens, "resource", resource);
        keepStep(TrustNative.map("type", "record", "calls", List.of(call), "now", Heartbeats.now()));
    }

    private String finish(Map<String, Object> out) {
        if (!(out.get("sign") instanceof Map)) {
            throw new AgentIdentity.AgentIdentityException("no heartbeat waits for a signature");
        }
        String signature = Heartbeats.sign(identity, JsonReader.member(out.get("sign"), "signingInput"));
        Map<String, Object> done = Heartbeats.ask("fn", "agentStep", "agent", out.get("agent"),
                "event", TrustNative.map("type", "signed", "signature", signature));
        String request = GuardNative.write(done.get("request"));
        state = (String) done.get("agent");
        return request;
    }

    /** The next heartbeat, signed, as JSON. Send it to the vitals service. */
    public synchronized String build() {
        return build(false);
    }

    /** Package-private: with {@code end}, the session's last heartbeat. */
    synchronized String build(boolean end) {
        CanaryChain.Step next = chain.peek();
        Map<String, Object> event = TrustNative.map("type", "build", "now", Heartbeats.now(),
                "commitment", next.commitment(), "reveal", next.reveal());
        if (end) event.put("end", true);
        String heartbeat = finish(step(event));
        chain.keep(next.fresh());
        return heartbeat;
    }

    /** The last heartbeat again, dated at least a second later. */
    public synchronized String retry() {
        return finish(step(TrustNative.map("type", "resend", "now", Heartbeats.now())));
    }

    // What the timer does about the answer to the heartbeat sent last, decided
    // by the core: {outcome, resend, problem}.
    synchronized Map<String, Object> readAnswer(Map<String, Object> answer) {
        Map<String, Object> out = keepStep(TrustNative.map(
                "type", "answer", "answer", answer, "newSessionId", Heartbeats.newId()));
        if ("newSession".equals(out.get("outcome"))) chain = new CanaryChain();
        return out;
    }

    /** Start a new session that follows this one, and give its id. */
    public String startNewSession() {
        return startNewSession(null);
    }

    /** Start a new session that follows {@code follow} (null: this one). */
    public synchronized String startNewSession(String follow) {
        Map<String, Object> event = new LinkedHashMap<>();
        event.put("type", "newSession");
        event.put("sessionId", Heartbeats.newId());
        if (follow != null) event.put("follow", follow);
        keepStep(event);
        chain = new CanaryChain();
        return sessionId();
    }

    /** A vitals service accepted a heartbeat of {@code sessionId}. */
    public synchronized void confirm(String sessionId) {
        keepStep(TrustNative.map("type", "confirm", "sessionId", sessionId));
    }

    /** Refuse another vitals service than this session's. */
    public void checkTo(String to) {
        check(to);
    }

    /** Refuse other vitals services than this session's. */
    public void checkTo(List<String> to) {
        check(to);
    }

    synchronized void check(Object to) {
        step(TrustNative.map("type", "to", "to", to));
    }

    // For the tests: a chain that does not follow.
    synchronized void replaceChain(CanaryChain other) {
        chain = other;
    }
}
