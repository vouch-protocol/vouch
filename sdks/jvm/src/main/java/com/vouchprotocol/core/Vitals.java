package com.vouchprotocol.core;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * A vitals service: it checks heartbeats and signs live passes with its own
 * identity. It never gives a live pass to a heartbeat from its own DID or its
 * own key, so an agent cannot vouch for itself.
 *
 * <pre>
 *   AgentIdentity agent = AgentIdentity.create(null);
 *   Vitals vitals = new Vitals(AgentIdentity.create(null));
 *   String livePass = vitals.check(agent.heartbeat(vitals.did()));
 * </pre>
 */
public final class Vitals {

    /** More about a vitals service. */
    public static final class Options {
        private Double every;
        private final Map<String, Object> settings = new LinkedHashMap<>();

        /** The heartbeat interval in seconds (60 by default). */
        public Options every(double seconds) {
            every = seconds;
            return this;
        }

        /** Other settings, by their JSON names: maxMissed, livePassValidity, sessionLineage, agents... */
        public Options settings(Map<String, ?> more) {
            settings.putAll(more);
            return this;
        }
    }

    private final AgentIdentity identity;
    private String state;

    public Vitals(AgentIdentity identity) {
        this(identity, new Options());
    }

    /** @throws AgentIdentity.AgentIdentityException a setting cannot be used */
    public Vitals(AgentIdentity identity, Options options) {
        Map<String, Object> settings = new LinkedHashMap<>(options.settings);
        for (String own : new String[] {"did", "ownKey", "refuseOwn", "verificationMethod"}) {
            if (settings.containsKey(own)) {
                throw new AgentIdentity.AgentIdentityException(
                        "a vitals service takes " + own + " from its identity: leave it out");
            }
        }
        if (options.every != null) {
            Heartbeats.checkEvery(options.every);
            settings.put("interval", options.every);
        }
        settings.putIfAbsent("requireAudience", true);
        settings.put("did", identity.did());
        settings.put("ownKey", Heartbeats.multikey(identity));
        settings.put("refuseOwn", true);
        this.identity = identity;
        this.state = (String) Heartbeats.ask(
                "fn", "vitalsStart", "settings", settings, "now", Heartbeats.now(), "asText", true).get("vitals");
    }

    /** The service's DID: what agents name in {@code agent.heartbeat(to)}. */
    public String did() {
        return identity.did();
    }

    private synchronized Map<String, Object> step(Object... event) {
        Map<String, Object> out = Heartbeats.ask(
                "fn", "vitalsStep", "vitals", state, "now", Heartbeats.now(), "event", TrustNative.map(event));
        state = (String) out.get("vitals");
        return GuardNative.object(out.get("answer"));
    }

    private Map<String, Object> judge(String heartbeat) {
        Map<String, Object> answer = new LinkedHashMap<>(step("type", "heartbeat", "request", heartbeat));
        Object sign = answer.remove("sign");
        if (!Boolean.TRUE.equals(answer.get("ok")) || !(sign instanceof Map)) return answer;
        String signature = Heartbeats.sign(identity, JsonReader.member(sign, "signingInput"));
        Map<String, Object> signed = step("type", "signed", "livePass", answer.get("livePass"),
                "proof", JsonReader.member(sign, "proof"), "signature", signature);
        answer.put("livePass", signed.get("livePass"));
        return answer;
    }

    /**
     * The service's answer to one heartbeat, as JSON: {@code {"ok": true,
     * "livePass": ...}} with the signed live pass, or {@code {"ok": false,
     * "reasons": ..., "words": ...}}.
     */
    public String answer(String heartbeat) {
        return GuardNative.write(judge(heartbeat));
    }

    /**
     * Check one heartbeat and give back the signed live pass, as JSON.
     *
     * @throws HeartbeatRefused the service refused it; the message says why
     */
    public String check(String heartbeat) {
        Map<String, Object> answer = judge(heartbeat);
        if (Boolean.TRUE.equals(answer.get("ok")) && answer.get("livePass") instanceof Map) {
            return GuardNative.write(answer.get("livePass"));
        }
        throw new HeartbeatRefused(answer);
    }

    /** Take a newer authority state about an agent. Gives {@code {"kept": ..., "reason": ...}}. */
    public String pushAuthorityState(String state) {
        return GuardNative.write(step("type", "authorityState", "state", JsonReader.objectStrict(state)));
    }

    /** The operator's reset of one session. True when it was latched. */
    public boolean resetSession(String agentDid, String sessionId) {
        return Boolean.TRUE.equals(
                step("type", "reset", "did", agentDid, "sessionId", sessionId).get("wasLatched"));
    }

    /** The operator's reset after an agent rotated its key. True when it was frozen. */
    public boolean rotateAgentKey(String agentDid, String newKey) {
        Map<String, Object> answer = step("type", "reset", "did", agentDid, "newKey", newKey);
        if (answer.get("error") instanceof String) {
            throw new AgentIdentity.AgentIdentityException((String) answer.get("error"));
        }
        return Boolean.TRUE.equals(answer.get("wasFrozen"));
    }

    /** The operator's reset of the authority records kept for an agent. */
    public int resetAuthority(String agentDid) {
        return resetAuthority(agentDid, null);
    }

    /** The same for the records of one issuer (null: all). Gives how many went. */
    public int resetAuthority(String agentDid, String issuer) {
        Object dropped = step("type", "reset", "did", agentDid,
                "authorityIssuer", issuer == null ? "*" : issuer).get("dropped");
        return ((Number) dropped).intValue();
    }

    /** What the service keeps of one session, as JSON, or null. */
    public String sessionState(String agentDid, String sessionId) {
        Object session = step("type", "session", "did", agentDid, "sessionId", sessionId).get("session");
        return session == null ? null : GuardNative.write(session);
    }

    /** The sessions the service keeps. */
    public List<String> knownSessions() {
        return new ArrayList<>(GuardNative.texts(step("type", "sessions").get("sessions")));
    }

    /** An agent's lineage records as JSON: its chain head, frozen keys and proofs. */
    public String lineage(String agentDid) {
        return GuardNative.write(step("type", "lineage", "did", agentDid));
    }
}
