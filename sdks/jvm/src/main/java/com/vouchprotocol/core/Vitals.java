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
 * <p>A heartbeat and a live pass each have two signatures, Ed25519 and ML-DSA
 * (new in 5.1.0). The service checks the second one with the agent's ML-DSA
 * key, which you give it beforehand ({@link Options#agentKeys}, or
 * {@link #trustAgent}), never one a heartbeat carries. A guard checks a live
 * pass with both of the service's keys, pinned in its policy's {@code trust.keys}.
 *
 * <pre>
 *   AgentIdentity agent = AgentIdentity.create(null);
 *   Vitals vitals = new Vitals(AgentIdentity.create(null), new Vitals.Options().agentKeys(agent));
 *   String livePass = vitals.check(agent.heartbeat(vitals.did()));
 * </pre>
 */
public final class Vitals {

    /** More about a vitals service. */
    public static final class Options {
        private Double every;
        private final Map<String, Object> settings = new LinkedHashMap<>();

        private final Map<String, Object> agentKeys = new LinkedHashMap<>();
        private Boolean postQuantum;
        private Boolean requirePostQuantum;

        /**
         * The agents whose heartbeats this service takes, when they are in
         * this program: it reads each one's ML-DSA key from its identity
         * (new in 5.1.0).
         */
        public Options agentKeys(AgentIdentity... agents) {
            for (AgentIdentity agent : agents) {
                agentKeys.put(agent.did(), pinOf(agent));
            }
            return this;
        }

        /**
         * The same from each agent's line ({@link AgentIdentity#agentLine()},
         * what {@code vouch whoami --keys} prints) (new in 5.1.0).
         */
        public Options agentKeys(String... lines) {
            for (String line : lines) {
                String[] read = readLine(line);
                agentKeys.put(read[0], TrustNative.map("mldsa", read[1]));
            }
            return this;
        }

        /**
         * The same by DID (new in 5.1.0): {@code {did: {"mldsa": "u..."}}},
         * with {@code "ed25519"} beside it for a DID that is not a did:key.
         */
        public Options agentKeys(Map<String, ?> byDid) {
            agentKeys.putAll(byDid);
            return this;
        }

        /** False signs live passes with the Ed25519 key alone, for guards on an older version (new in 5.1.0). */
        public Options postQuantum(boolean value) {
            postQuantum = value;
            return this;
        }

        /** False takes heartbeats with one signature, from agents on an older version (new in 5.1.0). */
        public Options requirePostQuantum(boolean value) {
            requirePostQuantum = value;
            return this;
        }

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

    // The keys of an agent that is in this program.
    private static Map<String, Object> pinOf(AgentIdentity agent) {
        Map<String, Object> pin = TrustNative.map("ed25519", Heartbeats.multikey(agent));
        if (agent.holdsMldsa()) pin.put("mldsa", agent.liveMldsaKey("a heartbeat", ""));
        return pin;
    }

    // An agent's line as {DID, ML-DSA Multikey}.
    private static String[] readLine(String line) {
        Map<String, Object> read = AgentIdentity.readAgentLine(line);
        Object did = read.get("did");
        Object mldsa = JsonReader.member(read.get("delegateeKeys"), "mldsa");
        if (!(did instanceof String) || !(mldsa instanceof String)) {
            throw new AgentIdentity.AgentIdentityException(line + " names no ML-DSA key: give the agent's line "
                    + "(vouch whoami --keys), or its keys");
        }
        return new String[] {(String) did, (String) mldsa};
    }

    public Vitals(AgentIdentity identity) {
        this(identity, new Options());
    }

    /** @throws AgentIdentity.AgentIdentityException a setting cannot be used */
    public Vitals(AgentIdentity identity, Options options) {
        Map<String, Object> settings = new LinkedHashMap<>(options.settings);
        for (String own : new String[] {"did", "ownKey", "ownMldsaKey", "refuseOwn", "verificationMethod"}) {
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
        if (!options.agentKeys.isEmpty()) {
            Map<String, Object> known = new LinkedHashMap<>();
            if (settings.get("agentKeys") instanceof Map) known.putAll(GuardNative.object(settings.get("agentKeys")));
            known.putAll(options.agentKeys);
            settings.put("agentKeys", known);
        }
        if (options.postQuantum != null) settings.put("postQuantum", options.postQuantum);
        if (options.requirePostQuantum != null) settings.put("requirePostQuantum", options.requirePostQuantum);
        if (!Boolean.FALSE.equals(settings.get("postQuantum"))) {
            settings.put("ownMldsaKey", identity.liveMldsaKey("a live pass",
                    "set Vitals.Options.postQuantum(false)"));
        }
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

    /**
     * Know one more agent that is in this program (new in 5.1.0).
     */
    public void trustAgent(AgentIdentity agent) {
        step("type", "trustAgent", "did", agent.did(), "keys", pinOf(agent));
    }

    /** Know one more agent by its line, {@code agent.agentLine()} (new in 5.1.0). */
    public void trustAgent(String line) {
        String[] read = readLine(line);
        trustAgent(read[0], read[1]);
    }

    /**
     * Know one more agent by its DID and its ML-DSA key, a "u" Multikey, as
     * {@code vouch whoami --mldsa-key} prints it (new in 5.1.0). Take them from
     * the agent's owner, never from a heartbeat.
     */
    public void trustAgent(String agentDid, String mldsaPublicKey) {
        step("type", "trustAgent", "did", agentDid, "keys", TrustNative.map("mldsa", mldsaPublicKey));
    }

    /** The same with the Ed25519 Multikey too, for a DID that is not a did:key (new in 5.1.0). */
    public void trustAgent(String agentDid, String mldsaPublicKey, String ed25519PublicKey) {
        step("type", "trustAgent", "did", agentDid,
                "keys", TrustNative.map("mldsa", mldsaPublicKey, "ed25519", ed25519PublicKey));
    }

    private synchronized Map<String, Object> step(Object... event) {
        return send(TrustNative.map(event));
    }

    private synchronized Map<String, Object> send(Map<String, Object> event) {
        Map<String, Object> out = Heartbeats.ask(
                "fn", "vitalsStep", "vitals", state, "now", Heartbeats.now(), "event", event);
        state = (String) out.get("vitals");
        return GuardNative.object(out.get("answer"));
    }

    private Map<String, Object> judge(String heartbeat) {
        Map<String, Object> answer = new LinkedHashMap<>(step("type", "heartbeat", "request", heartbeat));
        Object sign = answer.remove("sign");
        if (!Boolean.TRUE.equals(answer.get("ok")) || !(sign instanceof Map)) return answer;
        Map<String, Object> event = TrustNative.map("type", "signed", "livePass", answer.get("livePass"),
                "proof", JsonReader.member(sign, "proof"));
        event.putAll(Heartbeats.signatures(identity, sign));
        Map<String, Object> signed = send(event);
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
