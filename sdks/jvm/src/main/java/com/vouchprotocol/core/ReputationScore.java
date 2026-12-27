package com.vouchprotocol.core;

import java.util.Map;

/** An agent's kept score (new in the next release). */
public final class ReputationScore {
    private final String did;
    private final double score;
    private final long totalActions;
    private final double successRate;
    private final Long lastActionAt;
    private final boolean decayApplied;
    private final String tier;

    ReputationScore(String did, Map<String, Object> answer) {
        Map<String, Object> numbers = GuardNative.object(answer.get("numbers"));
        this.did = did;
        this.score = LimitRules.number(numbers.get("score"));
        this.totalActions = (long) LimitRules.number(numbers.get("totalActions"));
        this.successRate = LimitRules.number(numbers.get("successRate"));
        Object last = numbers.get("lastActionAt");
        this.lastActionAt = last == null ? null : (long) LimitRules.number(last);
        this.decayApplied = LimitRules.bool(numbers.get("decayApplied"));
        this.tier = LimitRules.text(answer.get("tier"));
    }

    /** Whose score. */
    public String did() {
        return did;
    }

    /** The score. */
    public double score() {
        return score;
    }

    /** How many actions were counted. */
    public long totalActions() {
        return totalActions;
    }

    /** The share that succeeded. */
    public double successRate() {
        return successRate;
    }

    /** When the last action was, in seconds since 1970, or null. */
    public Long lastActionAt() {
        return lastActionAt;
    }

    /** Whether the score faded since the last action. */
    public boolean decayApplied() {
        return decayApplied;
    }

    /** {@code exceptional}, {@code trusted}, {@code neutral}, {@code cautionary} or {@code untrusted}. */
    public String tier() {
        return tier;
    }
}
