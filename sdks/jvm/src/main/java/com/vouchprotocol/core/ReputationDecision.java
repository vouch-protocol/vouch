package com.vouchprotocol.core;

import java.util.Collections;
import java.util.List;
import java.util.Map;

/** Whether a score is good enough (new in the next release). */
public final class ReputationDecision {
    private final boolean allowed;
    private final List<String> reasons;
    private final Double composite;
    private final List<Object> below;

    ReputationDecision(Map<String, Object> answer) {
        this.allowed = LimitRules.allowed(answer);
        this.reasons = LimitRules.reasons(answer);
        Object composite = JsonReader.member(answer.get("numbers"), "composite");
        this.composite = composite instanceof Number ? ((Number) composite).doubleValue() : null;
        this.below = Collections.unmodifiableList(
                LimitRules.list(JsonReader.member(answer.get("numbers"), "below")));
    }

    /** Whether it is good enough. */
    public boolean allowed() {
        return allowed;
    }

    /** Why not, as codes; empty when allowed. */
    public List<String> reasons() {
        return reasons;
    }

    /** The overall score that was judged, or null. */
    public Double composite() {
        return composite;
    }

    /** The dimensions that fell short, each {@code {dimension, got, required}}. */
    public List<Object> below() {
        return below;
    }
}
