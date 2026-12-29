package com.vouchprotocol.core;

import java.util.List;
import java.util.Map;

/** A census, or why there is none (new in the next release). With any reason there is no census. */
public final class CensusAnswer {
    private final Census census;
    private final List<String> reasons;

    CensusAnswer(Map<String, Object> answer) {
        this.reasons = LimitRules.reasons(answer);
        Object made = answer.get("census");
        this.census = made == null ? null : new Census(GuardNative.object(made));
        if ((census == null) == reasons.isEmpty()) throw LimitRules.noStep();
    }

    /** The census, or null when there is a reason. */
    public Census census() {
        return census;
    }

    /** Why there is no census; empty when there is one. */
    public List<String> reasons() {
        return reasons;
    }
}
