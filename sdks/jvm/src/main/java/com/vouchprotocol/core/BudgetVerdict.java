package com.vouchprotocol.core;

import java.util.List;
import java.util.Map;

/** Whether a payment is within a budget (new in the next release). */
public final class BudgetVerdict {
    private final boolean allowed;
    private final List<String> reasons;
    private final Map<String, Object> numbers;

    BudgetVerdict(Map<String, Object> answer) {
        this.allowed = LimitRules.allowed(answer);
        this.reasons = LimitRules.reasons(answer);
        this.numbers = LimitRules.maybeObject(answer.get("numbers"));
    }

    /**
     * Whether the payment may be made.
     *
     * @return true only when it may
     */
    public boolean allowed() {
        return allowed;
    }

    /**
     * Why not.
     *
     * @return codes such as {@code over_daily}, empty when allowed
     */
    public List<String> reasons() {
        return reasons;
    }

    /**
     * The figures behind the first limit that was passed.
     *
     * @return the figures as decimal text, or null when there are none
     */
    public Map<String, Object> numbers() {
        return numbers;
    }

    @Override
    public String toString() {
        return allowed ? "BudgetVerdict[allowed]" : "BudgetVerdict[refused: " + reasons + "]";
    }
}
