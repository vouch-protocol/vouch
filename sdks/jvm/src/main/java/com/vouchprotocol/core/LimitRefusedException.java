package com.vouchprotocol.core;

import java.util.List;

/** A limit refused a change or could not answer (new in the next release). */
public final class LimitRefusedException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    private final List<String> reasons;

    LimitRefusedException(List<String> reasons, Throwable cause) {
        super(reasons.isEmpty() ? "refused" : String.join(", ", reasons), cause);
        this.reasons = List.copyOf(reasons);
    }

    /**
     * Why it was refused.
     *
     * @return the codes, such as {@code over_daily}
     */
    public List<String> reasons() {
        return reasons;
    }
}
