package com.vouchprotocol.core;

import java.util.List;
import java.util.Map;

/** What checking a signed reputation record found (new in the next release). */
public final class RecordCheck {
    private final boolean allowed;
    private final List<String> reasons;
    private final String subject;
    private final String assertions;

    RecordCheck(Map<String, Object> answer) {
        this.allowed = LimitRules.allowed(answer);
        this.reasons = LimitRules.reasons(answer);
        this.subject = allowed ? LimitRules.json(answer.get("subject")) : null;
        this.assertions = allowed ? LimitRules.json(answer.get("assertions")) : null;
    }

    /** Whether the record holds. */
    public boolean allowed() {
        return allowed;
    }

    /** Why not, as codes; empty when it holds. */
    public List<String> reasons() {
        return reasons;
    }

    /** The record's {@code credentialSubject} as JSON text, or null when it does not hold. */
    public String subject() {
        return subject;
    }

    /** What a proof asserts, as JSON text, or null. */
    public String assertions() {
        return assertions;
    }
}
