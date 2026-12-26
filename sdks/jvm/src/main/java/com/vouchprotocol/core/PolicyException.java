package com.vouchprotocol.core;

import java.util.Collections;
import java.util.List;

/**
 * A policy or a set of rules that cannot be used, or a {@link Guard} that
 * cannot be made from it. The message holds every problem that was found, one
 * on each line, such as
 * {@code vouch-policy.json: /rules/0/did: must be a DID or "*"}.
 */
public final class PolicyException extends RuntimeException {

    private final List<String> errors;

    PolicyException(List<String> errors) {
        super(String.join("\n", errors));
        this.errors = Collections.unmodifiableList(errors);
    }

    PolicyException(String error) {
        this(Collections.singletonList(error));
    }

    PolicyException(String error, Throwable cause) {
        this(error);
        initCause(cause);
    }

    /**
     * Every problem that was found.
     *
     * @return one line for each problem
     */
    public List<String> errors() {
        return errors;
    }
}
