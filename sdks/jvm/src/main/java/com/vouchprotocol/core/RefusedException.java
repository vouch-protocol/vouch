package com.vouchprotocol.core;

/**
 * The guard refused a call, so {@link Guard#run} did not run it. The message
 * is the reason: one of the fixed texts in {@link GuardReason}.
 */
public final class RefusedException extends RuntimeException {

    private final String help;
    private final String code;

    RefusedException(Decision decision) {
        super(decision.reason());
        this.help = decision.help();
        this.code = decision.code();
    }

    /**
     * Why the call was refused.
     *
     * @return the reason, a fixed text
     */
    public String reason() {
        return getMessage();
    }

    /**
     * What the caller can do next, in one or two plain sentences.
     *
     * @return the help, or null when there is none for this reason
     */
    public String help() {
        return help;
    }

    /**
     * The fixed code for the refusal.
     *
     * @return the code, or null when there is none for this reason
     */
    public String code() {
        return code;
    }
}
