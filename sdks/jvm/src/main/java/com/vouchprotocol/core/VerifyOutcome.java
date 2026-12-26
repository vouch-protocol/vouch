package com.vouchprotocol.core;

/** What verify answers: good or not, and why not. */
public final class VerifyOutcome {

    static final VerifyOutcome GOOD = new VerifyOutcome(true, null);

    private final boolean valid;
    private final String reason;

    private VerifyOutcome(boolean valid, String reason) {
        this.valid = valid;
        this.reason = reason;
    }

    static VerifyOutcome refused(String reason) {
        return new VerifyOutcome(false, reason == null ? "credential did not verify" : reason);
    }

    /**
     * True when the credential is good.
     *
     * @return whether the credential is good
     */
    public boolean valid() {
        return valid;
    }

    /**
     * Why it was refused, such as {@code status_unavailable} or {@code revoked}.
     *
     * @return the reason, or null when the credential is good
     */
    public String reason() {
        return reason;
    }
}
