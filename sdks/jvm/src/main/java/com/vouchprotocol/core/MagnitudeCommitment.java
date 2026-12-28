package com.vouchprotocol.core;

import java.util.Map;

/** A sealed amount (a Pedersen commitment) and the secret that opens it (new in the next release). */
public final class MagnitudeCommitment {
    private final String commitment;
    private final String blinding;

    MagnitudeCommitment(Map<String, Object> answer) {
        this.commitment = LimitRules.text(answer.get("commitment"));
        this.blinding = LimitRules.text(answer.get("blinding"));
    }

    /** The sealed number. */
    public String commitment() {
        return commitment;
    }

    /** The secret that opens the commitment. Keep it safe. */
    public String blinding() {
        return blinding;
    }
}
