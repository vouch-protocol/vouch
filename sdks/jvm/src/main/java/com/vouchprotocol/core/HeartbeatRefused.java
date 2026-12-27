package com.vouchprotocol.core;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;

/**
 * A vitals service refused a heartbeat. The message says why in plain words;
 * {@link #reasons} holds the codes, {@link #answer} the service's whole answer.
 */
public final class HeartbeatRefused extends RuntimeException {
    private final List<String> reasons;
    private final String answer;

    HeartbeatRefused(Map<String, Object> answer) {
        super(answer.get("words") instanceof String
                ? (String) answer.get("words")
                : "The vitals service refused this heartbeat.");
        List<String> codes = new ArrayList<>();
        if (answer.get("reasons") instanceof List) {
            for (Object reason : (List<?>) answer.get("reasons")) {
                if (reason instanceof String) codes.add((String) reason);
            }
        }
        this.reasons = Collections.unmodifiableList(codes);
        this.answer = GuardNative.write(answer);
    }

    /** The codes, such as {@code signature_invalid}. */
    public List<String> reasons() { return reasons; }

    /** The service's whole answer, as JSON. */
    public String answer() { return answer; }
}
