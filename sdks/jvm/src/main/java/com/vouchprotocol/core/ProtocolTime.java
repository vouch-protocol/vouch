package com.vouchprotocol.core;

import static com.vouchprotocol.core.TrustNative.map;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Map;

/** Read and write times the one way every Vouch Protocol SDK does. */
public final class ProtocolTime {

    /** A protocol time, a clock or a clock skew is not acceptable. */
    public static final class ProtocolTimeException extends RuntimeException {
        ProtocolTimeException(String message) { super(message); }
    }

    private ProtocolTime() {}

    private static Map<String, Object> ask(Map<String, Object> request) {
        return TrustNative.ask(TrustNative::time, request, ProtocolTimeException::new);
    }

    /** Read "YYYY-MM-DDTHH:MM:SS[.fraction](Z|+HH:MM|-HH:MM)" at full precision. */
    public static Instant parseProtocolTime(String value) {
        if (value == null) throw new ProtocolTimeException("a protocol time is a string, not null");
        Map<String, Object> answer = ask(map("op", "parse", "value", value));
        return Instant.ofEpochSecond(TrustNative.whole(answer, "epochSeconds"), TrustNative.whole(answer, "nanos"));
    }

    public static boolean isProtocolTime(String value) {
        try {
            parseProtocolTime(value);
            return true;
        } catch (ProtocolTimeException e) {
            return false;
        }
    }

    /** The clock skew when it is allowed: 0 to 120 whole seconds. */
    public static long checkClockSkew(long seconds) {
        if (seconds < 0 || seconds > 120) {
            throw new ProtocolTimeException("clock skew must be between 0 and 120 seconds");
        }
        return seconds;
    }

    /** "ok", "not_yet_valid", "expired" or "inverted". A null bound is open. */
    public static String windowState(String now, String validFrom, String validUntil, long clockSkewSeconds) {
        Map<String, Object> request =
                map("op", "window", "clockSkewSeconds", checkClockSkew(clockSkewSeconds), "now", now);
        if (validFrom != null) request.put("validFrom", validFrom);
        if (validUntil != null) request.put("validUntil", validUntil);
        return (String) ask(request).get("state");
    }

    /** "YYYY-MM-DDTHH:MM:SSZ", whole seconds, UTC. */
    public static String formatProtocolTime(Instant time) {
        return DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss'Z'").withZone(ZoneOffset.UTC).format(time);
    }
}
