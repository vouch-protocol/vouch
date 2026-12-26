package com.vouchprotocol.core;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Function;

import com.sun.jna.Library;
import com.sun.jna.Pointer;
import com.sun.jna.ptr.PointerByReference;

/** The core's rules behind the trust data classes, JSON in and out. */
final class TrustNative {

    interface Lib extends Library {
        void vouch_string_free(Pointer s);
        Pointer vouch_status_list_rules(String request, PointerByReference err);
        Pointer vouch_time_rules(String request, PointerByReference err);
        Pointer vouch_proof_rules(String request, PointerByReference err);
        Pointer vouch_root_of_trust_rules(String request, PointerByReference err);
        Pointer vouch_validate_delegation_chain(String request, PointerByReference err);
        Pointer vouch_verify_session_voucher(String request, PointerByReference err);
        Pointer vouch_evaluate_trust(String request, PointerByReference err);
        Pointer vouch_verify_decision(String request, PointerByReference err);
    }

    private static final Lib LIB = NativeText.load(Lib.class);

    private TrustNative() {}

    private interface Call {
        Pointer run(PointerByReference err);
    }

    private static String take(Call call) {
        PointerByReference err = new PointerByReference();
        Pointer result = call.run(err);
        if (result == null) {
            Pointer e = err.getValue();
            String message = e == null ? "unknown error" : NativeText.read(e);
            if (e != null) LIB.vouch_string_free(e);
            throw new Vouch.VouchException(message);
        }
        String text = NativeText.read(result);
        LIB.vouch_string_free(result);
        return text;
    }

    static String statusList(String r) { return take(e -> LIB.vouch_status_list_rules(r, e)); }
    static String time(String r) { return take(e -> LIB.vouch_time_rules(r, e)); }
    static String proof(String r) { return take(e -> LIB.vouch_proof_rules(r, e)); }
    static String root(String r) { return take(e -> LIB.vouch_root_of_trust_rules(r, e)); }
    static String delegation(String r) { return take(e -> LIB.vouch_validate_delegation_chain(r, e)); }
    static String voucher(String r) { return take(e -> LIB.vouch_verify_session_voucher(r, e)); }
    static String trust(String r) { return take(e -> LIB.vouch_evaluate_trust(r, e)); }
    static String decision(String r) { return take(e -> LIB.vouch_verify_decision(r, e)); }

    /** A core refusal without its "json error: " or "crypto error: " prefix. */
    static String words(String message) {
        for (String prefix : new String[] {"json error: ", "crypto error: "}) {
            if (message.startsWith(prefix)) return message.substring(prefix.length());
        }
        return message;
    }

    /** Ask one rule of the core. A refusal throws what {@code refused} makes of its words. */
    static Map<String, Object> ask(
            Function<String, String> rule, Map<String, Object> request,
            Function<String, RuntimeException> refused) {
        try {
            return JsonReader.object(rule.apply(GuardNative.write(request)));
        } catch (Vouch.VouchException e) {
            throw refused.apply(words(e.getMessage()));
        } catch (IllegalArgumentException e) {
            throw refused.apply(e.getMessage());
        }
    }

    /** A request with these name and value pairs. */
    static Map<String, Object> map(Object... pairs) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) out.put((String) pairs[i], pairs[i + 1]);
        return out;
    }

    /** One JSON value read strictly (no name twice), or null when it is not. */
    static Object read(String text) {
        if (text == null) return null;
        try {
            return JsonReader.parseStrict(text);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /** A protocol time to the microsecond. */
    static String micros(Instant at) {
        return DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss.SSSSSS'Z'")
                .withZone(ZoneOffset.UTC).format(at == null ? Instant.now() : at);
    }

    static boolean yes(Map<String, Object> answer, String name) {
        return Boolean.TRUE.equals(answer.get(name));
    }

    static long whole(Map<String, Object> answer, String name) {
        return ((Number) answer.get(name)).longValue();
    }

    static double number(Map<String, Object> answer, String name) {
        return ((Number) answer.get(name)).doubleValue();
    }
}
