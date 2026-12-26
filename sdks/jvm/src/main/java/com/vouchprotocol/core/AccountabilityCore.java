package com.vouchprotocol.core;

import com.sun.jna.Library;
import com.sun.jna.Pointer;
import com.sun.jna.ptr.PointerByReference;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Map;

/** The core's rule entries behind {@link Accountability}, {@link Reasoning} and {@link AuditTrail}. */
final class AccountabilityCore {

    interface Lib extends Library {
        void vouch_string_free(Pointer s);

        Pointer vouch_accountability_rules(String requestJson, PointerByReference err);

        Pointer vouch_trail_file(String requestJson, PointerByReference err);
    }

    private static final Lib LIB = NativeText.load(Lib.class);

    private AccountabilityCore() {}

    static String accountability(String rule, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_accountability_rules(request(rule, paramsJson), err), err);
    }

    static String trail(String rule, String paramsJson) {
        PointerByReference err = new PointerByReference();
        return take(LIB.vouch_trail_file(request(rule, paramsJson), err), err);
    }

    static String reasoning(String rule, String paramsJson) {
        return Vouch.reasoningRules(request(rule, paramsJson));
    }

    /** The caller's object with the rule's name. Its own text is kept, so no number changes. */
    static String request(String rule, String paramsJson) {
        Map<String, Object> members;
        try {
            members = JsonReader.objectStrict(paramsJson);
        } catch (RuntimeException e) {
            throw new Vouch.VouchException("the request must be one JSON object");
        }
        if (members == null || members.containsKey("fn")) {
            throw new Vouch.VouchException("the request must be an object without \"fn\"");
        }
        String rest = paramsJson.strip().substring(1).stripLeading();
        return "{\"fn\":\"" + rule + "\"" + (rest.equals("}") ? "" : ",") + rest;
    }

    static String now() {
        return Instant.now().truncatedTo(ChronoUnit.SECONDS).toString();
    }

    /** {@code value} as a JSON string. */
    static String quote(String value) {
        StringBuilder out = new StringBuilder("\"");
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 0x20) {
                out.append(String.format("\\u%04x", (int) c));
            } else {
                if (c == '"' || c == '\\') {
                    out.append('\\');
                }
                out.append(c);
            }
        }
        return out.append('"').toString();
    }

    private static String take(Pointer result, PointerByReference err) {
        if (result == null) {
            Pointer e = err.getValue();
            String message = e == null ? "unknown error" : NativeText.read(e);
            if (e != null) {
                LIB.vouch_string_free(e);
            }
            throw new Vouch.VouchException(message);
        }
        String text = NativeText.read(result);
        LIB.vouch_string_free(result);
        return text;
    }
}
