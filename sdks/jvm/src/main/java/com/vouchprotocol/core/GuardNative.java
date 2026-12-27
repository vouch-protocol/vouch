package com.vouchprotocol.core;

import com.sun.jna.Library;
import com.sun.jna.Native;
import com.sun.jna.Pointer;
import com.sun.jna.ptr.PointerByReference;

import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.function.UnaryOperator;

/**
 * The two calls into the core that {@link Guard}, {@link Policy} and
 * {@link Rules} are made of, and the JSON that goes in and out. Text goes to
 * the library as UTF-8, whatever this computer's own text encoding is.
 */
final class GuardNative {

    private GuardNative() {}

    /** The core's two entry points. Each takes one JSON request and gives one JSON answer. */
    interface Core {
        String policyRules(String request);

        String guardRules(String request);

        /** The audit trail of a guard: where it is, and the writer of one entry for each decision. */
        default String guardAudit(String request) {
            return GuardNative.guardAudit(request);
        }
    }

    interface Lib extends Library {
        Pointer vouch_policy_rules(byte[] request, PointerByReference err);
        Pointer vouch_guard_rules(byte[] request, PointerByReference err);
        Pointer vouch_revoked_list_file(byte[] request, PointerByReference err);
        Pointer vouch_guard_audit(byte[] request, PointerByReference err);
        void vouch_string_free(Pointer text);
    }

    /** The library loads on the first call, so a missing one is an error of that call. */
    private static final class Loaded {
        static final Lib LIB = Native.load("vouch_core_uniffi", Lib.class);
        static final Core CORE = over(LIB);
    }

    /**
     * The core's writer of a server's revoked list ({@link Guard#revoke},
     * {@link Guard#unrevoke} and {@link Guard#revoked}): one JSON request, one
     * JSON answer.
     */
    static String revokedListFile(String request) {
        Lib lib = Loaded.LIB;
        PointerByReference err = new PointerByReference();
        Pointer answer;
        try {
            answer = lib.vouch_revoked_list_file(utf8(request), err);
        } catch (UnsatisfiedLinkError old) {
            throw new Vouch.VouchException("the native library is older than this package and cannot change a "
                    + "revoked list: use the one that comes with the package");
        }
        return take(lib, answer, err);
    }

    /**
     * The core's audit trail of a guard ({@link Guard#auditPath}): where it is,
     * and the writer of one entry for each decision. One JSON request, one JSON
     * answer.
     */
    static String guardAudit(String request) {
        Lib lib = Loaded.LIB;
        PointerByReference err = new PointerByReference();
        Pointer answer;
        try {
            answer = lib.vouch_guard_audit(utf8(request), err);
        } catch (UnsatisfiedLinkError old) {
            throw new Vouch.VouchException("the native library is older than this package and cannot record "
                    + "decisions: use the one that comes with the package");
        }
        return take(lib, answer, err);
    }

    static final Core CORE = new Core() {
        @Override
        public String policyRules(String request) {
            return Loaded.CORE.policyRules(request);
        }

        @Override
        public String guardRules(String request) {
            return Loaded.CORE.guardRules(request);
        }
    };

    static Core over(Lib lib) {
        return new Core() {
            @Override
            public String policyRules(String request) {
                PointerByReference err = new PointerByReference();
                return take(lib, lib.vouch_policy_rules(utf8(request), err), err);
            }

            @Override
            public String guardRules(String request) {
                PointerByReference err = new PointerByReference();
                return take(lib, lib.vouch_guard_rules(utf8(request), err), err);
            }
        };
    }

    private static String take(Lib lib, Pointer answer, PointerByReference err) {
        Pointer problem = err.getValue();
        try {
            if (answer == null) {
                throw new Vouch.VouchException(problem == null ? "unknown error" : problem.getString(0, "UTF-8"));
            }
            return answer.getString(0, "UTF-8");
        } finally {
            if (answer != null) lib.vouch_string_free(answer);
            if (problem != null) lib.vouch_string_free(problem);
        }
    }

    /** Text as the library reads it: UTF-8, ended by its only zero byte. */
    static byte[] utf8(String text) {
        ByteBuffer encoded;
        try {
            encoded = StandardCharsets.UTF_8.newEncoder().encode(CharBuffer.wrap(text));
        } catch (CharacterCodingException e) {
            throw new IllegalArgumentException("the text holds half of a character");
        }
        byte[] out = new byte[encoded.remaining() + 1];
        encoded.get(out, 0, out.length - 1);
        for (int i = 0; i < out.length - 1; i++) {
            if (out[i] == 0) {
                throw new IllegalArgumentException("the text holds a zero byte");
            }
        }
        return out;
    }

    /** One request and its answer, which must be a JSON object. */
    static Map<String, Object> ask(UnaryOperator<String> rules, Map<String, Object> request) {
        return JsonReader.objectStrict(rules.apply(write(request)));
    }

    /**
     * {@link #ask} for a policy, rules or a new guard, where nothing can go on
     * without a good answer: anything else is a {@link PolicyException}, and so
     * is an answer that lists errors.
     */
    static Map<String, Object> askOrFail(UnaryOperator<String> rules, Map<String, Object> request, String source) {
        Map<String, Object> answer;
        List<String> errors;
        try {
            answer = ask(rules, request);
            errors = answer.containsKey("errors") ? texts(answer.get("errors")) : Collections.emptyList();
        } catch (RuntimeException | LinkageError e) {
            throw new PolicyException(source + ": the Vouch Protocol library gave no usable answer ("
                    + (e instanceof Vouch.VouchException ? e.getMessage() : e.getClass().getSimpleName()) + ")", e);
        }
        if (!errors.isEmpty()) {
            throw new PolicyException(errors);
        }
        return answer;
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> object(Object value) {
        if (!(value instanceof Map)) {
            throw new IllegalArgumentException("expected a JSON object");
        }
        return (Map<String, Object>) value;
    }

    /** The texts of a JSON list that must hold nothing else. */
    @SuppressWarnings("unchecked")
    static List<String> texts(Object value) {
        if (!(value instanceof List)) {
            throw new IllegalArgumentException("expected a JSON list");
        }
        for (Object item : (List<Object>) value) {
            if (!(item instanceof String)) {
                throw new IllegalArgumentException("expected a list of texts");
            }
        }
        return (List<String>) value;
    }

    /** A value as JSON text. Refuses anything JSON cannot hold. */
    static String write(Object value) {
        StringBuilder out = new StringBuilder(256);
        write(value, out, 0);
        return out.toString();
    }

    private static void write(Object value, StringBuilder out, int depth) {
        if (depth > JsonReader.MAX_DEPTH) {
            throw new IllegalArgumentException("nested more than " + JsonReader.MAX_DEPTH + " levels");
        }
        if (value == null || value instanceof Boolean) {
            out.append(value);
        } else if (value instanceof String) {
            out.append(VouchCredentials.str((String) value));
        } else if (value instanceof Integer || value instanceof Long || value instanceof BigInteger) {
            out.append(value);
        } else if (value instanceof Double) {
            double number = (Double) value;
            if (Double.isNaN(number) || Double.isInfinite(number)) {
                throw new IllegalArgumentException("JSON has no such number");
            }
            out.append(number);
        } else if (value instanceof Map) {
            out.append('{');
            String comma = "";
            for (Map.Entry<?, ?> e : ((Map<?, ?>) value).entrySet()) {
                if (!(e.getKey() instanceof String)) {
                    throw new IllegalArgumentException("a key is not text");
                }
                out.append(comma).append(VouchCredentials.str((String) e.getKey())).append(':');
                write(e.getValue(), out, depth + 1);
                comma = ",";
            }
            out.append('}');
        } else if (value instanceof Collection) {
            out.append('[');
            String comma = "";
            for (Object item : (Collection<?>) value) {
                out.append(comma);
                write(item, out, depth + 1);
                comma = ",";
            }
            out.append(']');
        } else {
            throw new IllegalArgumentException("JSON has no " + value.getClass().getSimpleName());
        }
    }
}
