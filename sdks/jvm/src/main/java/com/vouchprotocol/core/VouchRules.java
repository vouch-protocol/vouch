package com.vouchprotocol.core;

import com.sun.jna.IntegerType;
import com.sun.jna.Library;
import com.sun.jna.Memory;
import com.sun.jna.Native;
import com.sun.jna.Pointer;
import com.sun.jna.ptr.PointerByReference;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The media, transport and tool rules of the core. The text of a request may
 * hold a seed, so it goes to the core as UTF-8 and is not kept.
 */
final class VouchRules {
    private VouchRules() {}

    /** C's {@code size_t}. */
    public static final class Size extends IntegerType {
        public Size() {
            this(0);
        }

        public Size(long value) {
            super(Native.SIZE_T_SIZE, value, true);
        }
    }

    interface Lib extends Library {
        Pointer vouch_media_rules(String request, PointerByReference err);

        Pointer vouch_transport_rules(String request, PointerByReference err);

        Pointer vouch_tool_rules(String request, PointerByReference err);

        Pointer vouch_robot_tools_rules(Memory request, PointerByReference err);

        Pointer vouch_media_bytes(String request, byte[] data, Size length, PointerByReference err);

        void vouch_string_free(Pointer text);
    }

    private static final class Loaded {
        static final Lib LIB = NativeText.load(Lib.class);
    }

    static Map<String, Object> media(Map<String, ?> request) {
        PointerByReference err = new PointerByReference();
        return read(Loaded.LIB.vouch_media_rules(GuardNative.write(request), err), err);
    }

    static Map<String, Object> transport(Map<String, ?> request) {
        PointerByReference err = new PointerByReference();
        return read(Loaded.LIB.vouch_transport_rules(GuardNative.write(request), err), err);
    }

    static Map<String, Object> tool(Map<String, ?> request) {
        PointerByReference err = new PointerByReference();
        return read(Loaded.LIB.vouch_tool_rules(GuardNative.write(request), err), err);
    }

    /**
     * The robot tools rules ({@link RobotTools}). The request can hold a seed,
     * so the copies of it made here are wiped after the call.
     */
    static Map<String, Object> robotTools(Map<String, ?> request) {
        PointerByReference err = new PointerByReference();
        byte[] text = NativeText.check(GuardNative.write(request)).getBytes(StandardCharsets.UTF_8);
        Memory memory = new Memory(text.length + 1L);
        try {
            memory.write(0, text, 0, text.length);
            memory.setByte(text.length, (byte) 0);
            return read(Loaded.LIB.vouch_robot_tools_rules(memory, err), err);
        } finally {
            memory.clear();
            Arrays.fill(text, (byte) 0);
        }
    }

    /**
     * A robot tools rule that signs ({@link RobotTools}). The request gets the
     * member {@code who}, {@code {"did": did, "seed": <seed in standard
     * base64>}} and, when the signer's ML-DSA key pair is given,
     * {@code "mldsaSecretKey"} and {@code "mldsaPublicKey"}. The keys are
     * written as base64 bytes straight into the request's UTF-8 bytes, so no
     * text of the seed or the secret key is ever made, and every copy made here
     * is wiped after the call. The caller wipes {@code seed} and
     * {@code mldsaSecret}.
     */
    static Map<String, Object> robotToolsSigned(Map<String, ?> request, String who, String did, byte[] seed,
            byte[] mldsaSecret, byte[] mldsaPublic) {
        if (request.containsKey(who)) {
            throw new IllegalArgumentException("the request already has " + who);
        }
        byte[] rest = NativeText.check(GuardNative.write(request)).getBytes(StandardCharsets.UTF_8);
        byte[] head = ("{" + NativeText.check(GuardNative.write(who)) + ":{\"did\":"
                + NativeText.check(GuardNative.write(did))).getBytes(StandardCharsets.UTF_8);
        String[] names = {"seed", "mldsaSecretKey", "mldsaPublicKey"};
        byte[][] keys = {seed, mldsaSecret, mldsaPublic};
        byte[][] labels = new byte[keys.length][];
        byte[][] b64 = new byte[keys.length][];
        Memory memory = null;
        try {
            if (rest.length < 2 || rest[0] != '{' || rest[rest.length - 1] != '}') {
                throw new IllegalArgumentException("the request must be a JSON object");
            }
            boolean more = rest.length > 2;
            // head, each key's name, base64 and closing quote, "}", the rest
            // after its "{" (or "}" when empty), NUL.
            long size = head.length + 1L + (more ? rest.length : 1) + 1;
            for (int i = 0; i < keys.length; i++) {
                if (keys[i] != null) {
                    labels[i] = (",\"" + names[i] + "\":\"").getBytes(StandardCharsets.UTF_8);
                    b64[i] = Base64.getEncoder().encode(keys[i]);
                    size += labels[i].length + b64[i].length + 1L;
                }
            }
            memory = new Memory(size);
            long at = 0;
            memory.write(at, head, 0, head.length);
            at += head.length;
            for (int i = 0; i < keys.length; i++) {
                if (keys[i] != null) {
                    memory.write(at, labels[i], 0, labels[i].length);
                    at += labels[i].length;
                    memory.write(at, b64[i], 0, b64[i].length);
                    at += b64[i].length;
                    memory.setByte(at++, (byte) '"');
                }
            }
            memory.setByte(at++, (byte) '}');
            if (more) {
                memory.setByte(at++, (byte) ',');
                memory.write(at, rest, 1, rest.length - 1);
                at += rest.length - 1;
            } else {
                memory.setByte(at++, (byte) '}');
            }
            memory.setByte(at, (byte) 0);
            PointerByReference err = new PointerByReference();
            return read(Loaded.LIB.vouch_robot_tools_rules(memory, err), err);
        } finally {
            if (memory != null) {
                memory.clear();
            }
            for (byte[] copy : b64) {
                if (copy != null) {
                    Arrays.fill(copy, (byte) 0);
                }
            }
            Arrays.fill(rest, (byte) 0);
        }
    }

    static Map<String, Object> bytes(Map<String, ?> request, byte[] data) {
        PointerByReference err = new PointerByReference();
        Pointer result = Loaded.LIB.vouch_media_bytes(
                GuardNative.write(request), data.length == 0 ? null : data, new Size(data.length), err);
        return read(result, err);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> read(Pointer result, PointerByReference err) {
        if (result == null) {
            Pointer error = err.getValue();
            String message = error == null ? "unknown error" : NativeText.read(error);
            if (error != null) {
                Loaded.LIB.vouch_string_free(error);
            }
            throw new Vouch.VouchException(message);
        }
        String text = NativeText.read(result);
        Loaded.LIB.vouch_string_free(result);
        return (Map<String, Object>) JsonReader.parseStrict(text);
    }

    /**
     * The request for one rule: your members, the rule's name, {@code now} when
     * the rule reads the time, and each default you did not give.
     */
    static Map<String, Object> request(
            String fn, Map<String, ?> members, boolean needsNow, Object... defaults) {
        Map<String, Object> request = new LinkedHashMap<>(members);
        for (int i = 0; i < defaults.length; i += 2) {
            if (!request.containsKey((String) defaults[i])) {
                request.put((String) defaults[i], defaults[i + 1]);
            }
        }
        request.put("fn", fn);
        if (needsNow && !request.containsKey("now")) {
            request.put("now", Instant.now().truncatedTo(ChronoUnit.SECONDS).toString());
        }
        return request;
    }

    static Map<String, Object> one(String name, Object value) {
        Map<String, Object> members = new LinkedHashMap<>();
        members.put(name, value);
        return members;
    }
}
