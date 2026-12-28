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

    /** {@code watermarkEmbed} writes over {@code data}. */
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
