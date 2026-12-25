package com.vouchprotocol.core;

import com.sun.jna.DefaultTypeMapper;
import com.sun.jna.Library;
import com.sun.jna.Native;
import com.sun.jna.Pointer;
import com.sun.jna.ToNativeContext;
import com.sun.jna.ToNativeConverter;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

/**
 * How text goes to the core and comes back: as UTF-8 whatever the JVM's own
 * encoding, and whole. The core reads text up to its first zero character, so
 * text that holds one is refused here, and so is text that holds half of a
 * character pair, which UTF-8 cannot carry. Every library load goes through
 * {@link #load}, so every text argument passes {@link #check}.
 */
final class NativeText {

    private static final String UTF_8 = StandardCharsets.UTF_8.name();

    private static final Map<String, Object> OPTIONS;

    static {
        DefaultTypeMapper mapper = new DefaultTypeMapper();
        mapper.addToNativeConverter(String.class, new ToNativeConverter() {
            @Override
            public Object toNative(Object value, ToNativeContext context) {
                return check((String) value);
            }

            @Override
            public Class<?> nativeType() {
                return String.class;
            }
        });
        Map<String, Object> options = new HashMap<>();
        options.put(Library.OPTION_STRING_ENCODING, UTF_8);
        options.put(Library.OPTION_TYPE_MAPPER, mapper);
        OPTIONS = Collections.unmodifiableMap(options);
    }

    private NativeText() {}

    /** Load the core behind {@code lib}, with these rules for every text it is given. */
    static <T extends Library> T load(Class<T> lib) {
        return Native.load("vouch_core_uniffi", lib, OPTIONS);
    }

    /** {@code text} when the core can read all of it, else a {@link Vouch.VouchException}. */
    static String check(String text) {
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '\0') {
                throw new Vouch.VouchException("text holds a zero character, so it is refused");
            }
            if (Character.isHighSurrogate(c) && i + 1 < text.length() && Character.isLowSurrogate(text.charAt(i + 1))) {
                i++;
            } else if (Character.isSurrogate(c)) {
                throw new Vouch.VouchException("text is not valid Unicode, so it is refused");
            }
        }
        return text;
    }

    /** A text the core gave back, read as UTF-8. */
    static String read(Pointer text) {
        return text.getString(0, UTF_8);
    }
}
