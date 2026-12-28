package com.vouchprotocol.core;

import java.math.BigInteger;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * A small JSON reader for the values the SDK reads back: credentials and the
 * core's JSON verdicts. The SDK carries no JSON dependency, and reading fields
 * by pattern matching is unsafe once credentials nest other credentials (a
 * delegation chain carries its grants), so fields are read from a parsed tree.
 * Objects become {@link Map}, arrays {@link List}, strings {@link String},
 * numbers {@link Double}, and the literals {@link Boolean} or {@code null}.
 */
final class JsonReader {

    /**
     * The deepest nesting {@link #parse} reads: twice the deepest JSON the core
     * reads (512 levels), so all the core reads or writes is read here. The
     * reader keeps its own list of open objects and arrays, so reading deep
     * text never uses up the thread's stack.
     */
    static final int MAX_NESTING = 1024;
    /** The deepest nesting {@link #parseStrict} reads. */
    static final int MAX_DEPTH = 200;
    /** The longest whole number {@link #parseStrict} reads, in digits. */
    static final int MAX_DIGITS = 4300;

    private JsonReader() {}

    /**
     * Parse a JSON text; throws IllegalArgumentException when it is not JSON.
     * A key named twice in one object, a number or an escape JSON does not
     * have, and nesting deeper than {@link #MAX_NESTING} are refused too.
     */
    static Object parse(String s) {
        return parse(new Parser(s, false));
    }

    /**
     * Parse a JSON text that decides something. Beyond what {@link #parse}
     * refuses, it refuses half of a surrogate pair and nesting deeper than
     * {@link #MAX_DEPTH}. A whole number becomes a {@link Long}, or a
     * {@link BigInteger} when it is longer, and any other number a
     * {@link Double}, so writing the value again gives the same value. What it
     * returns cannot be changed.
     *
     * @throws IllegalArgumentException when the text is not such JSON
     */
    static Object parseStrict(String s) {
        try {
            return parse(new Parser(s, true));
        } catch (IndexOutOfBoundsException end) {
            throw new IllegalArgumentException("unexpected end of JSON");
        }
    }

    /** {@link #parseStrict} for a text that must hold an object. */
    @SuppressWarnings("unchecked")
    static Map<String, Object> objectStrict(String s) {
        Object v = parseStrict(s);
        if (!(v instanceof Map)) {
            throw new IllegalArgumentException("expected a JSON object");
        }
        return (Map<String, Object>) v;
    }

    private static Object parse(Parser p) {
        p.ws();
        Object v = p.value();
        p.ws();
        if (!p.done()) {
            throw new IllegalArgumentException("trailing content at " + p.pos);
        }
        return v;
    }

    /** The object at the top of a JSON text, or an empty map when it is not one. */
    @SuppressWarnings("unchecked")
    static Map<String, Object> object(String s) {
        try {
            Object v = parse(s);
            return v instanceof Map ? (Map<String, Object>) v : new LinkedHashMap<>();
        } catch (IllegalArgumentException | IndexOutOfBoundsException e) {
            return new LinkedHashMap<>();
        }
    }

    /** The member {@code key} of {@code v} when {@code v} is an object, else null. */
    @SuppressWarnings("unchecked")
    static Object member(Object v, String key) {
        return v instanceof Map ? ((Map<String, Object>) v).get(key) : null;
    }

    /** The member {@code key} of {@code v} when it is a string, else null. */
    static String string(Object v, String key) {
        Object m = member(v, key);
        return m instanceof String ? (String) m : null;
    }

    /** Whether every surrogate in {@code text} has its other half. */
    static boolean wholeText(String text) {
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (Character.isHighSurrogate(c) && i + 1 < text.length() && Character.isLowSurrogate(text.charAt(i + 1))) {
                i++;
            } else if (Character.isSurrogate(c)) {
                return false;
            }
        }
        return true;
    }

    private static final class Parser {
        private final String s;
        private final boolean strict;
        private final int maxNesting;
        private int pos;

        Parser(String s, boolean strict) {
            this.s = s;
            this.strict = strict;
            this.maxNesting = strict ? MAX_DEPTH : MAX_NESTING;
        }

        /** A finished object or array, which cannot be changed when strict. */
        @SuppressWarnings("unchecked")
        private Object closed(Object v) {
            if (!strict) {
                return v;
            }
            return v instanceof Map
                    ? Collections.unmodifiableMap((Map<String, Object>) v)
                    : Collections.unmodifiableList((List<Object>) v);
        }

        boolean done() {
            return pos >= s.length();
        }

        void ws() {
            while (pos < s.length() && " \t\r\n".indexOf(s.charAt(pos)) >= 0) {
                pos++;
            }
        }

        /**
         * The next value. Objects and arrays are read with a list of the open
         * ones, not by calling this method again, so deep text uses no more
         * thread stack than flat text, on a thread of any stack size.
         */
        Object value() {
            ArrayDeque<Object> open = new ArrayDeque<>();
            ArrayDeque<String> keys = new ArrayDeque<>();
            while (true) {
                Object v;
                char c = peek();
                if (c == '{' || c == '[') {
                    if (open.size() >= maxNesting) {
                        throw new IllegalArgumentException("nested more than " + maxNesting + " levels at " + pos);
                    }
                    pos++;
                    ws();
                    if (c == '{') {
                        Map<String, Object> m = new LinkedHashMap<>();
                        if (peek() != '}') {
                            open.push(m);
                            keys.push(key(m));
                            continue;
                        }
                        v = closed(m);
                    } else {
                        List<Object> l = new ArrayList<>();
                        if (peek() != ']') {
                            open.push(l);
                            continue;
                        }
                        v = closed(l);
                    }
                    pos++;
                } else {
                    v = scalar(c);
                }
                // Put the value in the object or array it belongs to, and close
                // every object or array that ends here.
                while (true) {
                    if (open.isEmpty()) {
                        return v;
                    }
                    Object parent = open.peek();
                    boolean inObject = parent instanceof Map;
                    if (inObject) {
                        @SuppressWarnings("unchecked")
                        Map<String, Object> m = (Map<String, Object>) parent;
                        m.put(keys.pop(), v);
                    } else {
                        @SuppressWarnings("unchecked")
                        List<Object> l = (List<Object>) parent;
                        l.add(v);
                    }
                    ws();
                    char d = read();
                    if (d == ',') {
                        ws();
                        if (inObject) {
                            @SuppressWarnings("unchecked")
                            Map<String, Object> m = (Map<String, Object>) parent;
                            keys.push(key(m));
                        }
                        break;
                    }
                    if (d != (inObject ? '}' : ']')) {
                        throw new IllegalArgumentException(
                                "expected ',' or '" + (inObject ? '}' : ']') + "' at " + (pos - 1));
                    }
                    v = closed(open.pop());
                }
            }
        }

        /** A string, number or literal that starts with {@code c}. */
        private Object scalar(char c) {
            switch (c) {
                case '"':
                    return string();
                case 't':
                    expect("true");
                    return Boolean.TRUE;
                case 'f':
                    expect("false");
                    return Boolean.FALSE;
                case 'n':
                    expect("null");
                    return null;
                default:
                    return number();
            }
        }

        /** A key of {@code m}, up to and past its ':'; a key {@code m} already has is refused. */
        private String key(Map<String, Object> m) {
            String key = string();
            if (m.containsKey(key)) {
                throw new IllegalArgumentException("a key is named twice at " + pos);
            }
            ws();
            if (read() != ':') {
                throw new IllegalArgumentException("expected ':' at " + (pos - 1));
            }
            ws();
            return key;
        }

        /** The next character, without stepping past it. */
        private char peek() {
            if (done()) {
                throw new IllegalArgumentException("unexpected end of JSON");
            }
            return s.charAt(pos);
        }

        /** The next character, stepping past it. */
        private char read() {
            char c = peek();
            pos++;
            return c;
        }

        String string() {
            if (peek() != '"') {
                throw new IllegalArgumentException("expected string at " + pos);
            }
            pos++;
            StringBuilder b = new StringBuilder();
            while (true) {
                char c = read();
                if (c == '"') {
                    String text = b.toString();
                    if (strict && !wholeText(text)) {
                        throw new IllegalArgumentException("half of a character at " + pos);
                    }
                    return text;
                }
                if (c == '\\') {
                    char e = read();
                    switch (e) {
                        case '"': b.append('"'); break;
                        case '\\': b.append('\\'); break;
                        case '/': b.append('/'); break;
                        case 'b': b.append('\b'); break;
                        case 'f': b.append('\f'); break;
                        case 'n': b.append('\n'); break;
                        case 'r': b.append('\r'); break;
                        case 't': b.append('\t'); break;
                        case 'u':
                            int code = 0;
                            for (int end = pos + 4; pos < end; pos++) {
                                int d = "0123456789abcdefABCDEF".indexOf(peek());
                                if (d < 0) {
                                    throw new IllegalArgumentException("bad escape at " + pos);
                                }
                                code = code * 16 + (d < 16 ? d : d - 6);
                            }
                            b.append((char) code);
                            break;
                        default:
                            throw new IllegalArgumentException("bad escape \\" + e);
                    }
                } else if (c < 0x20) {
                    throw new IllegalArgumentException("control character in string at " + (pos - 1));
                } else {
                    b.append(c);
                }
            }
        }

        /** A number as JSON writes it: -?(0|[1-9][0-9]*)(.[0-9]+)?([eE][+-]?[0-9]+)? */
        Object number() {
            int start = pos;
            if (done() || "-0123456789".indexOf(s.charAt(pos)) < 0) {
                throw new IllegalArgumentException("unexpected character at " + pos);
            }
            next("-");
            int first = pos;
            if (!next("0")) {
                digits(start);
            }
            int whole = pos - first;
            boolean fraction = next(".");
            if (fraction) {
                digits(start);
            }
            boolean exponent = next("eE");
            if (exponent) {
                next("+-");
                digits(start);
            }
            if (strict && !fraction && !exponent) {
                if (whole > MAX_DIGITS) {
                    throw new IllegalArgumentException("a number is too long at " + start);
                }
                BigInteger w = new BigInteger(s.substring(start, pos));
                if (w.bitLength() < Long.SIZE) {
                    return w.longValue();
                }
                return w;
            }
            double v = Double.parseDouble(s.substring(start, pos));
            if (Double.isInfinite(v)) {
                throw new IllegalArgumentException("a number is too large at " + start);
            }
            return v;
        }

        /** Step past one of the characters in {@code any}, if it is next. */
        private boolean next(String any) {
            if (pos < s.length() && any.indexOf(s.charAt(pos)) >= 0) {
                pos++;
                return true;
            }
            return false;
        }

        /** Step past one or more digits; refuse the number at {@code start} when there are none. */
        private void digits(int start) {
            int from = pos;
            while (pos < s.length() && s.charAt(pos) >= '0' && s.charAt(pos) <= '9') {
                pos++;
            }
            if (pos == from) {
                throw new IllegalArgumentException("bad number at " + start);
            }
        }

        void expect(String lit) {
            if (!s.startsWith(lit, pos)) {
                throw new IllegalArgumentException("expected '" + lit + "' at " + pos);
            }
            pos += lit.length();
        }
    }
}
