package com.vouchprotocol.core;

import java.util.ArrayDeque;
import java.util.ArrayList;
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

    private JsonReader() {}

    /**
     * Parse a JSON text; throws IllegalArgumentException when it is not JSON.
     * A key named twice in one object, a number or an escape JSON does not
     * have, and nesting deeper than {@link #MAX_NESTING} are refused too.
     */
    static Object parse(String s) {
        Parser p = new Parser(s);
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

    private static final class Parser {
        private final String s;
        private int pos;

        Parser(String s) {
            this.s = s;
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
                    if (open.size() >= MAX_NESTING) {
                        throw new IllegalArgumentException("nested more than " + MAX_NESTING + " levels at " + pos);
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
                        v = m;
                    } else {
                        List<Object> l = new ArrayList<>();
                        if (peek() != ']') {
                            open.push(l);
                            continue;
                        }
                        v = l;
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
                    v = open.pop();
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
                    return b.toString();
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
        Double number() {
            int start = pos;
            if (done() || "-0123456789".indexOf(s.charAt(pos)) < 0) {
                throw new IllegalArgumentException("unexpected character at " + pos);
            }
            next("-");
            if (!next("0")) {
                digits(start);
            }
            if (next(".")) {
                digits(start);
            }
            if (next("eE")) {
                next("+-");
                digits(start);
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
