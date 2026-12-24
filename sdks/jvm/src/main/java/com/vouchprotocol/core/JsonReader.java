package com.vouchprotocol.core;

import java.math.BigInteger;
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

    /** The deepest nesting {@link #parseStrict} reads. */
    static final int MAX_DEPTH = 200;
    /** The longest whole number {@link #parseStrict} reads, in digits. */
    static final int MAX_DIGITS = 4300;

    private JsonReader() {}

    /** Parse a JSON text; throws IllegalArgumentException when it is not JSON. */
    static Object parse(String s) {
        return parse(new Parser(s, false));
    }

    /**
     * Parse a JSON text that decides something. It refuses a key named twice,
     * a number JSON does not have, half of a surrogate pair and very deep
     * nesting. A whole number becomes a {@link Long}, or a {@link BigInteger}
     * when it is longer, and any other number a {@link Double}, so writing the
     * value again gives the same value. What it returns cannot be changed.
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
        private int pos;
        private int depth;

        Parser(String s, boolean strict) {
            this.s = s;
            this.strict = strict;
        }

        private void deeper() {
            if (++depth > MAX_DEPTH && strict) {
                throw new IllegalArgumentException("nested more than " + MAX_DEPTH + " levels");
            }
        }

        boolean done() {
            return pos >= s.length();
        }

        void ws() {
            while (pos < s.length() && " \t\r\n".indexOf(s.charAt(pos)) >= 0) {
                pos++;
            }
        }

        Object value() {
            if (done()) {
                throw new IllegalArgumentException("unexpected end of JSON");
            }
            char c = s.charAt(pos);
            switch (c) {
                case '{':
                    return object();
                case '[':
                    return array();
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

        Map<String, Object> object() {
            Map<String, Object> out = new LinkedHashMap<>();
            deeper();
            pos++; // {
            ws();
            if (s.charAt(pos) == '}') {
                pos++;
                return closed(out);
            }
            while (true) {
                ws();
                String key = string();
                if (strict && out.containsKey(key)) {
                    throw new IllegalArgumentException("a key is named twice at " + pos);
                }
                ws();
                if (s.charAt(pos) != ':') {
                    throw new IllegalArgumentException("expected ':' at " + pos);
                }
                pos++;
                ws();
                out.put(key, value());
                ws();
                char c = s.charAt(pos++);
                if (c == '}') {
                    return closed(out);
                }
                if (c != ',') {
                    throw new IllegalArgumentException("expected ',' or '}' at " + (pos - 1));
                }
            }
        }

        private Map<String, Object> closed(Map<String, Object> out) {
            depth--;
            return strict ? Collections.unmodifiableMap(out) : out;
        }

        private List<Object> closed(List<Object> out) {
            depth--;
            return strict ? Collections.unmodifiableList(out) : out;
        }

        List<Object> array() {
            List<Object> out = new ArrayList<>();
            deeper();
            pos++; // [
            ws();
            if (s.charAt(pos) == ']') {
                pos++;
                return closed(out);
            }
            while (true) {
                ws();
                out.add(value());
                ws();
                char c = s.charAt(pos++);
                if (c == ']') {
                    return closed(out);
                }
                if (c != ',') {
                    throw new IllegalArgumentException("expected ',' or ']' at " + (pos - 1));
                }
            }
        }

        String string() {
            if (s.charAt(pos) != '"') {
                throw new IllegalArgumentException("expected string at " + pos);
            }
            pos++;
            StringBuilder b = new StringBuilder();
            while (true) {
                char c = s.charAt(pos++);
                if (c == '"') {
                    String text = b.toString();
                    if (strict && !wholeText(text)) {
                        throw new IllegalArgumentException("half of a character at " + pos);
                    }
                    return text;
                }
                if (c == '\\') {
                    char e = s.charAt(pos++);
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
                            if (strict && !hex4()) {
                                throw new IllegalArgumentException("bad escape at " + pos);
                            }
                            b.append((char) Integer.parseInt(s.substring(pos, pos + 4), 16));
                            pos += 4;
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

        /** Whether the next four characters are the digits of an escape. */
        private boolean hex4() {
            for (int i = pos; i < pos + 4; i++) {
                if ("0123456789abcdefABCDEF".indexOf(s.charAt(i)) < 0) {
                    return false;
                }
            }
            return true;
        }

        Object number() {
            if (strict) {
                return strictNumber();
            }
            int start = pos;
            while (pos < s.length() && "-+.eE0123456789".indexOf(s.charAt(pos)) >= 0) {
                pos++;
            }
            if (start == pos) {
                throw new IllegalArgumentException("unexpected character at " + pos);
            }
            try {
                return Double.parseDouble(s.substring(start, pos));
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("bad number at " + start);
            }
        }

        private int digits() {
            int start = pos;
            while (pos < s.length() && s.charAt(pos) >= '0' && s.charAt(pos) <= '9') {
                pos++;
            }
            if (start == pos) {
                throw new IllegalArgumentException("unexpected character at " + pos);
            }
            return pos - start;
        }

        private boolean next(String any) {
            if (pos < s.length() && any.indexOf(s.charAt(pos)) >= 0) {
                pos++;
                return true;
            }
            return false;
        }

        private Object strictNumber() {
            int start = pos;
            next("-");
            boolean zero = pos < s.length() && s.charAt(pos) == '0';
            int whole = digits();
            if (zero && whole > 1) {
                throw new IllegalArgumentException("a number starts with 0 at " + start);
            }
            boolean fraction = next(".");
            if (fraction) {
                digits();
            }
            boolean exponent = next("eE");
            if (exponent) {
                next("+-");
                digits();
            }
            String text = s.substring(start, pos);
            if (fraction || exponent) {
                double v = Double.parseDouble(text);
                if (Double.isInfinite(v)) {
                    throw new IllegalArgumentException("a number is too large at " + start);
                }
                return v;
            }
            if (whole > MAX_DIGITS) {
                throw new IllegalArgumentException("a number is too long at " + start);
            }
            BigInteger v = new BigInteger(text);
            if (v.bitLength() < Long.SIZE) {
                return v.longValue();
            }
            return v;
        }

        void expect(String lit) {
            if (!s.startsWith(lit, pos)) {
                throw new IllegalArgumentException("expected '" + lit + "' at " + pos);
            }
            pos += lit.length();
        }
    }
}
