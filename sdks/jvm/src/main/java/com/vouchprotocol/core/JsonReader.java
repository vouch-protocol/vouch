package com.vouchprotocol.core;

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

    private static final java.util.regex.Pattern NUMBER =
            java.util.regex.Pattern.compile("-?(0|[1-9][0-9]*)(\\.[0-9]+)?([eE][+-]?[0-9]+)?");

    private JsonReader() {}

    /** Parse a JSON text; throws IllegalArgumentException when it is not JSON. */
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
            pos++; // {
            ws();
            if (s.charAt(pos) == '}') {
                pos++;
                return out;
            }
            while (true) {
                ws();
                String key = string();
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
                    return out;
                }
                if (c != ',') {
                    throw new IllegalArgumentException("expected ',' or '}' at " + (pos - 1));
                }
            }
        }

        List<Object> array() {
            List<Object> out = new ArrayList<>();
            pos++; // [
            ws();
            if (s.charAt(pos) == ']') {
                pos++;
                return out;
            }
            while (true) {
                ws();
                out.add(value());
                ws();
                char c = s.charAt(pos++);
                if (c == ']') {
                    return out;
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
                    return b.toString();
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

        // A JSON number: an optional minus, then 0 or a digit 1 to 9 and more
        // digits, then an optional fraction and an optional exponent.
        Double number() {
            int start = pos;
            while (pos < s.length() && "-+.eE0123456789".indexOf(s.charAt(pos)) >= 0) {
                pos++;
            }
            if (start == pos) {
                throw new IllegalArgumentException("unexpected character at " + pos);
            }
            if (!NUMBER.matcher(s.substring(start, pos)).matches()) {
                throw new IllegalArgumentException("bad number at " + start);
            }
            try {
                return Double.parseDouble(s.substring(start, pos));
            } catch (NumberFormatException e) {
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
