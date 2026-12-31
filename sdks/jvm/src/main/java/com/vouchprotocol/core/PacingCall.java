package com.vouchprotocol.core;

import static com.vouchprotocol.core.TrustNative.map;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** One call of a pacing rule: its members, and its answer checked for shape. */
final class PacingCall {
    private final Map<String, Object> plain;
    private final List<String> json = new ArrayList<>();

    PacingCall(String rule) {
        this.plain = new LinkedHashMap<>(map("fn", "noted.pacing." + rule));
    }

    static Instant now(Instant at) {
        return at == null ? Instant.now() : at;
    }

    /** A member, left out when null. */
    PacingCall put(String name, Object value) {
        if (value != null) plain.put(name, value);
        return this;
    }

    /** A member given as the text of one JSON value, left out when null. */
    PacingCall json(String name, String text) {
        if (text != null) {
            json.add(name);
            json.add(value(text, name));
        }
        return this;
    }

    /** A list of JSON values, each given as text, left out when null. */
    PacingCall jsonList(String name, List<String> texts) {
        if (texts == null) return this;
        StringBuilder out = new StringBuilder("[");
        for (String text : texts) {
            if (out.length() > 1) out.append(',');
            out.append(value(text, name));
        }
        json.add(name);
        json.add(out.append(']').toString());
        return this;
    }

    /** How the signers' proofs are read, left out when null. */
    PacingCall proofs(String postQuantumJson) {
        plain.putAll(proofMembers(postQuantumJson));
        return this;
    }

    /** The members of {@code {"mldsaKeys", "requirePostQuantum"}}; none for null. */
    static Map<String, Object> proofMembers(String postQuantumJson) {
        if (postQuantumJson == null) return Map.of();
        Map<String, Object> given;
        try {
            given = JsonReader.objectStrict(postQuantumJson);
        } catch (IllegalArgumentException | IndexOutOfBoundsException e) {
            throw new IllegalArgumentException("postQuantumJson is not a JSON object");
        }
        for (String name : given.keySet()) {
            if (!name.equals("mldsaKeys") && !name.equals("requirePostQuantum")) {
                throw new IllegalArgumentException("postQuantumJson takes mldsaKeys and requirePostQuantum");
            }
        }
        return given;
    }

    /** {@code text} as written, after checking that it is one JSON value and nothing more. */
    private static String value(String text, String name) {
        if (text != null) {
            try {
                Map<String, Object> read = JsonReader.objectStrict("{\"v\":" + text + "}");
                if (read.size() == 1 && read.containsKey("v")) return text;
            } catch (IllegalArgumentException | IndexOutOfBoundsException e) {
                // refused below
            }
        }
        throw new IllegalArgumentException(name + " is not a JSON value");
    }

    private Map<String, Object> answer() {
        return LimitRules.askText(LimitRules.with(plain, json.toArray(new String[0])));
    }

    private static Object member(Map<String, Object> answer, String name) {
        if (!answer.containsKey(name)) throw LimitRules.noStep();
        return answer.get(name);
    }

    private Object one(String name) {
        return member(answer(), name);
    }

    String text(String name) {
        return LimitRules.text(one(name));
    }

    String textOrNull(String name) {
        Object value = one(name);
        return value == null ? null : LimitRules.text(value);
    }

    private static long whole(Object value) {
        if (!(value instanceof Long) && !(value instanceof Integer)) throw LimitRules.noStep();
        return ((Number) value).longValue();
    }

    long whole(String name) {
        return whole(one(name));
    }

    Long wholeOrNull(String name) {
        Object value = one(name);
        return value == null ? null : whole(value);
    }

    boolean flag(String name) {
        return LimitRules.bool(one(name));
    }

    double number(String name) {
        return LimitRules.number(one(name));
    }

    /** A record, as JSON text. */
    String json(String name) {
        Object value = one(name);
        if (value == null) throw LimitRules.noStep();
        return GuardNative.write(value);
    }

    String jsonOrNull(String name) {
        return LimitRules.json(one(name));
    }

    String jsonList(String name) {
        return GuardNative.write(LimitRules.array(one(name)));
    }

    List<String> texts(String name) {
        return List.copyOf(GuardNative.texts(one(name)));
    }

    private static Map<String, Object> checked(Map<String, Object> answer, String... members) {
        for (String name : members) {
            Object value = member(answer, name);
            if (name.equals("reasons")) GuardNative.texts(value);
        }
        return answer;
    }

    /** The whole answer, as JSON text, which must hold every one of {@code members}. */
    String object(String... members) {
        return GuardNative.write(checked(answer(), members));
    }

    /** The unsigned credential the rule made, signed by {@code signer}. */
    String signed(AgentIdentity signer, Instant now, boolean postQuantum) {
        return Pacing.sign(signer, one("credential"), now, postQuantum);
    }

    /** The whole answer, with its member {@code unsigned} signed by {@code signer}. */
    String signedMember(AgentIdentity signer, Instant now, boolean postQuantum, String unsigned, boolean mayBeNull,
            String... members) {
        Map<String, Object> answer = new LinkedHashMap<>(checked(answer(), members));
        Object credential = answer.get(unsigned);
        if (credential != null) {
            answer.put(unsigned, LimitRules.withProofs(signer, GuardNative.object(credential), now, postQuantum));
        } else if (!mayBeNull) {
            throw LimitRules.noStep();
        }
        return GuardNative.write(answer);
    }
}
