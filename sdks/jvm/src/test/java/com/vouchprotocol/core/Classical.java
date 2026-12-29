package com.vouchprotocol.core;

import java.util.Map;

/**
 * The per-call opt-out for robot credentials that carry the Ed25519 proof
 * alone, such as the shared vectors the Python reference signed. The SDK itself
 * keeps the real defaults: builders sign with both proofs and checks ask for
 * both.
 */
final class Classical {

    /** The check rule that accepts the Ed25519 proof alone. */
    static final String RULE = "{\"requirePostQuantum\":false}";

    private Classical() {}

    /**
     * A builder's params with {@code postQuantum} false. Text that is not one
     * JSON object is returned as it is, so a test of bad params still sends them.
     */
    static String params(String paramsJson) {
        Object parsed;
        try {
            parsed = JsonReader.parse(paramsJson);
        } catch (RuntimeException notJson) {
            return paramsJson;
        }
        if (!(parsed instanceof Map) || ((Map<?, ?>) parsed).containsKey("postQuantum")) return paramsJson;
        int open = paramsJson.indexOf('{');
        String rest = paramsJson.substring(open + 1);
        String sep = ((Map<?, ?>) parsed).isEmpty() ? "" : ",";
        return paramsJson.substring(0, open + 1) + "\"postQuantum\":false" + sep + rest;
    }
}
