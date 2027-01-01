package com.vouchprotocol.core;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.StringJoiner;
import java.util.function.Function;
import java.util.function.Predicate;

/**
 * Reasoned actions, limits on a permission, and actions that wait.
 *
 * <p>Each method takes one JSON object as text and answers in JSON text. A member that is a signed
 * record ("credential", "context" ...) is that record's JSON text. A request that cannot be used
 * throws {@link Vouch.VouchException}.
 */
public final class Reasoning {

    private Reasoning() {}

    // BEGIN rules
    /** sign an action together with its reason. With a "seed" it signs two proofs, Ed25519 and ML-DSA, and needs "mldsaSecretKey" and "mldsaPublicKey"; "postQuantum": false signs with the Ed25519 key alone. */
    public static String signReasonedAction(String paramsJson) {
        return AccountabilityCore.reasoning("signReasonedAction", paramsJson);
    }

    /** why a reasoned action is refused, if it is. "mldsaPublicKey" (a Multikey) is the agent's ML-DSA key; the Ed25519 proof alone is refused unless "requirePostQuantum" is false and no ML-DSA key is given. */
    public static String checkReasonedAction(String paramsJson) {
        return AccountabilityCore.reasoning("checkReasonedAction", paramsJson);
    }

    /** {"justification", "credential", "publicKey", "mldsaPublicKey"?, "requirePostQuantum"?, "artifacts"?}: does the shown reason match the sealed one? */
    public static String verifyJustification(String paramsJson) {
        return AccountabilityCore.reasoning("verifyJustification", paramsJson);
    }

    /** one link of a permission with limits, signed with both keys (the signer's "mldsaSecretKey" and "mldsaPublicKey") unless "postQuantum" is false. */
    public static String buildCapability(String paramsJson) {
        return AccountabilityCore.reasoning("buildCapability", paramsJson);
    }

    /** {"caveat", "context"}: does this limit allow the action? */
    public static String evaluateCaveat(String paramsJson) {
        return AccountabilityCore.reasoning("evaluateCaveat", paramsJson);
    }

    /** {"chain"}: every limit of the chain. */
    public static String chainCaveats(String paramsJson) {
        return AccountabilityCore.reasoning("chainCaveats", paramsJson);
    }

    /** announce a big action, and start its waiting time. Signs with both keys, as {@link #buildCapability} does. */
    public static String commitIntent(String paramsJson) {
        return AccountabilityCore.reasoning("commitIntent", paramsJson);
    }

    /** {"credential", "publicKey", "mldsaPublicKey"?, "requirePostQuantum"?}: is the announcement genuine? Both signatures are checked. */
    public static String verifyIntent(String paramsJson) {
        return AccountabilityCore.reasoning("verifyIntent", paramsJson);
    }

    /** stop an announced action. Signs with both keys. */
    public static String vetoIntent(String paramsJson) {
        return AccountabilityCore.reasoning("vetoIntent", paramsJson);
    }

    /** say the waiting time is over and the action runs. */
    public static String execute(String paramsJson) {
        return AccountabilityCore.reasoning("execute", paramsJson);
    }

    /** may the action run? {"ok", "reason"}. Each record's two signatures are checked: give "executorMldsaPublicKey", "intentMldsaPublicKey", "escrowMldsaPublicKey", "logMldsaPublicKey" and "vetoMldsaPublicKeys", or "requirePostQuantum": false. A witness of the announcement time is required unless "requireWitness" is false; "minClass" and "minWaitSeconds" are your own rule. */
    public static String checkExecution(String paramsJson) {
        return AccountabilityCore.reasoning("checkExecution", paramsJson);
    }

    // END rules

    /**
     * May this chain of limited permissions do this action? The request is {"chain": [link text],
     * "context": text, "now"?, "clockSkewSeconds"?, "rootIssuer"? | "trustedRoot"?,
     * "maxCaveats"?, "requirePostQuantum"?}; the answer is {"ok", "reason"}. A link carries two
     * signatures, Ed25519 and ML-DSA, and both are checked; "requirePostQuantum": false reads links
     * of 5.0.0, which have one.
     *
     * @param keyOf an issuer's keys, as the JSON text {"ed25519": key or null for a did:key,
     *     "mldsa": "u" Multikey}. One key alone (a Multikey or a JWK) or null serves only with the
     *     opt-out. May be null
     * @param revoked whether a link id or a DID is revoked; null means nothing is. A lookup that
     *     throws refuses
     */
    public static String verifyCapability(String paramsJson, Function<String, String> keyOf, Predicate<String> revoked) {
        String request = AccountabilityCore.request("verifyCapability", paramsJson);
        Map<String, Object> members = JsonReader.objectStrict(request);
        if (members.containsKey("answers")) {
            throw new Vouch.VouchException("the request holds a member this method fills in");
        }
        String open = request.strip();
        open = open.substring(0, open.length() - 1);
        if (!members.containsKey("now")) {
            open = open + ",\"now\":" + AccountabilityCore.quote(AccountabilityCore.now());
        }
        Map<String, String> keys = new LinkedHashMap<>();
        Map<String, String> gone = new LinkedHashMap<>();
        for (int round = 0; round < 4; round++) {
            String answers = "{\"keys\":" + object(keys) + ",\"revoked\":" + object(gone) + "}";
            String result = Vouch.reasoningRules(open + ",\"answers\":" + answers + "}");
            Object ask = JsonReader.object(result).get("ask");
            if (ask == null) {
                return result;
            }
            for (Object did : (List<?>) JsonReader.member(ask, "keys")) {
                String found = "null";
                if (keyOf != null) {
                    try {
                        String key = keyOf.apply((String) did);
                        found = key == null || key.isEmpty() ? "null"
                                : bothKeys(key) ? key : AccountabilityCore.quote(key);
                    } catch (RuntimeException e) {
                        found = "false";
                    }
                }
                keys.put((String) did, found);
            }
            for (Object id : (List<?>) JsonReader.member(ask, "revoked")) {
                boolean isRevoked = false;
                if (revoked != null) {
                    try {
                        isRevoked = revoked.test((String) id);
                    } catch (RuntimeException e) {
                        isRevoked = true;
                    }
                }
                gone.put((String) id, Boolean.toString(isRevoked));
            }
        }
        throw new Vouch.VouchException("the capability check still asks for more after its answers");
    }

    /** {@link #verifyCapability(String, Function, Predicate)} with no lookups. */
    public static String verifyCapability(String paramsJson) {
        return verifyCapability(paramsJson, null, null);
    }

    // A look-up may give both keys as one JSON object. Anything else is one key, as text (a JWK too).
    private static boolean bothKeys(String key) {
        try {
            Map<String, Object> read = JsonReader.objectStrict(key);
            return read.containsKey("ed25519") || read.containsKey("mldsa");
        } catch (RuntimeException e) {
            return false;
        }
    }

    private static String object(Map<String, String> members) {
        StringJoiner out = new StringJoiner(",", "{", "}");
        members.forEach((name, value) -> out.add(AccountabilityCore.quote(name) + ":" + value));
        return out.toString();
    }
}
