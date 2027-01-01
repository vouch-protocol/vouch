package com.vouchprotocol.core;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.StringJoiner;

/**
 * A file where each line is chained to the one before, so a changed or missing line shows. Programs
 * in every language can share one trail.
 */
public final class AuditTrail {

    private final String path;
    private String file;
    private String state;
    private long provenCount;

    /** Open (a missing file is a new trail) and check every line. */
    public AuditTrail(String path) {
        this(path, null, null);
    }

    /** Open, checking that the file holds at least what a signed head covers. */
    public AuditTrail(String path, String signedHead, String publicKey) {
        this(path, signedHead, publicKey, null);
    }

    /**
     * {@link #AuditTrail(String, String, String)}, checking both signatures of the signed head (new in 5.1.0).
     * A head carries two signatures, Ed25519 and ML-DSA, so without the signer's ML-DSA key it is refused.
     *
     * @param checking the signer's ML-DSA key, or the opt-out for a head of 5.0.0
     */
    public AuditTrail(String path, String signedHead, String publicKey, RecordChecking checking) {
        this.path = path;
        String answer = AccountabilityCore.trail("open", request(path, signedHead, publicKey, checking));
        Map<String, Object> got = JsonReader.object(answer);
        file = (String) got.get("file");
        state = state(got);
        provenCount = ((Number) got.get("provenCount")).longValue();
    }

    /** Where the chain stands: {"count", "head"}. */
    public synchronized String state() {
        return state;
    }

    /** How many entries the signed head given at open covers. */
    public long provenCount() {
        return provenCount;
    }

    /**
     * Write one entry and return {"line", "entryHash", "state"}. Any of actor, resource, decision,
     * metadataJson and timestamp may be null; the time is now unless given. An entry that is refused
     * (a whole number past 64 bits, say) writes nothing.
     */
    public synchronized String append(String action, String actor, String resource, String decision,
            String metadataJson, String timestamp) {
        StringJoiner entry = new StringJoiner(",", "{", "}");
        put(entry, "action", action);
        put(entry, "actor", actor);
        put(entry, "resource", resource);
        put(entry, "decision", decision);
        put(entry, "timestamp", timestamp == null ? AccountabilityCore.now() : timestamp);
        if (metadataJson != null) {
            // One object, so it adds no other member to the entry.
            try {
                JsonReader.objectStrict(metadataJson);
            } catch (RuntimeException e) {
                throw new Vouch.VouchException("metadata must be one JSON object");
            }
            entry.add("\"metadata\":" + metadataJson);
        }
        String params = "{\"file\":" + AccountabilityCore.quote(file) + ",\"entry\":" + entry + "}";
        Map<String, Object> got = JsonReader.object(AccountabilityCore.trail("append", params));
        file = (String) got.get("file");
        state = state(got);
        return "{\"line\":" + AccountabilityCore.quote((String) got.get("line"))
                + ",\"entryHash\":" + AccountabilityCore.quote((String) got.get("entryHash"))
                + ",\"state\":" + state + "}";
    }

    /** Write an entry with just its action, actor, resource and decision. */
    public String append(String action, String actor, String resource, String decision) {
        return append(action, actor, resource, decision, null, null);
    }

    /** Read the file and check every line now. */
    public String verify() {
        return read(path, null, null);
    }

    /**
     * The state, signed with both keys (the signer's "mldsaSecretKey" and "mldsaPublicKey", or
     * "postQuantum": false): keep it apart from the trail, so a trail that was cut short shows. */
    public String signedHead(String signerJson) {
        return AccountabilityCore.accountability("signedHead",
                "{\"state\":" + state() + ",\"signer\":" + VouchRobotics.objectPart(signerJson, "signerJson") + "}");
    }

    /** The whole trail as one signed document, signed as {@link #signedHead} signs. */
    public String signedExport(String signerJson) {
        Object text = JsonReader.object(verify()).get("text");
        if (!(text instanceof String)) {
            throw new Vouch.VouchException("the trail does not read, so it is not exported");
        }
        return AccountabilityCore.accountability("signedExport",
                "{\"text\":" + AccountabilityCore.quote((String) text) + ",\"signer\":"
                        + VouchRobotics.objectPart(signerJson, "signerJson") + "}");
    }

    /** Check a trail you did not write: {"ok", "reasons", "brokenAt", "state", "text", ...}. */
    public static String read(String path, String signedHead, String publicKey) {
        return read(path, signedHead, publicKey, null);
    }

    /**
     * {@link #read(String, String, String)}, checking both signatures of the signed head (new in 5.1.0).
     *
     * @param checking the signer's ML-DSA key, or the opt-out for a head of 5.0.0
     */
    public static String read(String path, String signedHead, String publicKey, RecordChecking checking) {
        return AccountabilityCore.trail("read", request(path, signedHead, publicKey, checking));
    }

    /** Cut off a last line that a crash left half written. {"removed"}. */
    public static String truncateTornTail(String path) {
        return AccountabilityCore.trail("truncateTornTail", request(path, null, null, null));
    }

    private static String state(Map<String, Object> got) {
        Object state = got.get("state");
        long count = ((Number) JsonReader.member(state, "count")).longValue();
        return "{\"count\":" + count + ",\"head\":"
                + AccountabilityCore.quote((String) JsonReader.member(state, "head")) + "}";
    }

    private static void put(StringJoiner object, String name, String value) {
        if (value != null) {
            object.add("\"" + name + "\":" + AccountabilityCore.quote(value));
        }
    }

    private static String request(String path, String signedHead, String publicKey, RecordChecking checking) {
        StringJoiner out = new StringJoiner(",", "{", "}");
        put(out, "path", path);
        put(out, "signedHead", signedHead);
        put(out, "publicKey", publicKey);
        Map<String, Object> second = new LinkedHashMap<>();
        RecordChecking.addTo(checking, second);
        second.forEach((name, value) -> out.add(AccountabilityCore.quote(name) + ":" + GuardNative.write(value)));
        return out.toString();
    }
}
