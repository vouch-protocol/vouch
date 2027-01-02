package com.vouchprotocol.core;

import java.util.Map;

/**
 * How a record's second signature is checked (new in 5.1.0). A signed record carries two
 * signatures, Ed25519 and ML-DSA, and a check needs both. Give the signer's ML-DSA key from a
 * place you trust, never from the record:
 *
 * <pre>
 *   new RecordChecking().mldsaPublicKey(signerMldsaKey)
 *   new RecordChecking().requirePostQuantum(false)   // a record made with 5.0.0 or older
 * </pre>
 *
 * A record with one signature is refused as {@code post_quantum_required}, and one with two
 * signatures and no key given as {@code mldsa_key_missing}.
 */
public final class RecordChecking {
    private String mldsaPublicKey;
    private boolean requirePostQuantum = true;

    /**
     * The signer's ML-DSA public key, a "u" Multikey, as {@code vouch whoami --mldsa-key} prints it.
     *
     * @return this
     */
    public RecordChecking mldsaPublicKey(String mldsaPublicKey) {
        this.mldsaPublicKey = mldsaPublicKey;
        return this;
    }

    /**
     * Whether to ask for both signatures (default true). False checks the Ed25519 signature alone,
     * to read records made with 5.0.0 or older.
     *
     * @return this
     */
    public RecordChecking requirePostQuantum(boolean requirePostQuantum) {
        this.requirePostQuantum = requirePostQuantum;
        return this;
    }

    String key() {
        return mldsaPublicKey;
    }

    boolean both() {
        return requirePostQuantum;
    }

    // The members a check's request carries. Null means the defaults.
    static void addTo(RecordChecking checking, Map<String, Object> request) {
        if (checking == null) return;
        if (checking.mldsaPublicKey != null) request.put("mldsaPublicKey", checking.mldsaPublicKey);
        request.put("requirePostQuantum", checking.requirePostQuantum);
    }
}
