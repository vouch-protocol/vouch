package com.vouchprotocol.core;

import static com.vouchprotocol.core.TrustNative.map;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/** Verify live passes and work out how much trust is left in them. */
public final class LivePass {

    /** {@code reason} is "live_pass_ok" when {@code ok}. */
    public static final class Check {
        public final boolean ok;
        public final String reason;

        private Check(boolean ok, String reason) {
            this.ok = ok;
            this.reason = reason;
        }
    }

    public static final class TrustEvaluation {
        public final double trust;
        public final double threshold;
        public final boolean passed;
        public final double elapsedSeconds;
        public final double initialTrust;
        public final double decayLambda;

        private TrustEvaluation(Map<String, Object> answer, double threshold) {
            this.trust = TrustNative.number(answer, "trust");
            this.threshold = threshold;
            this.passed = TrustNative.yes(answer, "passed");
            this.elapsedSeconds = TrustNative.number(answer, "elapsedSeconds");
            this.initialTrust = TrustNative.number(answer, "initialTrust");
            this.decayLambda = TrustNative.number(answer, "decayLambda");
        }
    }

    /** A live pass or a threshold is not usable. */
    public static final class TrustEntropyException extends RuntimeException {
        TrustEntropyException(String message) { super(message); }
    }

    /** What a live pass is checked with besides the vitals service's key. */
    public static final class Options {
        /** Null: now. */
        public Instant at;
        public long clockSkewSeconds = 30;
        public boolean allowSelfIssued;
        public String subjectPublicKey;
        /**
         * The vitals service's ML-DSA key, a "u" Multikey (new in 5.1.0): it
         * checks the second signature of the live pass. The service prints it
         * with {@code vouch whoami --mldsa-key}.
         */
        public String mldsaPublicKey;
        /** For a quorum, each vitals service's ML-DSA key by its DID (new in 5.1.0). */
        public Map<String, String> mldsaPublicKeys;
        /**
         * Whether both signatures are needed (new in 5.1.0). False checks the
         * Ed25519 signature alone, for a vitals service on an older version.
         */
        public boolean requirePostQuantum = true;
    }

    private LivePass() {}

    public static Check verify(String livePassJson, String vitalsKey) {
        return verify(livePassJson, vitalsKey, new Options());
    }

    /**
     * Check that a live pass is authentic and inside its window. The vitals service key
     * is a did:key, a Multikey or a JWK; null means none was given. A live pass
     * has two signatures: give the service's ML-DSA key in
     * {@link Options#mldsaPublicKey}. One signature is refused as
     * {@code post_quantum_required}, and no second key as {@code mldsa_key_missing}.
     */
    public static Check verify(String livePassJson, String vitalsKey, Options options) {
        Object key = vitalsKey == null ? "" : vitalsKey;
        if (vitalsKey != null && options.mldsaPublicKey != null) {
            key = map("ed25519", vitalsKey, "mldsa", options.mldsaPublicKey);
        }
        Map<String, Object> request = map("vitals", key, "allowSelfIssued", options.allowSelfIssued);
        Check check = ask(request, livePassJson, options);
        if (vitalsKey == null && check.reason.startsWith("live_pass_unverified:")) {
            return new Check(false, "live_pass_unverified:no vitals service key supplied");
        }
        return check;
    }

    /** At least {@code threshold} of the vitals services (did:key DIDs) signed the live pass. */
    public static Check verifyQuorum(String livePassJson, List<String> vitalsServices, long threshold, Options options) {
        if (options.mldsaPublicKeys == null) {
            return quorum(livePassJson, vitalsServices, vitalsServices.size(), threshold, options);
        }
        Map<String, Object> pins = new java.util.LinkedHashMap<>();
        for (String did : vitalsServices) pins.put(did, pin(null, options.mldsaPublicKeys.get(did)));
        return quorum(livePassJson, pins, vitalsServices.size(), threshold, options);
    }

    /** The same with a key for each vitals service DID. */
    public static Check verifyQuorum(
            String livePassJson, Map<String, String> vitalsServices, long threshold, Options options) {
        if (options.mldsaPublicKeys == null) {
            return quorum(livePassJson, vitalsServices, vitalsServices.size(), threshold, options);
        }
        Map<String, Object> pins = new java.util.LinkedHashMap<>();
        vitalsServices.forEach((did, key) -> pins.put(did, pin(key, options.mldsaPublicKeys.get(did))));
        return quorum(livePassJson, pins, vitalsServices.size(), threshold, options);
    }

    // One service's two keys as the core reads them.
    private static Map<String, Object> pin(String ed25519, String mldsa) {
        Map<String, Object> pin = new java.util.LinkedHashMap<>();
        if (ed25519 != null) pin.put("ed25519", ed25519);
        if (mldsa != null) pin.put("mldsa", mldsa);
        return pin;
    }

    private static Check quorum(String livePassJson, Object vitalsServices, int count, long threshold, Options options) {
        if (threshold < 1 || threshold > count) {
            throw new Vouch.VouchException("threshold must be a whole number from 1 to " + count);
        }
        return ask(map("vitals", vitalsServices, "threshold", threshold), livePassJson, options);
    }

    private static Check ask(Map<String, Object> request, String livePassJson, Options options) {
        Check check = judge(request, livePassJson, options);
        Telemetry.livePassChecked(check.ok, check.reason, livePassJson);
        return check;
    }

    private static Check judge(Map<String, Object> request, String livePassJson, Options options) {
        ProtocolTime.checkClockSkew(options.clockSkewSeconds);
        Check malformed = new Check(false, "live_pass_malformed:not plain JSON");
        Object livePass = TrustNative.read(livePassJson);
        if (livePass == null) return malformed;
        request.put("livePass", livePass);
        if (options.subjectPublicKey != null) request.put("subjectKey", options.subjectPublicKey);
        request.put("now", TrustNative.micros(options.at));
        request.put("clockSkewSeconds", options.clockSkewSeconds);
        request.put("requirePostQuantum", options.requirePostQuantum);
        try {
            Map<String, Object> answer = JsonReader.object(TrustNative.livePass(GuardNative.write(request)));
            return new Check(TrustNative.yes(answer, "ok"), (String) answer.get("reason"));
        } catch (Vouch.VouchException e) {
            // A live pass the core cannot read is a refusal, never an exception.
            if (e.getMessage().startsWith("json:")) return malformed;
            throw e;
        }
    }

    /** How much trust is left in a live pass, against a threshold. A null time is now. */
    public static TrustEvaluation evaluateTrust(String livePassJson, double threshold, Instant at) {
        if (!Double.isFinite(threshold)) throw new TrustEntropyException("the threshold is not a finite number");
        Object livePass = TrustNative.read(livePassJson);
        if (!(livePass instanceof Map)) throw new TrustEntropyException("live_pass must be a dict");
        Map<String, Object> answer = TrustNative.ask(TrustNative::trust,
                map("livePass", livePass, "threshold", threshold, "now", TrustNative.micros(at)),
                TrustEntropyException::new);
        return new TrustEvaluation(answer, threshold);
    }
}
