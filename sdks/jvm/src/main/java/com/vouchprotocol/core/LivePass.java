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
    }

    private LivePass() {}

    public static Check verify(String livePassJson, String vitalsKey) {
        return verify(livePassJson, vitalsKey, new Options());
    }

    /**
     * Check that a live pass is authentic and inside its window. The vitals service key
     * is a did:key, a Multikey or a JWK; null means none was given.
     */
    public static Check verify(String livePassJson, String vitalsKey, Options options) {
        Map<String, Object> request = map("vitals", vitalsKey == null ? "" : vitalsKey,
                "allowSelfIssued", options.allowSelfIssued);
        Check check = ask(request, livePassJson, options);
        if (vitalsKey == null && check.reason.startsWith("live_pass_unverified:")) {
            return new Check(false, "live_pass_unverified:no vitals service key supplied");
        }
        return check;
    }

    /** At least {@code threshold} of the vitals services (did:key DIDs) signed the live pass. */
    public static Check verifyQuorum(String livePassJson, List<String> vitalsServices, long threshold, Options options) {
        return quorum(livePassJson, vitalsServices, vitalsServices.size(), threshold, options);
    }

    /** The same with a key for each vitals service DID. */
    public static Check verifyQuorum(
            String livePassJson, Map<String, String> vitalsServices, long threshold, Options options) {
        return quorum(livePassJson, vitalsServices, vitalsServices.size(), threshold, options);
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
