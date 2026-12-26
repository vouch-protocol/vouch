package com.vouchprotocol.core;

import static com.vouchprotocol.core.TrustNative.map;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/** Verify session vouchers and work out how much trust is left in them. */
public final class SessionVoucher {

    /** {@code reason} is "voucher_ok" when {@code ok}. */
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

    /** A voucher or a threshold is not usable. */
    public static final class TrustEntropyException extends RuntimeException {
        TrustEntropyException(String message) { super(message); }
    }

    /** What a voucher is checked with besides the validator's key. */
    public static final class Options {
        /** Null: now. */
        public Instant at;
        public long clockSkewSeconds = 30;
        public boolean allowSelfIssued;
        public String subjectPublicKey;
    }

    private SessionVoucher() {}

    public static Check verify(String voucherJson, String validatorKey) {
        return verify(voucherJson, validatorKey, new Options());
    }

    /**
     * Check that a voucher is authentic and inside its window. The validator key
     * is a did:key, a Multikey or a JWK; null means none was given.
     */
    public static Check verify(String voucherJson, String validatorKey, Options options) {
        Map<String, Object> request = map("validators", validatorKey == null ? "" : validatorKey,
                "allowSelfIssued", options.allowSelfIssued);
        Check check = ask(request, voucherJson, options);
        if (validatorKey == null && check.reason.startsWith("voucher_unverified:")) {
            return new Check(false, "voucher_unverified:no validator key supplied");
        }
        return check;
    }

    /** At least {@code threshold} of the validators (did:key DIDs) signed the voucher. */
    public static Check verifyQuorum(String voucherJson, List<String> validators, long threshold, Options options) {
        return quorum(voucherJson, validators, validators.size(), threshold, options);
    }

    /** The same with a key for each validator DID. */
    public static Check verifyQuorum(
            String voucherJson, Map<String, String> validators, long threshold, Options options) {
        return quorum(voucherJson, validators, validators.size(), threshold, options);
    }

    private static Check quorum(String voucherJson, Object validators, int count, long threshold, Options options) {
        if (threshold < 1 || threshold > count) {
            throw new Vouch.VouchException("threshold must be a whole number from 1 to " + count);
        }
        return ask(map("validators", validators, "threshold", threshold), voucherJson, options);
    }

    private static Check ask(Map<String, Object> request, String voucherJson, Options options) {
        Check check = judge(request, voucherJson, options);
        Telemetry.voucherChecked(check.ok, check.reason, voucherJson);
        return check;
    }

    private static Check judge(Map<String, Object> request, String voucherJson, Options options) {
        ProtocolTime.checkClockSkew(options.clockSkewSeconds);
        Check malformed = new Check(false, "voucher_malformed:not plain JSON");
        Object voucher = TrustNative.read(voucherJson);
        if (voucher == null) return malformed;
        request.put("voucher", voucher);
        if (options.subjectPublicKey != null) request.put("subjectKey", options.subjectPublicKey);
        request.put("now", TrustNative.micros(options.at));
        request.put("clockSkewSeconds", options.clockSkewSeconds);
        try {
            Map<String, Object> answer = JsonReader.object(TrustNative.voucher(GuardNative.write(request)));
            return new Check(TrustNative.yes(answer, "ok"), (String) answer.get("reason"));
        } catch (Vouch.VouchException e) {
            // A voucher the core cannot read is a refusal, never an exception.
            if (e.getMessage().startsWith("json:")) return malformed;
            throw e;
        }
    }

    /** How much trust is left in a voucher, against a threshold. A null time is now. */
    public static TrustEvaluation evaluateTrust(String voucherJson, double threshold, Instant at) {
        if (!Double.isFinite(threshold)) throw new TrustEntropyException("the threshold is not a finite number");
        Object voucher = TrustNative.read(voucherJson);
        if (!(voucher instanceof Map)) throw new TrustEntropyException("session_voucher must be a dict");
        Map<String, Object> answer = TrustNative.ask(TrustNative::trust,
                map("voucher", voucher, "threshold", threshold, "now", TrustNative.micros(at)),
                TrustEntropyException::new);
        return new TrustEvaluation(answer, threshold);
    }
}
