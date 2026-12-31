package com.vouchprotocol.core;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * Oversight work counted against the computing it watches over.
 * Records and lists of records are JSON text; anything that cannot be decided
 * is thrown, which means refuse. New in 5.0.0.
 */
public final class PacingOversight {
    private PacingOversight() {}

    /** The ledger key of one receipt. */
    public static String oversightReceiptKey(String performer, String nonce) {
        return new PacingCall("oversight.receiptKey")
                .put("performer", performer)
                .put("nonce", nonce)
                .text("key");
    }

    /** The optional members of {@link #oversightReceipt}. */
    public static final class OversightReceiptOptions {
        private String independence;
        private String unit;
        private Instant validFrom;
        private boolean postQuantum;

        /** The {@code independence} member. Left out: not sent. */
        public OversightReceiptOptions independence(String independence) {
            this.independence = independence;
            return this;
        }

        /** The {@code unit} member. Left out: not sent. */
        public OversightReceiptOptions unit(String unit) {
            this.unit = unit;
            return this;
        }

        /** The {@code validFrom} member. Left out: now. */
        public OversightReceiptOptions validFrom(Instant validFrom) {
            this.validFrom = validFrom;
            return this;
        }

        /** True adds the signer's ML-DSA proof. New in 5.1.0. */
        public OversightReceiptOptions postQuantum(boolean postQuantum) {
            this.postQuantum = postQuantum;
            return this;
        }
    }

    /** A signed receipt for oversight work on named artifacts. */
    public static String oversightReceipt(AgentIdentity performer, String workClass, Number measure, String period, List<String> artifactDigests, String nonce) {
        return oversightReceipt(performer, workClass, measure, period, artifactDigests, nonce, null);
    }

    /** {@link #oversightReceipt} with its optional members; {@code options} may be null. */
    public static String oversightReceipt(AgentIdentity performer, String workClass, Number measure, String period, List<String> artifactDigests, String nonce, OversightReceiptOptions options) {
        OversightReceiptOptions o = options == null ? new OversightReceiptOptions() : options;
        Instant now = PacingCall.now(o.validFrom);
        return new PacingCall("oversight.oversightReceipt")
                .put("performer", performer.did())
                .put("workClass", workClass)
                .put("measure", measure)
                .put("period", period)
                .put("artifactDigests", artifactDigests)
                .put("nonce", nonce)
                .put("independence", o.independence)
                .put("unit", o.unit)
                .put("validFrom", LimitRules.time(now))
                .signed(performer, now, o.postQuantum);
    }

    /** The optional members of {@link #registerOversightMeasure}. */
    public static final class RegisterOversightMeasureOptions {
        private String ledger;

        /** The {@code ledger} member. Left out: not sent. */
        public RegisterOversightMeasureOptions ledger(String ledger) {
            this.ledger = ledger;
            return this;
        }
    }

    /** A ledger with a receipt's measure made available. */
    public static String registerOversightMeasure(String key, Number measure) {
        return registerOversightMeasure(key, measure, null);
    }

    /** {@link #registerOversightMeasure} with its optional members; {@code options} may be null. */
    public static String registerOversightMeasure(String key, Number measure, RegisterOversightMeasureOptions options) {
        RegisterOversightMeasureOptions o = options == null ? new RegisterOversightMeasureOptions() : options;
        return new PacingCall("oversight.register")
                .json("ledger", o.ledger)
                .put("key", key)
                .put("measure", measure)
                .json("ledger");
    }

    /** The optional members of {@link #availableOversight}. */
    public static final class AvailableOversightOptions {
        private String ledger;

        /** The {@code ledger} member. Left out: not sent. */
        public AvailableOversightOptions ledger(String ledger) {
            this.ledger = ledger;
            return this;
        }
    }

    /** What is still unspent of a receipt. */
    public static double availableOversight(String key, Number measure) {
        return availableOversight(key, measure, null);
    }

    /** {@link #availableOversight} with its optional members; {@code options} may be null. */
    public static double availableOversight(String key, Number measure, AvailableOversightOptions options) {
        AvailableOversightOptions o = options == null ? new AvailableOversightOptions() : options;
        return new PacingCall("oversight.available")
                .json("ledger", o.ledger)
                .put("key", key)
                .put("measure", measure)
                .number("available");
    }

    /** The optional members of {@link #spendOversight}. */
    public static final class SpendOversightOptions {
        private String ledger;

        /** The {@code ledger} member. Left out: not sent. */
        public SpendOversightOptions ledger(String ledger) {
            this.ledger = ledger;
            return this;
        }
    }

    /** A ledger with part of a receipt's measure spent. */
    public static String spendOversight(String key, Number amount) {
        return spendOversight(key, amount, null);
    }

    /** {@link #spendOversight} with its optional members; {@code options} may be null. */
    public static String spendOversight(String key, Number amount, SpendOversightOptions options) {
        SpendOversightOptions o = options == null ? new SpendOversightOptions() : options;
        return new PacingCall("oversight.spend")
                .json("ledger", o.ledger)
                .put("key", key)
                .put("amount", amount)
                .json("ledger");
    }

    /** The optional members of {@link #accumulateOversight}. */
    public static final class AccumulateOversightOptions {
        private String ledger;
        private Map<String, ? extends Number> classWeights;
        private Map<String, ? extends Number> independenceWeights;
        private String postQuantumJson;

        /** The {@code ledger} member. Left out: not sent. */
        public AccumulateOversightOptions ledger(String ledger) {
            this.ledger = ledger;
            return this;
        }

        /** The {@code classWeights} member. Left out: not sent. */
        public AccumulateOversightOptions classWeights(Map<String, ? extends Number> classWeights) {
            this.classWeights = classWeights;
            return this;
        }

        /** The {@code independenceWeights} member. Left out: not sent. */
        public AccumulateOversightOptions independenceWeights(Map<String, ? extends Number> independenceWeights) {
            this.independenceWeights = independenceWeights;
            return this;
        }

        /**
         * How the signers' proofs are read: {@code {"mldsaKeys": {DID: ML-DSA Multikey},
         * "requirePostQuantum": boolean}}. New in 5.1.0.
         */
        public AccumulateOversightOptions postQuantumJson(String postQuantumJson) {
            this.postQuantumJson = postQuantumJson;
            return this;
        }
    }

    /** The weighted oversight bound to a step's own artifacts. */
    public static String accumulateOversight(List<String> receipts, List<String> stepArtifacts, String period, Map<String, String> publicKeys) {
        return accumulateOversight(receipts, stepArtifacts, period, publicKeys, null);
    }

    /** {@link #accumulateOversight} with its optional members; {@code options} may be null. */
    public static String accumulateOversight(List<String> receipts, List<String> stepArtifacts, String period, Map<String, String> publicKeys, AccumulateOversightOptions options) {
        AccumulateOversightOptions o = options == null ? new AccumulateOversightOptions() : options;
        return new PacingCall("oversight.accumulate")
                .proofs(o.postQuantumJson)
                .jsonList("receipts", receipts)
                .put("stepArtifacts", stepArtifacts)
                .put("period", period)
                .put("publicKeys", publicKeys)
                .json("ledger", o.ledger)
                .put("classWeights", o.classWeights)
                .put("independenceWeights", o.independenceWeights)
                .object("accumulation", "ledger");
    }

    /** The optional members of {@link #checkOversightRatio}. */
    public static final class CheckOversightRatioOptions {
        private Map<String, ? extends Number> classFloors;

        /** The {@code classFloors} member. Left out: not sent. */
        public CheckOversightRatioOptions classFloors(Map<String, ? extends Number> classFloors) {
            this.classFloors = classFloors;
            return this;
        }
    }

    /** Why there is too little oversight; empty when there is enough. */
    public static List<String> checkOversightRatio(Number computeMeasure, String accumulation, Number ratio) {
        return checkOversightRatio(computeMeasure, accumulation, ratio, null);
    }

    /** {@link #checkOversightRatio} with its optional members; {@code options} may be null. */
    public static List<String> checkOversightRatio(Number computeMeasure, String accumulation, Number ratio, CheckOversightRatioOptions options) {
        CheckOversightRatioOptions o = options == null ? new CheckOversightRatioOptions() : options;
        return new PacingCall("oversight.checkRatio")
                .put("computeMeasure", computeMeasure)
                .json("accumulation", accumulation)
                .put("ratio", ratio)
                .put("classFloors", o.classFloors)
                .texts("reasons");
    }

    /** The optional members of {@link #authorizeOversightStep}. */
    public static final class AuthorizeOversightStepOptions {
        private String policyReference;
        private Map<String, ? extends Number> classFloors;
        private Instant validFrom;
        private boolean postQuantum;

        /** The {@code policyReference} member. Left out: not sent. */
        public AuthorizeOversightStepOptions policyReference(String policyReference) {
            this.policyReference = policyReference;
            return this;
        }

        /** The {@code classFloors} member. Left out: not sent. */
        public AuthorizeOversightStepOptions classFloors(Map<String, ? extends Number> classFloors) {
            this.classFloors = classFloors;
            return this;
        }

        /** The {@code validFrom} member. Left out: now. */
        public AuthorizeOversightStepOptions validFrom(Instant validFrom) {
            this.validFrom = validFrom;
            return this;
        }

        /** True adds the signer's ML-DSA proof. New in 5.1.0. */
        public AuthorizeOversightStepOptions postQuantum(boolean postQuantum) {
            this.postQuantum = postQuantum;
            return this;
        }
    }

    /** A step's signed authorization and the ledger to keep after it. */
    public static String authorizeOversightStep(AgentIdentity operator, String stepId, Number computeMeasure, String accumulation, Number ratio, String ledger) {
        return authorizeOversightStep(operator, stepId, computeMeasure, accumulation, ratio, ledger, null);
    }

    /** {@link #authorizeOversightStep} with its optional members; {@code options} may be null. */
    public static String authorizeOversightStep(AgentIdentity operator, String stepId, Number computeMeasure, String accumulation, Number ratio, String ledger, AuthorizeOversightStepOptions options) {
        AuthorizeOversightStepOptions o = options == null ? new AuthorizeOversightStepOptions() : options;
        Instant now = PacingCall.now(o.validFrom);
        return new PacingCall("oversight.authorizeStep")
                .put("operator", operator.did())
                .put("stepId", stepId)
                .put("computeMeasure", computeMeasure)
                .json("accumulation", accumulation)
                .put("ratio", ratio)
                .json("ledger", ledger)
                .put("policyReference", o.policyReference)
                .put("classFloors", o.classFloors)
                .put("validFrom", LimitRules.time(now))
                .signedMember(operator, now, o.postQuantum, "credential", false, "credential", "ledger");
    }

    /** The optional members of {@link #verifyOversightAuthorization}. */
    public static final class VerifyOversightAuthorizationOptions {
        private Number expectedRatio;
        private String expectedStep;
        private String postQuantumJson;

        /** The {@code expectedRatio} member. Left out: not sent. */
        public VerifyOversightAuthorizationOptions expectedRatio(Number expectedRatio) {
            this.expectedRatio = expectedRatio;
            return this;
        }

        /** The step the record must name. Left out: any step. New in 5.1.0. */
        public VerifyOversightAuthorizationOptions expectedStep(String expectedStep) {
            this.expectedStep = expectedStep;
            return this;
        }

        /**
         * How the signers' proofs are read: {@code {"mldsaKeys": {DID: ML-DSA Multikey},
         * "requirePostQuantum": boolean}}. New in 5.1.0.
         */
        public VerifyOversightAuthorizationOptions postQuantumJson(String postQuantumJson) {
            this.postQuantumJson = postQuantumJson;
            return this;
        }
    }

    /** Why a published authorization does not hold; empty when it does. */
    public static List<String> verifyOversightAuthorization(String authorization, String publicKey) {
        return verifyOversightAuthorization(authorization, publicKey, null);
    }

    /** {@link #verifyOversightAuthorization} with its optional members; {@code options} may be null. */
    public static List<String> verifyOversightAuthorization(String authorization, String publicKey, VerifyOversightAuthorizationOptions options) {
        VerifyOversightAuthorizationOptions o = options == null ? new VerifyOversightAuthorizationOptions() : options;
        return new PacingCall("oversight.verifyAuthorization")
                .proofs(o.postQuantumJson)
                .json("authorization", authorization)
                .put("publicKey", publicKey)
                .put("expectedRatio", o.expectedRatio)
                .put("expectedStep", o.expectedStep)
                .texts("reasons");
    }

    /** The nonces a set of receipts carries, in order. */
    public static List<String> receiptNonces(List<String> receipts) {
        return new PacingCall("oversight.receiptNonces")
                .jsonList("receipts", receipts)
                .texts("nonces");
    }
}
