package com.vouchprotocol.core;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * Red lines fixed and published before anything is measured against them.
 * Records and lists of records are JSON text; anything that cannot be decided
 * is thrown, which means refuse. New in 5.0.0.
 */
public final class PacingRedline {
    private PacingRedline() {}

    /** A red line in its fixed form, checked. */
    public static String redlineThreshold(String threshold) {
        return new PacingCall("redline.threshold")
                .json("threshold", threshold)
                .json("threshold");
    }

    /** A red line rebuilt from its fixed form. */
    public static String redlineThresholdFromValue(String value) {
        return new PacingCall("redline.thresholdFromDict")
                .json("value", value)
                .json("threshold");
    }

    /** Whether a measurement crosses a red line. */
    public static boolean thresholdCrossed(String threshold, Number measured) {
        return new PacingCall("redline.crossed")
                .json("threshold", threshold)
                .put("measured", measured)
                .flag("crossed");
    }

    /** The optional members of {@link #commitRedlinePolicy}. */
    public static final class CommitRedlinePolicyOptions {
        private Map<String, String> blindings;

        /** The {@code blindings} member. Left out: not sent. */
        public CommitRedlinePolicyOptions blindings(Map<String, String> blindings) {
            this.blindings = blindings;
            return this;
        }
    }

    /** A set of red lines with a fresh blinding for each. Keep the blindings secret. */
    public static String commitRedlinePolicy(List<String> thresholds) {
        return commitRedlinePolicy(thresholds, null);
    }

    /** {@link #commitRedlinePolicy} with its optional members; {@code options} may be null. */
    public static String commitRedlinePolicy(List<String> thresholds, CommitRedlinePolicyOptions options) {
        CommitRedlinePolicyOptions o = options == null ? new CommitRedlinePolicyOptions() : options;
        return new PacingCall("redline.commitPolicy")
                .jsonList("thresholds", thresholds)
                .put("blindings", o.blindings)
                .json("policy");
    }

    /** The names, leaves and root of a policy. */
    public static String redlinePolicyRoot(String policy) {
        return new PacingCall("redline.policyRoot")
                .json("policy", policy)
                .object("names", "leaves", "root", "cardinality");
    }

    /** Open one red line and leave the rest closed. */
    public static String openThreshold(String policy, String name) {
        return new PacingCall("redline.openThreshold")
                .json("policy", policy)
                .put("name", name)
                .json("reveal");
    }

    /** Why an opened red line does not match the published policy; empty when it does. */
    public static List<String> verifyOpenedThreshold(String reveal, String policy, String operatorPublicKey) {
        return verifyOpenedThreshold(reveal, policy, operatorPublicKey, null);
    }

    /**
     * {@link #verifyOpenedThreshold(String, String, String)},
     * and how the signers' proofs are read, as {@code {"mldsaKeys", "requirePostQuantum"}}.
     * New in 5.1.0.
     */
    public static List<String> verifyOpenedThreshold(String reveal, String policy, String operatorPublicKey, String postQuantumJson) {
        return new PacingCall("redline.verifyOpen")
                .proofs(postQuantumJson)
                .json("reveal", reveal)
                .json("policy", policy)
                .put("operatorPublicKey", operatorPublicKey)
                .texts("reasons");
    }

    /** The optional members of {@link #publishRedlinePolicy}. */
    public static final class PublishRedlinePolicyOptions {
        private Long logIndex;
        private String supersedes;
        private Long supersedesIndex;
        private Instant validFrom;
        private boolean postQuantum;

        /** The {@code logIndex} member. Left out: not sent. */
        public PublishRedlinePolicyOptions logIndex(long logIndex) {
            this.logIndex = logIndex;
            return this;
        }

        /** The {@code supersedes} member. Left out: not sent. */
        public PublishRedlinePolicyOptions supersedes(String supersedes) {
            this.supersedes = supersedes;
            return this;
        }

        /** The {@code supersedesIndex} member. Left out: not sent. */
        public PublishRedlinePolicyOptions supersedesIndex(long supersedesIndex) {
            this.supersedesIndex = supersedesIndex;
            return this;
        }

        /** The {@code validFrom} member. Left out: now. */
        public PublishRedlinePolicyOptions validFrom(Instant validFrom) {
            this.validFrom = validFrom;
            return this;
        }

        /** True adds the signer's ML-DSA proof. New in 5.1.0. */
        public PublishRedlinePolicyOptions postQuantum(boolean postQuantum) {
            this.postQuantum = postQuantum;
            return this;
        }
    }

    /** The signed commitment to a policy, showing no red line. */
    public static String publishRedlinePolicy(AgentIdentity operator, String policy) {
        return publishRedlinePolicy(operator, policy, null);
    }

    /** {@link #publishRedlinePolicy} with its optional members; {@code options} may be null. */
    public static String publishRedlinePolicy(AgentIdentity operator, String policy, PublishRedlinePolicyOptions options) {
        PublishRedlinePolicyOptions o = options == null ? new PublishRedlinePolicyOptions() : options;
        Instant now = PacingCall.now(o.validFrom);
        return new PacingCall("redline.publishPolicy")
                .put("operator", operator.did())
                .json("policy", policy)
                .put("logIndex", o.logIndex)
                .put("supersedes", o.supersedes)
                .put("supersedesIndex", o.supersedesIndex)
                .put("validFrom", LimitRules.time(now))
                .signed(operator, now, o.postQuantum);
    }

    /** The optional members of {@link #measurementRecord}. */
    public static final class MeasurementRecordOptions {
        private Long logIndex;
        private Instant validFrom;
        private boolean postQuantum;

        /** The {@code logIndex} member. Left out: not sent. */
        public MeasurementRecordOptions logIndex(long logIndex) {
            this.logIndex = logIndex;
            return this;
        }

        /** The {@code validFrom} member. Left out: now. */
        public MeasurementRecordOptions validFrom(Instant validFrom) {
            this.validFrom = validFrom;
            return this;
        }

        /** True adds the signer's ML-DSA proof. New in 5.1.0. */
        public MeasurementRecordOptions postQuantum(boolean postQuantum) {
            this.postQuantum = postQuantum;
            return this;
        }
    }

    /** An evaluator's signed measurement. */
    public static String measurementRecord(AgentIdentity evaluator, String measurement, Number value, String subjectOfMeasurement) {
        return measurementRecord(evaluator, measurement, value, subjectOfMeasurement, null);
    }

    /** {@link #measurementRecord} with its optional members; {@code options} may be null. */
    public static String measurementRecord(AgentIdentity evaluator, String measurement, Number value, String subjectOfMeasurement, MeasurementRecordOptions options) {
        MeasurementRecordOptions o = options == null ? new MeasurementRecordOptions() : options;
        Instant now = PacingCall.now(o.validFrom);
        return new PacingCall("redline.measurementRecord")
                .put("evaluator", evaluator.did())
                .put("measurement", measurement)
                .put("value", value)
                .put("subjectOfMeasurement", subjectOfMeasurement)
                .put("logIndex", o.logIndex)
                .put("validFrom", LimitRules.time(now))
                .signed(evaluator, now, o.postQuantum);
    }

    /** The optional members of {@link #checkRedlineOrdering}. */
    public static final class CheckRedlineOrderingOptions {
        private List<String> operatorPublicKeys;
        private String operatorDid;
        private String log;
        private List<String> logEntries;
        private List<? extends Number> digestEntries;
        private List<String> policyHistory;
        private Boolean allowAssertedOrdering;
        private String postQuantumJson;

        /** The {@code operatorPublicKeys} member. Left out: not sent. */
        public CheckRedlineOrderingOptions operatorPublicKeys(List<String> operatorPublicKeys) {
            this.operatorPublicKeys = operatorPublicKeys;
            return this;
        }

        /** The {@code operatorDid} member. Left out: not sent. */
        public CheckRedlineOrderingOptions operatorDid(String operatorDid) {
            this.operatorDid = operatorDid;
            return this;
        }

        /** The {@code log} member. Left out: not sent. */
        public CheckRedlineOrderingOptions log(String log) {
            this.log = log;
            return this;
        }

        /** The {@code logEntries} member. Left out: not sent. */
        public CheckRedlineOrderingOptions logEntries(List<String> logEntries) {
            this.logEntries = logEntries;
            return this;
        }

        /** The {@code digestEntries} member. Left out: not sent. */
        public CheckRedlineOrderingOptions digestEntries(List<? extends Number> digestEntries) {
            this.digestEntries = digestEntries;
            return this;
        }

        /** The {@code policyHistory} member. Left out: not sent. */
        public CheckRedlineOrderingOptions policyHistory(List<String> policyHistory) {
            this.policyHistory = policyHistory;
            return this;
        }

        /** The {@code allowAssertedOrdering} member. Left out: not sent. */
        public CheckRedlineOrderingOptions allowAssertedOrdering(boolean allowAssertedOrdering) {
            this.allowAssertedOrdering = allowAssertedOrdering;
            return this;
        }

        /**
         * How the signers' proofs are read: {@code {"mldsaKeys": {DID: ML-DSA Multikey},
         * "requirePostQuantum": boolean}}. New in 5.1.0.
         */
        public CheckRedlineOrderingOptions postQuantumJson(String postQuantumJson) {
            this.postQuantumJson = postQuantumJson;
            return this;
        }
    }

    /** Whether the policy was fixed before the measurement. */
    public static String checkRedlineOrdering(String policy, String measurement, String operatorPublicKey, String evaluatorPublicKey) {
        return checkRedlineOrdering(policy, measurement, operatorPublicKey, evaluatorPublicKey, null);
    }

    /** {@link #checkRedlineOrdering} with its optional members; {@code options} may be null. */
    public static String checkRedlineOrdering(String policy, String measurement, String operatorPublicKey, String evaluatorPublicKey, CheckRedlineOrderingOptions options) {
        CheckRedlineOrderingOptions o = options == null ? new CheckRedlineOrderingOptions() : options;
        return new PacingCall("redline.checkOrdering")
                .proofs(o.postQuantumJson)
                .json("policy", policy)
                .json("measurement", measurement)
                .put("operatorPublicKey", operatorPublicKey)
                .put("evaluatorPublicKey", evaluatorPublicKey)
                .put("operatorPublicKeys", o.operatorPublicKeys)
                .put("operatorDid", o.operatorDid)
                .json("log", o.log)
                .jsonList("logEntries", o.logEntries)
                .put("digestEntries", o.digestEntries)
                .jsonList("policyHistory", o.policyHistory)
                .put("allowAssertedOrdering", o.allowAssertedOrdering)
                .object("reasons", "ordering");
    }

    /** The optional members of {@link #verifyPolicyAmendments}. */
    public static final class VerifyPolicyAmendmentsOptions {
        private String log;
        private String evidence;
        private Boolean allowAssertedOrdering;
        private String postQuantumJson;

        /** The {@code log} member. Left out: not sent. */
        public VerifyPolicyAmendmentsOptions log(String log) {
            this.log = log;
            return this;
        }

        /** The {@code evidence} member. Left out: not sent. */
        public VerifyPolicyAmendmentsOptions evidence(String evidence) {
            this.evidence = evidence;
            return this;
        }

        /** The {@code allowAssertedOrdering} member. Left out: not sent. */
        public VerifyPolicyAmendmentsOptions allowAssertedOrdering(boolean allowAssertedOrdering) {
            this.allowAssertedOrdering = allowAssertedOrdering;
            return this;
        }

        /**
         * How the signers' proofs are read: {@code {"mldsaKeys": {DID: ML-DSA Multikey},
         * "requirePostQuantum": boolean}}. New in 5.1.0.
         */
        public VerifyPolicyAmendmentsOptions postQuantumJson(String postQuantumJson) {
            this.postQuantumJson = postQuantumJson;
            return this;
        }
    }

    /** Check the versions of a policy, oldest first. */
    public static String verifyPolicyAmendments(List<String> credentials, String operatorPublicKey) {
        return verifyPolicyAmendments(credentials, operatorPublicKey, null);
    }

    /** {@link #verifyPolicyAmendments} with its optional members; {@code options} may be null. */
    public static String verifyPolicyAmendments(List<String> credentials, String operatorPublicKey, VerifyPolicyAmendmentsOptions options) {
        VerifyPolicyAmendmentsOptions o = options == null ? new VerifyPolicyAmendmentsOptions() : options;
        return new PacingCall("redline.verifyAmendmentChain")
                .proofs(o.postQuantumJson)
                .jsonList("credentials", credentials)
                .put("operatorPublicKey", operatorPublicKey)
                .json("log", o.log)
                .json("evidence", o.evidence)
                .put("allowAssertedOrdering", o.allowAssertedOrdering)
                .object("reasons", "ordering");
    }
}
