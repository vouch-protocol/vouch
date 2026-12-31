package com.vouchprotocol.core;

import java.time.Instant;
import java.util.List;

/**
 * Waiting times that can be checked by working them out again.
 * Records and lists of records are JSON text; anything that cannot be decided
 * is thrown, which means refuse. New in 5.0.0.
 */
public final class PacingFuse {
    private PacingFuse() {}

    /** The optional members of {@link #requiredDelaySteps}. */
    public static final class RequiredDelayStepsOptions {
        private String parameters;

        /** The {@code parameters} member. Left out: not sent. */
        public RequiredDelayStepsOptions parameters(String parameters) {
            this.parameters = parameters;
            return this;
        }
    }

    /** The hashes a capability step of this size needs. */
    public static long requiredDelaySteps(Number increment) {
        return requiredDelaySteps(increment, null);
    }

    /** {@link #requiredDelaySteps} with its optional members; {@code options} may be null. */
    public static long requiredDelaySteps(Number increment, RequiredDelayStepsOptions options) {
        RequiredDelayStepsOptions o = options == null ? new RequiredDelayStepsOptions() : options;
        return new PacingCall("fuse.requiredSteps")
                .put("increment", increment)
                .json("parameters", o.parameters)
                .whole("steps");
    }

    /** The seed a delay starts from. */
    public static String deriveDelaySeed(String logRoot, String registrationDigest) {
        return new PacingCall("fuse.deriveSeed")
                .put("logRoot", logRoot)
                .put("registrationDigest", registrationDigest)
                .text("seed");
    }

    /** The optional members of {@link #evaluateDelay}. */
    public static final class EvaluateDelayOptions {
        private Long checkpointInterval;

        /** The {@code checkpointInterval} member. Left out: not sent. */
        public EvaluateDelayOptions checkpointInterval(long checkpointInterval) {
            this.checkpointInterval = checkpointInterval;
            return this;
        }
    }

    /** Run the delay and give its proof. */
    public static String evaluateDelay(String seed, long steps) {
        return evaluateDelay(seed, steps, null);
    }

    /** {@link #evaluateDelay} with its optional members; {@code options} may be null. */
    public static String evaluateDelay(String seed, long steps, EvaluateDelayOptions options) {
        EvaluateDelayOptions o = options == null ? new EvaluateDelayOptions() : options;
        return new PacingCall("fuse.evaluate")
                .put("seed", seed)
                .put("steps", steps)
                .put("checkpointInterval", o.checkpointInterval)
                .json("proof");
    }

    /** Whether a delay proof holds for a seed and a number of steps. */
    public static boolean verifyDelay(String seed, long steps, String proof) {
        return new PacingCall("fuse.verify")
                .put("seed", seed)
                .put("steps", steps)
                .json("proof", proof)
                .flag("valid");
    }

    /** The optional members of {@link #advancementCredential}. */
    public static final class AdvancementCredentialOptions {
        private String parameters;
        private Long checkpointInterval;
        private String deploymentClass;
        private Instant validFrom;
        private boolean postQuantum;

        /** The {@code parameters} member. Left out: not sent. */
        public AdvancementCredentialOptions parameters(String parameters) {
            this.parameters = parameters;
            return this;
        }

        /** The {@code checkpointInterval} member. Left out: not sent. */
        public AdvancementCredentialOptions checkpointInterval(long checkpointInterval) {
            this.checkpointInterval = checkpointInterval;
            return this;
        }

        /** The {@code deploymentClass} member. Left out: not sent. */
        public AdvancementCredentialOptions deploymentClass(String deploymentClass) {
            this.deploymentClass = deploymentClass;
            return this;
        }

        /** The {@code validFrom} member. Left out: now. */
        public AdvancementCredentialOptions validFrom(Instant validFrom) {
            this.validFrom = validFrom;
            return this;
        }

        /** True adds the signer's ML-DSA proof. New in 5.1.0. */
        public AdvancementCredentialOptions postQuantum(boolean postQuantum) {
            this.postQuantum = postQuantum;
            return this;
        }
    }

    /** Run the required delay and sign the advancement. */
    public static String advancementCredential(AgentIdentity operator, String stepId, Number increment, Number referencePoint, Number measurement, String logRoot, String registrationDigest) {
        return advancementCredential(operator, stepId, increment, referencePoint, measurement, logRoot, registrationDigest, null);
    }

    /** {@link #advancementCredential} with its optional members; {@code options} may be null. */
    public static String advancementCredential(AgentIdentity operator, String stepId, Number increment, Number referencePoint, Number measurement, String logRoot, String registrationDigest, AdvancementCredentialOptions options) {
        AdvancementCredentialOptions o = options == null ? new AdvancementCredentialOptions() : options;
        Instant now = PacingCall.now(o.validFrom);
        return new PacingCall("fuse.advancementCredential")
                .put("operator", operator.did())
                .put("stepId", stepId)
                .put("increment", increment)
                .put("referencePoint", referencePoint)
                .put("measurement", measurement)
                .put("logRoot", logRoot)
                .put("registrationDigest", registrationDigest)
                .json("parameters", o.parameters)
                .put("checkpointInterval", o.checkpointInterval)
                .put("deploymentClass", o.deploymentClass)
                .put("validFrom", LimitRules.time(now))
                .signed(operator, now, o.postQuantum);
    }

    /** The optional members of {@link #checkAdvancement}. */
    public static final class CheckAdvancementOptions {
        private String parameters;
        private Number expectedIncrement;
        private Number maxCheckpointInterval;
        private String postQuantumJson;

        /** The {@code parameters} member. Left out: not sent. */
        public CheckAdvancementOptions parameters(String parameters) {
            this.parameters = parameters;
            return this;
        }

        /** The {@code expectedIncrement} member. Left out: not sent. */
        public CheckAdvancementOptions expectedIncrement(Number expectedIncrement) {
            this.expectedIncrement = expectedIncrement;
            return this;
        }

        /** The {@code maxCheckpointInterval} member. Left out: not sent. */
        public CheckAdvancementOptions maxCheckpointInterval(Number maxCheckpointInterval) {
            this.maxCheckpointInterval = maxCheckpointInterval;
            return this;
        }

        /**
         * How the signers' proofs are read: {@code {"mldsaKeys": {DID: ML-DSA Multikey},
         * "requirePostQuantum": boolean}}. New in 5.1.0.
         */
        public CheckAdvancementOptions postQuantumJson(String postQuantumJson) {
            this.postQuantumJson = postQuantumJson;
            return this;
        }
    }

    /** Why an advancement may not go ahead; empty when it may. */
    public static List<String> checkAdvancement(String credential, String operatorPublicKey, String logRoot, String registrationDigest) {
        return checkAdvancement(credential, operatorPublicKey, logRoot, registrationDigest, null);
    }

    /** {@link #checkAdvancement} with its optional members; {@code options} may be null. */
    public static List<String> checkAdvancement(String credential, String operatorPublicKey, String logRoot, String registrationDigest, CheckAdvancementOptions options) {
        CheckAdvancementOptions o = options == null ? new CheckAdvancementOptions() : options;
        return new PacingCall("fuse.checkAdvancement")
                .proofs(o.postQuantumJson)
                .json("credential", credential)
                .put("operatorPublicKey", operatorPublicKey)
                .put("logRoot", logRoot)
                .put("registrationDigest", registrationDigest)
                .json("parameters", o.parameters)
                .put("expectedIncrement", o.expectedIncrement)
                .put("maxCheckpointInterval", o.maxCheckpointInterval)
                .texts("reasons");
    }

    /** The deployment classes unlocked by the steps run so far. */
    public static List<String> stageUnlock(Number cumulativeSteps, List<String> stages) {
        return new PacingCall("fuse.stageUnlock")
                .put("cumulativeSteps", cumulativeSteps)
                .jsonList("stages", stages)
                .texts("unlocked");
    }
}
