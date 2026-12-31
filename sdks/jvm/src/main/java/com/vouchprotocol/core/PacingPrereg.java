package com.vouchprotocol.core;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * Steps registered before they begin, with a window in which to object.
 * Records and lists of records are JSON text; anything that cannot be decided
 * is thrown, which means refuse. New in 5.0.0.
 */
public final class PacingPrereg {
    private PacingPrereg() {}

    /** The digest that fixes a step's configuration. */
    public static String configurationDigest(String configuration) {
        return new PacingCall("prereg.configurationDigest")
                .json("configuration", configuration)
                .text("digest");
    }

    /** The digest that fixes a step's evaluation plan. */
    public static String evaluationPlanDigest(String evaluationPlan) {
        return new PacingCall("prereg.evaluationPlanDigest")
                .json("evaluationPlan", evaluationPlan)
                .text("digest");
    }

    /** The digest later records bind to. */
    public static String stepRegistrationDigest(String registration) {
        return new PacingCall("prereg.registrationDigest")
                .json("registration", registration)
                .text("digest");
    }

    /** The optional members of {@link #registerStep}. */
    public static final class RegisterStepOptions {
        private Instant opensAt;
        private String supersedes;
        private String logReference;
        private boolean postQuantum;

        /** The {@code opensAt} member. Left out: now. */
        public RegisterStepOptions opensAt(Instant opensAt) {
            this.opensAt = opensAt;
            return this;
        }

        /** The {@code supersedes} member. Left out: not sent. */
        public RegisterStepOptions supersedes(String supersedes) {
            this.supersedes = supersedes;
            return this;
        }

        /** The {@code logReference} member. Left out: not sent. */
        public RegisterStepOptions logReference(String logReference) {
            this.logReference = logReference;
            return this;
        }

        /** True adds the signer's ML-DSA proof. New in 5.1.0. */
        public RegisterStepOptions postQuantum(boolean postQuantum) {
            this.postQuantum = postQuantum;
            return this;
        }
    }

    /** A signed registration of a step before it begins. The window opens at opensAt, or now. */
    public static String registerStep(AgentIdentity operator, String stepId, String configuration, String evaluationPlan, long minSeconds, List<String> objectionAuthorities) {
        return registerStep(operator, stepId, configuration, evaluationPlan, minSeconds, objectionAuthorities, null);
    }

    /** {@link #registerStep} with its optional members; {@code options} may be null. */
    public static String registerStep(AgentIdentity operator, String stepId, String configuration, String evaluationPlan, long minSeconds, List<String> objectionAuthorities, RegisterStepOptions options) {
        RegisterStepOptions o = options == null ? new RegisterStepOptions() : options;
        Instant now = Instant.now();
        return new PacingCall("prereg.registerStep")
                .put("operator", operator.did())
                .put("stepId", stepId)
                .json("configuration", configuration)
                .json("evaluationPlan", evaluationPlan)
                .put("minSeconds", minSeconds)
                .put("objectionAuthorities", objectionAuthorities)
                .put("opensAt", LimitRules.time(PacingCall.now(o.opensAt)))
                .put("supersedes", o.supersedes)
                .json("logReference", o.logReference)
                .signed(operator, now, o.postQuantum);
    }

    /** The optional members of {@link #objectToStep}. */
    public static final class ObjectToStepOptions {
        private String statement;
        private Instant validFrom;
        private boolean postQuantum;

        /** The {@code statement} member. Left out: not sent. */
        public ObjectToStepOptions statement(String statement) {
            this.statement = statement;
            return this;
        }

        /** The {@code validFrom} member. Left out: now. */
        public ObjectToStepOptions validFrom(Instant validFrom) {
            this.validFrom = validFrom;
            return this;
        }

        /** True adds the signer's ML-DSA proof. New in 5.1.0. */
        public ObjectToStepOptions postQuantum(boolean postQuantum) {
            this.postQuantum = postQuantum;
            return this;
        }
    }

    /** A signed objection to a registered step. */
    public static String objectToStep(AgentIdentity objector, String registration, String reasonCode) {
        return objectToStep(objector, registration, reasonCode, null);
    }

    /** {@link #objectToStep} with its optional members; {@code options} may be null. */
    public static String objectToStep(AgentIdentity objector, String registration, String reasonCode, ObjectToStepOptions options) {
        ObjectToStepOptions o = options == null ? new ObjectToStepOptions() : options;
        Instant now = PacingCall.now(o.validFrom);
        return new PacingCall("prereg.objectToStep")
                .put("objector", objector.did())
                .json("registration", registration)
                .put("reasonCode", reasonCode)
                .put("statement", o.statement)
                .put("validFrom", LimitRules.time(now))
                .signed(objector, now, o.postQuantum);
    }

    /** The optional members of {@link #issueExecution}. */
    public static final class IssueExecutionOptions {
        private Long logIndex;
        private Number logTreeSize;
        private List<String> inclusionProof;
        private Instant validFrom;
        private boolean postQuantum;

        /** The {@code logIndex} member. Left out: not sent. */
        public IssueExecutionOptions logIndex(long logIndex) {
            this.logIndex = logIndex;
            return this;
        }

        /** The {@code logTreeSize} member. Left out: not sent. */
        public IssueExecutionOptions logTreeSize(Number logTreeSize) {
            this.logTreeSize = logTreeSize;
            return this;
        }

        /** The {@code inclusionProof} member. Left out: not sent. */
        public IssueExecutionOptions inclusionProof(List<String> inclusionProof) {
            this.inclusionProof = inclusionProof;
            return this;
        }

        /** The {@code validFrom} member. Left out: now. */
        public IssueExecutionOptions validFrom(Instant validFrom) {
            this.validFrom = validFrom;
            return this;
        }

        /** True adds the signer's ML-DSA proof. New in 5.1.0. */
        public IssueExecutionOptions postQuantum(boolean postQuantum) {
            this.postQuantum = postQuantum;
            return this;
        }
    }

    /** The signed execution record, once the window has closed. */
    public static String issueExecution(AgentIdentity operator, String registration) {
        return issueExecution(operator, registration, null);
    }

    /** {@link #issueExecution} with its optional members; {@code options} may be null. */
    public static String issueExecution(AgentIdentity operator, String registration, IssueExecutionOptions options) {
        IssueExecutionOptions o = options == null ? new IssueExecutionOptions() : options;
        Instant now = PacingCall.now(o.validFrom);
        return new PacingCall("prereg.issueExecution")
                .put("operator", operator.did())
                .json("registration", registration)
                .put("logIndex", o.logIndex)
                .put("logTreeSize", o.logTreeSize)
                .put("inclusionProof", o.inclusionProof)
                .put("validFrom", LimitRules.time(now))
                .signed(operator, now, o.postQuantum);
    }

    /** When the window closes by the registration's own dates. */
    public static String objectionWindowClosesAt(String registration) {
        return new PacingCall("prereg.windowClosesAt")
                .json("registration", registration)
                .text("closesAt");
    }

    /** The optional members of {@link #decideStepAdmission}. */
    public static final class DecideStepAdmissionOptions {
        private List<String> objections;
        private Map<String, String> objectionPublicKeys;
        private Instant now;
        private String supersededBy;
        private String log;
        private String registrationEvidence;
        private Instant firstSeen;
        private Long minWindowSeconds;
        private Boolean allowAssertedOrdering;
        private String postQuantumJson;

        /** The {@code objections} member. Left out: not sent. */
        public DecideStepAdmissionOptions objections(List<String> objections) {
            this.objections = objections;
            return this;
        }

        /** The {@code objectionPublicKeys} member. Left out: not sent. */
        public DecideStepAdmissionOptions objectionPublicKeys(Map<String, String> objectionPublicKeys) {
            this.objectionPublicKeys = objectionPublicKeys;
            return this;
        }

        /** The {@code now} member. Left out: now. */
        public DecideStepAdmissionOptions now(Instant now) {
            this.now = now;
            return this;
        }

        /** The {@code supersededBy} member. Left out: not sent. */
        public DecideStepAdmissionOptions supersededBy(String supersededBy) {
            this.supersededBy = supersededBy;
            return this;
        }

        /** The {@code log} member. Left out: not sent. */
        public DecideStepAdmissionOptions log(String log) {
            this.log = log;
            return this;
        }

        /** The {@code registrationEvidence} member. Left out: not sent. */
        public DecideStepAdmissionOptions registrationEvidence(String registrationEvidence) {
            this.registrationEvidence = registrationEvidence;
            return this;
        }

        /** The {@code firstSeen} member. Left out: not sent. */
        public DecideStepAdmissionOptions firstSeen(Instant firstSeen) {
            this.firstSeen = firstSeen;
            return this;
        }

        /** The {@code minWindowSeconds} member. Left out: not sent. */
        public DecideStepAdmissionOptions minWindowSeconds(long minWindowSeconds) {
            this.minWindowSeconds = minWindowSeconds;
            return this;
        }

        /** The {@code allowAssertedOrdering} member. Left out: not sent. */
        public DecideStepAdmissionOptions allowAssertedOrdering(boolean allowAssertedOrdering) {
            this.allowAssertedOrdering = allowAssertedOrdering;
            return this;
        }

        /**
         * How the signers' proofs are read: {@code {"mldsaKeys": {DID: ML-DSA Multikey},
         * "requirePostQuantum": boolean}}. New in 5.1.0.
         */
        public DecideStepAdmissionOptions postQuantumJson(String postQuantumJson) {
            this.postQuantumJson = postQuantumJson;
            return this;
        }
    }

    /** Whether a step may run, and on what basis. */
    public static String decideStepAdmission(String execution, String registration, String submittedConfiguration, String operatorPublicKey) {
        return decideStepAdmission(execution, registration, submittedConfiguration, operatorPublicKey, null);
    }

    /** {@link #decideStepAdmission} with its optional members; {@code options} may be null. */
    public static String decideStepAdmission(String execution, String registration, String submittedConfiguration, String operatorPublicKey, DecideStepAdmissionOptions options) {
        DecideStepAdmissionOptions o = options == null ? new DecideStepAdmissionOptions() : options;
        return new PacingCall("prereg.decideAdmission")
                .proofs(o.postQuantumJson)
                .json("execution", execution)
                .json("registration", registration)
                .json("submittedConfiguration", submittedConfiguration)
                .put("operatorPublicKey", operatorPublicKey)
                .jsonList("objections", o.objections)
                .put("objectionPublicKeys", o.objectionPublicKeys)
                .put("now", LimitRules.time(PacingCall.now(o.now)))
                .put("supersededBy", o.supersededBy)
                .json("log", o.log)
                .json("registrationEvidence", o.registrationEvidence)
                .put("firstSeen", LimitRules.timeOrNull(o.firstSeen))
                .put("minWindowSeconds", o.minWindowSeconds)
                .put("allowAssertedOrdering", o.allowAssertedOrdering)
                .object("admitted", "reason", "ordering", "windowOpensAt", "windowClosesAt");
    }

    /** A step's signed results, bound to its evaluation plan. */
    public static String publishStepResults(AgentIdentity operator, String registration, String results) {
        return publishStepResults(operator, registration, results, null);
    }

    /** {@link #publishStepResults} valid from a given time; null is now. */
    public static String publishStepResults(AgentIdentity operator, String registration, String results, Instant validFrom) {
        return publishStepResults(operator, registration, results, validFrom, false);
    }

    /**
     * {@link #publishStepResults(AgentIdentity, String, String, Instant)},
     * and whether to add the signer's ML-DSA proof.
     * New in 5.1.0.
     */
    public static String publishStepResults(AgentIdentity operator, String registration, String results, Instant validFrom, boolean postQuantum) {
        Instant now = PacingCall.now(validFrom);
        return new PacingCall("prereg.publishResults")
                .put("operator", operator.did())
                .json("registration", registration)
                .json("results", results)
                .put("validFrom", LimitRules.time(now))
                .signed(operator, now, postQuantum);
    }

    /** Where results part from the committed plan; empty when they do not. */
    public static List<String> checkStepResults(String results, String registration, String operatorPublicKey) {
        return checkStepResults(results, registration, operatorPublicKey, null);
    }

    /**
     * {@link #checkStepResults(String, String, String)},
     * and how the signers' proofs are read, as {@code {"mldsaKeys", "requirePostQuantum"}}.
     * New in 5.1.0.
     */
    public static List<String> checkStepResults(String results, String registration, String operatorPublicKey, String postQuantumJson) {
        return new PacingCall("prereg.checkResults")
                .proofs(postQuantumJson)
                .json("results", results)
                .json("registration", registration)
                .put("operatorPublicKey", operatorPublicKey)
                .texts("divergences");
    }
}
