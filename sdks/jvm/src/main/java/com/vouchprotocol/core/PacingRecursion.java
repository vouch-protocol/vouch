package com.vouchprotocol.core;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * How far a piece of work is from the last person who looked at it. A graph is a list of {@code {"add", "credential", "publicKey"}}.
 * Records and lists of records are JSON text; anything that cannot be decided
 * is thrown, which means refuse. New in 5.0.0.
 */
public final class PacingRecursion {
    private PacingRecursion() {}

    /** The optional members of {@link #authorshipCredential}. */
    public static final class AuthorshipCredentialOptions {
        private String custodyClass;
        private String authorizedBy;
        private List<String> derivedFrom;
        private String artifactClass;
        private Instant validFrom;
        private boolean postQuantum;

        /** The {@code custodyClass} member. Left out: not sent. */
        public AuthorshipCredentialOptions custodyClass(String custodyClass) {
            this.custodyClass = custodyClass;
            return this;
        }

        /** The {@code authorizedBy} member. Left out: not sent. */
        public AuthorshipCredentialOptions authorizedBy(String authorizedBy) {
            this.authorizedBy = authorizedBy;
            return this;
        }

        /** The {@code derivedFrom} member. Left out: not sent. */
        public AuthorshipCredentialOptions derivedFrom(List<String> derivedFrom) {
            this.derivedFrom = derivedFrom;
            return this;
        }

        /** The {@code artifactClass} member. Left out: not sent. */
        public AuthorshipCredentialOptions artifactClass(String artifactClass) {
            this.artifactClass = artifactClass;
            return this;
        }

        /** The {@code validFrom} member. Left out: now. */
        public AuthorshipCredentialOptions validFrom(Instant validFrom) {
            this.validFrom = validFrom;
            return this;
        }

        /** True adds the signer's ML-DSA proof. New in 5.1.0. */
        public AuthorshipCredentialOptions postQuantum(boolean postQuantum) {
            this.postQuantum = postQuantum;
            return this;
        }
    }

    /** A signed record of who made an artifact. */
    public static String authorshipCredential(AgentIdentity author, String artifactDigest, String authorClass) {
        return authorshipCredential(author, artifactDigest, authorClass, null);
    }

    /** {@link #authorshipCredential} with its optional members; {@code options} may be null. */
    public static String authorshipCredential(AgentIdentity author, String artifactDigest, String authorClass, AuthorshipCredentialOptions options) {
        AuthorshipCredentialOptions o = options == null ? new AuthorshipCredentialOptions() : options;
        Instant now = PacingCall.now(o.validFrom);
        return new PacingCall("recursion.authorshipCredential")
                .put("author", author.did())
                .put("artifactDigest", artifactDigest)
                .put("authorClass", authorClass)
                .put("custodyClass", o.custodyClass)
                .put("authorizedBy", o.authorizedBy)
                .put("derivedFrom", o.derivedFrom)
                .put("artifactClass", o.artifactClass)
                .put("validFrom", LimitRules.time(now))
                .signed(author, now, o.postQuantum);
    }

    /** The optional members of {@link #humanReview}. */
    public static final class HumanReviewOptions {
        private String custodyClass;
        private String statement;
        private Instant validFrom;
        private boolean postQuantum;

        /** The {@code custodyClass} member. Left out: not sent. */
        public HumanReviewOptions custodyClass(String custodyClass) {
            this.custodyClass = custodyClass;
            return this;
        }

        /** The {@code statement} member. Left out: not sent. */
        public HumanReviewOptions statement(String statement) {
            this.statement = statement;
            return this;
        }

        /** The {@code validFrom} member. Left out: now. */
        public HumanReviewOptions validFrom(Instant validFrom) {
            this.validFrom = validFrom;
            return this;
        }

        /** True adds the signer's ML-DSA proof. New in 5.1.0. */
        public HumanReviewOptions postQuantum(boolean postQuantum) {
            this.postQuantum = postQuantum;
            return this;
        }
    }

    /** A person's signed review of one artifact. */
    public static String humanReview(AgentIdentity reviewer, String artifactDigest) {
        return humanReview(reviewer, artifactDigest, null);
    }

    /** {@link #humanReview} with its optional members; {@code options} may be null. */
    public static String humanReview(AgentIdentity reviewer, String artifactDigest, HumanReviewOptions options) {
        HumanReviewOptions o = options == null ? new HumanReviewOptions() : options;
        Instant now = PacingCall.now(o.validFrom);
        return new PacingCall("recursion.humanReview")
                .put("reviewer", reviewer.did())
                .put("artifactDigest", artifactDigest)
                .put("custodyClass", o.custodyClass)
                .put("statement", o.statement)
                .put("validFrom", LimitRules.time(now))
                .signed(reviewer, now, o.postQuantum);
    }

    /** How far each artifact is from human custody. */
    public static String humanDistances(List<String> graph, List<String> artifacts) {
        return humanDistances(graph, artifacts, null);
    }

    /**
     * {@link #humanDistances(List, List)},
     * and how the signers' proofs are read, as {@code {"mldsaKeys", "requirePostQuantum"}}.
     * New in 5.1.0.
     */
    public static String humanDistances(List<String> graph, List<String> artifacts, String postQuantumJson) {
        return new PacingCall("recursion.distances")
                .proofs(postQuantumJson)
                .jsonList("graph", graph)
                .put("artifacts", artifacts)
                .object("admitted", "reasons", "distances", "reviewed", "maxHumanDistance");
    }

    /** The optional members of {@link #pipelineStepCredential}. */
    public static final class PipelineStepCredentialOptions {
        private Map<String, ? extends Number> classBounds;
        private String policyReference;
        private Instant validFrom;
        private String postQuantumJson;
        private boolean postQuantum;

        /** The {@code classBounds} member. Left out: not sent. */
        public PipelineStepCredentialOptions classBounds(Map<String, ? extends Number> classBounds) {
            this.classBounds = classBounds;
            return this;
        }

        /** The {@code policyReference} member. Left out: not sent. */
        public PipelineStepCredentialOptions policyReference(String policyReference) {
            this.policyReference = policyReference;
            return this;
        }

        /** The {@code validFrom} member. Left out: now. */
        public PipelineStepCredentialOptions validFrom(Instant validFrom) {
            this.validFrom = validFrom;
            return this;
        }

        /**
         * How the signers' proofs are read: {@code {"mldsaKeys": {DID: ML-DSA Multikey},
         * "requirePostQuantum": boolean}}. New in 5.1.0.
         */
        public PipelineStepCredentialOptions postQuantumJson(String postQuantumJson) {
            this.postQuantumJson = postQuantumJson;
            return this;
        }

        /** True adds the signer's ML-DSA proof. New in 5.1.0. */
        public PipelineStepCredentialOptions postQuantum(boolean postQuantum) {
            this.postQuantum = postQuantum;
            return this;
        }
    }

    /** A signed pipeline step, holding the distances measured from the graph. */
    public static String pipelineStepCredential(AgentIdentity operator, String stepId, List<String> inputs, List<String> graph, long bound) {
        return pipelineStepCredential(operator, stepId, inputs, graph, bound, null);
    }

    /** {@link #pipelineStepCredential} with its optional members; {@code options} may be null. */
    public static String pipelineStepCredential(AgentIdentity operator, String stepId, List<String> inputs, List<String> graph, long bound, PipelineStepCredentialOptions options) {
        PipelineStepCredentialOptions o = options == null ? new PipelineStepCredentialOptions() : options;
        Instant now = PacingCall.now(o.validFrom);
        return new PacingCall("recursion.stepCredential")
                .proofs(o.postQuantumJson)
                .put("operator", operator.did())
                .put("stepId", stepId)
                .put("inputs", inputs)
                .jsonList("graph", graph)
                .put("bound", bound)
                .put("classBounds", o.classBounds)
                .put("policyReference", o.policyReference)
                .put("validFrom", LimitRules.time(now))
                .signed(operator, now, o.postQuantum);
    }

    /** The optional members of {@link #checkPipelineStep}. */
    public static final class CheckPipelineStepOptions {
        private Long bound;
        private Map<String, ? extends Number> classBounds;
        private String postQuantumJson;

        /** The {@code bound} member. Left out: not sent. */
        public CheckPipelineStepOptions bound(long bound) {
            this.bound = bound;
            return this;
        }

        /** The {@code classBounds} member. Left out: not sent. */
        public CheckPipelineStepOptions classBounds(Map<String, ? extends Number> classBounds) {
            this.classBounds = classBounds;
            return this;
        }

        /**
         * How the signers' proofs are read: {@code {"mldsaKeys": {DID: ML-DSA Multikey},
         * "requirePostQuantum": boolean}}. New in 5.1.0.
         */
        public CheckPipelineStepOptions postQuantumJson(String postQuantumJson) {
            this.postQuantumJson = postQuantumJson;
            return this;
        }
    }

    /** Why a pipeline step may not run; empty when it may. */
    public static List<String> checkPipelineStep(String step, String operatorPublicKey, List<String> graph) {
        return checkPipelineStep(step, operatorPublicKey, graph, null);
    }

    /** {@link #checkPipelineStep} with its optional members; {@code options} may be null. */
    public static List<String> checkPipelineStep(String step, String operatorPublicKey, List<String> graph, CheckPipelineStepOptions options) {
        CheckPipelineStepOptions o = options == null ? new CheckPipelineStepOptions() : options;
        return new PacingCall("recursion.checkStep")
                .proofs(o.postQuantumJson)
                .json("step", step)
                .put("operatorPublicKey", operatorPublicKey)
                .jsonList("graph", graph)
                .put("bound", o.bound)
                .put("classBounds", o.classBounds)
                .texts("reasons");
    }
}
