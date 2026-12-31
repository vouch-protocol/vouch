package com.vouchprotocol.core;

import static com.vouchprotocol.core.TrustNative.map;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;

/**
 * Permission to load a model (new in 5.0.0). The same fading that
 * {@link Pacing} applies decides whether a set of model weights may be loaded,
 * and how far. Records, envelopes and credentials are JSON text. Tensors are
 * names and bytes.
 */
public final class LoadAuth {
    private LoadAuth() {}

    /** The members of a new load authorization. */
    public static final class Authorization {
        private final String weightIdentifier;
        private final String envelope;
        private final double decayLambda;
        private Instant anchoredAt;
        private Double initialStanding;
        private Map<String, String> conditions;
        private String parentIdentifier;
        private List<String> runtimeClasses;

        /**
         * A new authorization.
         *
         * @param weightIdentifier the identifier of the weights
         * @param envelope where they may run, a JSON object
         * @param decayLambda how fast it fades, per second
         */
        public Authorization(String weightIdentifier, String envelope, double decayLambda) {
            this.weightIdentifier = weightIdentifier;
            this.envelope = envelope;
            this.decayLambda = decayLambda;
        }

        /** When standing is measured from. Left out: now. */
        public Authorization anchoredAt(Instant anchoredAt) {
            this.anchoredAt = anchoredAt;
            return this;
        }

        /** The standing at that time. Left out: 1. */
        public Authorization initialStanding(double initialStanding) {
            this.initialStanding = initialStanding;
            return this;
        }

        /** Conditions named by digest. */
        public Authorization conditions(Map<String, String> conditions) {
            this.conditions = conditions;
            return this;
        }

        /** The weights these were made from. */
        public Authorization parentIdentifier(String parentIdentifier) {
            this.parentIdentifier = parentIdentifier;
            return this;
        }

        /** The kinds of runtime that may load them. */
        public Authorization runtimeClasses(List<String> runtimeClasses) {
            this.runtimeClasses = runtimeClasses;
            return this;
        }
    }

    /** One question for {@link #checkLoad}. */
    public static final class Load {
        private final String record;
        private final List<String> endorsements;
        private final QuorumPolicy policy;
        private final Map<String, String> holderPublicKeys;
        private final Map<String, byte[]> tensors;
        private final String deploymentClass;
        private Instant at;
        private Double paceLambda;
        private Map<String, Double> thresholds;
        private String runtimeClass;
        private String postQuantumJson;

        /**
         * May these exact weights be loaded?
         *
         * @param record the authorization record
         * @param endorsements the holders' endorsements of it
         * @param policy the quorum
         * @param holderPublicKeys each holder's DID and key
         * @param tensors the weights: each name and its bytes
         * @param deploymentClass the class of what they will do
         */
        public Load(String record, List<String> endorsements, QuorumPolicy policy,
                Map<String, String> holderPublicKeys, Map<String, byte[]> tensors, String deploymentClass) {
            this.record = record;
            this.endorsements = endorsements;
            this.policy = policy;
            this.holderPublicKeys = holderPublicKeys;
            this.tensors = tensors;
            this.deploymentClass = deploymentClass;
        }

        /** The time asked about. Left out: now. */
        public Load at(Instant at) {
            this.at = at;
            return this;
        }

        /** The rate of the pace in force; it can only speed fading up. */
        public Load paceLambda(double paceLambda) {
            this.paceLambda = paceLambda;
            return this;
        }

        /** The standing each class needs. */
        public Load thresholds(Map<String, Double> thresholds) {
            this.thresholds = thresholds;
            return this;
        }

        /**
         * How the holders' proofs are read: {@code {"mldsaKeys", "requirePostQuantum"}}.
         * New in 5.1.0.
         */
        public Load postQuantumJson(String postQuantumJson) {
            this.postQuantumJson = postQuantumJson;
            return this;
        }

        /** The kind of runtime that loads. */
        public Load runtimeClass(String runtimeClass) {
            this.runtimeClass = runtimeClass;
            return this;
        }
    }

    /** The answer of {@link #checkLoad}. */
    public static final class LoadDecision {
        private final boolean admitted;
        private final double standing;
        private final String envelope;
        private final List<String> reasons;

        private LoadDecision(Map<String, Object> answer) {
            this.admitted = Boolean.TRUE.equals(answer.get("admitted"));
            this.standing = LimitRules.number(answer.get("standing"));
            this.envelope = LimitRules.json(answer.get("envelope"));
            this.reasons = LimitRules.reasons(answer);
        }

        /** Whether the weights may be loaded. */
        public boolean admitted() {
            return admitted;
        }

        /** The standing left. */
        public double standing() {
            return standing;
        }

        /** Where they may run now, a JSON object. */
        public String envelope() {
            return envelope;
        }

        /** Why not, empty when admitted. */
        public List<String> reasons() {
            return reasons;
        }
    }

    private static Object ask(String request, String member) {
        Map<String, Object> answer = LimitRules.askText(request);
        if (!answer.containsKey(member)) throw LimitRules.noStep();
        return answer.get(member);
    }

    private static List<Object> tensorList(Map<String, byte[]> tensors) {
        List<Object> out = new ArrayList<>();
        tensors.forEach((name, bytes) ->
                out.add(map("name", name, "bytes", Base64.getEncoder().encodeToString(bytes))));
        return out;
    }

    /** The digest of a set of named tensors. */
    public static String canonicalTensorDigest(Map<String, byte[]> tensors) {
        return LimitRules.text(ask(GuardNative.write(
                map("fn", "noted.pacing.loadAuth.canonicalTensorDigest", "tensors", tensorList(tensors))), "digest"));
    }

    /** The identifier of the weights with this tensor digest. */
    public static String deriveWeightIdentifier(String tensorDigest) {
        return LimitRules.text(ask(GuardNative.write(
                map("fn", "noted.pacing.loadAuth.deriveWeightIdentifier", "tensorDigest", tensorDigest)), "identifier"));
    }

    /** The identifier these tensors name themselves by. */
    public static String identifierFor(Map<String, byte[]> tensors) {
        return LimitRules.text(ask(GuardNative.write(
                map("fn", "noted.pacing.loadAuth.identifierFor", "tensors", tensorList(tensors))), "identifier"));
    }

    /** An unsigned load authorization record. */
    public static String loadAuthorization(Authorization a) {
        Instant anchored = a.anchoredAt == null ? Instant.now() : a.anchoredAt;
        return LimitRules.json(ask(LimitRules.with(
                LimitRules.request("fn", "noted.pacing.loadAuth.loadAuthorization",
                        "weightIdentifier", a.weightIdentifier, "decayLambda", a.decayLambda,
                        "anchoredAt", LimitRules.time(anchored), "initialStanding", a.initialStanding,
                        "conditions", a.conditions, "parentIdentifier", a.parentIdentifier,
                        "runtimeClasses", a.runtimeClasses),
                "envelope", LimitRules.object(a.envelope, "envelope")), "record"));
    }

    /** What endorsements of a record bind to. */
    public static String authorizationDigest(String record) {
        return LimitRules.text(ask(LimitRules.with(map("fn", "noted.pacing.loadAuth.authorizationDigest"),
                "record", LimitRules.object(record, "record")), "digest"));
    }

    /** One holder's signed endorsement of a load authorization. */
    public static String endorseAuthorization(AgentIdentity holder, String record) {
        return endorseAuthorization(holder, record, false);
    }

    /** The same, and whether to add the signer's ML-DSA proof. New in 5.1.0. */
    public static String endorseAuthorization(AgentIdentity holder, String record, boolean postQuantum) {
        Instant now = Instant.now();
        return Pacing.sign(holder, ask(LimitRules.with(
                map("fn", "noted.pacing.loadAuth.endorseAuthorization", "holder", holder.did(),
                        "validFrom", LimitRules.time(now)),
                "record", LimitRules.object(record, "record")), "credential"), now, postQuantum);
    }

    /** A runtime's signed word on its own class and configuration (a JSON object). */
    public static String runtimeAttestation(AgentIdentity runtime, String runtimeClass, String configuration) {
        return runtimeAttestation(runtime, runtimeClass, configuration, false);
    }

    /** The same, and whether to add the signer's ML-DSA proof. New in 5.1.0. */
    public static String runtimeAttestation(AgentIdentity runtime, String runtimeClass, String configuration,
            boolean postQuantum) {
        Instant now = Instant.now();
        return Pacing.sign(runtime, ask(LimitRules.with(
                map("fn", "noted.pacing.loadAuth.runtimeAttestation", "runtime", runtime.did(),
                        "runtimeClass", runtimeClass, "validFrom", LimitRules.time(now)),
                "configuration", LimitRules.object(configuration, "configuration")), "credential"), now, postQuantum);
    }

    /** The envelope that a standing still allows. */
    public static String attenuateEnvelope(String envelope, double standing, Map<String, Double> thresholds) {
        return LimitRules.json(ask(LimitRules.with(
                LimitRules.request("fn", "noted.pacing.loadAuth.attenuateEnvelope", "standing", standing,
                        "thresholds", thresholds),
                "envelope", LimitRules.object(envelope, "envelope")), "envelope"));
    }

    /** Whether {@code derived} allows nothing that {@code authorized} does not. */
    public static boolean isAttenuation(String derived, String authorized) {
        return LimitRules.bool(ask(LimitRules.with(map("fn", "noted.pacing.loadAuth.isAttenuation"),
                "derived", LimitRules.object(derived, "derived"),
                "authorized", LimitRules.object(authorized, "authorized")), "attenuation"));
    }

    /**
     * Decide whether these exact weights may be loaded now, and under what
     * envelope. Pass a later time for a check of weights already loaded.
     */
    public static LoadDecision checkLoad(Load load) {
        Map<String, Object> request = LimitRules.request("fn", "noted.pacing.loadAuth.checkLoad", "policy", load.policy.toMap(),
                        "holderPublicKeys", load.holderPublicKeys, "tensors", tensorList(load.tensors),
                        "deploymentClass", load.deploymentClass,
                        "at", LimitRules.time(load.at == null ? Instant.now() : load.at),
                        "paceLambda", load.paceLambda, "thresholds", load.thresholds,
                        "runtimeClass", load.runtimeClass);
        request.putAll(PacingCall.proofMembers(load.postQuantumJson));
        return new LoadDecision(LimitRules.askText(LimitRules.with(request,
                "record", LimitRules.object(load.record, "record"),
                "endorsements", LimitRules.objects(load.endorsements, "endorsement"))));
    }
}
