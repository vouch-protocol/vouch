package com.vouchprotocol.core;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * Sealed concerns, and the conditions that open them. Salts, blindings, secrets and keys are multibase text.
 * Records and lists of records are JSON text; anything that cannot be decided
 * is thrown, which means refuse. New in the next release.
 */
public final class PacingDissent {
    private PacingDissent() {}

    /** The optional members of {@link #concernObject}. */
    public static final class ConcernObjectOptions {
        private String evidenceAnchors;
        private List<String> releaseConditions;
        private Instant timeLock;
        private Long corroborationThreshold;
        private Long maxGapSeconds;

        /** The {@code evidenceAnchors} member. Left out: not sent. */
        public ConcernObjectOptions evidenceAnchors(String evidenceAnchors) {
            this.evidenceAnchors = evidenceAnchors;
            return this;
        }

        /** The {@code releaseConditions} member. Left out: not sent. */
        public ConcernObjectOptions releaseConditions(List<String> releaseConditions) {
            this.releaseConditions = releaseConditions;
            return this;
        }

        /** The {@code timeLock} member. Left out: not sent. */
        public ConcernObjectOptions timeLock(Instant timeLock) {
            this.timeLock = timeLock;
            return this;
        }

        /** The {@code corroborationThreshold} member. Left out: not sent. */
        public ConcernObjectOptions corroborationThreshold(long corroborationThreshold) {
            this.corroborationThreshold = corroborationThreshold;
            return this;
        }

        /** The {@code maxGapSeconds} member. Left out: not sent. */
        public ConcernObjectOptions maxGapSeconds(long maxGapSeconds) {
            this.maxGapSeconds = maxGapSeconds;
            return this;
        }
    }

    /** A concern in its fixed form. */
    public static String concernObject(String subjectDescriptor, String statement) {
        return concernObject(subjectDescriptor, statement, null);
    }

    /** {@link #concernObject} with its optional members; {@code options} may be null. */
    public static String concernObject(String subjectDescriptor, String statement, ConcernObjectOptions options) {
        ConcernObjectOptions o = options == null ? new ConcernObjectOptions() : options;
        return new PacingCall("dissent.concernObject")
                .put("subjectDescriptor", subjectDescriptor)
                .put("statement", statement)
                .json("evidenceAnchors", o.evidenceAnchors)
                .put("releaseConditions", o.releaseConditions)
                .put("timeLock", LimitRules.timeOrNull(o.timeLock))
                .put("corroborationThreshold", o.corroborationThreshold)
                .put("maxGapSeconds", o.maxGapSeconds)
                .json("concern");
    }

    /** A blinded tag for a concern's subject. */
    public static String subjectTag(String subjectDescriptor, String registrySalt) {
        return new PacingCall("dissent.subjectTag")
                .put("subjectDescriptor", subjectDescriptor)
                .put("registrySalt", registrySalt)
                .text("subjectTag");
    }

    /** A concern encrypted to an escrow's public key. */
    public static String sealConcern(String concern, String escrowPublicKey) {
        return new PacingCall("dissent.sealConcern")
                .json("concern", concern)
                .put("escrowPublicKey", escrowPublicKey)
                .json("sealed");
    }

    /** Open a sealed concern with the escrow's private key. */
    public static String unsealConcern(String sealed, String escrowPrivateKey) {
        return new PacingCall("dissent.unsealConcern")
                .json("sealed", sealed)
                .put("escrowPrivateKey", escrowPrivateKey)
                .json("concern");
    }

    /** A new escrow key pair. Keep the private key safe. */
    public static String escrowKeypair() {
        return new PacingCall("dissent.escrowKeypair")
                .object("privateKey", "publicKey");
    }

    /** The optional members of {@link #registerConcern}. */
    public static final class RegisterConcernOptions {
        private String blinding;

        /** The {@code blinding} member. Left out: not sent. */
        public RegisterConcernOptions blinding(String blinding) {
            this.blinding = blinding;
            return this;
        }
    }

    /** Seal a concern and make its registry entry. Keep the blinding secret. */
    public static String registerConcern(String concern, String escrowPublicKey, String registrySalt) {
        return registerConcern(concern, escrowPublicKey, registrySalt, null);
    }

    /** {@link #registerConcern} with its optional members; {@code options} may be null. */
    public static String registerConcern(String concern, String escrowPublicKey, String registrySalt, RegisterConcernOptions options) {
        RegisterConcernOptions o = options == null ? new RegisterConcernOptions() : options;
        return new PacingCall("dissent.registerConcern")
                .json("concern", concern)
                .put("escrowPublicKey", escrowPublicKey)
                .put("registrySalt", registrySalt)
                .put("blinding", o.blinding)
                .object("commitment", "sealed", "subjectTag", "blinding", "entryDigest");
    }

    /** The optional members of {@link #corroborationCount}. */
    public static final class CorroborationCountOptions {
        private Map<String, String> authors;

        /** The {@code authors} member. Left out: not sent. */
        public CorroborationCountOptions authors(Map<String, String> authors) {
            this.authors = authors;
            return this;
        }
    }

    /** How many distinct registrations carry a subject tag. */
    public static long corroborationCount(List<String> entries, String tag) {
        return corroborationCount(entries, tag, null);
    }

    /** {@link #corroborationCount} with its optional members; {@code options} may be null. */
    public static long corroborationCount(List<String> entries, String tag, CorroborationCountOptions options) {
        CorroborationCountOptions o = options == null ? new CorroborationCountOptions() : options;
        return new PacingCall("dissent.corroborationCount")
                .jsonList("entries", entries)
                .put("tag", tag)
                .put("authors", o.authors)
                .whole("count");
    }

    /** The optional members of {@link #livenessChain}. */
    public static final class LivenessChainOptions {
        private String commitment;
        private Instant lastSeen;
        private Instant now;

        /** The {@code commitment} member. Left out: not sent. */
        public LivenessChainOptions commitment(String commitment) {
            this.commitment = commitment;
            return this;
        }

        /** The {@code lastSeen} member. Left out: not sent. */
        public LivenessChainOptions lastSeen(Instant lastSeen) {
            this.lastSeen = lastSeen;
            return this;
        }

        /** The {@code now} member. Left out: now. */
        public LivenessChainOptions now(Instant now) {
            this.now = now;
            return this;
        }
    }

    /** A saved liveness chain checked, or a new one. */
    public static String livenessChain() {
        return livenessChain(null);
    }

    /** {@link #livenessChain} with its optional members; {@code options} may be null. */
    public static String livenessChain(LivenessChainOptions options) {
        LivenessChainOptions o = options == null ? new LivenessChainOptions() : options;
        return new PacingCall("dissent.livenessChain")
                .put("commitment", o.commitment)
                .put("lastSeen", LimitRules.timeOrNull(o.lastSeen))
                .put("now", LimitRules.time(PacingCall.now(o.now)))
                .json("chain");
    }

    /** The optional members of {@link #pulseLivenessChain}. */
    public static final class PulseLivenessChainOptions {
        private Instant atTime;
        private Instant now;

        /** The {@code atTime} member. Left out: not sent. */
        public PulseLivenessChainOptions atTime(Instant atTime) {
            this.atTime = atTime;
            return this;
        }

        /** The {@code now} member. Left out: now. */
        public PulseLivenessChainOptions now(Instant now) {
            this.now = now;
            return this;
        }
    }

    /** Show the last secret and commit to the next. ok is false when the chain breaks. */
    public static String pulseLivenessChain(String chain, String secret, String nextSecret) {
        return pulseLivenessChain(chain, secret, nextSecret, null);
    }

    /** {@link #pulseLivenessChain} with its optional members; {@code options} may be null. */
    public static String pulseLivenessChain(String chain, String secret, String nextSecret, PulseLivenessChainOptions options) {
        PulseLivenessChainOptions o = options == null ? new PulseLivenessChainOptions() : options;
        return new PacingCall("dissent.pulse")
                .json("chain", chain)
                .put("secret", secret)
                .put("nextSecret", nextSecret)
                .put("atTime", LimitRules.timeOrNull(o.atTime))
                .put("now", LimitRules.time(PacingCall.now(o.now)))
                .object("ok", "chain");
    }

    /** Whether a chain has been quiet longer than the gap. */
    public static boolean livenessLapsed(String chain, long maxGapSeconds) {
        return livenessLapsed(chain, maxGapSeconds, null);
    }

    /** {@link #livenessLapsed} at a given time; null is now. */
    public static boolean livenessLapsed(String chain, long maxGapSeconds, Instant atTime) {
        return new PacingCall("dissent.lapsed")
                .json("chain", chain)
                .put("maxGapSeconds", maxGapSeconds)
                .put("atTime", LimitRules.time(PacingCall.now(atTime)))
                .flag("lapsed");
    }

    /** The optional members of {@link #evaluateConcernRelease}. */
    public static final class EvaluateConcernReleaseOptions {
        private Boolean authorReleased;
        private Boolean escrowQuorumReleased;
        private List<String> registryEntries;
        private String tag;
        private String liveness;
        private Long maxGapSeconds;
        private Instant atTime;
        private Map<String, String> registryAuthors;

        /** The {@code authorReleased} member. Left out: not sent. */
        public EvaluateConcernReleaseOptions authorReleased(boolean authorReleased) {
            this.authorReleased = authorReleased;
            return this;
        }

        /** The {@code escrowQuorumReleased} member. Left out: not sent. */
        public EvaluateConcernReleaseOptions escrowQuorumReleased(boolean escrowQuorumReleased) {
            this.escrowQuorumReleased = escrowQuorumReleased;
            return this;
        }

        /** The {@code registryEntries} member. Left out: not sent. */
        public EvaluateConcernReleaseOptions registryEntries(List<String> registryEntries) {
            this.registryEntries = registryEntries;
            return this;
        }

        /** The {@code tag} member. Left out: not sent. */
        public EvaluateConcernReleaseOptions tag(String tag) {
            this.tag = tag;
            return this;
        }

        /** The {@code liveness} member. Left out: not sent. */
        public EvaluateConcernReleaseOptions liveness(String liveness) {
            this.liveness = liveness;
            return this;
        }

        /** The {@code maxGapSeconds} member. Left out: not sent. */
        public EvaluateConcernReleaseOptions maxGapSeconds(long maxGapSeconds) {
            this.maxGapSeconds = maxGapSeconds;
            return this;
        }

        /** The {@code atTime} member. Left out: now. */
        public EvaluateConcernReleaseOptions atTime(Instant atTime) {
            this.atTime = atTime;
            return this;
        }

        /** The {@code registryAuthors} member. Left out: not sent. */
        public EvaluateConcernReleaseOptions registryAuthors(Map<String, String> registryAuthors) {
            this.registryAuthors = registryAuthors;
            return this;
        }
    }

    /** Which release conditions are met. */
    public static String evaluateConcernRelease(String concern) {
        return evaluateConcernRelease(concern, null);
    }

    /** {@link #evaluateConcernRelease} with its optional members; {@code options} may be null. */
    public static String evaluateConcernRelease(String concern, EvaluateConcernReleaseOptions options) {
        EvaluateConcernReleaseOptions o = options == null ? new EvaluateConcernReleaseOptions() : options;
        return new PacingCall("dissent.evaluateRelease")
                .json("concern", concern)
                .put("authorReleased", o.authorReleased)
                .put("escrowQuorumReleased", o.escrowQuorumReleased)
                .jsonList("registryEntries", o.registryEntries)
                .put("tag", o.tag)
                .json("liveness", o.liveness)
                .put("maxGapSeconds", o.maxGapSeconds)
                .put("atTime", LimitRules.time(PacingCall.now(o.atTime)))
                .put("registryAuthors", o.registryAuthors)
                .object("released", "conditionsMet");
    }

    /** Why a shown concern is not the registered one; empty when it is. */
    public static List<String> verifyConcernRelease(String revealedConcern, String blinding, String registrationEntry) {
        return new PacingCall("dissent.verifyRelease")
                .json("revealedConcern", revealedConcern)
                .put("blinding", blinding)
                .json("registrationEntry", registrationEntry)
                .texts("reasons");
    }
}
