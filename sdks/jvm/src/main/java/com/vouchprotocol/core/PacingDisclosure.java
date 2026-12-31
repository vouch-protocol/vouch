package com.vouchprotocol.core;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * Two sided disclosure rounds: everyone commits before anyone shows a value.
 * Records and lists of records are JSON text; anything that cannot be decided
 * is thrown, which means refuse. New in 5.0.0.
 */
public final class PacingDisclosure {
    private PacingDisclosure() {}

    /** The optional members of {@link #openDisclosureRound}. */
    public static final class OpenDisclosureRoundOptions {
        private String mode;
        private Number referenceValue;
        private Instant validFrom;
        private boolean postQuantum;

        /** The {@code mode} member. Left out: not sent. */
        public OpenDisclosureRoundOptions mode(String mode) {
            this.mode = mode;
            return this;
        }

        /** The {@code referenceValue} member. Left out: not sent. */
        public OpenDisclosureRoundOptions referenceValue(Number referenceValue) {
            this.referenceValue = referenceValue;
            return this;
        }

        /** The {@code validFrom} member. Left out: now. */
        public OpenDisclosureRoundOptions validFrom(Instant validFrom) {
            this.validFrom = validFrom;
            return this;
        }

        /** True adds the signer's ML-DSA proof. New in 5.1.0. */
        public OpenDisclosureRoundOptions postQuantum(boolean postQuantum) {
            this.postQuantum = postQuantum;
            return this;
        }
    }

    /** The signed terms of a round, fixed before any commitment. */
    public static String openDisclosureRound(AgentIdentity convenor, String roundId, List<String> participants, String schema, long closingIndex, long revealIndex, String predicate) {
        return openDisclosureRound(convenor, roundId, participants, schema, closingIndex, revealIndex, predicate, null);
    }

    /** {@link #openDisclosureRound} with its optional members; {@code options} may be null. */
    public static String openDisclosureRound(AgentIdentity convenor, String roundId, List<String> participants, String schema, long closingIndex, long revealIndex, String predicate, OpenDisclosureRoundOptions options) {
        OpenDisclosureRoundOptions o = options == null ? new OpenDisclosureRoundOptions() : options;
        Instant now = PacingCall.now(o.validFrom);
        return new PacingCall("disclosure.openRound")
                .put("convenor", convenor.did())
                .put("roundId", roundId)
                .put("participants", participants)
                .json("schema", schema)
                .put("closingIndex", closingIndex)
                .put("revealIndex", revealIndex)
                .put("predicate", predicate)
                .put("mode", o.mode)
                .put("referenceValue", o.referenceValue)
                .put("validFrom", LimitRules.time(now))
                .signed(convenor, now, o.postQuantum);
    }

    /** The digest commitments bind to. */
    public static String descriptorDigest(String descriptor) {
        return new PacingCall("disclosure.descriptorDigest")
                .json("descriptor", descriptor)
                .text("digest");
    }

    /** The value a blinded commitment covers. */
    public static String measurementCommitmentPayload(String round, String participant, String descriptor, Number value) {
        return new PacingCall("disclosure.commitmentPayload")
                .put("round", round)
                .put("participant", participant)
                .put("descriptor", descriptor)
                .put("value", value)
                .json("payload");
    }

    /** The optional members of {@link #commitMeasurement}. */
    public static final class CommitMeasurementOptions {
        private Long logIndex;
        private Instant validFrom;
        private boolean postQuantum;

        /** The {@code logIndex} member. Left out: not sent. */
        public CommitMeasurementOptions logIndex(long logIndex) {
            this.logIndex = logIndex;
            return this;
        }

        /** The {@code validFrom} member. Left out: now. */
        public CommitMeasurementOptions validFrom(Instant validFrom) {
            this.validFrom = validFrom;
            return this;
        }

        /** True adds the signer's ML-DSA proof. New in 5.1.0. */
        public CommitMeasurementOptions postQuantum(boolean postQuantum) {
            this.postQuantum = postQuantum;
            return this;
        }
    }

    /** A signed blinded commitment to a measurement. */
    public static String commitMeasurement(AgentIdentity participant, String descriptor, Number value, String blinding) {
        return commitMeasurement(participant, descriptor, value, blinding, null);
    }

    /** {@link #commitMeasurement} with its optional members; {@code options} may be null. */
    public static String commitMeasurement(AgentIdentity participant, String descriptor, Number value, String blinding, CommitMeasurementOptions options) {
        CommitMeasurementOptions o = options == null ? new CommitMeasurementOptions() : options;
        Instant now = PacingCall.now(o.validFrom);
        return new PacingCall("disclosure.commitMeasurement")
                .put("participant", participant.did())
                .json("descriptor", descriptor)
                .put("value", value)
                .put("blinding", blinding)
                .put("logIndex", o.logIndex)
                .put("validFrom", LimitRules.time(now))
                .signed(participant, now, o.postQuantum);
    }

    /** The optional members of {@link #revealMeasurement}. */
    public static final class RevealMeasurementOptions {
        private Long logIndex;
        private Instant validFrom;
        private boolean postQuantum;

        /** The {@code logIndex} member. Left out: not sent. */
        public RevealMeasurementOptions logIndex(long logIndex) {
            this.logIndex = logIndex;
            return this;
        }

        /** The {@code validFrom} member. Left out: now. */
        public RevealMeasurementOptions validFrom(Instant validFrom) {
            this.validFrom = validFrom;
            return this;
        }

        /** True adds the signer's ML-DSA proof. New in 5.1.0. */
        public RevealMeasurementOptions postQuantum(boolean postQuantum) {
            this.postQuantum = postQuantum;
            return this;
        }
    }

    /** The signed value and blinding, after the round has closed. */
    public static String revealMeasurement(AgentIdentity participant, String descriptor, Number value, String blinding) {
        return revealMeasurement(participant, descriptor, value, blinding, null);
    }

    /** {@link #revealMeasurement} with its optional members; {@code options} may be null. */
    public static String revealMeasurement(AgentIdentity participant, String descriptor, Number value, String blinding, RevealMeasurementOptions options) {
        RevealMeasurementOptions o = options == null ? new RevealMeasurementOptions() : options;
        Instant now = PacingCall.now(o.validFrom);
        return new PacingCall("disclosure.revealMeasurement")
                .put("participant", participant.did())
                .json("descriptor", descriptor)
                .put("value", value)
                .put("blinding", blinding)
                .put("logIndex", o.logIndex)
                .put("validFrom", LimitRules.time(now))
                .signed(participant, now, o.postQuantum);
    }

    /** Whether the log has passed the closing index. */
    public static boolean disclosureRoundClosed(String descriptor, long logSize) {
        return new PacingCall("disclosure.isClosed")
                .json("descriptor", descriptor)
                .put("logSize", logSize)
                .flag("closed");
    }

    /** The optional members of {@link #collectDisclosureRound}. */
    public static final class CollectDisclosureRoundOptions {
        private Long logSize;
        private String log;
        private String evidence;
        private Boolean allowAssertedOrdering;
        private String postQuantumJson;

        /** The {@code logSize} member. Left out: not sent. */
        public CollectDisclosureRoundOptions logSize(long logSize) {
            this.logSize = logSize;
            return this;
        }

        /** The {@code log} member. Left out: not sent. */
        public CollectDisclosureRoundOptions log(String log) {
            this.log = log;
            return this;
        }

        /** The {@code evidence} member. Left out: not sent. */
        public CollectDisclosureRoundOptions evidence(String evidence) {
            this.evidence = evidence;
            return this;
        }

        /** The {@code allowAssertedOrdering} member. Left out: not sent. */
        public CollectDisclosureRoundOptions allowAssertedOrdering(boolean allowAssertedOrdering) {
            this.allowAssertedOrdering = allowAssertedOrdering;
            return this;
        }

        /**
         * How the signers' proofs are read: {@code {"mldsaKeys": {DID: ML-DSA Multikey},
         * "requirePostQuantum": boolean}}. New in 5.1.0.
         */
        public CollectDisclosureRoundOptions postQuantumJson(String postQuantumJson) {
            this.postQuantumJson = postQuantumJson;
            return this;
        }
    }

    /** The round's state from the published commitments and reveals. */
    public static String collectDisclosureRound(String descriptor, List<String> commitments, List<String> reveals, Map<String, String> participantPublicKeys, String convenorPublicKey) {
        return collectDisclosureRound(descriptor, commitments, reveals, participantPublicKeys, convenorPublicKey, null);
    }

    /** {@link #collectDisclosureRound} with its optional members; {@code options} may be null. */
    public static String collectDisclosureRound(String descriptor, List<String> commitments, List<String> reveals, Map<String, String> participantPublicKeys, String convenorPublicKey, CollectDisclosureRoundOptions options) {
        CollectDisclosureRoundOptions o = options == null ? new CollectDisclosureRoundOptions() : options;
        return new PacingCall("disclosure.collectRound")
                .proofs(o.postQuantumJson)
                .json("descriptor", descriptor)
                .jsonList("commitments", commitments)
                .jsonList("reveals", reveals)
                .put("participantPublicKeys", participantPublicKeys)
                .put("convenorPublicKey", convenorPublicKey)
                .put("logSize", o.logSize)
                .json("log", o.log)
                .json("evidence", o.evidence)
                .put("allowAssertedOrdering", o.allowAssertedOrdering)
                .object("roundId", "committed", "revealed", "states", "reasons", "ordering", "nonCommitters", "unrevealed", "disqualified");
    }

    /** The signed closure of a round, naming who did not commit. */
    public static String disclosureClosureRecord(AgentIdentity signer, String descriptor, String state, long logSize) {
        return disclosureClosureRecord(signer, descriptor, state, logSize, null);
    }

    /** {@link #disclosureClosureRecord} valid from a given time; null is now. */
    public static String disclosureClosureRecord(AgentIdentity signer, String descriptor, String state, long logSize, Instant validFrom) {
        return disclosureClosureRecord(signer, descriptor, state, logSize, validFrom, false);
    }

    /**
     * {@link #disclosureClosureRecord(AgentIdentity, String, String, long, Instant)},
     * and whether to add the signer's ML-DSA proof.
     * New in 5.1.0.
     */
    public static String disclosureClosureRecord(AgentIdentity signer, String descriptor, String state, long logSize, Instant validFrom, boolean postQuantum) {
        Instant now = PacingCall.now(validFrom);
        return new PacingCall("disclosure.closureRecord")
                .put("signer", signer.did())
                .json("descriptor", descriptor)
                .json("state", state)
                .put("logSize", logSize)
                .put("validFrom", LimitRules.time(now))
                .signed(signer, now, postQuantum);
    }

    /** The optional members of {@link #evaluateDisclosurePredicate}. */
    public static final class EvaluateDisclosurePredicateOptions {
        private Number threshold;

        /** The {@code threshold} member. Left out: not sent. */
        public EvaluateDisclosurePredicateOptions threshold(Number threshold) {
            this.threshold = threshold;
            return this;
        }
    }

    /** The comparison the descriptor fixed, over the revealed values. */
    public static String evaluateDisclosurePredicate(String descriptor, String state) {
        return evaluateDisclosurePredicate(descriptor, state, null);
    }

    /** {@link #evaluateDisclosurePredicate} with its optional members; {@code options} may be null. */
    public static String evaluateDisclosurePredicate(String descriptor, String state, EvaluateDisclosurePredicateOptions options) {
        EvaluateDisclosurePredicateOptions o = options == null ? new EvaluateDisclosurePredicateOptions() : options;
        return new PacingCall("disclosure.evaluatePredicate")
                .json("descriptor", descriptor)
                .json("state", state)
                .put("threshold", o.threshold)
                .json("evaluation");
    }

    /** The absolute value behind an ordinal difference, as a JSON number. */
    public static double absoluteFromOrdinal(String descriptor, Number difference) {
        return new PacingCall("disclosure.absoluteFromOrdinal")
                .json("descriptor", descriptor)
                .put("difference", difference)
                .number("value");
    }
}
