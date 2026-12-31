package com.vouchprotocol.core;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * Proof that work stayed under a ceiling and a quota.
 * Records and lists of records are JSON text; anything that cannot be decided
 * is thrown, which means refuse. New in 5.0.0.
 */
public final class PacingRestraint {
    private PacingRestraint() {}

    /** The blinded handle of a workload. */
    public static String workloadCommitment(String workloadId, String salt) {
        return new PacingCall("restraint.workloadCommitment")
                .put("workloadId", workloadId)
                .put("salt", salt)
                .text("workload");
    }

    /** The optional members of {@link #workRecord}. */
    public static final class WorkRecordOptions {
        private String blinding;
        private String chainCommitment;
        private String chainReveal;
        private Instant validFrom;
        private boolean postQuantum;

        /** The {@code blinding} member. Left out: not sent. */
        public WorkRecordOptions blinding(String blinding) {
            this.blinding = blinding;
            return this;
        }

        /** The {@code chainCommitment} member. Left out: not sent. */
        public WorkRecordOptions chainCommitment(String chainCommitment) {
            this.chainCommitment = chainCommitment;
            return this;
        }

        /** The {@code chainReveal} member. Left out: not sent. */
        public WorkRecordOptions chainReveal(String chainReveal) {
            this.chainReveal = chainReveal;
            return this;
        }

        /** The {@code validFrom} member. Left out: now. */
        public WorkRecordOptions validFrom(Instant validFrom) {
            this.validFrom = validFrom;
            return this;
        }

        /** True adds the signer's ML-DSA proof. New in 5.1.0. */
        public WorkRecordOptions postQuantum(boolean postQuantum) {
            this.postQuantum = postQuantum;
            return this;
        }
    }

    /** A device's signed work record and the blinding to keep. */
    public static String workRecord(AgentIdentity device, String censusCommitment, String period, String workload, long magnitude) {
        return workRecord(device, censusCommitment, period, workload, magnitude, null);
    }

    /** {@link #workRecord} with its optional members; {@code options} may be null. */
    public static String workRecord(AgentIdentity device, String censusCommitment, String period, String workload, long magnitude, WorkRecordOptions options) {
        WorkRecordOptions o = options == null ? new WorkRecordOptions() : options;
        Instant now = PacingCall.now(o.validFrom);
        return new PacingCall("restraint.workRecord")
                .put("device", device.did())
                .put("censusCommitment", censusCommitment)
                .put("period", period)
                .put("workload", workload)
                .put("magnitude", magnitude)
                .put("blinding", o.blinding)
                .put("chainCommitment", o.chainCommitment)
                .put("chainReveal", o.chainReveal)
                .put("validFrom", LimitRules.time(now))
                .signedMember(device, now, o.postQuantum, "credential", false, "credential", "blinding");
    }

    /** The optional members of {@link #periodAccounting}. */
    public static final class PeriodAccountingOptions {
        private List<String> records;
        private List<String> absences;
        private Map<String, String> priorCommitments;
        private String log;
        private List<String> logEntries;
        private List<? extends Number> digestEntries;
        private Map<String, String> devicePublicKeys;
        private String operatorPublicKey;
        private String postQuantumJson;

        /** The {@code records} member. Left out: not sent. */
        public PeriodAccountingOptions records(List<String> records) {
            this.records = records;
            return this;
        }

        /** The {@code absences} member. Left out: not sent. */
        public PeriodAccountingOptions absences(List<String> absences) {
            this.absences = absences;
            return this;
        }

        /** The {@code priorCommitments} member. Left out: not sent. */
        public PeriodAccountingOptions priorCommitments(Map<String, String> priorCommitments) {
            this.priorCommitments = priorCommitments;
            return this;
        }

        /** The {@code log} member. Left out: not sent. */
        public PeriodAccountingOptions log(String log) {
            this.log = log;
            return this;
        }

        /** The {@code logEntries} member. Left out: not sent. */
        public PeriodAccountingOptions logEntries(List<String> logEntries) {
            this.logEntries = logEntries;
            return this;
        }

        /** The {@code digestEntries} member. Left out: not sent. */
        public PeriodAccountingOptions digestEntries(List<? extends Number> digestEntries) {
            this.digestEntries = digestEntries;
            return this;
        }

        /** The {@code devicePublicKeys} member. Left out: not sent. */
        public PeriodAccountingOptions devicePublicKeys(Map<String, String> devicePublicKeys) {
            this.devicePublicKeys = devicePublicKeys;
            return this;
        }

        /** The {@code operatorPublicKey} member. Left out: not sent. */
        public PeriodAccountingOptions operatorPublicKey(String operatorPublicKey) {
            this.operatorPublicKey = operatorPublicKey;
            return this;
        }

        /**
         * How the signers' proofs are read: {@code {"mldsaKeys": {DID: ML-DSA Multikey},
         * "requirePostQuantum": boolean}}. New in 5.1.0.
         */
        public PeriodAccountingOptions postQuantumJson(String postQuantumJson) {
            this.postQuantumJson = postQuantumJson;
            return this;
        }
    }

    /** Everything a period's records show. */
    public static String periodAccounting(String census, String period) {
        return periodAccounting(census, period, null);
    }

    /** {@link #periodAccounting} with its optional members; {@code options} may be null. */
    public static String periodAccounting(String census, String period, PeriodAccountingOptions options) {
        PeriodAccountingOptions o = options == null ? new PeriodAccountingOptions() : options;
        return new PacingCall("restraint.periodAccounting")
                .proofs(o.postQuantumJson)
                .json("census", census)
                .put("period", period)
                .jsonList("records", o.records)
                .jsonList("absences", o.absences)
                .put("priorCommitments", o.priorCommitments)
                .json("log", o.log)
                .jsonList("logEntries", o.logEntries)
                .put("digestEntries", o.digestEntries)
                .put("devicePublicKeys", o.devicePublicKeys)
                .put("operatorPublicKey", o.operatorPublicKey)
                .object("admitted", "records", "absences", "reasons", "completenessReasons", "brokenContinuity", "periodRoot", "workloadAggregates", "workloadRecordCounts", "totalCommitment", "totalRecordCount", "firstRecordIndex", "lastRecordIndex");
    }

    /** A fresh one time verifier seed. */
    public static String newSampleSeed() {
        return new PacingCall("restraint.newSampleSeed")
                .text("seed");
    }

    /** The public hash of a verifier seed. */
    public static String sampleSeedDigest(String seed) {
        return new PacingCall("restraint.seedDigest")
                .put("seed", seed)
                .text("seedDigest");
    }

    /** The log entry that commits to a seed. */
    public static String sampleSeedCommitment(String seed, String period) {
        return new PacingCall("restraint.seedCommitment")
                .put("seed", seed)
                .put("period", period)
                .json("entry");
    }

    /** The optional members of {@link #sampleSeedReveal}. */
    public static final class SampleSeedRevealOptions {
        private String accounting;
        private String postQuantumJson;

        /** The {@code accounting} member. Left out: not sent. */
        public SampleSeedRevealOptions accounting(String accounting) {
            this.accounting = accounting;
            return this;
        }

        /**
         * How the signers' proofs are read: {@code {"mldsaKeys": {DID: ML-DSA Multikey},
         * "requirePostQuantum": boolean}}. New in 5.1.0.
         */
        public SampleSeedRevealOptions postQuantumJson(String postQuantumJson) {
            this.postQuantumJson = postQuantumJson;
            return this;
        }
    }

    /** The log entry that reveals a seed. */
    public static String sampleSeedReveal(String seed, String period) {
        return sampleSeedReveal(seed, period, null);
    }

    /** {@link #sampleSeedReveal} with its optional members; {@code options} may be null. */
    public static String sampleSeedReveal(String seed, String period, SampleSeedRevealOptions options) {
        SampleSeedRevealOptions o = options == null ? new SampleSeedRevealOptions() : options;
        return new PacingCall("restraint.seedReveal")
                .proofs(o.postQuantumJson)
                .put("seed", seed)
                .put("period", period)
                .json("accounting", o.accounting)
                .json("entry");
    }

    /** The seed a sample is drawn from. */
    public static String sampleSeedFor(String verifierSeed, String period, String periodRoot) {
        return new PacingCall("restraint.sampleSeedFor")
                .put("verifierSeed", verifierSeed)
                .put("period", period)
                .put("periodRoot", periodRoot)
                .text("seedRoot");
    }

    /** The workloads that must be opened. */
    public static List<String> sampleWorkloads(String seedRoot, List<String> handles, long sampleSize) {
        return new PacingCall("restraint.sampleWorkloads")
                .put("seedRoot", seedRoot)
                .put("handles", handles)
                .put("sampleSize", sampleSize)
                .texts("selected");
    }

    /** The optional members of {@link #requiredSampleSize}. */
    public static final class RequiredSampleSizeOptions {
        private String policy;

        /** The {@code policy} member. Left out: not sent. */
        public RequiredSampleSizeOptions policy(String policy) {
            this.policy = policy;
            return this;
        }
    }

    /** The smallest sample a policy accepts. */
    public static long requiredSampleSize(long workloadCount) {
        return requiredSampleSize(workloadCount, null);
    }

    /** {@link #requiredSampleSize} with its optional members; {@code options} may be null. */
    public static long requiredSampleSize(long workloadCount, RequiredSampleSizeOptions options) {
        RequiredSampleSizeOptions o = options == null ? new RequiredSampleSizeOptions() : options;
        return new PacingCall("restraint.requiredSampleSize")
                .put("workloadCount", workloadCount)
                .json("policy", o.policy)
                .whole("sampleSize");
    }

    /** One opening for each workload, as a JSON list. */
    public static String buildRestraintOpenings(String accounting, String perRecord) {
        return buildRestraintOpenings(accounting, perRecord, null);
    }

    /**
     * {@link #buildRestraintOpenings(String, String)},
     * and how the signers' proofs are read, as {@code {"mldsaKeys", "requirePostQuantum"}}.
     * New in 5.1.0.
     */
    public static String buildRestraintOpenings(String accounting, String perRecord, String postQuantumJson) {
        return new PacingCall("restraint.buildOpenings")
                .proofs(postQuantumJson)
                .json("accounting", accounting)
                .json("perRecord", perRecord)
                .jsonList("openings");
    }

    /** The optional members of {@link #attestRestraint}. */
    public static final class AttestRestraintOptions {
        private String mode;
        private List<String> openings;
        private String seedRoot;
        private Long sampleSize;
        private String externalProof;
        private String totalOpening;
        private Instant validFrom;
        private String postQuantumJson;
        private boolean postQuantum;

        /** The {@code mode} member. Left out: not sent. */
        public AttestRestraintOptions mode(String mode) {
            this.mode = mode;
            return this;
        }

        /** The {@code openings} member. Left out: not sent. */
        public AttestRestraintOptions openings(List<String> openings) {
            this.openings = openings;
            return this;
        }

        /** The {@code seedRoot} member. Left out: not sent. */
        public AttestRestraintOptions seedRoot(String seedRoot) {
            this.seedRoot = seedRoot;
            return this;
        }

        /** The {@code sampleSize} member. Left out: not sent. */
        public AttestRestraintOptions sampleSize(long sampleSize) {
            this.sampleSize = sampleSize;
            return this;
        }

        /** The {@code externalProof} member. Left out: not sent. */
        public AttestRestraintOptions externalProof(String externalProof) {
            this.externalProof = externalProof;
            return this;
        }

        /** The {@code totalOpening} member. Left out: not sent. */
        public AttestRestraintOptions totalOpening(String totalOpening) {
            this.totalOpening = totalOpening;
            return this;
        }

        /** The {@code validFrom} member. Left out: now. */
        public AttestRestraintOptions validFrom(Instant validFrom) {
            this.validFrom = validFrom;
            return this;
        }

        /**
         * How the signers' proofs are read: {@code {"mldsaKeys": {DID: ML-DSA Multikey},
         * "requirePostQuantum": boolean}}. New in 5.1.0.
         */
        public AttestRestraintOptions postQuantumJson(String postQuantumJson) {
            this.postQuantumJson = postQuantumJson;
            return this;
        }

        /** True adds the signer's ML-DSA proof. New in 5.1.0. */
        public AttestRestraintOptions postQuantum(boolean postQuantum) {
            this.postQuantum = postQuantum;
            return this;
        }
    }

    /** The operator's signed attestation of a ceiling and a quota. */
    public static String attestRestraint(AgentIdentity operator, String accounting, long ceiling, long quota) {
        return attestRestraint(operator, accounting, ceiling, quota, null);
    }

    /** {@link #attestRestraint} with its optional members; {@code options} may be null. */
    public static String attestRestraint(AgentIdentity operator, String accounting, long ceiling, long quota, AttestRestraintOptions options) {
        AttestRestraintOptions o = options == null ? new AttestRestraintOptions() : options;
        Instant now = PacingCall.now(o.validFrom);
        return new PacingCall("restraint.attestRestraint")
                .proofs(o.postQuantumJson)
                .put("operator", operator.did())
                .json("accounting", accounting)
                .put("ceiling", ceiling)
                .put("quota", quota)
                .put("mode", o.mode)
                .jsonList("openings", o.openings)
                .put("seedRoot", o.seedRoot)
                .put("sampleSize", o.sampleSize)
                .json("externalProof", o.externalProof)
                .json("totalOpening", o.totalOpening)
                .put("validFrom", LimitRules.time(now))
                .signed(operator, now, o.postQuantum);
    }

    /** The optional members of {@link #verifyRestraint}. */
    public static final class VerifyRestraintOptions {
        private String policy;
        private String sampleSeed;
        private String log;
        private List<String> logEntries;
        private List<? extends Number> digestEntries;
        private Map<String, String> devicePublicKeys;
        private String proofResults;
        private String postQuantumJson;

        /** The {@code policy} member. Left out: not sent. */
        public VerifyRestraintOptions policy(String policy) {
            this.policy = policy;
            return this;
        }

        /** The {@code sampleSeed} member. Left out: not sent. */
        public VerifyRestraintOptions sampleSeed(String sampleSeed) {
            this.sampleSeed = sampleSeed;
            return this;
        }

        /** The {@code log} member. Left out: not sent. */
        public VerifyRestraintOptions log(String log) {
            this.log = log;
            return this;
        }

        /** The {@code logEntries} member. Left out: not sent. */
        public VerifyRestraintOptions logEntries(List<String> logEntries) {
            this.logEntries = logEntries;
            return this;
        }

        /** The {@code digestEntries} member. Left out: not sent. */
        public VerifyRestraintOptions digestEntries(List<? extends Number> digestEntries) {
            this.digestEntries = digestEntries;
            return this;
        }

        /** The {@code devicePublicKeys} member. Left out: not sent. */
        public VerifyRestraintOptions devicePublicKeys(Map<String, String> devicePublicKeys) {
            this.devicePublicKeys = devicePublicKeys;
            return this;
        }

        /**
         * What the proof backend answered, under the {@code key} of the {@code proofCheck} an
         * earlier call gave back, such as {@code {"<key>": true}}. An answer under any other key
         * is not counted. Left out: not sent.
         */
        public VerifyRestraintOptions proofResults(String proofResults) {
            this.proofResults = proofResults;
            return this;
        }

        /**
         * How the signers' proofs are read: {@code {"mldsaKeys": {DID: ML-DSA Multikey},
         * "requirePostQuantum": boolean}}. New in 5.1.0.
         */
        public VerifyRestraintOptions postQuantumJson(String postQuantumJson) {
            this.postQuantumJson = postQuantumJson;
            return this;
        }
    }

    /** Why an attestation does not hold, and where its sample seed came from. */
    public static String verifyRestraint(String attestation, String operatorPublicKey, String accounting) {
        return verifyRestraint(attestation, operatorPublicKey, accounting, null);
    }

    /** {@link #verifyRestraint} with its optional members; {@code options} may be null. */
    public static String verifyRestraint(String attestation, String operatorPublicKey, String accounting, VerifyRestraintOptions options) {
        VerifyRestraintOptions o = options == null ? new VerifyRestraintOptions() : options;
        return new PacingCall("restraint.verifyRestraint")
                .proofs(o.postQuantumJson)
                .json("attestation", attestation)
                .put("operatorPublicKey", operatorPublicKey)
                .json("accounting", accounting)
                .json("policy", o.policy)
                .put("sampleSeed", o.sampleSeed)
                .json("log", o.log)
                .jsonList("logEntries", o.logEntries)
                .put("digestEntries", o.digestEntries)
                .put("devicePublicKeys", o.devicePublicKeys)
                .json("proofResults", o.proofResults)
                .object("reasons", "seedBasis", "proofCheck");
    }
}
