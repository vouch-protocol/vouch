package com.vouchprotocol.core;

import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * Two books for computing: what was allowed and what was used.
 * Records and lists of records are JSON text; anything that cannot be decided
 * is thrown, which means refuse. New in 5.0.0.
 */
public final class PacingCustody {
    private PacingCustody() {}

    /** The optional members of {@link #computeMandate}. */
    public static final class ComputeMandateOptions {
        private Long perWorkloadCeiling;
        private Map<String, Long> providerEnvelopes;
        private Instant validFrom;
        private boolean postQuantum;

        /** The {@code perWorkloadCeiling} member. Left out: not sent. */
        public ComputeMandateOptions perWorkloadCeiling(long perWorkloadCeiling) {
            this.perWorkloadCeiling = perWorkloadCeiling;
            return this;
        }

        /** The {@code providerEnvelopes} member. Left out: not sent. */
        public ComputeMandateOptions providerEnvelopes(Map<String, Long> providerEnvelopes) {
            this.providerEnvelopes = providerEnvelopes;
            return this;
        }

        /** The {@code validFrom} member. Left out: now. */
        public ComputeMandateOptions validFrom(Instant validFrom) {
            this.validFrom = validFrom;
            return this;
        }

        /** True adds the signer's ML-DSA proof. New in 5.1.0. */
        public ComputeMandateOptions postQuantum(boolean postQuantum) {
            this.postQuantum = postQuantum;
            return this;
        }
    }

    /** A signed authority to admit work for a period. */
    public static String computeMandate(AgentIdentity issuer, String operatorDid, String period, long envelope) {
        return computeMandate(issuer, operatorDid, period, envelope, null);
    }

    /** {@link #computeMandate} with its optional members; {@code options} may be null. */
    public static String computeMandate(AgentIdentity issuer, String operatorDid, String period, long envelope, ComputeMandateOptions options) {
        ComputeMandateOptions o = options == null ? new ComputeMandateOptions() : options;
        Instant now = PacingCall.now(o.validFrom);
        return new PacingCall("custody.computeMandate")
                .put("issuer", issuer.did())
                .put("operator", operatorDid)
                .put("period", period)
                .put("envelope", envelope)
                .put("perWorkloadCeiling", o.perWorkloadCeiling)
                .put("providerEnvelopes", o.providerEnvelopes)
                .put("validFrom", LimitRules.time(now))
                .signed(issuer, now, o.postQuantum);
    }

    /** The mandate's identifier. */
    public static String mandateId(String mandate) {
        return new PacingCall("custody.mandateId")
                .json("mandate", mandate)
                .text("mandateId");
    }

    /** The optional members of {@link #allocationReceipt}. */
    public static final class AllocationReceiptOptions {
        private String magnitudeCommitment;
        private Instant validFrom;
        private boolean postQuantum;

        /** The {@code magnitudeCommitment} member. Left out: not sent. */
        public AllocationReceiptOptions magnitudeCommitment(String magnitudeCommitment) {
            this.magnitudeCommitment = magnitudeCommitment;
            return this;
        }

        /** The {@code validFrom} member. Left out: now. */
        public AllocationReceiptOptions validFrom(Instant validFrom) {
            this.validFrom = validFrom;
            return this;
        }

        /** True adds the signer's ML-DSA proof. New in 5.1.0. */
        public AllocationReceiptOptions postQuantum(boolean postQuantum) {
            this.postQuantum = postQuantum;
            return this;
        }
    }

    /** A provider's signed receipt for admitted work. */
    public static String allocationReceipt(AgentIdentity signerDid, String mandate, String workloadId, String period, long magnitude) {
        return allocationReceipt(signerDid, mandate, workloadId, period, magnitude, null);
    }

    /** {@link #allocationReceipt} with its optional members; {@code options} may be null. */
    public static String allocationReceipt(AgentIdentity signerDid, String mandate, String workloadId, String period, long magnitude, AllocationReceiptOptions options) {
        AllocationReceiptOptions o = options == null ? new AllocationReceiptOptions() : options;
        Instant now = PacingCall.now(o.validFrom);
        return new PacingCall("custody.allocationReceipt")
                .put("signerDid", signerDid.did())
                .json("mandate", mandate)
                .put("workloadId", workloadId)
                .put("period", period)
                .put("magnitude", magnitude)
                .put("magnitudeCommitment", o.magnitudeCommitment)
                .put("validFrom", LimitRules.time(now))
                .signed(signerDid, now, o.postQuantum);
    }

    /** The optional members of {@link #admissionLimit}. */
    public static final class AdmissionLimitOptions {
        private Long tally;
        private Map<String, Long> admitted;
        private String postQuantumJson;

        /** The {@code tally} member. Left out: not sent. */
        public AdmissionLimitOptions tally(long tally) {
            this.tally = tally;
            return this;
        }

        /** The {@code admitted} member. Left out: not sent. */
        public AdmissionLimitOptions admitted(Map<String, Long> admitted) {
            this.admitted = admitted;
            return this;
        }

        /**
         * How the signers' proofs are read: {@code {"mldsaKeys": {DID: ML-DSA Multikey},
         * "requirePostQuantum": boolean}}. New in 5.1.0.
         */
        public AdmissionLimitOptions postQuantumJson(String postQuantumJson) {
            this.postQuantumJson = postQuantumJson;
            return this;
        }
    }

    /** A provider's limit under a mandate, or why it has none. */
    public static String admissionLimit(String mandate, String mandatePublicKey, String providerDid) {
        return admissionLimit(mandate, mandatePublicKey, providerDid, null);
    }

    /** {@link #admissionLimit} with its optional members; {@code options} may be null. */
    public static String admissionLimit(String mandate, String mandatePublicKey, String providerDid, AdmissionLimitOptions options) {
        AdmissionLimitOptions o = options == null ? new AdmissionLimitOptions() : options;
        return new PacingCall("custody.admissionLimit")
                .proofs(o.postQuantumJson)
                .json("mandate", mandate)
                .put("mandatePublicKey", mandatePublicKey)
                .put("providerDid", providerDid)
                .put("tally", o.tally)
                .put("admitted", o.admitted)
                .object("limit", "reason", "envelope", "ceiling");
    }

    /** The optional members of {@link #admitWorkload}. */
    public static final class AdmitWorkloadOptions {
        private Long tally;
        private Map<String, Long> admitted;
        private Instant validFrom;
        private String postQuantumJson;
        private boolean postQuantum;

        /** The {@code tally} member. Left out: not sent. */
        public AdmitWorkloadOptions tally(long tally) {
            this.tally = tally;
            return this;
        }

        /** The {@code admitted} member. Left out: not sent. */
        public AdmitWorkloadOptions admitted(Map<String, Long> admitted) {
            this.admitted = admitted;
            return this;
        }

        /** The {@code validFrom} member. Left out: now. */
        public AdmitWorkloadOptions validFrom(Instant validFrom) {
            this.validFrom = validFrom;
            return this;
        }

        /**
         * How the signers' proofs are read: {@code {"mldsaKeys": {DID: ML-DSA Multikey},
         * "requirePostQuantum": boolean}}. New in 5.1.0.
         */
        public AdmitWorkloadOptions postQuantumJson(String postQuantumJson) {
            this.postQuantumJson = postQuantumJson;
            return this;
        }

        /** True adds the signer's ML-DSA proof. New in 5.1.0. */
        public AdmitWorkloadOptions postQuantum(boolean postQuantum) {
            this.postQuantum = postQuantum;
            return this;
        }
    }

    /** Admit work and sign its receipt, or say why not. Keep the new tally and admitted. */
    public static String admitWorkload(AgentIdentity signerDid, String mandate, String mandatePublicKey, String providerDid, String workloadId, String period, long magnitude) {
        return admitWorkload(signerDid, mandate, mandatePublicKey, providerDid, workloadId, period, magnitude, null);
    }

    /** {@link #admitWorkload} with its optional members; {@code options} may be null. */
    public static String admitWorkload(AgentIdentity signerDid, String mandate, String mandatePublicKey, String providerDid, String workloadId, String period, long magnitude, AdmitWorkloadOptions options) {
        AdmitWorkloadOptions o = options == null ? new AdmitWorkloadOptions() : options;
        Instant now = PacingCall.now(o.validFrom);
        return new PacingCall("custody.admit")
                .proofs(o.postQuantumJson)
                .put("signerDid", signerDid.did())
                .json("mandate", mandate)
                .put("mandatePublicKey", mandatePublicKey)
                .put("providerDid", providerDid)
                .put("workloadId", workloadId)
                .put("period", period)
                .put("magnitude", magnitude)
                .put("tally", o.tally)
                .put("admitted", o.admitted)
                .put("validFrom", LimitRules.time(now))
                .signedMember(signerDid, now, o.postQuantum, "receipt", true, "receipt", "reason", "tally", "admitted");
    }

    /** The optional members of {@link #declaredComputeLedger}. */
    public static final class DeclaredComputeLedgerOptions {
        private String mandate;
        private Instant validFrom;
        private boolean postQuantum;

        /** The {@code mandate} member. Left out: not sent. */
        public DeclaredComputeLedgerOptions mandate(String mandate) {
            this.mandate = mandate;
            return this;
        }

        /** The {@code validFrom} member. Left out: now. */
        public DeclaredComputeLedgerOptions validFrom(Instant validFrom) {
            this.validFrom = validFrom;
            return this;
        }

        /** True adds the signer's ML-DSA proof. New in 5.1.0. */
        public DeclaredComputeLedgerOptions postQuantum(boolean postQuantum) {
            this.postQuantum = postQuantum;
            return this;
        }
    }

    /** The operator's signed account of a period. */
    public static String declaredComputeLedger(AgentIdentity operator, String period, List<String> entries) {
        return declaredComputeLedger(operator, period, entries, null);
    }

    /** {@link #declaredComputeLedger} with its optional members; {@code options} may be null. */
    public static String declaredComputeLedger(AgentIdentity operator, String period, List<String> entries, DeclaredComputeLedgerOptions options) {
        DeclaredComputeLedgerOptions o = options == null ? new DeclaredComputeLedgerOptions() : options;
        Instant now = PacingCall.now(o.validFrom);
        return new PacingCall("custody.declaredLedger")
                .put("operator", operator.did())
                .put("period", period)
                .jsonList("entries", entries)
                .json("mandate", o.mandate)
                .put("validFrom", LimitRules.time(now))
                .signed(operator, now, o.postQuantum);
    }

    /** The optional members of {@link #reconcileCompute}. */
    public static final class ReconcileComputeOptions {
        private String mandate;
        private String mandatePublicKey;
        private Long tolerance;
        private String postQuantumJson;

        /** The {@code mandate} member. Left out: not sent. */
        public ReconcileComputeOptions mandate(String mandate) {
            this.mandate = mandate;
            return this;
        }

        /** The {@code mandatePublicKey} member. Left out: not sent. */
        public ReconcileComputeOptions mandatePublicKey(String mandatePublicKey) {
            this.mandatePublicKey = mandatePublicKey;
            return this;
        }

        /** The {@code tolerance} member. Left out: not sent. */
        public ReconcileComputeOptions tolerance(long tolerance) {
            this.tolerance = tolerance;
            return this;
        }

        /**
         * How the signers' proofs are read: {@code {"mldsaKeys": {DID: ML-DSA Multikey},
         * "requirePostQuantum": boolean}}. New in 5.1.0.
         */
        public ReconcileComputeOptions postQuantumJson(String postQuantumJson) {
            this.postQuantumJson = postQuantumJson;
            return this;
        }
    }

    /** Where the operator's ledger and the receipts part, as a JSON list. */
    public static String reconcileCompute(String ledger, List<String> receipts, String operatorPublicKey, Map<String, String> providerPublicKeys) {
        return reconcileCompute(ledger, receipts, operatorPublicKey, providerPublicKeys, null);
    }

    /** {@link #reconcileCompute} with its optional members; {@code options} may be null. */
    public static String reconcileCompute(String ledger, List<String> receipts, String operatorPublicKey, Map<String, String> providerPublicKeys, ReconcileComputeOptions options) {
        ReconcileComputeOptions o = options == null ? new ReconcileComputeOptions() : options;
        return new PacingCall("custody.reconcile")
                .proofs(o.postQuantumJson)
                .json("ledger", ledger)
                .jsonList("receipts", receipts)
                .put("operatorPublicKey", operatorPublicKey)
                .put("providerPublicKeys", providerPublicKeys)
                .json("mandate", o.mandate)
                .put("mandatePublicKey", o.mandatePublicKey)
                .put("tolerance", o.tolerance)
                .jsonList("divergences");
    }

    /** The optional members of {@link #providerAggregate}. */
    public static final class ProviderAggregateOptions {
        private Long workloadCount;
        private Instant validFrom;
        private boolean postQuantum;

        /** The {@code workloadCount} member. Left out: not sent. */
        public ProviderAggregateOptions workloadCount(long workloadCount) {
            this.workloadCount = workloadCount;
            return this;
        }

        /** The {@code validFrom} member. Left out: now. */
        public ProviderAggregateOptions validFrom(Instant validFrom) {
            this.validFrom = validFrom;
            return this;
        }

        /** True adds the signer's ML-DSA proof. New in 5.1.0. */
        public ProviderAggregateOptions postQuantum(boolean postQuantum) {
            this.postQuantum = postQuantum;
            return this;
        }
    }

    /** A provider's signed total for one party. */
    public static String providerAggregate(AgentIdentity signerDid, String counterparty, String period, long totalMagnitude) {
        return providerAggregate(signerDid, counterparty, period, totalMagnitude, null);
    }

    /** {@link #providerAggregate} with its optional members; {@code options} may be null. */
    public static String providerAggregate(AgentIdentity signerDid, String counterparty, String period, long totalMagnitude, ProviderAggregateOptions options) {
        ProviderAggregateOptions o = options == null ? new ProviderAggregateOptions() : options;
        Instant now = PacingCall.now(o.validFrom);
        return new PacingCall("custody.providerAggregate")
                .put("signerDid", signerDid.did())
                .put("counterparty", counterparty)
                .put("period", period)
                .put("totalMagnitude", totalMagnitude)
                .put("workloadCount", o.workloadCount)
                .put("validFrom", LimitRules.time(now))
                .signed(signerDid, now, o.postQuantum);
    }
}
