using System;
using System.Collections.Generic;
using System.Text.Json.Nodes;

namespace VouchProtocol.Core;

// The core's pacing.custody rules: compute mandates, receipts and ledgers.
// Records and nested values are JSON text, named as in the Python SDK. An argument left null
// is left out. Anything thrown means refuse. New in 5.0.0.
public static partial class Pacing
{
    /// <summary>A mandate for how much compute may be used, signed by its issuer.</summary>
    public static string ComputeMandate(AgentIdentity issuer, string operatorDid, string period, long envelope,
        long? perWorkloadCeiling = null, string? providerEnvelopes = null, DateTimeOffset? validFrom = null,
        string? credentialId = null, bool postQuantum = false)
    {
        DateTimeOffset when = validFrom ?? DateTimeOffset.UtcNow;
        JsonObject answer = Rule("pacing.custody.computeMandate",
            ("issuer", issuer.Did),
            ("operator", operatorDid),
            ("period", period),
            ("envelope", envelope),
            ("perWorkloadCeiling", perWorkloadCeiling),
            ("providerEnvelopes", Maybe(providerEnvelopes, "providerEnvelopes")),
            ("validFrom", RuleTime(when)),
            ("id", credentialId));
        return Signed(issuer, Member(answer, "credential"), when, postQuantum);
    }

    /// <summary>The id of a mandate.</summary>
    public static string MandateId(string mandate)
    {
        JsonObject answer = Rule("pacing.custody.mandateId",
            ("mandate", LimitRules.Value(mandate, "mandate")));
        return TextMember(answer, "mandateId");
    }

    /// <summary>A receipt for compute given to a workload, signed by the provider.</summary>
    public static string AllocationReceipt(AgentIdentity signerIdentity, string mandate, string workloadId, string period,
        long magnitude, string? magnitudeCommitment = null, DateTimeOffset? validFrom = null,
        string? credentialId = null, bool postQuantum = false)
    {
        DateTimeOffset when = validFrom ?? DateTimeOffset.UtcNow;
        JsonObject answer = Rule("pacing.custody.allocationReceipt",
            ("signerDid", signerIdentity.Did),
            ("mandate", LimitRules.Value(mandate, "mandate")),
            ("workloadId", workloadId),
            ("period", period),
            ("magnitude", magnitude),
            ("magnitudeCommitment", magnitudeCommitment),
            ("validFrom", RuleTime(when)),
            ("id", credentialId));
        return Signed(signerIdentity, Member(answer, "credential"), when, postQuantum);
    }

    /// <summary>How much a provider may still admit.</summary>
    public static string AdmissionLimit(string mandate, string mandatePublicKey, string providerDid,
        long? tally = null, string? admitted = null, string? postQuantumJson = null)
    {
        JsonObject answer = Check("pacing.custody.admissionLimit", postQuantumJson,
            ("mandate", LimitRules.Value(mandate, "mandate")),
            ("mandatePublicKey", mandatePublicKey),
            ("providerDid", providerDid),
            ("tally", tally),
            ("admitted", Maybe(admitted, "admitted")));
        return Complete(answer, "limit", "reason", "envelope", "ceiling");
    }

    /// <summary>Admit a workload and sign its receipt, or say why not. Keep the new totals.</summary>
    public static string AdmitWorkload(AgentIdentity signerIdentity, string mandate, string mandatePublicKey,
        string providerDid, string workloadId, string period, long magnitude, long? tally = null,
        string? admitted = null, DateTimeOffset? validFrom = null, string? credentialId = null,
        string? postQuantumJson = null, bool postQuantum = false)
    {
        DateTimeOffset when = validFrom ?? DateTimeOffset.UtcNow;
        JsonObject answer = Check("pacing.custody.admit", postQuantumJson,
            ("signerDid", signerIdentity.Did),
            ("mandate", LimitRules.Value(mandate, "mandate")),
            ("mandatePublicKey", mandatePublicKey),
            ("providerDid", providerDid),
            ("workloadId", workloadId),
            ("period", period),
            ("magnitude", magnitude),
            ("tally", tally),
            ("admitted", Maybe(admitted, "admitted")),
            ("validFrom", RuleTime(when)),
            ("id", credentialId));
        return SignedWithin(signerIdentity, answer, when, postQuantum, "receipt", "receipt", "reason", "tally", "admitted");
    }

    /// <summary>The operator's own ledger for a period, signed by the operator.</summary>
    public static string DeclaredComputeLedger(AgentIdentity operatorIdentity, string period, IEnumerable<string> entries,
        string? mandate = null, DateTimeOffset? validFrom = null, string? credentialId = null, bool postQuantum = false)
    {
        DateTimeOffset when = validFrom ?? DateTimeOffset.UtcNow;
        JsonObject answer = Rule("pacing.custody.declaredLedger",
            ("operator", operatorIdentity.Did),
            ("period", period),
            ("entries", Records(entries, "entries")),
            ("mandate", Maybe(mandate, "mandate")),
            ("validFrom", RuleTime(when)),
            ("id", credentialId));
        return Signed(operatorIdentity, Member(answer, "credential"), when, postQuantum);
    }

    /// <summary>Where the operator's ledger and the providers' receipts differ.</summary>
    public static string ReconcileCompute(string ledger, IEnumerable<string> receipts, string operatorPublicKey,
        IReadOnlyDictionary<string, string> providerPublicKeys, string? mandate = null,
        string? mandatePublicKey = null, long? tolerance = null, string? postQuantumJson = null)
    {
        JsonObject answer = Check("pacing.custody.reconcile", postQuantumJson,
            ("ledger", LimitRules.Value(ledger, "ledger")),
            ("receipts", Records(receipts, "receipts")),
            ("operatorPublicKey", operatorPublicKey),
            ("providerPublicKeys", LimitRules.Map(providerPublicKeys)),
            ("mandate", Maybe(mandate, "mandate")),
            ("mandatePublicKey", mandatePublicKey),
            ("tolerance", tolerance));
        return JsonMember(answer, "divergences");
    }

    /// <summary>A provider's total for one party, signed by the provider.</summary>
    public static string ProviderAggregate(AgentIdentity signerIdentity, string counterparty, string period,
        long totalMagnitude, long? workloadCount = null, DateTimeOffset? validFrom = null, string? credentialId = null,
        bool postQuantum = false)
    {
        DateTimeOffset when = validFrom ?? DateTimeOffset.UtcNow;
        JsonObject answer = Rule("pacing.custody.providerAggregate",
            ("signerDid", signerIdentity.Did),
            ("counterparty", counterparty),
            ("period", period),
            ("totalMagnitude", totalMagnitude),
            ("workloadCount", workloadCount),
            ("validFrom", RuleTime(when)),
            ("id", credentialId));
        return Signed(signerIdentity, Member(answer, "credential"), when, postQuantum);
    }
}
