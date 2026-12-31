using System;
using System.Collections.Generic;
using System.Text.Json.Nodes;

namespace VouchProtocol.Core;

// The core's pacing.restraint rules: proving a period stayed within its limits.
// Records and nested values are JSON text, named as in the Python SDK. An argument left null
// is left out. Anything thrown means refuse. New in 5.0.0.
public static partial class Pacing
{
    /// <summary>The blinded handle of a workload.</summary>
    public static string WorkloadCommitment(string workloadId, string salt)
    {
        JsonObject answer = Rule("pacing.restraint.workloadCommitment",
            ("workloadId", workloadId),
            ("salt", salt));
        return TextMember(answer, "workload");
    }

    /// <summary>One device's signed work record, and the blinding the operator keeps.</summary>
    public static string WorkRecord(AgentIdentity device, string censusCommitment, string period, string workload,
        long magnitude, string? blinding = null, string? chainCommitment = null, string? chainReveal = null,
        DateTimeOffset? validFrom = null, string? credentialId = null, bool postQuantum = false)
    {
        DateTimeOffset when = validFrom ?? DateTimeOffset.UtcNow;
        JsonObject answer = Rule("pacing.restraint.workRecord",
            ("device", device.Did),
            ("censusCommitment", censusCommitment),
            ("period", period),
            ("workload", workload),
            ("magnitude", magnitude),
            ("blinding", blinding),
            ("chainCommitment", chainCommitment),
            ("chainReveal", chainReveal),
            ("validFrom", RuleTime(when)),
            ("id", credentialId));
        return SignedWithin(device, answer, when, postQuantum, "credential", "credential", "blinding");
    }

    /// <summary>Admit a period's records and add them up.</summary>
    public static string PeriodAccounting(string census, string period, IEnumerable<string>? records = null,
        IEnumerable<string>? absences = null, string? priorCommitments = null, string? log = null,
        IEnumerable<string>? logEntries = null, IEnumerable<long>? digestEntries = null,
        IReadOnlyDictionary<string, string>? devicePublicKeys = null, string? operatorPublicKey = null,
        string? postQuantumJson = null)
    {
        JsonObject answer = Check("pacing.restraint.periodAccounting", postQuantumJson,
            ("census", LimitRules.Value(census, "census")),
            ("period", period),
            ("records", records is null ? null : Records(records, "records")),
            ("absences", absences is null ? null : Records(absences, "absences")),
            ("priorCommitments", Maybe(priorCommitments, "priorCommitments")),
            ("log", Maybe(log, "log")),
            ("logEntries", logEntries is null ? null : Records(logEntries, "logEntries")),
            ("digestEntries", digestEntries is null ? null : Wholes(digestEntries)),
            ("devicePublicKeys", devicePublicKeys is null ? null : LimitRules.Map(devicePublicKeys)),
            ("operatorPublicKey", operatorPublicKey));
        return Complete(answer, "admitted", "records", "absences", "reasons", "completenessReasons", "brokenContinuity", "periodRoot", "workloadAggregates", "workloadRecordCounts", "totalCommitment", "totalRecordCount", "firstRecordIndex", "lastRecordIndex");
    }

    /// <summary>A fresh secret seed for one period.</summary>
    public static string NewSampleSeed()
    {
        JsonObject answer = Rule("pacing.restraint.newSampleSeed");
        return TextMember(answer, "seed");
    }

    /// <summary>The digest of a seed.</summary>
    public static string SampleSeedDigest(string seed)
    {
        JsonObject answer = Rule("pacing.restraint.seedDigest",
            ("seed", seed));
        return TextMember(answer, "seedDigest");
    }

    /// <summary>The log entry that commits the verifier to its seed.</summary>
    public static string SampleSeedCommitment(string seed, string period)
    {
        JsonObject answer = Rule("pacing.restraint.seedCommitment",
            ("seed", seed),
            ("period", period));
        return JsonMember(answer, "entry");
    }

    /// <summary>The log entry that reveals a seed.</summary>
    public static string SampleSeedReveal(string seed, string period, string? accounting = null,
        string? postQuantumJson = null)
    {
        JsonObject answer = Check("pacing.restraint.seedReveal", postQuantumJson,
            ("seed", seed),
            ("period", period),
            ("accounting", Maybe(accounting, "accounting")));
        return JsonMember(answer, "entry");
    }

    /// <summary>The seed a period's sample is drawn from.</summary>
    public static string SampleSeedFor(string verifierSeed, string period, string periodRoot)
    {
        JsonObject answer = Rule("pacing.restraint.sampleSeedFor",
            ("verifierSeed", verifierSeed),
            ("period", period),
            ("periodRoot", periodRoot));
        return TextMember(answer, "seedRoot");
    }

    /// <summary>Which workloads must be opened.</summary>
    public static IReadOnlyList<string> SampleWorkloads(string seedRoot, IEnumerable<string> handles, long sampleSize)
    {
        JsonObject answer = Rule("pacing.restraint.sampleWorkloads",
            ("seedRoot", seedRoot),
            ("handles", LimitRules.Texts(handles)),
            ("sampleSize", sampleSize));
        return TextsMember(answer, "selected");
    }

    /// <summary>How many workloads a verifier asks to see opened.</summary>
    public static long RequiredSampleSize(long workloadCount, string? policy = null)
    {
        JsonObject answer = Rule("pacing.restraint.requiredSampleSize",
            ("policy", Maybe(policy, "policy")),
            ("workloadCount", workloadCount));
        return WholeMember(answer, "sampleSize");
    }

    /// <summary>One opening for each workload.</summary>
    public static string BuildRestraintOpenings(string accounting, string perRecord, string? postQuantumJson = null)
    {
        JsonObject answer = Check("pacing.restraint.buildOpenings", postQuantumJson,
            ("accounting", LimitRules.Value(accounting, "accounting")),
            ("perRecord", LimitRules.Value(perRecord, "perRecord")));
        return JsonMember(answer, "openings");
    }

    /// <summary>The attestation that a period stayed within its limits, signed by the operator.</summary>
    public static string AttestRestraint(AgentIdentity operatorIdentity, string accounting, long ceiling, long quota,
        string? mode = null, IEnumerable<string>? openings = null, string? seedRoot = null, long? sampleSize = null,
        string? externalProof = null, string? totalOpening = null, DateTimeOffset? validFrom = null,
        string? credentialId = null, string? postQuantumJson = null, bool postQuantum = false)
    {
        DateTimeOffset when = validFrom ?? DateTimeOffset.UtcNow;
        JsonObject answer = Check("pacing.restraint.attestRestraint", postQuantumJson,
            ("operator", operatorIdentity.Did),
            ("accounting", LimitRules.Value(accounting, "accounting")),
            ("ceiling", ceiling),
            ("quota", quota),
            ("mode", mode),
            ("openings", openings is null ? null : Records(openings, "openings")),
            ("seedRoot", seedRoot),
            ("sampleSize", sampleSize),
            ("externalProof", Maybe(externalProof, "externalProof")),
            ("totalOpening", Maybe(totalOpening, "totalOpening")),
            ("validFrom", RuleTime(when)),
            ("id", credentialId));
        return Signed(operatorIdentity, Member(answer, "credential"), when, postQuantum);
    }

    /// <summary>Check a restraint attestation. In external-proof mode the answer's
    /// <c>proofCheck</c> holds <c>backend</c>, <c>proof</c>, <c>params</c> and <c>key</c>: run the
    /// backend on <c>proof</c> and <c>params</c>, then call again with <paramref name="proofResults"/>
    /// mapping <c>key</c> to what it answered. An answer under any other key is not counted.</summary>
    public static string VerifyRestraint(string attestation, string operatorPublicKey, string accounting,
        string? policy = null, string? sampleSeed = null, string? log = null, IEnumerable<string>? logEntries = null,
        IEnumerable<long>? digestEntries = null, IReadOnlyDictionary<string, string>? devicePublicKeys = null,
        string? proofResults = null, string? postQuantumJson = null)
    {
        JsonObject answer = Check("pacing.restraint.verifyRestraint", postQuantumJson,
            ("attestation", LimitRules.Value(attestation, "attestation")),
            ("operatorPublicKey", operatorPublicKey),
            ("accounting", LimitRules.Value(accounting, "accounting")),
            ("policy", Maybe(policy, "policy")),
            ("sampleSeed", sampleSeed),
            ("log", Maybe(log, "log")),
            ("logEntries", logEntries is null ? null : Records(logEntries, "logEntries")),
            ("digestEntries", digestEntries is null ? null : Wholes(digestEntries)),
            ("devicePublicKeys", devicePublicKeys is null ? null : LimitRules.Map(devicePublicKeys)),
            ("proofResults", Maybe(proofResults, "proofResults")));
        return Complete(answer, "reasons", "seedBasis", "proofCheck");
    }
}
