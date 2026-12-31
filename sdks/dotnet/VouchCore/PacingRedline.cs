using System;
using System.Collections.Generic;
using System.Text.Json.Nodes;

namespace VouchProtocol.Core;

// The core's pacing.redline rules: thresholds fixed before they are measured.
// Records and nested values are JSON text, named as in the Python SDK. An argument left null
// is left out. Anything thrown means refuse. New in 5.0.0.
public static partial class Pacing
{
    /// <summary>A threshold, checked and written in one form.</summary>
    public static string RedlineThreshold(string threshold)
    {
        JsonObject answer = Rule("pacing.redline.threshold",
            ("threshold", LimitRules.Value(threshold, "threshold")));
        return JsonMember(answer, "threshold");
    }

    /// <summary>Read a threshold an operator holds.</summary>
    public static string RedlineThresholdFromValue(string value)
    {
        JsonObject answer = Rule("pacing.redline.thresholdFromDict",
            ("value", LimitRules.Value(value, "value")));
        return JsonMember(answer, "threshold");
    }

    /// <summary>Whether a measured value crosses a threshold.</summary>
    public static bool ThresholdCrossed(string threshold, double measured)
    {
        JsonObject answer = Rule("pacing.redline.crossed",
            ("threshold", LimitRules.Value(threshold, "threshold")),
            ("measured", LimitRules.Finite(measured, "measured")));
        return BoolMember(answer, "crossed");
    }

    /// <summary>Commit a set of thresholds, with a fresh blinding for each that has none. Keep it secret.</summary>
    public static string CommitRedlinePolicy(IEnumerable<string> thresholds, string? blindings = null)
    {
        JsonObject answer = Rule("pacing.redline.commitPolicy",
            ("thresholds", Records(thresholds, "thresholds")),
            ("blindings", Maybe(blindings, "blindings")));
        return JsonMember(answer, "policy");
    }

    /// <summary>The root of a committed policy.</summary>
    public static string RedlinePolicyRoot(string policy)
    {
        JsonObject answer = Rule("pacing.redline.policyRoot",
            ("policy", LimitRules.Value(policy, "policy")));
        return Complete(answer, "names", "leaves", "root", "cardinality");
    }

    /// <summary>Open one threshold of a policy.</summary>
    public static string OpenThreshold(string policy, string name)
    {
        JsonObject answer = Rule("pacing.redline.openThreshold",
            ("policy", LimitRules.Value(policy, "policy")),
            ("name", name));
        return JsonMember(answer, "reveal");
    }

    /// <summary>Why an opened threshold is not in the policy; empty when it is.</summary>
    public static IReadOnlyList<string> VerifyOpenedThreshold(string reveal, string policy, string operatorPublicKey,
        string? postQuantumJson = null)
    {
        JsonObject answer = Check("pacing.redline.verifyOpen", postQuantumJson,
            ("reveal", LimitRules.Value(reveal, "reveal")),
            ("policy", LimitRules.Value(policy, "policy")),
            ("operatorPublicKey", operatorPublicKey));
        return TextsMember(answer, "reasons");
    }

    /// <summary>The policy commitment, which shows no threshold, signed by the operator.</summary>
    public static string PublishRedlinePolicy(AgentIdentity operatorIdentity, string policy, long? logIndex = null,
        string? supersedes = null, long? supersedesIndex = null, DateTimeOffset? validFrom = null,
        string? credentialId = null, bool postQuantum = false)
    {
        DateTimeOffset when = validFrom ?? DateTimeOffset.UtcNow;
        JsonObject answer = Rule("pacing.redline.publishPolicy",
            ("operator", operatorIdentity.Did),
            ("policy", LimitRules.Value(policy, "policy")),
            ("logIndex", logIndex),
            ("supersedes", supersedes),
            ("supersedesIndex", supersedesIndex),
            ("validFrom", RuleTime(when)),
            ("id", credentialId));
        return Signed(operatorIdentity, Member(answer, "credential"), when, postQuantum);
    }

    /// <summary>A measurement, signed by the evaluator.</summary>
    public static string MeasurementRecord(AgentIdentity evaluator, string measurement, double value,
        string subjectOfMeasurement, long? logIndex = null, DateTimeOffset? validFrom = null,
        string? credentialId = null, bool postQuantum = false)
    {
        DateTimeOffset when = validFrom ?? DateTimeOffset.UtcNow;
        JsonObject answer = Rule("pacing.redline.measurementRecord",
            ("evaluator", evaluator.Did),
            ("measurement", measurement),
            ("value", LimitRules.Finite(value, "value")),
            ("subjectOfMeasurement", subjectOfMeasurement),
            ("logIndex", logIndex),
            ("validFrom", RuleTime(when)),
            ("id", credentialId));
        return Signed(evaluator, Member(answer, "credential"), when, postQuantum);
    }

    /// <summary>Whether a threshold was fixed before the measurement.</summary>
    public static string CheckRedlineOrdering(string policy, string measurement, string evaluatorPublicKey,
        string? operatorPublicKey = null, IEnumerable<string>? operatorPublicKeys = null, string? operatorDid = null,
        string? log = null, IEnumerable<string>? logEntries = null, IEnumerable<long>? digestEntries = null,
        IEnumerable<string>? policyHistory = null, bool? allowAssertedOrdering = null, string? postQuantumJson = null)
    {
        JsonObject answer = Check("pacing.redline.checkOrdering", postQuantumJson,
            ("policy", LimitRules.Value(policy, "policy")),
            ("measurement", LimitRules.Value(measurement, "measurement")),
            ("operatorPublicKey", operatorPublicKey),
            ("evaluatorPublicKey", evaluatorPublicKey),
            ("operatorPublicKeys", operatorPublicKeys is null ? null : LimitRules.Texts(operatorPublicKeys)),
            ("operatorDid", operatorDid),
            ("log", Maybe(log, "log")),
            ("logEntries", logEntries is null ? null : Records(logEntries, "logEntries")),
            ("digestEntries", digestEntries is null ? null : Wholes(digestEntries)),
            ("policyHistory", policyHistory is null ? null : Records(policyHistory, "policyHistory")),
            ("allowAssertedOrdering", allowAssertedOrdering));
        return Complete(answer, "reasons", "ordering");
    }

    /// <summary>Check the versions of a policy, oldest first.</summary>
    public static string VerifyPolicyAmendments(IEnumerable<string> credentials, string operatorPublicKey,
        string? log = null, string? evidence = null, bool? allowAssertedOrdering = null, string? postQuantumJson = null)
    {
        JsonObject answer = Check("pacing.redline.verifyAmendmentChain", postQuantumJson,
            ("credentials", Records(credentials, "credentials")),
            ("operatorPublicKey", operatorPublicKey),
            ("log", Maybe(log, "log")),
            ("evidence", Maybe(evidence, "evidence")),
            ("allowAssertedOrdering", allowAssertedOrdering));
        return Complete(answer, "reasons", "ordering");
    }
}
