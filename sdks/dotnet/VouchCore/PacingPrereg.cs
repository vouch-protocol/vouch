using System;
using System.Collections.Generic;
using System.Text.Json.Nodes;

namespace VouchProtocol.Core;

// The core's pacing.prereg rules: registering a step before it runs.
// Records and nested values are JSON text, named as in the Python SDK. An argument left null
// is left out. Anything thrown means refuse. New in 5.0.0.
public static partial class Pacing
{
    /// <summary>The digest of a configuration.</summary>
    public static string ConfigurationDigest(string configuration)
    {
        JsonObject answer = Rule("pacing.prereg.configurationDigest",
            ("configuration", LimitRules.Value(configuration, "configuration")));
        return TextMember(answer, "digest");
    }

    /// <summary>The digest of an evaluation plan.</summary>
    public static string EvaluationPlanDigest(string evaluationPlan)
    {
        JsonObject answer = Rule("pacing.prereg.evaluationPlanDigest",
            ("evaluationPlan", LimitRules.Value(evaluationPlan, "evaluationPlan")));
        return TextMember(answer, "digest");
    }

    /// <summary>The digest of a registered step.</summary>
    public static string StepRegistrationDigest(string registration)
    {
        JsonObject answer = Rule("pacing.prereg.registrationDigest",
            ("registration", LimitRules.Value(registration, "registration")));
        return TextMember(answer, "digest");
    }

    /// <summary>Register a step before it begins, signed by the operator.</summary>
    public static string RegisterStep(AgentIdentity operatorIdentity, string stepId, string configuration,
        string evaluationPlan, long minSeconds, IEnumerable<string> objectionAuthorities,
        DateTimeOffset? opensAt = null, string? supersedes = null, string? logReference = null,
        string? credentialId = null, bool postQuantum = false)
    {
        DateTimeOffset when = DateTimeOffset.UtcNow;
        JsonObject answer = Rule("pacing.prereg.registerStep",
            ("operator", operatorIdentity.Did),
            ("stepId", stepId),
            ("configuration", LimitRules.Value(configuration, "configuration")),
            ("evaluationPlan", LimitRules.Value(evaluationPlan, "evaluationPlan")),
            ("minSeconds", minSeconds),
            ("objectionAuthorities", LimitRules.Texts(objectionAuthorities)),
            ("opensAt", RuleTime(opensAt ?? DateTimeOffset.UtcNow)),
            ("supersedes", supersedes),
            ("logReference", Maybe(logReference, "logReference")),
            ("id", credentialId));
        return Signed(operatorIdentity, Member(answer, "credential"), when, postQuantum);
    }

    /// <summary>An objection to a registered step, signed by the objector.</summary>
    public static string ObjectToStep(AgentIdentity objector, string registration, string reasonCode,
        string? statement = null, DateTimeOffset? validFrom = null, string? credentialId = null, bool postQuantum = false)
    {
        DateTimeOffset when = validFrom ?? DateTimeOffset.UtcNow;
        JsonObject answer = Rule("pacing.prereg.objectToStep",
            ("objector", objector.Did),
            ("registration", LimitRules.Value(registration, "registration")),
            ("reasonCode", reasonCode),
            ("statement", statement),
            ("validFrom", RuleTime(when)),
            ("id", credentialId));
        return Signed(objector, Member(answer, "credential"), when, postQuantum);
    }

    /// <summary>The execution record of a step, signed by the operator.</summary>
    public static string IssueExecution(AgentIdentity operatorIdentity, string registration, long? logIndex = null,
        long? logTreeSize = null, IEnumerable<string>? inclusionProof = null, DateTimeOffset? validFrom = null,
        string? credentialId = null, bool postQuantum = false)
    {
        DateTimeOffset when = validFrom ?? DateTimeOffset.UtcNow;
        JsonObject answer = Rule("pacing.prereg.issueExecution",
            ("operator", operatorIdentity.Did),
            ("registration", LimitRules.Value(registration, "registration")),
            ("logIndex", logIndex),
            ("logTreeSize", logTreeSize),
            ("inclusionProof", inclusionProof is null ? null : LimitRules.Texts(inclusionProof)),
            ("validFrom", RuleTime(when)),
            ("id", credentialId));
        return Signed(operatorIdentity, Member(answer, "credential"), when, postQuantum);
    }

    /// <summary>When the objection window closes by the registration's own dates.</summary>
    public static string ObjectionWindowClosesAt(string registration)
    {
        JsonObject answer = Rule("pacing.prereg.windowClosesAt",
            ("registration", LimitRules.Value(registration, "registration")));
        return TextMember(answer, "closesAt");
    }

    /// <summary>May a registered step run now?</summary>
    public static string DecideStepAdmission(string execution, string registration, string submittedConfiguration,
        string operatorPublicKey, DateTimeOffset? now = null, IEnumerable<string>? objections = null,
        IReadOnlyDictionary<string, string>? objectionPublicKeys = null, string? supersededBy = null,
        string? log = null, string? registrationEvidence = null, DateTimeOffset? firstSeen = null,
        long? minWindowSeconds = null, bool? allowAssertedOrdering = null, string? postQuantumJson = null)
    {
        JsonObject answer = Check("pacing.prereg.decideAdmission", postQuantumJson,
            ("execution", LimitRules.Value(execution, "execution")),
            ("registration", LimitRules.Value(registration, "registration")),
            ("submittedConfiguration", LimitRules.Value(submittedConfiguration, "submittedConfiguration")),
            ("operatorPublicKey", operatorPublicKey),
            ("now", RuleTime(now ?? DateTimeOffset.UtcNow)),
            ("objections", objections is null ? null : Records(objections, "objections")),
            ("objectionPublicKeys", objectionPublicKeys is null ? null : LimitRules.Map(objectionPublicKeys)),
            ("supersededBy", supersededBy),
            ("log", Maybe(log, "log")),
            ("registrationEvidence", Maybe(registrationEvidence, "registrationEvidence")),
            ("firstSeen", firstSeen is null ? null : RuleTime(firstSeen.Value)),
            ("minWindowSeconds", minWindowSeconds),
            ("allowAssertedOrdering", allowAssertedOrdering));
        return Complete(answer, "admitted", "reason", "ordering", "windowOpensAt", "windowClosesAt");
    }

    /// <summary>The results of a step, signed by the operator.</summary>
    public static string PublishStepResults(AgentIdentity operatorIdentity, string registration, string results,
        DateTimeOffset? validFrom = null, string? credentialId = null, bool postQuantum = false)
    {
        DateTimeOffset when = validFrom ?? DateTimeOffset.UtcNow;
        JsonObject answer = Rule("pacing.prereg.publishResults",
            ("operator", operatorIdentity.Did),
            ("registration", LimitRules.Value(registration, "registration")),
            ("results", LimitRules.Value(results, "results")),
            ("validFrom", RuleTime(when)),
            ("id", credentialId));
        return Signed(operatorIdentity, Member(answer, "credential"), when, postQuantum);
    }

    /// <summary>How the results differ from what was registered; empty when they do not.</summary>
    public static IReadOnlyList<string> CheckStepResults(string results, string registration, string operatorPublicKey,
        string? postQuantumJson = null)
    {
        JsonObject answer = Check("pacing.prereg.checkResults", postQuantumJson,
            ("results", LimitRules.Value(results, "results")),
            ("registration", LimitRules.Value(registration, "registration")),
            ("operatorPublicKey", operatorPublicKey));
        return TextsMember(answer, "divergences");
    }
}
