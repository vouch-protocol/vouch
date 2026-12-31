using System;
using System.Collections.Generic;
using System.Text.Json.Nodes;

namespace VouchProtocol.Core;

// The core's pacing.fuse rules: the sequential delay between capability steps.
// Records and nested values are JSON text, named as in the Python SDK. An argument left null
// is left out. Anything thrown means refuse. New in 5.0.0.
public static partial class Pacing
{
    /// <summary>How many delay steps an increment needs.</summary>
    public static long RequiredDelaySteps(double increment, string? parameters = null)
    {
        JsonObject answer = Rule("pacing.fuse.requiredSteps",
            ("increment", LimitRules.Finite(increment, "increment")),
            ("parameters", Maybe(parameters, "parameters")));
        return WholeMember(answer, "steps");
    }

    /// <summary>The seed of a delay.</summary>
    public static string DeriveDelaySeed(string logRoot, string registrationDigest)
    {
        JsonObject answer = Rule("pacing.fuse.deriveSeed",
            ("logRoot", logRoot),
            ("registrationDigest", registrationDigest));
        return TextMember(answer, "seed");
    }

    /// <summary>Run the delay and give its proof.</summary>
    public static string EvaluateDelay(string seed, long steps, long? checkpointInterval = null)
    {
        JsonObject answer = Rule("pacing.fuse.evaluate",
            ("seed", seed),
            ("steps", steps),
            ("checkpointInterval", checkpointInterval));
        return JsonMember(answer, "proof");
    }

    /// <summary>Check a delay proof.</summary>
    public static bool VerifyDelay(string seed, long steps, string proof)
    {
        JsonObject answer = Rule("pacing.fuse.verify",
            ("seed", seed),
            ("steps", steps),
            ("proof", LimitRules.Value(proof, "proof")));
        return BoolMember(answer, "valid");
    }

    /// <summary>Run the delay and sign the advancement record.</summary>
    public static string AdvancementCredential(AgentIdentity operatorIdentity, string stepId, double increment,
        double referencePoint, double measurement, string logRoot, string registrationDigest,
        string? parameters = null, long? checkpointInterval = null, string? deploymentClass = null,
        DateTimeOffset? validFrom = null, string? credentialId = null, bool postQuantum = false)
    {
        DateTimeOffset when = validFrom ?? DateTimeOffset.UtcNow;
        JsonObject answer = Rule("pacing.fuse.advancementCredential",
            ("operator", operatorIdentity.Did),
            ("stepId", stepId),
            ("increment", LimitRules.Finite(increment, "increment")),
            ("referencePoint", LimitRules.Finite(referencePoint, "referencePoint")),
            ("measurement", LimitRules.Finite(measurement, "measurement")),
            ("logRoot", logRoot),
            ("registrationDigest", registrationDigest),
            ("parameters", Maybe(parameters, "parameters")),
            ("checkpointInterval", checkpointInterval),
            ("deploymentClass", deploymentClass),
            ("validFrom", RuleTime(when)),
            ("id", credentialId));
        return Signed(operatorIdentity, Member(answer, "credential"), when, postQuantum);
    }

    /// <summary>Why a step may not go ahead; empty when it may.</summary>
    public static IReadOnlyList<string> CheckAdvancement(string credential, string operatorPublicKey, string logRoot,
        string registrationDigest, string? parameters = null, double? expectedIncrement = null,
        long? maxCheckpointInterval = null, string? postQuantumJson = null)
    {
        JsonObject answer = Check("pacing.fuse.checkAdvancement", postQuantumJson,
            ("credential", LimitRules.Value(credential, "credential")),
            ("operatorPublicKey", operatorPublicKey),
            ("logRoot", logRoot),
            ("registrationDigest", registrationDigest),
            ("parameters", Maybe(parameters, "parameters")),
            ("expectedIncrement", LimitRules.Finite(expectedIncrement, "expectedIncrement")),
            ("maxCheckpointInterval", maxCheckpointInterval));
        return TextsMember(answer, "reasons");
    }

    /// <summary>The classes the delay run so far unlocks.</summary>
    public static IReadOnlyList<string> StageUnlock(long cumulativeSteps, IEnumerable<string> stages)
    {
        JsonObject answer = Rule("pacing.fuse.stageUnlock",
            ("cumulativeSteps", cumulativeSteps),
            ("stages", Records(stages, "stages")));
        return TextsMember(answer, "unlocked");
    }
}
