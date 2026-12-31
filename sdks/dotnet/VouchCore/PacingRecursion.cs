using System;
using System.Collections.Generic;
using System.Text.Json.Nodes;

namespace VouchProtocol.Core;

// The core's pacing.recursion rules: how many steps an artifact is from a person.
// Records and nested values are JSON text, named as in the Python SDK. An argument left null
// is left out. Anything thrown means refuse. New in 5.0.0.
public static partial class Pacing
{
    /// <summary>An authorship record, signed by its author.</summary>
    public static string AuthorshipCredential(AgentIdentity author, string artifactDigest, string authorClass,
        string? custodyClass = null, string? authorizedBy = null, IEnumerable<string>? derivedFrom = null,
        string? artifactClass = null, DateTimeOffset? validFrom = null, string? credentialId = null, bool postQuantum = false)
    {
        DateTimeOffset when = validFrom ?? DateTimeOffset.UtcNow;
        JsonObject answer = Rule("pacing.recursion.authorshipCredential",
            ("author", author.Did),
            ("artifactDigest", artifactDigest),
            ("authorClass", authorClass),
            ("custodyClass", custodyClass),
            ("authorizedBy", authorizedBy),
            ("derivedFrom", derivedFrom is null ? null : LimitRules.Texts(derivedFrom)),
            ("artifactClass", artifactClass),
            ("validFrom", RuleTime(when)),
            ("id", credentialId));
        return Signed(author, Member(answer, "credential"), when, postQuantum);
    }

    /// <summary>A person's review of an artifact, signed by the reviewer.</summary>
    public static string HumanReview(AgentIdentity reviewer, string artifactDigest, string? custodyClass = null,
        string? statement = null, DateTimeOffset? validFrom = null, string? credentialId = null, bool postQuantum = false)
    {
        DateTimeOffset when = validFrom ?? DateTimeOffset.UtcNow;
        JsonObject answer = Rule("pacing.recursion.humanReview",
            ("reviewer", reviewer.Did),
            ("artifactDigest", artifactDigest),
            ("custodyClass", custodyClass),
            ("statement", statement),
            ("validFrom", RuleTime(when)),
            ("id", credentialId));
        return Signed(reviewer, Member(answer, "credential"), when, postQuantum);
    }

    /// <summary>How many steps each artifact is from a person.</summary>
    public static string HumanDistances(IEnumerable<string> graph, IEnumerable<string> artifacts,
        string? postQuantumJson = null)
    {
        JsonObject answer = Check("pacing.recursion.distances", postQuantumJson,
            ("graph", Records(graph, "graph")),
            ("artifacts", LimitRules.Texts(artifacts)));
        return Complete(answer, "admitted", "reasons", "distances", "reviewed", "maxHumanDistance");
    }

    /// <summary>A pipeline step holding the distances measured from the graph, signed by the operator.</summary>
    public static string PipelineStepCredential(AgentIdentity operatorIdentity, string stepId, IEnumerable<string> inputs,
        IEnumerable<string> graph, long bound, string? classBounds = null, string? policyReference = null,
        DateTimeOffset? validFrom = null, string? credentialId = null,
        string? postQuantumJson = null, bool postQuantum = false)
    {
        DateTimeOffset when = validFrom ?? DateTimeOffset.UtcNow;
        JsonObject answer = Check("pacing.recursion.stepCredential", postQuantumJson,
            ("operator", operatorIdentity.Did),
            ("stepId", stepId),
            ("inputs", LimitRules.Texts(inputs)),
            ("graph", Records(graph, "graph")),
            ("bound", bound),
            ("classBounds", Maybe(classBounds, "classBounds")),
            ("policyReference", policyReference),
            ("validFrom", RuleTime(when)),
            ("id", credentialId));
        return Signed(operatorIdentity, Member(answer, "credential"), when, postQuantum);
    }

    /// <summary>Why a pipeline step may not run; empty when it may.</summary>
    public static IReadOnlyList<string> CheckPipelineStep(string step, string operatorPublicKey,
        IEnumerable<string> graph, long? bound = null, string? classBounds = null, string? postQuantumJson = null)
    {
        JsonObject answer = Check("pacing.recursion.checkStep", postQuantumJson,
            ("step", LimitRules.Value(step, "step")),
            ("operatorPublicKey", operatorPublicKey),
            ("graph", Records(graph, "graph")),
            ("bound", bound),
            ("classBounds", Maybe(classBounds, "classBounds")));
        return TextsMember(answer, "reasons");
    }
}
